//! `serve`: run this endpoint's host. Accepts connections, answers the
//! local control channel (invite, grants, remove, stop) and runs terminal
//! channels for authorized peers.
//!
//! An approval question names one request: the joining connection and the
//! device shown. The answer must name the same request, so an answer never
//! applies to a different device or a newer request.
//!
//! **Where it listens (Phase 1b §1.5).** With `<state>/routes.json`, the
//! listener binds the addresses it selects, one TCP socket each, all on the
//! kept port ([`RoutesConfig::bind_plan`]); the ones that do not bind are
//! listed as `unbound` and tried again when the interfaces change. When the
//! interface watcher sees a selected address appear or go (LAN off), only
//! that socket opens or closes, and closing it closes the connections it
//! accepted. Only served addresses are advertised. Without the file the
//! listener binds `--listen-ip`, as in 1a.
//!
//! **The LAN front (§1.6).** With `--front` (app mode only) the helper
//! binds only the plan's loopback addresses. The app binds the others on
//! the same port and forwards their connections to the front listener on
//! loopback, after a header line ([`crate::front`]).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mousse_net_core::grants::{GrantId, Role};
use mousse_net_core::identity::{IdentityPublicKey, SoftwareKey};
use mousse_net_core::pairing::{
    ApprovalEnd, CpaceExchangeFactory, DirectRequestId, InvitationId, InvitationKind,
    RequestDecision, RequestPresence,
};
use mousse_net_core::route_select::Way as NetWay;
use mousse_net_core::ErrorCode;
use mousse_net_io::discovery::{Advertiser, CachedBrowse};
use mousse_net_io::pipe::ws;
use mousse_net_io::pipe::{
    accept_tcp, route_from_addr, route_uri, AddrClass, AddrPolicy, LocalRoute, Pipe, RouteKind,
};
use mousse_net_io::rng::{os_rng, random_bytes};
use mousse_net_io::routes::{RoutesConfig, RoutesStore, Way};
use mousse_net_io::store::{hex, short_id};
use mousse_net_io::NetError;
use mousse_net_io::{
    ApprovalRequest, Caller, DirectEvent, Host, HostConfig, HostEvent, ListenerKind, PortChoice,
    PreAuthSlot, SharedSigner,
};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Notify};

use crate::ipc::{self, Channel, ControlListener};
use crate::term;

/// `serve` options.
pub struct ServeOptions {
    pub name: String,
    pub listen_ip: IpAddr,
    pub port: Option<u16>,
    pub mdns: bool,
    /// `--app`: the app channel on stdin and stdout.
    pub app: bool,
    /// `--ws-port`: run the loopback `ws` listener for a tunnel client on
    /// this port (0: any; Phase 1b §4.1). It also runs on the kept ws
    /// port in app mode (for the app's managed tunnel) and when
    /// `routes.json` lists tunnels.
    pub ws_port: Option<u16>,
    /// `--front` (app mode only): the app binds every address that is not
    /// loopback, and runs mDNS ([`crate::front`]).
    pub front: bool,
}

/// A deliberate defect for the cross-machine must-fail control, read from
/// `MOUSSE_HELPER_BREAK`. Only control builds (never release) honour it.
fn break_mode() -> Option<String> {
    mousse_net_io::CONTROL?;
    std::env::var("MOUSSE_HELPER_BREAK").ok()
}

/// The address the socket serving `ip` binds: `ip`. Test hook, debug
/// builds only: with `MOUSSE_HELPER_TEST_LOOPBACK=1` nothing listens
/// beyond this computer. Every interface (`0.0.0.0`, `::`) binds loopback
/// instead, and any other address that is not loopback does not bind, as
/// if it were not there. The socket still stands for `ip`, so what is
/// served and advertised is unchanged.
fn socket_ip(ip: IpAddr) -> std::io::Result<IpAddr> {
    #[cfg(debug_assertions)]
    if std::env::var("MOUSSE_HELPER_TEST_LOOPBACK").as_deref() == Ok("1") {
        return match ip {
            IpAddr::V4(v4) if v4.is_unspecified() => Ok(std::net::Ipv4Addr::LOCALHOST.into()),
            IpAddr::V6(v6) if v6.is_unspecified() => Ok(std::net::Ipv6Addr::LOCALHOST.into()),
            ip if ip.is_loopback() => Ok(ip),
            ip => Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("{ip} is not loopback, and tests listen on loopback only"),
            )),
        };
    }
    Ok(ip)
}

/// What the listener serves now. The routes it offers are read from it
/// when they are needed, never kept: see
/// [`crate::app::listener_inventory`].
#[derive(Clone, Debug, Default)]
pub struct ListenState {
    /// Selected addresses that could not be bound.
    pub unbound: Vec<IpAddr>,
    /// The routes config in effect: `routes.json`, or what the command line
    /// gave when there is none.
    pub config: RoutesConfig,
    /// The port every socket listens on.
    pub port: u16,
    /// The addresses bound now.
    pub bound: Vec<IpAddr>,
    /// `--listen-ip` when no `routes.json` chose the addresses: the
    /// listener then serves what [`served_hints`] lists for it while it is
    /// bound, whatever `config.lan` says.
    pub listen_ip: Option<IpAddr>,
    /// Whether the loopback `ws` listener runs, so a tunnel to it can be
    /// served (`routes.json` tunnels, the app's managed tunnel).
    pub ws: bool,
    /// This app's active managed tunnel, only for the lifetime of the helper.
    pub managed_tunnel: Option<String>,
}

/// The way of an address the listener serves without `routes.json`:
/// IPv4 literals of class `lan` or `tailnet` under `policy`.
pub fn served_way(policy: &AddrPolicy, route: &LocalRoute) -> Option<Way> {
    let (Some(ip), Some(port)) = (route.ip(), route.port()) else {
        return None;
    };
    if !ip.is_ipv4() || !matches!(route, LocalRoute::Tcp { .. }) {
        return None;
    }
    match policy.class_of(SocketAddr::new(ip, port)) {
        AddrClass::Lan => Some(Way::Lan),
        AddrClass::Tailnet => Some(Way::Tailnet),
        _ => None,
    }
}

/// The `lan` and `tailnet` candidates of a listener on `ip`:`port` without
/// `routes.json`: every address it serves (for `0.0.0.0`, each usable one
/// of `addrs`), uncapped, with the way of its class.
pub fn listener_candidates(
    policy: &AddrPolicy,
    ip: IpAddr,
    port: u16,
    addrs: &[IpAddr],
) -> Vec<(Way, String)> {
    served_hints(ip, port, addrs)
        .iter()
        .filter_map(|hint| {
            let route = LocalRoute::parse(hint).ok()?;
            Some((served_way(policy, &route)?, route.uri()))
        })
        .collect()
}

/// The addresses a Pair with IP invitation can show from `candidates`
/// (routes of one way): their IPv4 TCP literals, in order.
pub fn direct_addresses<'a>(candidates: impl IntoIterator<Item = &'a str>) -> Vec<SocketAddr> {
    candidates
        .into_iter()
        .filter_map(|r| {
            let parsed = LocalRoute::parse(r).ok()?;
            if !matches!(parsed, LocalRoute::Tcp { .. }) {
                return None;
            }
            let addr = SocketAddr::new(parsed.ip()?, parsed.port()?);
            addr.is_ipv4().then_some(addr)
        })
        .collect()
}

impl ListenState {
    /// The `lan` and `tailnet` candidates this listener serves now,
    /// uncapped, each with its way (`docs/pairing-flow-design.md` §2):
    /// without `routes.json` what `--listen-ip` serves while it is bound
    /// (a front address only once the app bound it), classed by `policy`;
    /// with it, what the config selects for the sockets bound. The
    /// inventory, and with it every invitation, chooses from it.
    pub fn private_candidates(
        &self,
        policy: &AddrPolicy,
        interfaces: &[IpAddr],
    ) -> Vec<(Way, String)> {
        match self.listen_ip {
            Some(ip) if self.bound.contains(&ip) => {
                listener_candidates(policy, ip, self.port, interfaces)
            }
            Some(_) => Vec::new(),
            None => self
                .config
                .candidates(interfaces, &self.bound, self.port)
                .into_iter()
                .filter(|c| matches!(c.way, Way::Lan | Way::Tailnet))
                .map(|c| (c.way, c.route))
                .collect(),
        }
    }
}

/// The listen state, shared by the accept loop and the app channel.
pub type SharedListen = Arc<Mutex<ListenState>>;

/// One accepted TCP connection: the pipe, the peer, the local address it
/// came to when that is not the pipe's own (a front connection), and a
/// signal that its socket closed.
type Accepted = (
    TcpStream,
    SocketAddr,
    Option<SocketAddr>,
    watch::Receiver<bool>,
);

/// One listening TCP socket. Dropping it stops accepting and tells the
/// connections it accepted to close.
struct Socket {
    task: tokio::task::JoinHandle<()>,
    closing: watch::Sender<bool>,
}

impl Socket {
    fn open(listener: TcpListener, accepted: mpsc::UnboundedSender<Accepted>) -> Self {
        let (closing, signal) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                match accept_tcp(&listener).await {
                    Ok((pipe, addr)) => {
                        if accepted.send((pipe, addr, None, signal.clone())).is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        print_line(format!("accept failed: {e}"));
                        tokio::task::yield_now().await;
                    }
                }
            }
        });
        Self { task, closing }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.task.abort();
        let _ = self.closing.send(true);
    }
}

/// Open the sockets of `want` that are not open yet, close the ones it no
/// longer lists. Returns the unbound ones.
async fn reconcile(
    want: Vec<IpAddr>,
    port: u16,
    sockets: &mut HashMap<IpAddr, Socket>,
    accepted: &mpsc::UnboundedSender<Accepted>,
) -> Vec<IpAddr> {
    sockets.retain(|ip, _| {
        let keep = want.contains(ip);
        if !keep {
            print_line(format!("stopped listening on {ip}"));
        }
        keep
    });
    let mut unbound = Vec::new();
    for ip in want {
        if sockets.contains_key(&ip) {
            continue;
        }
        let opened = match socket_ip(ip) {
            Ok(at) => TcpListener::bind(SocketAddr::new(at, port)).await,
            Err(e) => Err(e),
        };
        match opened {
            Ok(listener) => {
                print_line(format!("listening on {ip}:{port}"));
                sockets.insert(ip, Socket::open(listener, accepted.clone()));
            }
            Err(e) => {
                print_line(format!("could not listen on {ip}:{port}: {e}"));
                unbound.push(ip);
            }
        }
    }
    unbound
}

struct State {
    host: Host,
    listen: SharedListen,
    token: String,
    /// The identity tickets name. Differs from the TLS identity only in the
    /// `wrong-identity` control.
    ticket_identity: IdentityPublicKey,
    waiters: Mutex<HashMap<InvitationId, mpsc::UnboundedSender<Value>>>,
    /// Approval questions waiting for an answer, by request id.
    pending: Mutex<HashMap<String, ApprovalRequest>>,
    /// Pair with IP approval questions, by request id.
    direct: Mutex<DirectQuestions>,
    stop: Notify,
}

/// Every route hint a listener on `ip`:`port` serves, uncapped and sorted:
/// `ip` itself, or for an unspecified address each usable one of `addrs`
/// (no loopback or link-local; IPv6 only for an IPv6 listener).
pub fn served_hints(ip: IpAddr, port: u16, addrs: &[IpAddr]) -> Vec<String> {
    if !ip.is_unspecified() {
        return vec![route_uri(&route_from_addr(SocketAddr::new(ip, port)))];
    }
    let mut out = Vec::new();
    for &addr in addrs {
        if addr.is_loopback() {
            continue;
        }
        let usable = match addr {
            IpAddr::V4(v4) => !v4.is_link_local(),
            IpAddr::V6(v6) => ip.is_ipv6() && !v6.is_unicast_link_local(),
        };
        if usable {
            out.push(route_uri(&route_from_addr(SocketAddr::new(addr, port))));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn print_line(line: impl AsRef<str>) {
    crate::applog::line(line);
}

/// Refused inbound connections, logged at most once per
/// `REFUSED_LOG_MS` with their count: a computer that keeps dialing with
/// a pin this host refuses (each one fails its TLS handshake) writes one
/// line per period, not one per dial.
fn log_refused(why: String) {
    static LOG: std::sync::OnceLock<Mutex<crate::front::DropLog>> = std::sync::OnceLock::new();
    let log = LOG.get_or_init(|| {
        Mutex::new(crate::front::DropLog::named(
            "refused",
            crate::limits::ms(crate::limits::helper().refused_log_ms()),
        ))
    });
    let line = log
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .note(why, std::time::Instant::now());
    if let Some(line) = line {
        print_line(line);
    }
}

/// The way an inbound TCP connection from `from` to the listener's address
/// `local` came in on: the class of its address under this build's policy
/// (in debug builds `MOUSSE_NET_TEST_CLASS_MAP` relabels loopback ports, as
/// for `conn.up`); loopback, or an address the policy forbids, counts as
/// the LAN, as a dialer's `RouteClass::of_tcp` does.
pub fn tcp_way(from: SocketAddr, local: Option<SocketAddr>) -> NetWay {
    mousse_net_io::RouteClass::of_tcp(build_policy().class_of_inbound(from, local)).way()
}

/// This build's address policy ([`AddrPolicy::for_build`]), read once; the
/// release policy if the debug class map cannot be read.
pub fn build_policy() -> &'static AddrPolicy {
    static POLICY: std::sync::OnceLock<AddrPolicy> = std::sync::OnceLock::new();
    POLICY.get_or_init(|| AddrPolicy::for_build().unwrap_or_else(|_| AddrPolicy::release()))
}

/// The routes the listener in `listen` offers now, every way's in way
/// order, deduplicated (no relay hints: those are the app's).
pub fn served_routes(listen: &SharedListen) -> Vec<String> {
    let listen = listen.lock().unwrap_or_else(|e| e.into_inner()).clone();
    crate::app::listener_inventory(listen, build_policy(), crate::app::listed_interface_ips())
        .routes()
}

/// Run step 1 and step 2 on an inbound pipe that holds `slot` and came in
/// on `way`; the host keeps the place until the connection is live or
/// closed. The error if it was refused before a connection started (it is
/// logged).
async fn accept_holding<P: Pipe>(
    host: &Host,
    pipe: P,
    addr: SocketAddr,
    slot: PreAuthSlot,
    way: NetWay,
) -> Result<mousse_net_io::Connection, NetError> {
    let conn = match host.accept_admitted(pipe, slot, way).await {
        Ok(conn) => conn,
        Err(e) => {
            log_refused(format!("{addr}: {e}"));
            return Err(e);
        }
    };
    // The caller's `HELLO` first (step 2 waits for it), within
    // INBOUND_HELLO_WAIT_MS; then step 2, bounded by JOIN_PROOF_WAIT_MS
    // and the invitation's own limits.
    let wait = crate::limits::ms(crate::limits::helper().inbound_hello_wait_ms());
    if tokio::time::timeout(wait, conn.hello_minor())
        .await
        .is_err()
    {
        conn.close(ErrorCode::ProtocolError);
    }
    let _ = conn.settled(true).await;
    Ok(conn)
}

/// The bind plan split into the addresses the helper binds and the front
/// addresses the app binds: with `front`, every one that is not loopback
/// is a front address.
fn split_plan(plan: Vec<IpAddr>, front: bool) -> (Vec<IpAddr>, Vec<IpAddr>) {
    plan.into_iter().partition(|ip| !front || ip.is_loopback())
}

/// Run until stopped (Ctrl-C or the `stop` control request).
/// `opened` is an endpoint this process just created and still holds the
/// locks of (a headless first start); otherwise the endpoint is opened here.
pub async fn run(
    state_dir: &Path,
    insecure_file_key: bool,
    opts: ServeOptions,
    opened: Option<mousse_net_io::Endpoint>,
) -> Result<(), crate::Fail> {
    let mut endpoint = match opened {
        Some(endpoint) => endpoint,
        None => crate::open_endpoint(state_dir, false)?,
    };
    if opts.app {
        // stdout carries only app-channel frames from here on.
        crate::applog::to_file(state_dir)?;
    }
    let key = endpoint
        .load_identity(insecure_file_key)
        .map_err(crate::Fail::net)?;
    if let Some(e) = key.move_failed() {
        crate::applog::line(format!(
            "the identity key could not be moved to where this build keeps it yet ({e}); it is tried again at the next start"
        ));
    }
    let real_identity = endpoint.identity();
    let key_storage = key.storage();
    // The app's relays need the relay seed: one that is lost loses the
    // endpoint, decided before anything listens.
    let mut relay_seed = if opts.app {
        Some(
            crate::app::relay_seed(endpoint.dir(), endpoint.endpoint_id(), key_storage)
                .map_err(crate::Fail::net)?,
        )
    } else {
        None
    };
    let (clock, manual_clock) = crate::app::clock();
    let mut config = HostConfig::for_endpoint(&endpoint, opts.name.clone(), clock.clone())
        .map_err(|e| e.to_string())?;
    config.limits = crate::limits::get().net;
    let signer: SharedSigner = match break_mode().as_deref() {
        Some("wrong-identity") => {
            // Tickets and pairing use the real key; only TLS presents
            // another one, so the joiner's pin check is what must fail.
            print_line("control: TLS presents a different identity than the tickets name");
            config.ticket_identity = Some(real_identity);
            Arc::new(SoftwareKey::generate(&mut os_rng()))
        }
        _ => Arc::new(key),
    };
    let (host, mut events) =
        Host::new(signer.clone(), config, CpaceExchangeFactory).map_err(|e| e.to_string())?;
    // Removals that were decided but maybe not saved are applied before
    // anything is accepted (Phase 1a §5.4). If that fails, networking
    // starts paused.
    let removal = crate::revoke::Removal::start(host.clone(), &endpoint.grants_dir());
    let (engine, engine_events) = crate::engine::Engine::new(
        host.clone(),
        removal.clone(),
        signer.clone(),
        clock.clone(),
        endpoint.dir().to_path_buf(),
    );
    // A `peers.json` that does not read stops the start: serving without it
    // would forget what each device may use.
    engine.peers.store().load().map_err(|e| e.to_string())?;
    // Plus (Phase 4): nothing is fetched before ready; the client starts
    // its background work once attached.
    // Plus judges every signed request and token on its own clock, so the
    // client keeps wall time even where a test moves the helper's clock.
    let plus = crate::plus::Plus::open(
        crate::limits::settings().plus_url.as_deref(),
        endpoint.dir(),
        Arc::new(mousse_net_io::SystemClock::new()),
        Box::new(crate::plus::keys::HelperPlusKeys::new(
            key_storage,
            endpoint.plus_key_store(),
            endpoint.endpoint_id(),
        )),
        crate::plus::settings(),
        crate::plus::log(),
        engine.events(),
        mousse_plus_client::system_resolver(),
    )?;
    // `routes.json` decides where to listen; without it, `--listen-ip`.
    let stored = RoutesStore::in_dir(state_dir)
        .load()
        .map_err(|e| e.to_string())?;
    let interfaces = crate::app::interface_ips();
    let choice = match (stored.as_ref().and_then(|c| c.port), opts.port) {
        (Some(p), _) => PortChoice::Fixed(p),
        (None, None) => PortChoice::Kept,
        (None, Some(0)) => PortChoice::Auto,
        (None, Some(p)) => PortChoice::Fixed(p),
    };
    let plan = match &stored {
        Some(config) => config.bind_plan(&interfaces),
        None => vec![opts.listen_ip],
    };
    // With the front, the helper binds only loopback; the app binds the
    // rest (the front addresses) on the same port.
    let front_mode = opts.app && opts.front;
    let (plan, front_plan) = split_plan(plan, front_mode);
    let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel::<Accepted>();
    let mut sockets: HashMap<IpAddr, Socket> = HashMap::new();
    let mut unbound: Vec<IpAddr> = Vec::new();
    let mut bound_port = None;
    // The fixed port asked for on an address the test hook kept from
    // binding (see [`socket_ip`]): the port that bind would have kept.
    let mut refused_fixed = None;
    for ip in &plan {
        let listener = match (socket_ip(*ip), bound_port) {
            (Err(e), _) => {
                if let PortChoice::Fixed(port) = choice {
                    refused_fixed = refused_fixed.or(Some(port).filter(|p| *p != 0));
                }
                Err(mousse_net_io::NetError::from(e))
            }
            (Ok(at), None) => endpoint.bind(at, choice).await,
            (Ok(at), Some(port)) => TcpListener::bind(SocketAddr::new(at, port))
                .await
                .map_err(mousse_net_io::NetError::from),
        };
        match listener {
            Ok(listener) => {
                let port = listener.local_addr().map_err(|e| e.to_string())?.port();
                bound_port.get_or_insert(port);
                sockets.insert(*ip, Socket::open(listener, accepted_tx.clone()));
            }
            // A selected address that is not there: the watcher retries it.
            Err(e) if stored.is_some() => {
                print_line(format!("could not listen on {ip}: {e}"));
                unbound.push(*ip);
            }
            Err(e) => return Err(format!("listen: {e}").into()),
        }
    }
    // No loopback socket fixed the port: the front addresses get the one
    // a bind would have, kept or saved as for any listener.
    if bound_port.is_none() && !front_plan.is_empty() {
        match endpoint
            .bind(std::net::Ipv4Addr::LOCALHOST.into(), choice)
            .await
        {
            Ok(listener) => {
                bound_port = Some(listener.local_addr().map_err(|e| e.to_string())?.port());
            }
            Err(e) if stored.is_some() => print_line(format!("could not pick a port: {e}")),
            Err(e) => return Err(format!("listen: {e}").into()),
        }
    }
    let mut port = bound_port
        .or(refused_fixed)
        .or(endpoint.fixed_port())
        .or(endpoint.kept_port())
        .ok_or("listen: no selected address could be bound and no port is kept yet")?;
    let bound: Vec<IpAddr> = sockets.keys().copied().collect();
    let config = stored.clone().unwrap_or_else(|| RoutesConfig {
        lan: opts.listen_ip.is_unspecified(),
        ..RoutesConfig::default()
    });
    // mDNS only with LAN on (never on loopback).
    let lan_on = match &stored {
        Some(config) => config.lan,
        None => !opts.listen_ip.is_loopback(),
    };
    // The loopback ws listener, for the owner's tunnel client (§4.1):
    // whenever a tunnel can be served. `routes.json` tunnels and
    // `--ws-port` need it; in app mode it runs when it can, for the app's
    // managed tunnel.
    let ws_required = opts.ws_port.is_some() || config.ws_listener();
    let ws_listener = if opts.app || ws_required {
        match endpoint.bind_ws(opts.ws_port).await {
            Ok(listener) => Some(listener),
            Err(error) if ws_required => return Err(format!("ws listen: {error}").into()),
            Err(error) => {
                eprintln!("optional local tunnel origin unavailable: {error}");
                None
            }
        }
    } else {
        None
    };
    let ws_port = match &ws_listener {
        Some(l) => Some(l.local_addr().map_err(|e| e.to_string())?.port()),
        None => None,
    };
    let listen: SharedListen = Arc::new(Mutex::new(ListenState {
        unbound: unbound.clone(),
        config: config.clone(),
        port,
        bound: bound.clone(),
        listen_ip: stored.is_none().then_some(opts.listen_ip),
        ws: ws_listener.is_some(),
        managed_tunnel: None,
    }));
    // With the front, the app runs mDNS: no daemon here.
    let advertiser = if opts.mdns && lan_on && !front_mode {
        Some(
            Advertiser::start(port, clock.clone(), crate::limits::get().net.io())
                .map_err(|e| format!("mDNS: {e}"))?,
        )
    } else {
        None
    };

    // In app mode the app channel carries everything else; the control
    // listener answers only `pipe` and `status` (Phase 1b §3.3).
    let mut control = Some(ControlListener::bind(state_dir).await?);
    let token = hex(&random_bytes::<32>());
    // The front: its listener on loopback, and what the app is told.
    let (front_tx, mut front_rx) = mpsc::unbounded_channel::<crate::front::FrontAccepted>();
    let (port_tx, mut port_rx) = mpsc::unbounded_channel::<crate::front::PortChange>();
    let mut front_tasks = Vec::new();
    let mut front = if front_mode {
        let listener = TcpListener::bind(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)))
            .await
            .map_err(|e| format!("front listen: {e}"))?;
        let front_port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let io = crate::limits::get().net.io();
        let mdns = (opts.mdns && lan_on).then(|| {
            mousse_net_io::discovery::RotatingName::new(
                &mut os_rng(),
                clock.mono(),
                io.mdns_rotate_ms(),
            )
        });
        let (events, front_events) = mpsc::unbounded_channel();
        let (bound_requests, bound_rx) = mpsc::unbounded_channel();
        // Only a fixed-port setting makes the port fixed; a kept or picked
        // one may move to where the app could bind.
        let fixed =
            endpoint.fixed_port().is_some() || matches!(choice, PortChoice::Fixed(p) if p != 0);
        let front = Arc::new(crate::front::Front::new(
            zeroize::Zeroizing::new(hex(&random_bytes::<32>())),
            front_port,
            port,
            fixed,
            front_plan.clone(),
            mdns,
            crate::front::Links {
                events,
                port_changes: port_tx.clone(),
                bound_requests,
            },
        ));
        front.set_own(bound.clone(), unbound.clone());
        let helper = crate::limits::helper();
        front_tasks.push(tokio::spawn(crate::front::accept_loop(
            listener,
            front.clone(),
            front_tx.clone(),
            crate::limits::ms(helper.front_header_wait_ms()),
            usize::try_from(helper.front_pending_max()).unwrap_or(usize::MAX),
            crate::limits::ms(helper.front_drop_log_ms()),
        )));
        front_tasks.push(tokio::spawn(crate::front::bound_loop(
            front.clone(),
            listen.clone(),
            bound_rx,
        )));
        if front.mdns_name().is_some() {
            front_tasks.push(tokio::spawn(crate::front::rotate_loop(
                front.clone(),
                clock.clone(),
                crate::limits::ms(io.mdns_rotate_check_ms()),
            )));
        }
        Some((front, Some(front_events)))
    } else {
        None
    };
    if let Some(control) = &control {
        ipc::write_control_file(state_dir, control.addr(), &token)?;
    }

    let state = Arc::new(State {
        host: host.clone(),
        listen: listen.clone(),
        token,
        ticket_identity: real_identity,
        waiters: Mutex::new(HashMap::new()),
        pending: Mutex::new(HashMap::new()),
        direct: Mutex::new(DirectQuestions::default()),
        stop: Notify::new(),
    });
    let mdns_name = match (&advertiser, &front) {
        (Some(a), _) => Some(a.current_name()),
        (None, Some((front, _))) => front.mdns_name(),
        (None, None) => None,
    };
    print_line(format!(
        "ready {} port {} build {} routes {}{}{}{}",
        short_id(&real_identity),
        port,
        crate::BUILD,
        served_routes(&listen).join(" "),
        match mdns_name {
            Some(name) => format!(" mdns {name}"),
            None => String::new(),
        },
        match &front {
            Some((front, _)) => format!(" front {}", front.port()),
            None => String::new(),
        },
        match ws_port {
            Some(p) => format!(" ws_port {p}"),
            None => String::new(),
        }
    ));

    // Interface changes and wakes: announce the mDNS record again, and in
    // app mode check every connection and redial (Phase 1a §8).
    let mut net_changes = mousse_net_io::watch::watch(
        clock.clone(),
        crate::app::interface_source(),
        crate::limits::get().net.io(),
    );

    // Plus is attached before the app channel serves its first message, so
    // a `plus.*` request right after `hello` never reads "not set up". Its
    // background work starts below, once the relay client's pairings are
    // there.
    // Account access off (or no Plus): nothing of it may wait for a later
    // turn-on, so stored approvals go now
    // (docs/account-trust-design.md §15).
    let account_on = plus.is_some() && crate::limits::helper().account_access() == 1;
    if !account_on {
        if let Err(e) = engine.host.clear_account_state() {
            crate::applog::line(format!(
                "account trust: clearing account state not saved: {e}"
            ));
        }
    }
    if let Some(plus) = &plus {
        engine.attach_plus(plus.clone());
        // Account trust (docs/account-trust-design.md), off by default:
        // links say this is a computer, and the account task starts with
        // the rest of Plus.
        if crate::limits::helper().account_access() == 1 {
            plus.set_link_kind(1);
            let account = crate::plus::account::Account::new(
                endpoint.dir(),
                key_storage,
                endpoint.endpoint_id(),
                plus.endpoint_id(),
            );
            // A link change (unlink, a new link) ends the account binding
            // before it happens: under the host's install lock, so no
            // account grant checked under the old link outlives it.
            let (a, host) = (account.clone(), engine.host.clone());
            plus.on_link_change(std::sync::Arc::new(move || a.end_binding(&host)));
            engine.attach_account(account.clone());
            // Before anything is served: a device let in before is not
            // turned away because Plus has not answered yet.
            account.restore(&engine);
        }
    }
    let app = if opts.app {
        // Outbound connections for the app: the same key, flow records and
        // stream places as the host.
        let mut caller = Caller::new(signer.clone(), clock.clone(), crate::limits::get().net);
        // Must-fail control: flow records in memory, so a restart gives a
        // send link its tries back.
        if cfg!(mousse_control = "joiner-records-in-memory") {
            caller.use_flow_records(Arc::new(mousse_net_io::store::MemoryFlowRecords::default()));
        } else {
            caller.use_flow_records(Arc::new(endpoint.flow_records()));
        }
        caller.use_stream_admission(host.stream_admission());
        // The ssh tier opens SSH routes set up by `ssh.resolve` (Phase 1b §3).
        let ssh = Arc::new(crate::ssh::Ssh::new(endpoint.dir()));
        caller.use_ssh_dialer(Arc::new(crate::ssh::Dialer(ssh.clone())));
        // Looking on the LAN does not need this computer's own LAN route.
        let browse = crate::app::browse_source(
            opts.mdns,
            stored.as_ref().map(|config| config.lan),
            opts.listen_ip.is_loopback(),
            front.as_ref().map(|(front, _)| front.clone()),
        )
        .map(|source| {
            Arc::new(CachedBrowse::new(
                source,
                clock.clone(),
                crate::limits::get().net.io(),
            ))
        });
        // Renewals search from the store as it is then, with the browse
        // (Phase 1b §1.4 and §1.5).
        caller.use_candidates(Arc::new(crate::app::StoreCandidates {
            dir: endpoint.dir().to_path_buf(),
            policy: caller.addr_policy().clone(),
            browse: browse.clone(),
        }));
        let info = crate::app::AppInfo {
            identity: real_identity,
            name: opts.name.clone(),
            profile: endpoint.profile_id().to_owned(),
            ws_port,
            listen: listen.clone(),
            state_dir: endpoint.dir().to_path_buf(),
            browse,
            manual_clock,
            signer: signer.clone(),
            relay_seed: relay_seed
                .take()
                .unwrap_or_else(|| Err("no relay seed was read".into())),
            ssh,
            front: front.as_ref().map(|(front, _)| front.clone()),
        };
        Some(crate::app::App::start(
            host.clone(),
            Arc::new(caller),
            removal.clone(),
            info,
            engine.clone(),
            engine_events,
        ))
    } else {
        // No app: engine events are only logged.
        let mut engine_events = engine_events;
        tokio::spawn(async move {
            while let Some(event) = engine_events.recv().await {
                print_line(format!("engine: {event}"));
            }
        });
        // The device records follow the grants here too.
        engine.peers.end_pending(&removal);
        engine.peers.settle().map_err(|e| e.to_string())?;
        let engine = engine.clone();
        tokio::spawn(async move {
            let mut grants = engine.host.grants_changed();
            while grants.changed().await.is_ok() {
                if let Err(e) = engine.peers.settle() {
                    print_line(format!("settling the device records failed: {e}"));
                }
            }
        });
        None
    };
    // The front's events go to the app.
    if let (Some(app), Some((_, events))) = (&app, front.as_mut()) {
        if let Some(mut events) = events.take() {
            let app = app.clone();
            front_tasks.push(tokio::spawn(async move {
                while let Some(event) = events.recv().await {
                    app.event(event);
                }
            }));
        }
    }
    let front = front.map(|(front, _)| front);
    // After the app, so the relay client's pairings are there (Phase 4).
    if plus.is_some() {
        engine.start_plus();
    }
    let app_end = async {
        match &app {
            Some(app) => app.ended().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(app_end);
    let mut ended = None;

    loop {
        tokio::select! {
            Some((pipe, addr, local, closing)) = accepted_rx.recv() => {
                // A place in the TCP pool before anything is read; none
                // while paused (the removal is not saved yet).
                match host.admit(ListenerKind::Tcp, Some(addr.ip())) {
                    Err(why) => {
                        print_line(format!("dropped {addr}: {why}"));
                        drop(pipe);
                    }
                    Ok(slot) => match &app {
                        Some(app) => {
                            tokio::spawn(app_connection(host.clone(), app.clone(), pipe, addr, local, slot, closing));
                        }
                        None => {
                            tokio::spawn(handle_connection(host.clone(), pipe, addr, slot, closing));
                        }
                    },
                }
            },
            // A front connection with a good header: as if accepted here.
            Some((pipe, peer, local, closing)) = front_rx.recv() => {
                let _ = accepted_tx.send((pipe, peer, Some(local), closing));
            },
            // The app moved the front addresses to another port (the kept
            // one was taken): keep it, as a bind would have.
            Some((moved, done)) = port_rx.recv() => {
                // The helper's own (loopback) sockets move too, all or
                // none: each is opened on the new port first.
                let mut opened = Vec::new();
                let mut kept = Ok(());
                for ip in sockets.keys().copied().collect::<Vec<_>>() {
                    let at = match socket_ip(ip) {
                        Ok(at) => TcpListener::bind(SocketAddr::new(at, moved)).await,
                        Err(e) => Err(e),
                    };
                    match at {
                        Ok(listener) => opened.push((ip, listener)),
                        Err(e) => {
                            kept = Err(format!("could not listen on {ip}:{moved}: {e}"));
                            break;
                        }
                    }
                }
                if kept.is_ok() {
                    kept = endpoint.keep_port(moved).map_err(|e| e.to_string());
                }
                if kept.is_ok() {
                    print_line(format!("the app could not listen on port {port}; port {moved} is kept instead"));
                    for (ip, listener) in opened {
                        sockets.insert(ip, Socket::open(listener, accepted_tx.clone()));
                    }
                    port = moved;
                    listen.lock().unwrap_or_else(|e| e.into_inner()).port = moved;
                    if let Some(front) = &front {
                        front.set_listen_port(moved);
                    }
                }
                let _ = done.send(kept);
            },
            accepted = accept_ws(&ws_listener) => match accepted {
                // A place in the ws pool before anything is read. Control
                // (tests only): the place is taken after the upgrade.
                Ok((stream, addr)) => {
                    let slot = if cfg!(mousse_control = "ws-slot-after-headers") {
                        Ok(None)
                    } else {
                        host.admit(ListenerKind::Ws, None).map(Some)
                    };
                    match slot {
                        Err(why) => {
                            print_line(format!("dropped ws {addr}: {why}"));
                            drop(stream);
                        }
                        Ok(slot) => {
                            tokio::spawn(ws_connection(host.clone(), app.clone(), stream, addr, slot));
                        }
                    }
                }
                Err(e) => print_line(format!("ws accept failed: {e}")),
            },
            end = &mut app_end => {
                print_line(format!("app channel ended: {end:?}"));
                ended = Some(end);
                break;
            }
            ctl = accept_control(&mut control) => match ctl {
                Ok(ch) => match &app {
                    // A place in the pipe pool before anything is read;
                    // none while paused.
                    Some(app) => {
                        let slot = host.admit(ListenerKind::Pipe, None);
                        tokio::spawn(app_control_session(
                            host.clone(),
                            app.clone(),
                            state.clone(),
                            ch,
                            slot,
                        ));
                    }
                    None => {
                        tokio::spawn(control_session(state.clone(), ch));
                    }
                },
                Err(e) => print_line(format!("control channel: {e}")),
            },
            Some(change) = net_changes.recv() => {
                if let Some(advertiser) = &advertiser {
                    advertiser.refresh();
                }
                // A selected address came or went: open or close only
                // that socket (LAN on binds 0.0.0.0, which never changes).
                if stored.is_some() {
                    let interfaces = crate::app::interface_ips();
                    // The config in effect: list edits since the start
                    // apply without a restart.
                    let config = listen.lock().unwrap_or_else(|e| e.into_inner()).config.clone();
                    let (want, front_want) = split_plan(config.bind_plan(&interfaces), front.is_some());
                    let unbound = reconcile(want, port, &mut sockets, &accepted_tx).await;
                    let own: Vec<IpAddr> = sockets.keys().copied().collect();
                    let served = match &front {
                        Some(front) => {
                            front.set_own(own, unbound);
                            front.set_plan(front_want);
                            front.served()
                        }
                        None => (own, unbound),
                    };
                    let mut st = listen.lock().unwrap_or_else(|e| e.into_inner());
                    (st.bound, st.unbound) = served;
                }
                if let Some(app) = &app {
                    app.net_change(change);
                }
            }
            Some(event) = events.recv() => match &app {
                Some(app) => app.host_event(event),
                None => on_event(&state, event),
            },
            () = state.stop.notified() => break,
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    if let Some(app) = &app {
        app.close_all();
    }
    for task in front_tasks {
        task.abort();
    }
    drop(sockets);
    host.close_all(ErrorCode::NoError);
    tokio::time::sleep(crate::limits::ms(crate::limits::helper().stop_linger_ms())).await;
    ipc::remove_control_file(state_dir);
    if let Some(a) = advertiser {
        a.stop();
    }
    drop(endpoint);
    print_line("stopped");
    match ended.and_then(|end| end.error()) {
        Some(e) => Err(e.into()),
        None => Ok(()),
    }
}

/// The next connection to the ws listener; never without one.
async fn accept_ws(
    listener: &Option<tokio::net::TcpListener>,
) -> Result<(TcpStream, SocketAddr), mousse_net_io::NetError> {
    match listener {
        Some(listener) => accept_tcp(listener).await,
        None => std::future::pending().await,
    }
}

/// One connection to the ws listener: the upgrade under its caps and
/// checks, then step 1 and step 2 over the ws pipe.
async fn ws_connection(
    host: Host,
    app: Option<crate::app::App>,
    stream: TcpStream,
    addr: SocketAddr,
    slot: Option<PreAuthSlot>,
) {
    let fence = host.clone();
    let accepted = ws::accept(stream, crate::limits::get().net.io(), move || {
        fence.fence_covers(ListenerKind::Ws)
    })
    .await;
    let pipe = match accepted {
        Ok(pipe) => pipe,
        Err(refusal) => {
            print_line(format!("refused ws {addr}: {refusal}"));
            return;
        }
    };
    let slot = match slot {
        Some(slot) => slot,
        None => match host.admit(ListenerKind::Ws, None) {
            Ok(slot) => slot,
            Err(why) => {
                print_line(format!("dropped ws {addr}: {why}"));
                return;
            }
        },
    };
    let conn = match accept_holding(&host, pipe, addr, slot, NetWay::Tunnel).await {
        Ok(conn) => conn,
        Err(e) => {
            if let Some(app) = &app {
                app.inbound_refused(&e, None);
            }
            return;
        }
    };
    match app {
        Some(app) => {
            app.inbound(conn, RouteKind::Ws, None, None).await;
        }
        None => serve_streams(&host, conn, addr).await,
    }
}

/// The next control connection.
async fn accept_control(control: &mut Option<ControlListener>) -> Result<Channel, String> {
    match control {
        Some(control) => control.accept().await,
        None => std::future::pending().await,
    }
}

/// App mode: an inbound connection goes to the app once it is live.
async fn app_connection(
    host: Host,
    app: crate::app::App,
    pipe: TcpStream,
    addr: SocketAddr,
    local: Option<SocketAddr>,
    slot: PreAuthSlot,
    closing: watch::Receiver<bool>,
) {
    // The listener's own address (for a front connection, the app's
    // socket): a check's class map names its port.
    let local = local.or_else(|| pipe.local_addr().ok());
    let way = tcp_way(addr, local);
    match accept_holding(&host, pipe, addr, slot, way).await {
        Ok(conn) => {
            if let Some(no) = app.inbound(conn, RouteKind::Tcp, Some(addr), local).await {
                app.close_with_socket(no, closing);
            }
        }
        Err(e) => app.inbound_refused(&e, Some(addr)),
    }
}

async fn handle_connection(
    host: Host,
    pipe: TcpStream,
    addr: SocketAddr,
    slot: PreAuthSlot,
    mut closing: watch::Receiver<bool>,
) {
    let way = tcp_way(addr, pipe.local_addr().ok());
    let Ok(conn) = accept_holding(&host, pipe, addr, slot, way).await else {
        return;
    };
    // The socket that accepted it closing ends it too.
    tokio::select! {
        () = serve_streams(&host, conn, addr) => {}
        _ = closing.wait_for(|closed| *closed) => {}
    }
}

/// The roles standalone `serve` opens a terminal for. A terminal is a shell
/// as this user, so only the owner's own devices get one.
pub const TERMINAL_ROLES: &[&str] = &[Role::OWNER];

/// Whether standalone `serve` opens a terminal for `conn` now: it is live
/// under a served grant whose role [`TERMINAL_ROLES`] names. Read when the
/// stream arrives, so an edit made since the connection came up counts.
fn may_open_terminal(host: &Host, conn: &mousse_net_io::Connection) -> bool {
    // Must-fail control (tests only): the role is not looked at.
    host.grant_of(conn.id()).is_some_and(|g| {
        cfg!(mousse_control = "restricted-grant-opens-standalone-terminal")
            || TERMINAL_ROLES.contains(&g.role.as_str())
    })
}

/// Standalone `serve`: terminals (for [`TERMINAL_ROLES`]) and
/// `helper-info` for a live connection.
async fn serve_streams(host: &Host, conn: mousse_net_io::Connection, addr: SocketAddr) {
    let peer = short_id(conn.peer());
    print_line(format!("connected {peer} from {addr}"));
    while let Some(stream) = conn.accept_stream().await {
        if stream.label() == term::LABEL {
            if !may_open_terminal(host, &conn) {
                stream.writer.reset(ErrorCode::RefusedStream);
                continue;
            }
            tokio::spawn(term::serve(stream));
        } else if stream.label() == INFO_LABEL {
            tokio::spawn(send_info(stream));
        } else {
            stream.writer.reset(ErrorCode::RefusedStream);
        }
    }
    let reason = conn.closed().await;
    print_line(format!("closed {peer}: {reason}"));
}

/// The stream label on which a paired caller asks for this host's build.
pub const INFO_LABEL: &str = "helper-info";

/// Answer a `helper-info` stream: `{"build": ...}`, then finish.
///
/// The request is the stream itself, so the caller finishes its side right
/// after opening it. The answer goes out once that `FIN` arrives: both
/// halves then end cleanly and the stream does not stay half open. A
/// requester that sends data or does not finish in time gets the stream
/// reset instead.
pub(crate) async fn send_info(stream: mousse_net_io::MuxStream) {
    let (mut reader, writer) = stream.split();
    // `INFO_REQUEST_WAIT_MS` to finish the (empty) request.
    let wait = crate::limits::ms(crate::limits::helper().info_request_wait_ms());
    let request_ended = tokio::time::timeout(wait, reader.read()).await;
    if !matches!(request_ended, Ok(Ok(None))) {
        writer.reset(ErrorCode::ProtocolError);
        return;
    }
    let line = json!({"build": crate::BUILD}).to_string();
    if writer.write(line.as_bytes()).await.is_ok() {
        writer.finish();
    }
}

/// The id of one approval question: the joining connection and the full
/// fingerprint of the device shown.
fn request_id(req: &ApprovalRequest) -> String {
    format!("{}-{}", req.conn.0, hex(&req.joiner.fingerprint()))
}

fn on_event(state: &State, event: HostEvent) {
    let waiter = |id: &InvitationId| state.waiters.lock().ok().and_then(|w| w.get(id).cloned());
    match event {
        HostEvent::ApprovalRequested(req) => {
            let device = short_id(&req.joiner);
            match waiter(&req.invitation) {
                Some(tx) => {
                    let id = request_id(&req);
                    print_line(format!(
                        "approval requested for {} ({device}) request {id}",
                        crate::printable(&req.name)
                    ));
                    let _ = tx.send(json!({
                        "event": "approval",
                        "request": id,
                        "name": req.name,
                        "device": device,
                    }));
                    if let Ok(mut p) = state.pending.lock() {
                        p.insert(id, req);
                    }
                }
                None => {
                    print_line(format!(
                        "approval needed for {} ({device}) but no invite is waiting; declining",
                        crate::printable(&req.name)
                    ));
                    state.host.decline(&req.invitation);
                }
            }
        }
        HostEvent::ShowCode {
            invitation, code, ..
        } => {
            // Only the inviting command shows the code; it is never logged.
            if let Some(tx) = waiter(&invitation) {
                let _ = tx.send(json!({"event": "code", "code": code.as_str()}));
            }
        }
        HostEvent::Enrolled {
            invitation,
            grant,
            identity,
            role,
        } => {
            print_line(format!(
                "enrolled grant {} {} as {}",
                grant.0,
                short_id(&identity),
                role.as_str()
            ));
            if let Some(tx) = waiter(&invitation) {
                let _ = tx.send(
                    json!({"event": "enrolled", "grant": grant.0, "device": short_id(&identity)}),
                );
            }
        }
        HostEvent::InvitationEnded { invitation, reason } => {
            print_line(format!("invitation ended: {reason:?}"));
            if let Some(tx) = waiter(&invitation) {
                let _ = tx.send(json!({"event": "ended", "reason": format!("{reason:?}")}));
            }
        }
        HostEvent::ChannelsClosed { grant, connections } => {
            print_line(format!(
                "grant {} closed {connections} connection(s)",
                grant.0
            ));
        }
        HostEvent::RoleChanged {
            grant,
            role,
            revision,
        } => print_line(format!(
            "grant {} is {} now (revision {revision})",
            grant.0,
            role.as_str()
        )),
        HostEvent::StoreFailed(e) => print_line(format!("saving grants failed: {e}")),
        HostEvent::Direct(event) => on_direct_event(state, event),
        HostEvent::RouteRefused {
            identity,
            way,
            grant,
        } => print_line(route_refused_line(&identity, way, grant)),
        HostEvent::Refused { identity, code, .. } => {
            print_line(format!("refused {}: {}", short_id(&identity), code.name()));
        }
    }
}

/// The log line for a device refused on a way its grant does not allow.
pub fn route_refused_line(identity: &IdentityPublicKey, way: NetWay, grant: GrantId) -> String {
    format!(
        "refused {}: way {} not allowed for grant {}",
        short_id(identity),
        way.name(),
        grant.0
    )
}

/// The id of one Pair with IP approval question: the invitation and the
/// full fingerprint of the device, the same while it comes and goes.
fn direct_request_id(req: &DirectRequestId) -> String {
    format!(
        "direct-{}-{}",
        hex(&req.invitation.0),
        hex(&req.identity.fingerprint())
    )
}

/// The Pair with IP approval questions open for `invite --direct`. Each
/// question gets a generation of its own when it opens: a request id comes
/// back when the same device passes the code again, and an answer counts
/// only for the question it was given to, however late it arrives.
#[derive(Default)]
pub(crate) struct DirectQuestions {
    next: u64,
    open: HashMap<String, (DirectRequestId, u64)>,
}

impl DirectQuestions {
    /// The question `id` was asked (again): its generation, a new one if
    /// it was not open.
    pub(crate) fn ask(&mut self, id: &str, request: DirectRequestId) -> u64 {
        if let Some((_, gen)) = self.open.get(id) {
            return *gen;
        }
        self.next += 1;
        self.open.insert(id.to_owned(), (request, self.next));
        self.next
    }

    /// The question `id` ended: its generation, if it was open.
    pub(crate) fn end(&mut self, id: &str) -> Option<u64> {
        self.open.remove(id).map(|(_, gen)| gen)
    }

    /// The request an answer to question `id` of generation `gen` decides,
    /// if that very question is still open on `invitation`. Must-fail
    /// control (tests only): the generation is not checked.
    pub(crate) fn answerable(
        &self,
        id: &str,
        gen: Option<u64>,
        invitation: &InvitationId,
    ) -> Option<DirectRequestId> {
        let (request, open) = self.open.get(id)?;
        let same = cfg!(mousse_control = "direct-cli-stale-answer") || gen == Some(*open);
        (same && request.invitation == *invitation).then_some(*request)
    }

    fn close_invitation(&mut self, invitation: &InvitationId) {
        self.open.retain(|_, (r, _)| r.invitation != *invitation);
    }
}

/// A Pair with IP host event, for the inviting command (`invite --direct`).
fn on_direct_event(state: &State, event: DirectEvent) {
    let waiter = |id: &InvitationId| state.waiters.lock().ok().and_then(|w| w.get(id).cloned());
    let (invitation, message) = match event {
        DirectEvent::Code {
            invitation,
            attempts_left,
        } => (
            invitation,
            json!({"event": "attempt", "attempts_left": attempts_left}),
        ),
        DirectEvent::Approval(a) => {
            let id = direct_request_id(&a.request);
            print_line(format!(
                "approval requested for {} ({}) request {id}",
                crate::printable(&a.name),
                short_id(&a.request.identity)
            ));
            let gen = state
                .direct
                .lock()
                .map(|mut p| p.ask(&id, a.request))
                .unwrap_or(0);
            let presence = match a.presence {
                RequestPresence::Connected => "connected",
                RequestPresence::Away => "away",
            };
            let decision = match a.decision {
                RequestDecision::Pending => "pending",
                RequestDecision::Allowed => "allowed",
            };
            (
                a.request.invitation,
                json!({
                    "event": "approval",
                    "request": id,
                    "gen": gen,
                    "name": a.name,
                    "device": short_id(&a.request.identity),
                    "state": presence,
                    "decision": decision,
                }),
            )
        }
        DirectEvent::ApprovalEnded { request, reason } => {
            let id = direct_request_id(&request);
            let gen = state.direct.lock().ok().and_then(|mut p| p.end(&id));
            let reason = match reason {
                ApprovalEnd::Enrolled => "enrolled",
                ApprovalEnd::Cancelled => "cancelled",
                ApprovalEnd::Declined => "declined",
                ApprovalEnd::Dismissed => "dismissed",
                ApprovalEnd::WindowEnded => "window_ended",
            };
            (
                request.invitation,
                json!({"event": "approval_ended", "request": id, "gen": gen, "reason": reason}),
            )
        }
        DirectEvent::Enrolled {
            invitation,
            grant,
            identity,
            role,
        } => {
            print_line(format!(
                "enrolled grant {} {} as {} (provisional until its first stream)",
                grant.0,
                short_id(&identity),
                role.as_str()
            ));
            (
                invitation,
                json!({"event": "enrolled", "grant": grant.0, "device": short_id(&identity)}),
            )
        }
        DirectEvent::Committed { grant, identity } => {
            print_line(format!(
                "grant {} {} committed",
                grant.0,
                short_id(&identity)
            ));
            return;
        }
        DirectEvent::EnrollmentUndone {
            grant, identity, ..
        } => {
            print_line(format!(
                "provisional grant {} {} removed",
                grant.0,
                short_id(&identity)
            ));
            return;
        }
        DirectEvent::Ended { invitation, reason } => {
            print_line(format!("invitation ended: {}", reason.name()));
            (
                invitation,
                json!({"event": "ended", "reason": reason.name()}),
            )
        }
    };
    if let Some(tx) = waiter(&invitation) {
        let _ = tx.send(message);
    }
}

fn reply_error(msg: impl Into<String>) -> Value {
    json!({"error": msg.into()})
}

fn grants_json(host: &Host) -> Value {
    let list: Vec<Value> = host
        .grants()
        .into_iter()
        .map(|g| {
            json!({
                "id": g.id.0,
                "name": g.name,
                "device": short_id(&g.identity),
                "role": format!("{:?}", g.role),
                "granted_at": g.granted_at.secs(),
                "connections": host.connections_for(g.id),
            })
        })
        .collect();
    json!({ "grants": list })
}

async fn control_session(state: Arc<State>, mut ch: Channel) {
    let Ok(Some(request)) = ch.recv_first().await else {
        return;
    };
    let token = request.get("token").and_then(Value::as_str).unwrap_or("");
    if !ipc::token_matches(token, &state.token) {
        let _ = ch.send(&reply_error("bad control token")).await;
        return;
    }
    let cmd = request.get("cmd").and_then(Value::as_str).unwrap_or("");
    let reply = match cmd {
        "status" => json!({
            "device": short_id(&state.ticket_identity),
            "identity": hex(state.ticket_identity.as_bytes()),
            "routes": served_routes(&state.listen),
            "build": crate::BUILD,
        }),
        "grants" => grants_json(&state.host),
        "remove" => {
            let Some(id) = request.get("grant").and_then(Value::as_u64) else {
                let _ = ch.send(&reply_error("remove needs a grant id")).await;
                return;
            };
            let deny = request
                .get("deny")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let grant = state
                .host
                .grants()
                .into_iter()
                .find(|g| g.id == GrantId(id));
            let saved = match &grant {
                None => Ok(false),
                Some(g) if deny => state.host.deny(g.identity).map(|()| true),
                Some(_) => state.host.remove_grant(GrantId(id)),
            };
            match (grant, saved) {
                (None, _) | (_, Ok(false)) => reply_error(format!("no grant {id}")),
                (Some(_), Ok(true)) => json!({"removed": id, "denied": deny}),
                (Some(_), Err(e)) => reply_error(format!(
                    "grant {id} no longer has access, but saving that failed ({e}); \
                     the host keeps retrying, and if it stops before a retry works \
                     the grant is back after a restart"
                )),
            }
        }
        "stop" => {
            let _ = ch.send(&json!({"stopping": true})).await;
            state.stop.notify_one();
            return;
        }
        "invite" if request.get("direct").and_then(Value::as_bool) == Some(true) => {
            let tailnet = request.get("way").and_then(Value::as_str) == Some("tailnet");
            invite_direct_session(&state, &mut ch, tailnet).await;
            return;
        }
        "invite" => {
            let link = request
                .get("link")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let way = request.get("way").and_then(Value::as_str).unwrap_or("");
            invite_session(&state, &mut ch, link, way).await;
            return;
        }
        other => reply_error(format!("unknown command {other:?}")),
    };
    let _ = ch.send(&reply).await;
}

/// App mode's control connection (Phase 1b §3.3): it holds a pipe pool
/// place from accept (`slot`), and answers only `pipe` and `status`.
/// `pipe` hands the stream, with whatever the line reader already holds,
/// to the host as an inbound connection; the place passes on with it.
async fn app_control_session(
    host: Host,
    app: crate::app::App,
    state: Arc<State>,
    mut ch: Channel,
    slot: Result<PreAuthSlot, mousse_net_io::Refusal>,
) {
    let slot = match slot {
        Ok(slot) => slot,
        Err(why) => {
            print_line(format!("refused pipe: {why}"));
            let _ = ch
                .send(&json!({"error": "refused", "reason": why.to_string()}))
                .await;
            return;
        }
    };
    let Ok(Some(request)) = ch.recv_first().await else {
        return;
    };
    let token = request.get("token").and_then(Value::as_str).unwrap_or("");
    // Control (tests only): a pipe is handed over without the token.
    let token_ok = ipc::token_matches(token, &state.token);
    let cmd = request.get("cmd").and_then(Value::as_str).unwrap_or("");
    if cmd == "pipe" && (token_ok || cfg!(mousse_control = "pipe-no-token")) {
        if ch.send(&json!({"ok": true})).await.is_err() {
            return;
        }
        let pipe = ch.into_pipe();
        let conn = match host.accept_admitted(pipe, slot, NetWay::Ssh).await {
            Ok(conn) => conn,
            Err(e) => {
                print_line(format!("refused pipe: {e}"));
                app.inbound_refused(&e, None);
                return;
            }
        };
        app.inbound(conn, RouteKind::Ssh, None, None).await;
        return;
    }
    drop(slot);
    let reply = if !token_ok {
        json!({"error": "refused", "reason": "bad control token"})
    } else if cmd == "status" {
        json!({
            "device": short_id(&state.ticket_identity),
            "identity": hex(state.ticket_identity.as_bytes()),
            "build": crate::BUILD,
            "app": true,
        })
    } else {
        reply_error("This profile is run by Mousse; use mousse-cli net-engine")
    };
    let _ = ch.send(&reply).await;
}

/// The ways `invite` takes: what the standalone listener can offer.
pub const CLI_WAYS: [&str; 4] = ["lan", "tailnet", "public", "tunnel"];

/// The routes a standalone ticket of `way` carries: the inventory's routes
/// of that way, at most `MAX_ROUTES`. An error that says why when the way
/// is not one `invite` takes or has nothing to offer now.
fn invite_routes(state: &State, way: &str) -> Result<(Vec<String>, NetWay), String> {
    let pairs_over = CLI_WAYS
        .contains(&way)
        .then(|| NetWay::from_name(way))
        .flatten()
        .ok_or_else(|| format!("invite needs --way: {}", CLI_WAYS.join(", ")))?;
    let listen = state
        .listen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let inventory =
        crate::app::listener_inventory(listen, build_policy(), crate::app::listed_interface_ips());
    let routes = crate::app::select_offers(&inventory, way, None);
    if routes.is_empty() {
        return Err(format!(
            "this computer offers no {way} route now; choose another way with --way"
        ));
    }
    Ok((routes, pairs_over))
}

/// One invitation, from ticket to enrolment: its ticket carries only
/// `way`'s routes and it pairs over that way alone. In person, the approval
/// question is answered over the control channel; with a send link, each
/// fresh code is sent to the inviting command to show.
async fn invite_session(state: &State, ch: &mut Channel, link: bool, way: &str) {
    let kind = if link {
        InvitationKind::SendLink
    } else {
        InvitationKind::InPerson
    };
    let (routes, pairs_over) = match invite_routes(state, way) {
        Ok(found) => found,
        Err(e) => {
            let _ = ch.send(&reply_error(e)).await;
            return;
        }
    };
    let created = match state.host.invite(kind, routes.clone(), pairs_over) {
        Ok(c) => c,
        Err(e) => {
            let _ = ch.send(&reply_error(e.to_string())).await;
            return;
        }
    };
    let invitation = created.ticket.invitation;
    let fragment = created.fragment;
    let (tx, mut rx) = mpsc::unbounded_channel();
    if let Ok(mut w) = state.waiters.lock() {
        w.insert(invitation, tx);
    }
    let sent = ch
        .send(&json!({"ticket": fragment, "routes": routes, "expires_at": created.ticket.expires_at.secs()}))
        .await;
    let mut finished = sent.is_err();
    while !finished {
        tokio::select! {
            event = rx.recv() => match event {
                Some(event) => {
                    let last = matches!(event.get("event").and_then(Value::as_str), Some("enrolled" | "ended"));
                    if ch.send(&event).await.is_err() || last {
                        finished = true;
                    }
                }
                None => finished = true,
            },
            answer = ch.recv() => match answer {
                Ok(Some(msg)) => {
                    let yes = msg.get("answer").and_then(Value::as_bool).unwrap_or(false);
                    let id = msg.get("request").and_then(Value::as_str).unwrap_or("");
                    // Only the exact request the answer names, and only one
                    // of this invitation's.
                    let req = state.pending.lock().ok().and_then(|mut p| {
                        match p.get(id) {
                            Some(r) if r.invitation == invitation => p.remove(id),
                            _ => None,
                        }
                    });
                    match req {
                        Some(req) if yes => {
                            if let Err(e) = state.host.approve(&req) {
                                let _ = ch
                                    .send(&json!({"event": "stale", "request": id, "error": e.to_string()}))
                                    .await;
                            }
                        }
                        Some(_) => state.host.decline(&invitation),
                        None => {
                            let _ = ch
                                .send(&json!({"event": "stale", "request": id, "error": "no such approval request is waiting"}))
                                .await;
                        }
                    }
                }
                // The inviting command went away: the invitation ends.
                _ => {
                    state.host.cancel(&invitation);
                    finished = true;
                }
            },
        }
    }
    if let Ok(mut w) = state.waiters.lock() {
        w.remove(&invitation);
    }
    if let Ok(mut p) = state.pending.lock() {
        p.retain(|_, r| r.invitation != invitation);
    }
}

/// The address a Pair with IP invitation shows: the way's first IPv4
/// candidate, chosen as the app's `invite.create` chooses (never a public
/// forward, never loopback outside tests). `None` when the way has none.
fn direct_address(state: &State, tailnet: bool) -> Option<SocketAddr> {
    let listen = state
        .listen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let policy = AddrPolicy::for_build().ok()?;
    let interfaces = crate::app::listed_interface_ips();
    // Must-fail control (tests only): any IPv4 address the listener serves
    // that is not tailnet counts as the local network, whatever its class.
    if cfg!(mousse_control = "direct-cli-any-route") {
        let listed = interfaces.clone().unwrap_or_default();
        return listen
            .bound
            .iter()
            .flat_map(|ip| served_hints(*ip, listen.port, &listed))
            .find_map(|r| {
                let addr = *direct_addresses([r.as_str()]).first()?;
                let is_tailnet = mousse_net_io::pipe::classify(addr.ip()) == AddrClass::Tailnet;
                (is_tailnet == tailnet).then_some(addr)
            });
    }
    let inventory = crate::app::listener_inventory(listen, &policy, interfaces);
    let way = if tailnet { "tailnet" } else { "lan" };
    let routes = crate::app::select_offers(&inventory, way, None);
    direct_addresses(routes.iter().map(String::as_str))
        .first()
        .copied()
}

/// One Pair with IP invitation (`invite --direct`), from its code to
/// enrolment: the address and code go to the inviting command to show,
/// each approval question is answered there, and the command going away
/// cancels the invitation.
async fn invite_direct_session(state: &State, ch: &mut Channel, tailnet: bool) {
    let Some(address) = direct_address(state, tailnet) else {
        let way = if tailnet { "tailnet" } else { "local network" };
        let _ = ch
            .send(&reply_error(format!(
                "the listener serves no {way} IPv4 address"
            )))
            .await;
        return;
    };
    let role = mousse_net_core::grants::Role::owner();
    let pairs_over = if tailnet {
        NetWay::Tailscale
    } else {
        NetWay::Lan
    };
    let created = match state.host.invite_direct(address, pairs_over, role) {
        Ok(c) => c,
        Err(e) => {
            let _ = ch.send(&reply_error(e.to_string())).await;
            return;
        }
    };
    let invitation = created.invitation;
    let (tx, mut rx) = mpsc::unbounded_channel();
    if let Ok(mut w) = state.waiters.lock() {
        w.insert(invitation, tx);
    }
    // Shown only by the inviting command, never logged.
    let mut first = {
        let code = created.code.to_display();
        json!({
            "address": created.address.to_string(),
            "code": code.as_str(),
            "attempts_left": created.attempts_left,
            "expires_at": created.expires_at.secs(),
        })
    };
    let sent = ch.send(&first).await;
    crate::direct::wipe_code(&mut first);
    let mut finished = sent.is_err();
    while !finished {
        tokio::select! {
            event = rx.recv() => match event {
                Some(event) => {
                    let last = matches!(
                        event.get("event").and_then(Value::as_str),
                        Some("enrolled" | "ended")
                    );
                    if ch.send(&event).await.is_err() || last {
                        finished = true;
                    }
                }
                None => finished = true,
            },
            answer = ch.recv() => match answer {
                Ok(Some(msg)) => {
                    let yes = msg.get("answer").and_then(Value::as_bool).unwrap_or(false);
                    let id = msg.get("request").and_then(Value::as_str).unwrap_or("");
                    let gen = msg.get("gen").and_then(Value::as_u64);
                    let req = state
                        .direct
                        .lock()
                        .ok()
                        .and_then(|p| p.answerable(id, gen, &invitation));
                    let done = match req {
                        Some(req) if yes => state.host.allow_direct(&req, None),
                        Some(req) => state.host.decline_direct(&req),
                        None => Err(mousse_net_io::NetError::Refused(
                            "that question is no longer open".into(),
                        )),
                    };
                    if let Err(e) = done {
                        let _ = ch
                            .send(&json!({"event": "stale", "request": id, "error": e.to_string()}))
                            .await;
                    }
                }
                // The inviting command went away: the invitation ends.
                _ => {
                    state.host.cancel_direct(&invitation);
                    finished = true;
                }
            },
        }
    }
    if let Ok(mut w) = state.waiters.lock() {
        w.remove(&invitation);
    }
    if let Ok(mut p) = state.direct.lock() {
        p.close_invitation(&invitation);
    }
}

/// The default state directory: `.mousse-helper` in the user's home.
pub fn default_state_dir() -> PathBuf {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".mousse-helper")
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;
    use mousse_net_io::rng::os_rng;

    /// An answer counts only for the question it was given to: once that
    /// question ended, a late answer finds nothing, also when the same
    /// device's next request reuses its id.
    #[test]
    fn an_answer_counts_only_for_the_question_it_was_given_to() {
        let invitation = InvitationId([1; 16]);
        let request = DirectRequestId {
            invitation,
            identity: SoftwareKey::generate(&mut os_rng()).public_key(),
        };
        let mut questions = DirectQuestions::default();
        let first = questions.ask("r", request);
        assert_eq!(questions.ask("r", request), first, "asked again");
        assert_eq!(questions.end("r"), Some(first));
        let second = questions.ask("r", request);
        assert_ne!(second, first);
        assert!(questions
            .answerable("r", Some(first), &invitation)
            .is_none());
        assert!(questions.answerable("r", None, &invitation).is_none());
        assert!(questions
            .answerable("r", Some(second), &InvitationId([2; 16]))
            .is_none());
        assert_eq!(
            questions.answerable("r", Some(second), &invitation),
            Some(request)
        );
    }
}
