//! The LAN front (`serve --app --front`, Phase 1b §1.6): the Mousse app
//! owns every socket the LAN can reach, and mDNS, so the operating system
//! names only the app in its firewall and privacy prompts.
//!
//! The helper binds only its loopback addresses. Every other address of
//! the bind plan is a *front address*: the app listens on it, on the
//! helper's port, and forwards each connection to the helper's front
//! listener on `127.0.0.1`, after one header line:
//!
//! `MOUSSE-FRONT/1 <token> <plan-ip> <peer> <local>\n`
//!
//! The token is made per run and shown only in the `hello` reply. A
//! connection with a good header is served exactly as one the helper
//! accepted itself: its pre-auth place is taken for `peer`, and it closes
//! when `plan-ip` stops being bound. mDNS goes the same way: the helper
//! keeps the rotating name and asks the app to browse.
//!
//! A port that is not fixed may move: when the app finds it taken on a
//! front address, it binds another and reports it in `front.bound`; the
//! helper keeps that one from then on.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mousse_net_io::discovery::{BrowseFuture, BrowseSource, RotatingName};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use zeroize::Zeroizing;

/// The first word of every header.
pub const MAGIC: &str = "MOUSSE-FRONT/1";

/// The token: 32 random bytes in lowercase hex.
pub const TOKEN_HEX: usize = 64;

/// Longest IP address text: `ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255`.
const IP_MAX: usize = 45;

/// Longest IPv6 scope id suffix: `%4294967295`.
const SCOPE_MAX: usize = 11;

/// Longest socket address text: `[<ip>%<scope>]:65535`.
const SOCKET_ADDR_MAX: usize = 1 + IP_MAX + SCOPE_MAX + 2 + 5;

/// Longest header, its `\n` included: the magic word, the token, a plan
/// address and two socket addresses at their longest, single spaces
/// between them (256 bytes).
pub const HEADER_MAX_BYTES: usize =
    MAGIC.len() + 1 + TOKEN_HEX + 1 + IP_MAX + 1 + SOCKET_ADDR_MAX + 1 + SOCKET_ADDR_MAX + 1;

/// A connection the front listener passed on: the pipe, the peer, the
/// address the app's socket accepted it on, and the signal that its front
/// address stopped being bound.
pub type FrontAccepted = (TcpStream, SocketAddr, SocketAddr, watch::Receiver<bool>);

/// Why a front connection was dropped. Never carries the line or the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderError {
    /// No whole line within `FRONT_HEADER_WAIT_MS`.
    Timeout,
    /// No `\n` within [`HEADER_MAX_BYTES`].
    TooLong,
    /// The connection ended before the line did.
    Closed,
    /// Not `MOUSSE-FRONT/1 <token> <ip> <addr> <addr>` in ASCII.
    Malformed,
    BadToken,
    /// `plan-ip` is not a front address bound now.
    NotBound(IpAddr),
    /// Too many connections are waiting for their header.
    Busy,
}

impl std::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeaderError::Timeout => write!(f, "no header in time"),
            HeaderError::TooLong => write!(f, "header too long"),
            HeaderError::Closed => write!(f, "closed before the header ended"),
            HeaderError::Malformed => write!(f, "malformed header"),
            HeaderError::BadToken => write!(f, "wrong token"),
            HeaderError::NotBound(ip) => write!(f, "{ip} is not a front address bound now"),
            HeaderError::Busy => write!(f, "too many connections waiting for a header"),
        }
    }
}

/// A header that passed: which front address took the connection, from
/// where, and on which local address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub plan_ip: IpAddr,
    pub peer: SocketAddr,
    pub local: SocketAddr,
}

/// Read one header line, byte by byte so nothing after its `\n` is taken
/// from the pipe, within `wait`.
pub async fn read_line<R: AsyncRead + Unpin>(
    reader: &mut R,
    wait: Duration,
) -> Result<Vec<u8>, HeaderError> {
    let read = async {
        let mut line = Vec::with_capacity(HEADER_MAX_BYTES);
        loop {
            let byte = reader.read_u8().await.map_err(|_| HeaderError::Closed)?;
            line.push(byte);
            if byte == b'\n' {
                return Ok(line);
            }
            if line.len() >= HEADER_MAX_BYTES {
                return Err(HeaderError::TooLong);
            }
        }
    };
    tokio::time::timeout(wait, read)
        .await
        .map_err(|_| HeaderError::Timeout)?
}

/// Parse `line` and check its token against `token`, in constant time.
pub fn parse(line: &[u8], token: &str) -> Result<Header, HeaderError> {
    let text = std::str::from_utf8(line)
        .ok()
        .filter(|t| t.is_ascii())
        .and_then(|t| t.strip_suffix('\n'))
        .ok_or(HeaderError::Malformed)?;
    let parts: Vec<&str> = text.split(' ').collect();
    let [magic, given, plan_ip, peer, local] = parts[..] else {
        return Err(HeaderError::Malformed);
    };
    if magic != MAGIC {
        return Err(HeaderError::Malformed);
    }
    // Must-fail control (tests only): any token passes.
    if !cfg!(mousse_control = "front-token-unchecked") && !crate::ipc::token_matches(given, token) {
        return Err(HeaderError::BadToken);
    }
    Ok(Header {
        plan_ip: plan_ip.parse().map_err(|_| HeaderError::Malformed)?,
        peer: peer.parse().map_err(|_| HeaderError::Malformed)?,
        local: local.parse().map_err(|_| HeaderError::Malformed)?,
    })
}

#[derive(Default)]
struct State {
    /// The front addresses of the bind plan now.
    plan: Vec<IpAddr>,
    /// Those the app holds open, each with its closing signal.
    bound: HashMap<IpAddr, watch::Sender<bool>>,
    /// Those the app could not open.
    unbound: Vec<IpAddr>,
    /// The helper's own (loopback) sockets.
    own_bound: Vec<IpAddr>,
    own_unbound: Vec<IpAddr>,
    /// The port every front address listens on.
    listen_port: u16,
}

/// A port the app moved the front addresses to, for the serve loop to
/// keep; it answers whether it did.
pub type PortChange = (u16, oneshot::Sender<Result<(), String>>);

/// A `front.bound` request: its id and fields.
pub type BoundRequest = (Value, Map<String, Value>);

/// Where the front sends what it cannot do itself: events for the app,
/// port changes for the serve loop, and `front.bound` requests for
/// [`bound_loop`], which answers them one at a time, in order.
pub struct Links {
    pub events: mpsc::UnboundedSender<Value>,
    pub port_changes: mpsc::UnboundedSender<PortChange>,
    pub bound_requests: mpsc::UnboundedSender<BoundRequest>,
}

/// The front's shared state: the token, the front addresses and what the
/// app holds of them, the mDNS name and the browses waiting for the app.
pub struct Front {
    token: Zeroizing<String>,
    /// The front listener's port.
    port: u16,
    /// The port came from a fixed-port setting: it is never replaced.
    fixed: bool,
    state: Mutex<State>,
    mdns: Mutex<Option<RotatingName>>,
    links: Links,
    next_browse: AtomicU64,
    browses: Mutex<HashMap<u64, oneshot::Sender<Vec<SocketAddr>>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Front {
    /// A front with listener `port`, front addresses `plan` on
    /// `listen_port` (all pending; `fixed` if that port is a fixed
    /// setting), sending what it cannot do itself to `links`.
    pub fn new(
        token: Zeroizing<String>,
        port: u16,
        listen_port: u16,
        fixed: bool,
        plan: Vec<IpAddr>,
        mdns: Option<RotatingName>,
        links: Links,
    ) -> Self {
        Self {
            token,
            port,
            fixed,
            state: Mutex::new(State {
                plan,
                listen_port,
                ..State::default()
            }),
            mdns: Mutex::new(mdns),
            links,
            next_browse: AtomicU64::new(1),
            browses: Mutex::new(HashMap::new()),
        }
    }

    /// The front listener's port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The port every front address listens on now.
    pub fn listen_port(&self) -> u16 {
        lock(&self.state).listen_port
    }

    /// Queue a `front.bound` request for [`bound_loop`].
    pub fn queue_bound(&self, id: Value, map: Map<String, Value>) {
        let _ = self.links.bound_requests.send((id, map));
    }

    /// The front addresses move to `port`: every one bound on the old port
    /// closes its connections and is pending again, and the app hears the
    /// mDNS record's new port (`front.mdns`).
    pub fn set_listen_port(&self, port: u16) {
        let mut st = lock(&self.state);
        if st.listen_port == port {
            return;
        }
        st.listen_port = port;
        for closing in st.bound.values() {
            let _ = closing.send(true);
        }
        st.bound.clear();
        st.unbound.clear();
        drop(st);
        if let Some(name) = self.mdns_name() {
            self.send(json!({"ev": "front.mdns", "name": name, "port": port}));
        }
    }

    /// The mDNS name the app announces now, if it announces one.
    pub fn mdns_name(&self) -> Option<String> {
        lock(&self.mdns).as_ref().map(|n| n.current().to_owned())
    }

    /// `hello`'s `front`.
    pub fn hello(&self) -> Value {
        let (addrs, listen_port) = {
            let st = lock(&self.state);
            (st.plan.clone(), st.listen_port)
        };
        let mdns = self
            .mdns_name()
            .map(|name| json!({"name": name, "port": listen_port}));
        json!({
            "port": self.port,
            "token": self.token.as_str(),
            "listen_port": listen_port,
            "fixed": self.fixed,
            "addrs": addrs,
            "mdns": mdns,
        })
    }

    fn send(&self, event: Value) {
        let _ = self.links.events.send(event);
    }

    /// The closing signal of `ip` while it is a front address bound now.
    fn closing_of(&self, ip: IpAddr) -> Option<watch::Receiver<bool>> {
        lock(&self.state)
            .bound
            .get(&ip)
            .map(watch::Sender::subscribe)
    }

    /// The helper's own sockets changed.
    pub fn set_own(&self, bound: Vec<IpAddr>, unbound: Vec<IpAddr>) {
        let mut st = lock(&self.state);
        st.own_bound = bound;
        st.own_unbound = unbound;
    }

    /// The bind plan's front addresses are now `plan`: one that left it
    /// closes its connections, a new one is pending. Tells the app
    /// (`front.plan`) when the set changed.
    pub fn set_plan(&self, plan: Vec<IpAddr>) {
        let mut st = lock(&self.state);
        let mut old = st.plan.clone();
        let mut new = plan.clone();
        old.sort();
        new.sort();
        if old == new {
            return;
        }
        st.bound.retain(|ip, closing| {
            let keep = plan.contains(ip);
            if !keep {
                let _ = closing.send(true);
            }
            keep
        });
        st.unbound.retain(|ip| plan.contains(ip));
        st.plan = plan.clone();
        let listen_port = st.listen_port;
        drop(st);
        self.send(json!({
            "ev": "front.plan",
            "addrs": plan,
            "listen_port": listen_port,
            "fixed": self.fixed,
        }));
    }

    /// The app holds `bound` open and could not open `unbound`; addresses
    /// not in the plan are ignored. A front address no longer bound
    /// closes its connections.
    pub fn apply_bound(&self, bound: &[IpAddr], unbound: &[IpAddr]) {
        let mut st = lock(&self.state);
        let plan = st.plan.clone();
        st.bound.retain(|ip, closing| {
            let keep = bound.contains(ip);
            if !keep {
                let _ = closing.send(true);
            }
            keep
        });
        for ip in bound.iter().filter(|ip| plan.contains(ip)) {
            st.bound
                .entry(*ip)
                .or_insert_with(|| watch::channel(false).0);
        }
        st.unbound = plan
            .iter()
            .filter(|ip| unbound.contains(ip) && !st.bound.contains_key(ip))
            .copied()
            .collect();
    }

    /// What the listener serves now: the helper's own sockets and the
    /// front addresses the app holds, then the unbound of both.
    pub fn served(&self) -> (Vec<IpAddr>, Vec<IpAddr>) {
        let st = lock(&self.state);
        let mut bound = st.own_bound.clone();
        // In plan order, so routes come out the same every time.
        for ip in &st.plan {
            if st.bound.contains_key(ip) && !bound.contains(ip) {
                bound.push(*ip);
            }
        }
        let mut unbound = st.own_unbound.clone();
        for ip in &st.unbound {
            if !unbound.contains(ip) {
                unbound.push(*ip);
            }
        }
        (bound, unbound)
    }

    /// Check a header line: its token, and that its front address is bound.
    pub fn check(&self, line: &[u8]) -> Result<(Header, watch::Receiver<bool>), HeaderError> {
        let header = parse(line, &self.token)?;
        let closing = self
            .closing_of(header.plan_ip)
            .ok_or(HeaderError::NotBound(header.plan_ip))?;
        Ok((header, closing))
    }

    /// Rotate the mDNS name with `poll` (it rotates when its period is
    /// over and returns the old name): the `front.mdns` event.
    pub fn rotate_mdns(
        &self,
        poll: impl FnOnce(&mut RotatingName) -> Option<String>,
    ) -> Option<Value> {
        let port = self.listen_port();
        let mut name = lock(&self.mdns);
        let name = name.as_mut()?;
        poll(name)?;
        Some(json!({"ev": "front.mdns", "name": name.current(), "port": port}))
    }

    /// The app's answer to browse `id` (`front.found`). An unknown or
    /// late one is ignored.
    pub fn found(&self, id: u64, addrs: Vec<SocketAddr>) {
        if let Some(waiting) = lock(&self.browses).remove(&id) {
            let _ = waiting.send(addrs);
        }
    }
}

/// Browse through the app (`front.browse`, answered by `front.found`).
pub struct FrontBrowse(pub Arc<Front>);

impl BrowseSource for FrontBrowse {
    fn browse(&self, wait: Duration) -> BrowseFuture<'_> {
        let front = self.0.clone();
        Box::pin(async move {
            let id = front.next_browse.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            lock(&front.browses).insert(id, tx);
            let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
            front.send(json!({"ev": "front.browse", "browse": id, "wait_ms": wait_ms}));
            let found = tokio::time::timeout(wait, rx).await;
            lock(&front.browses).remove(&id);
            Ok(match found {
                Ok(Ok(addrs)) => addrs,
                _ => Vec::new(),
            })
        })
    }
}

/// Dropped or refused connections, logged at most once per period with
/// how many there were, so a process opening connections over and over
/// cannot fill the log.
pub struct DropLog {
    /// What the line says happened: `front: dropped`, `refused`.
    what: &'static str,
    every: Duration,
    last: Option<Instant>,
    dropped: u64,
}

impl DropLog {
    /// Front connections dropped before the helper reads them.
    pub fn new(every: Duration) -> Self {
        Self::named("front: dropped", every)
    }

    /// Connections that end for one reason, said as `what`.
    pub fn named(what: &'static str, every: Duration) -> Self {
        Self {
            what,
            every,
            last: None,
            dropped: 0,
        }
    }

    /// Count one at `now` for `why`: the line to log, if one is due.
    pub fn note(&mut self, why: impl std::fmt::Display, now: Instant) -> Option<String> {
        self.dropped += 1;
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < self.every)
        {
            return None;
        }
        let line = format!(
            "{} {} connection(s) since the last line; the last one: {why}",
            self.what, self.dropped
        );
        self.last = Some(now);
        self.dropped = 0;
        Some(line)
    }
}

fn log_drop(log: &Mutex<DropLog>, why: &HeaderError) {
    if let Some(line) = lock(log).note(why, Instant::now()) {
        crate::applog::line(line);
    }
}

/// Accept front connections and pass those with a good header to
/// `accepted`, at most `pending_max` waiting for their header at a time,
/// each for at most `wait`: a connection that holds a place without a
/// header loses it at that deadline. Drops are logged at most once per
/// `log_every`.
pub async fn accept_loop(
    listener: TcpListener,
    front: Arc<Front>,
    accepted: mpsc::UnboundedSender<FrontAccepted>,
    wait: Duration,
    pending_max: usize,
    log_every: Duration,
) {
    let drops = Arc::new(Mutex::new(DropLog::new(log_every)));
    let pending = Arc::new(Semaphore::new(pending_max));
    loop {
        // As a connection the helper accepts itself: no Nagle delay.
        let (mut stream, _) = match mousse_net_io::pipe::accept_tcp(&listener).await {
            Ok(accepted) => accepted,
            Err(e) => {
                crate::applog::line(format!("front: accept failed: {e}"));
                tokio::task::yield_now().await;
                continue;
            }
        };
        let Ok(place) = pending.clone().try_acquire_owned() else {
            log_drop(&drops, &HeaderError::Busy);
            continue;
        };
        let front = front.clone();
        let accepted = accepted.clone();
        let drops = drops.clone();
        tokio::spawn(async move {
            let checked = match read_line(&mut stream, wait).await {
                Ok(line) => front.check(&line),
                Err(e) => Err(e),
            };
            drop(place);
            match checked {
                Ok((header, closing)) => {
                    let _ = accepted.send((stream, header.peer, header.local, closing));
                }
                Err(e) => log_drop(&drops, &e),
            }
        });
    }
}

/// Keep the mDNS name rotating, telling the app each new one.
pub async fn rotate_loop(front: Arc<Front>, clock: Arc<dyn mousse_net_io::Clock>, check: Duration) {
    loop {
        tokio::time::sleep(check).await;
        let now = clock.mono();
        let event = front.rotate_mdns(|n| n.poll(&mut mousse_net_io::rng::os_rng(), now));
        if let Some(event) = event {
            front.send(event);
        }
    }
}

fn addr_list<T: std::str::FromStr>(
    map: &Map<String, Value>,
    field: &str,
) -> Result<Vec<T>, String> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| format!("{field} is a list of addresses"))
            })
            .collect(),
        Some(_) => Err(format!("{field} is a list of addresses")),
    }
}

/// Answer the queued `front.bound` requests one at a time, in order.
pub async fn bound_loop(
    front: Arc<Front>,
    listen: crate::serve::SharedListen,
    mut requests: mpsc::UnboundedReceiver<BoundRequest>,
) {
    while let Some((id, map)) = requests.recv().await {
        let reply = bound_op(&front, &listen, &id, &map).await;
        front.send(reply);
    }
}

fn bad_request(id: &Value, reason: impl Into<String>) -> Value {
    json!({"re": id, "error": "bad_request", "reason": reason.into()})
}

/// `front.bound {bound, unbound, port?}` → `{routes, unbound, port}`. A
/// `port` other than the current one moves the front addresses there and
/// keeps it, unless the port is fixed (then `bad_request`, nothing
/// changed). `routes` is what the listener offers now: the listener's
/// part of the inventory, so no relay hint.
pub async fn bound_op(
    front: &Front,
    listen: &crate::serve::SharedListen,
    id: &Value,
    map: &Map<String, Value>,
) -> Value {
    let lists = addr_list::<IpAddr>(map, "bound")
        .and_then(|bound| Ok((bound, addr_list::<IpAddr>(map, "unbound")?)));
    let (bound, unbound) = match lists {
        Ok(lists) => lists,
        Err(e) => return bad_request(id, e),
    };
    let port = match map.get("port") {
        None | Some(Value::Null) => None,
        Some(v) => match v
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
        {
            Some(port) => Some(port),
            None => return bad_request(id, "port is 1 to 65535"),
        },
    };
    if let Some(port) = port.filter(|p| *p != front.listen_port()) {
        if front.fixed {
            return bad_request(id, "the port is fixed and is never replaced");
        }
        let (done, kept) = oneshot::channel();
        let kept = match front.links.port_changes.send((port, done)) {
            Ok(()) => kept
                .await
                .unwrap_or_else(|_| Err("the helper is stopping".into())),
            Err(_) => Err("the helper is stopping".into()),
        };
        if let Err(e) = kept {
            return json!({"re": id, "error": "port_failed", "reason": e});
        }
    }
    front.apply_bound(&bound, &unbound);
    let (unbound, port) = {
        let mut st = listen.lock().unwrap_or_else(|e| e.into_inner());
        (st.bound, st.unbound) = front.served();
        (st.unbound.clone(), st.port)
    };
    // What the listener offers now (its part of the inventory).
    let routes = crate::serve::served_routes(listen);
    crate::applog::line(format!("front routes {} (port {port})", routes.join(" ")));
    json!({"re": id, "routes": routes, "unbound": unbound, "port": port})
}

/// `front.found {browse, addrs}` → `{}`: at most `max` addresses are kept.
pub fn found_op(front: &Front, id: &Value, map: &Map<String, Value>, max: usize) -> Value {
    let Some(browse) = map.get("browse").and_then(Value::as_u64) else {
        return json!({"re": id, "error": "bad_request", "reason": "front.found needs browse"});
    };
    let mut addrs = match addr_list::<SocketAddr>(map, "addrs") {
        Ok(addrs) => addrs,
        Err(e) => return json!({"re": id, "error": "bad_request", "reason": e}),
    };
    addrs.truncate(max);
    front.found(browse, addrs);
    json!({"re": id})
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::Millis;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    use tokio::io::AsyncWriteExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const WAIT: Duration = Duration::from_secs(2);

    fn front(plan: &[&str]) -> (Arc<Front>, mpsc::UnboundedReceiver<Value>) {
        let (front, events, _) = front_with(plan, false);
        (front, events)
    }

    /// A front on port 7443 (`fixed` or not), its events and the port
    /// changes it asks the serve loop for.
    fn front_with(
        plan: &[&str],
        fixed: bool,
    ) -> (
        Arc<Front>,
        mpsc::UnboundedReceiver<Value>,
        mpsc::UnboundedReceiver<PortChange>,
    ) {
        let (events, events_rx) = mpsc::unbounded_channel();
        let (port_changes, ports_rx) = mpsc::unbounded_channel();
        let (bound_requests, _) = mpsc::unbounded_channel();
        let plan = plan.iter().map(|ip| ip.parse().unwrap()).collect();
        let mdns = RotatingName::new(&mut ChaCha20Rng::from_seed([1; 32]), Millis(0), 60_000);
        let front = Front::new(
            Zeroizing::new(TOKEN.into()),
            1000,
            7443,
            fixed,
            plan,
            Some(mdns),
            Links {
                events,
                port_changes,
                bound_requests,
            },
        );
        (Arc::new(front), events_rx, ports_rx)
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_header_is_parsed_and_its_token_checked() {
        let good = format!("{MAGIC} {TOKEN} 0.0.0.0 192.168.1.5:5000 [fe80::1]:7443\n");
        assert_eq!(
            parse(good.as_bytes(), TOKEN),
            Ok(Header {
                plan_ip: ip("0.0.0.0"),
                peer: "192.168.1.5:5000".parse().unwrap(),
                local: "[fe80::1]:7443".parse().unwrap(),
            })
        );
        let other = TOKEN.replace('0', "1");
        let rows: &[(String, HeaderError)] = &[
            (good.replace(TOKEN, &other), HeaderError::BadToken),
            (
                good.replace(TOKEN, &TOKEN.to_uppercase()),
                HeaderError::BadToken,
            ),
            (good.replace(TOKEN, &TOKEN[1..]), HeaderError::BadToken),
            (good.replace(TOKEN, ""), HeaderError::BadToken),
            (
                good.replace(MAGIC, "MOUSSE-FRONT/2"),
                HeaderError::Malformed,
            ),
            (good.trim_end().to_owned(), HeaderError::Malformed),
            (good.replace('\n', " extra\n"), HeaderError::Malformed),
            (good.replace("0.0.0.0", "any"), HeaderError::Malformed),
            (good.replace(":5000", ""), HeaderError::Malformed),
            (
                good.replace("[fe80::1]:7443", "fe80::1:7443"),
                HeaderError::Malformed,
            ),
            (good.replace(' ', "  "), HeaderError::Malformed),
            (
                good.replace("0.0.0.0", "0.0.0.\u{e9}"),
                HeaderError::Malformed,
            ),
        ];
        for (line, want) in rows {
            assert_eq!(
                parse(line.as_bytes(), TOKEN).as_ref(),
                Err(want),
                "{line:?}"
            );
        }
    }

    /// The longest header there can be: the longest plan address and two
    /// of the longest socket addresses (IPv6 with a scope id, port 65535).
    #[tokio::test]
    async fn a_header_of_the_longest_addresses_fits_and_one_byte_more_does_not() {
        let ip = "0000:0000:0000:0000:0000:0000:255.255.255.255";
        let addr = format!("[{ip}%4294967295]:65535");
        let line = format!("{MAGIC} {TOKEN} {ip} {addr} {addr}\n");
        assert_eq!(line.len(), HEADER_MAX_BYTES);
        let (mut app, mut helper) = tokio::io::duplex(1024);
        app.write_all(line.as_bytes()).await.unwrap();
        let read = read_line(&mut helper, WAIT).await.unwrap();
        let header = parse(&read, TOKEN).unwrap();
        assert_eq!(header.peer.port(), 65535);
        // A leading zero more on the port: one byte past the cap.
        let over = line.replacen(":65535", ":065535", 1);
        assert_eq!(over.len(), HEADER_MAX_BYTES + 1);
        let (mut app, mut helper) = tokio::io::duplex(1024);
        app.write_all(over.as_bytes()).await.unwrap();
        assert_eq!(
            read_line(&mut helper, WAIT).await,
            Err(HeaderError::TooLong)
        );
    }

    #[test]
    fn drops_are_logged_at_most_once_per_period_with_their_count() {
        let mut log = DropLog::new(Duration::from_secs(10));
        let t0 = Instant::now();
        let first = log.note(&HeaderError::Busy, t0).unwrap();
        assert!(first.contains("dropped 1 "), "{first}");
        for n in 1..100 {
            let at = t0 + Duration::from_millis(n * 50);
            assert_eq!(log.note(&HeaderError::Timeout, at), None);
        }
        let next = log
            .note(&HeaderError::BadToken, t0 + Duration::from_secs(10))
            .unwrap();
        assert!(next.contains("dropped 100 "), "{next}");
        assert!(next.ends_with("wrong token"), "{next}");
        assert!(!next.contains(TOKEN));
    }

    /// The app reports another port: the serve loop is asked to keep it;
    /// once it moved, what was bound on the old port closes and the app
    /// hears the mDNS record's new port. A fixed port is never moved.
    #[tokio::test]
    async fn a_new_port_from_the_app_is_kept_unless_the_port_is_fixed() {
        let listen = crate::serve::SharedListen::default();
        let bound = json!({"bound": ["0.0.0.0"], "port": 7500});
        let bound = bound.as_object().unwrap();

        let (front, _events, mut ports) = front_with(&["0.0.0.0"], true);
        let reply = bound_op(&front, &listen, &json!(1), bound).await;
        assert_eq!(reply["error"], "bad_request", "{reply}");
        assert!(ports.try_recv().is_err());
        assert_eq!(front.listen_port(), 7443);

        let (front, mut events, mut ports) = front_with(&["0.0.0.0"], false);
        front.apply_bound(&[ip("0.0.0.0")], &[]);
        let line = format!("{MAGIC} {TOKEN} 0.0.0.0 10.0.0.9:1 10.0.0.1:7443\n");
        let (_, old) = front.check(line.as_bytes()).unwrap();
        // The serve loop: keep the port, then move the front to it.
        let mover = front.clone();
        let serve = tokio::spawn(async move {
            let (port, done) = ports.recv().await.unwrap();
            mover.set_listen_port(port);
            done.send(Ok(())).unwrap();
            port
        });
        let reply = bound_op(&front, &listen, &json!(2), bound).await;
        assert!(reply.get("error").is_none(), "{reply}");
        assert_eq!(serve.await.unwrap(), 7500);
        assert!(*old.borrow());
        assert_eq!(front.listen_port(), 7500);
        assert_eq!(front.hello()["listen_port"], 7500);
        let name = front.mdns_name().unwrap();
        assert_eq!(
            events.try_recv().unwrap(),
            json!({"ev": "front.mdns", "name": name, "port": 7500})
        );
        // Bound again, on the new port.
        assert!(front.check(line.as_bytes()).is_ok());
        // The same port again asks nothing.
        let again = json!({"bound": ["0.0.0.0"], "port": 7500});
        bound_op(&front, &listen, &json!(3), again.as_object().unwrap()).await;
        let bad = json!({"port": 0});
        let reply = bound_op(&front, &listen, &json!(4), bad.as_object().unwrap()).await;
        assert_eq!(reply["error"], "bad_request");
    }

    #[tokio::test]
    async fn the_line_is_read_up_to_its_newline_and_no_further() {
        let (mut app, mut helper) = tokio::io::duplex(1024);
        app.write_all(b"MOUSSE-FRONT/1 x\nTLS").await.unwrap();
        assert_eq!(
            read_line(&mut helper, WAIT).await.unwrap(),
            b"MOUSSE-FRONT/1 x\n"
        );
        let mut rest = [0u8; 3];
        helper.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"TLS");
    }

    #[tokio::test]
    async fn a_header_past_its_size_its_time_or_its_connection_is_dropped() {
        // 200 bytes, the last one a newline: the longest that passes.
        let (mut app, mut helper) = tokio::io::duplex(1024);
        let mut longest = vec![b'a'; HEADER_MAX_BYTES - 1];
        longest.push(b'\n');
        app.write_all(&longest).await.unwrap();
        assert_eq!(read_line(&mut helper, WAIT).await.unwrap(), longest);
        // One more byte before the newline.
        let (mut app, mut helper) = tokio::io::duplex(1024);
        app.write_all(&[b'a'; HEADER_MAX_BYTES + 1]).await.unwrap();
        assert_eq!(
            read_line(&mut helper, WAIT).await,
            Err(HeaderError::TooLong)
        );
        // Half a line that never ends.
        let (mut app, mut helper) = tokio::io::duplex(1024);
        app.write_all(b"MOUSSE-FRONT/1 ").await.unwrap();
        let wait = Duration::from_millis(50);
        assert_eq!(
            read_line(&mut helper, wait).await,
            Err(HeaderError::Timeout)
        );
        // Closed before the newline.
        let (mut app, mut helper) = tokio::io::duplex(1024);
        app.write_all(b"MOUSSE").await.unwrap();
        drop(app);
        assert_eq!(read_line(&mut helper, WAIT).await, Err(HeaderError::Closed));
    }

    #[test]
    fn only_a_front_address_bound_now_takes_connections() {
        let (front, _events) = front(&["0.0.0.0", "100.64.0.1"]);
        let line = |plan: &str| format!("{MAGIC} {TOKEN} {plan} 10.0.0.9:4000 10.0.0.1:7443\n");
        // Pending until the app says it holds it.
        assert_eq!(
            front.check(line("0.0.0.0").as_bytes()).map(|(h, _)| h),
            Err(HeaderError::NotBound(ip("0.0.0.0")))
        );
        front.apply_bound(&[ip("0.0.0.0"), ip("10.9.9.9")], &[ip("100.64.0.1")]);
        let (header, closing) = front.check(line("0.0.0.0").as_bytes()).unwrap();
        assert_eq!(header.peer, "10.0.0.9:4000".parse().unwrap());
        assert!(!*closing.borrow());
        // Not in the plan: ignored.
        assert_eq!(
            front.check(line("10.9.9.9").as_bytes()).map(|(h, _)| h),
            Err(HeaderError::NotBound(ip("10.9.9.9")))
        );
        assert_eq!(
            front.served(),
            (vec![ip("0.0.0.0")], vec![ip("100.64.0.1")])
        );
    }

    #[test]
    fn a_front_address_that_stops_being_bound_closes_its_connections() {
        let (front, mut events) = front(&["0.0.0.0", "100.64.0.1"]);
        front.set_own(vec![ip("127.0.0.1")], Vec::new());
        front.apply_bound(&[ip("0.0.0.0"), ip("100.64.0.1")], &[]);
        let any =
            front.check(format!("{MAGIC} {TOKEN} 0.0.0.0 10.0.0.9:1 10.0.0.1:2\n").as_bytes());
        let (_, any) = any.unwrap();
        let tailnet =
            front.check(format!("{MAGIC} {TOKEN} 100.64.0.1 10.0.0.9:1 100.64.0.1:2\n").as_bytes());
        let (_, tailnet) = tailnet.unwrap();
        // The app lets go of one: only its connections close.
        front.apply_bound(&[ip("100.64.0.1")], &[ip("0.0.0.0")]);
        assert!(*any.borrow());
        assert!(!*tailnet.borrow());
        assert_eq!(
            front.served(),
            (vec![ip("127.0.0.1"), ip("100.64.0.1")], vec![ip("0.0.0.0")])
        );
        // The plan drops the other: it closes too, and the app hears it.
        assert!(events.try_recv().is_err());
        front.set_plan(vec![ip("0.0.0.0")]);
        assert!(*tailnet.borrow());
        assert_eq!(
            events.try_recv().unwrap(),
            json!({"ev": "front.plan", "addrs": ["0.0.0.0"], "listen_port": 7443, "fixed": false})
        );
        assert_eq!(front.served(), (vec![ip("127.0.0.1")], vec![ip("0.0.0.0")]));
        // The same set again says nothing.
        front.set_plan(vec![ip("0.0.0.0")]);
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn the_mdns_name_rotates_at_its_period_and_the_app_hears_the_new_one() {
        let (front, _events) = front(&["0.0.0.0"]);
        let first = front.mdns_name().unwrap();
        assert_eq!(front.hello()["mdns"], json!({"name": first, "port": 7443}));
        let mut rng = ChaCha20Rng::from_seed([2; 32]);
        assert_eq!(
            front.rotate_mdns(|n| n.poll(&mut rng, Millis(59_999))),
            None
        );
        let event = front
            .rotate_mdns(|n| n.poll(&mut rng, Millis(60_000)))
            .unwrap();
        let second = front.mdns_name().unwrap();
        assert_ne!(second, first);
        assert_eq!(
            event,
            json!({"ev": "front.mdns", "name": second, "port": 7443})
        );
    }

    #[tokio::test]
    async fn a_browse_returns_what_the_app_found() {
        let (front, mut events) = front(&["0.0.0.0"]);
        let browse = FrontBrowse(front.clone());
        let asked = tokio::spawn(async move { browse.browse(WAIT).await });
        let event = events.recv().await.unwrap();
        assert_eq!(event["ev"], "front.browse");
        assert_eq!(event["wait_ms"], 2_000);
        let id = event["browse"].as_u64().unwrap();
        let reply = found_op(
            &front,
            &json!(5),
            json!({"browse": id, "addrs": ["192.168.1.5:4000", "[fe80::1]:4000"]})
                .as_object()
                .unwrap(),
            64,
        );
        assert_eq!(reply, json!({"re": 5}));
        let found = asked.await.unwrap().unwrap();
        assert_eq!(
            found,
            vec![
                "192.168.1.5:4000".parse::<SocketAddr>().unwrap(),
                "[fe80::1]:4000".parse().unwrap()
            ]
        );
    }

    #[tokio::test]
    async fn a_browse_the_app_does_not_answer_in_time_finds_nothing() {
        let (front, mut events) = front(&["0.0.0.0"]);
        let found = FrontBrowse(front.clone())
            .browse(Duration::from_millis(50))
            .await
            .unwrap();
        assert!(found.is_empty());
        // A late answer is acknowledged and goes nowhere.
        let id = events.recv().await.unwrap()["browse"].as_u64().unwrap();
        let late = json!({"browse": id, "addrs": ["192.168.1.5:4000"]});
        assert_eq!(
            found_op(&front, &json!(1), late.as_object().unwrap(), 64),
            json!({"re": 1})
        );
        assert!(lock(&front.browses).is_empty());
    }

    #[tokio::test]
    async fn found_keeps_at_most_the_cap() {
        let (front, mut events) = front(&["0.0.0.0"]);
        let browse = FrontBrowse(front.clone());
        let asked = tokio::spawn(async move { browse.browse(WAIT).await });
        let id = events.recv().await.unwrap()["browse"].as_u64().unwrap();
        let many: Vec<String> = (1..=70).map(|n| format!("10.0.0.{n}:4000")).collect();
        let map = json!({"browse": id, "addrs": many});
        found_op(&front, &json!(1), map.as_object().unwrap(), 64);
        assert_eq!(asked.await.unwrap().unwrap().len(), 64);
        let bad = json!({"browse": id, "addrs": ["not an address"]});
        assert_eq!(
            found_op(&front, &json!(2), bad.as_object().unwrap(), 64)["error"],
            "bad_request"
        );
    }
}
