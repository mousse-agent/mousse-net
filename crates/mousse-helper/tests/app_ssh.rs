//! E9: the `ssh-stdio` route (Phase 1b §3). The system `ssh` client runs
//! through each route's constrained config against the `russh` test server
//! on loopback (`common/sshd.rs`); the remote end is `mousse-helper pipe`
//! reaching a running helper's IPC. The check cell `phase1b.ssh` runs this
//! file.
//!
//! No test reads the owner's own ssh config, keys, agent or `known_hosts`:
//! `ssh -G` reads a test config (`MOUSSE_NET_TEST_SSH_CONFIG`, debug
//! builds), whose host entries name a throwaway key with
//! `IdentitiesOnly yes` and `IdentityAgent none`, and every later call
//! reads only the route's own config.

mod common;
#[path = "common/sshd.rs"]
mod sshd;

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{PrivateKey, PublicKey};
use serde_json::{json, Value};
use sshd::{Config, Launcher, Shell, TestSshd};

// ---------------------------------------------------------------------
// The fixture: a throwaway client key, the "user's" ssh config, and
// remotes (a test home with Mousse's launchers, served by a test sshd).
// ---------------------------------------------------------------------

struct Fx {
    root: PathBuf,
    key_path: PathBuf,
    client: PublicKey,
    /// The config `ssh -G` reads in place of `~/.ssh/config`.
    user_config: PathBuf,
    /// The `known_hosts` that config names (the `in_user_known_hosts`
    /// hint).
    user_known_hosts: PathBuf,
}

impl Fx {
    fn new(tag: &str) -> Self {
        let root = temp_dir(&format!("ssh{tag}"));
        mousse_net_io::private::make_private_dir(&root).unwrap();
        let key = sshd::generate_key();
        let key_path = root.join("id_test");
        let text = key.to_openssh(LineEnding::LF).unwrap();
        std::fs::write(&key_path, text.as_bytes()).unwrap();
        mousse_net_io::private::restrict_file(&key_path).unwrap();
        let fx = Self {
            client: key.public_key().clone(),
            key_path,
            user_config: root.join("user_config"),
            user_known_hosts: root.join("user_known_hosts"),
            root,
        };
        fx.hosts(&[]);
        fx
    }

    /// A config value for a path (double quotes, `%` doubled).
    fn quoted(path: &Path) -> String {
        format!("\"{}\"", path.display().to_string().replace('%', "%%"))
    }

    /// Write the user config: one entry per `(alias, port)` on loopback,
    /// plus `extra` text.
    fn hosts_with(&self, hosts: &[(&str, u16)], extra: &str) {
        let mut text = String::new();
        for (alias, port) in hosts {
            text.push_str(&format!(
                "Host {alias}\n  HostName 127.0.0.1\n  Port {port}\n  User tester\n  \
                 IdentityFile {key}\n  IdentitiesOnly yes\n  IdentityAgent none\n  \
                 UserKnownHostsFile {kh}\n",
                key = Self::quoted(&self.key_path),
                kh = Self::quoted(&self.user_known_hosts),
            ));
        }
        text.push_str(extra);
        std::fs::write(&self.user_config, text).unwrap();
    }

    fn hosts(&self, hosts: &[(&str, u16)]) {
        self.hosts_with(hosts, "");
    }

    /// A helper in app mode whose `ssh -G` reads the test config.
    fn caller(&self, tag: &str, env: &[(&str, &str)]) -> (Endpoint, App) {
        let end = Endpoint::init(tag);
        let mut app = self.again(&end, tag, env);
        app.hello();
        (end, app)
    }

    /// The caller's app on `end`, started again.
    fn again(&self, end: &Endpoint, tag: &str, env: &[(&str, &str)]) -> App {
        end.app_raw(
            tag,
            env,
            0,
            &[("MOUSSE_NET_TEST_SSH_CONFIG", self.user_config.as_path())],
        )
    }

    /// A remote: a home with Mousse's launchers, served by a test sshd.
    fn remote(&self, tag: &str, opts: RemoteOpts) -> Remote {
        let home = self.root.join(format!("home-{tag}"));
        let bin_dir = home.join(".mousse").join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(home.join(".mousse").join("net-engine")).unwrap();
        let mousse_home = home.join(".mousse");
        let mut launchers = HashMap::new();
        if opts.launchers {
            write_launchers(&bin_dir, &mousse_home);
            launchers.insert(
                "mousse-helper".to_owned(),
                Launcher::Program {
                    path: bin().to_path_buf(),
                    env: vec![("MOUSSE_HOME".into(), mousse_home.clone().into_os_string())],
                },
            );
            launchers.insert("mousse-cli".to_owned(), Launcher::Echo);
        }
        let mut env: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.clone().into_os_string()),
            ("MOUSSE_HOME".into(), mousse_home.clone().into_os_string()),
        ];
        if cfg!(windows) {
            env.push(("USERPROFILE".into(), home.clone().into_os_string()));
        }
        for (k, v) in &opts.env {
            env.push(((*k).into(), (*v).into()));
        }
        let sshd = TestSshd::start(Config {
            host_key: opts.host_key.unwrap_or_else(sshd::generate_key),
            client_key: opts.client.unwrap_or_else(|| self.client.clone()),
            shell: opts.shell,
            env,
            cwd: Some(home.clone()),
            preamble: opts.preamble,
            launchers,
        });
        Remote { home, sshd }
    }
}

impl Drop for Fx {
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

struct RemoteOpts {
    preamble: Vec<u8>,
    shell: Shell,
    launchers: bool,
    host_key: Option<PrivateKey>,
    /// The only client key the server takes (default: the fixture's).
    client: Option<PublicKey>,
    env: Vec<(&'static str, &'static str)>,
}

impl Default for RemoteOpts {
    fn default() -> Self {
        Self {
            preamble: Vec::new(),
            shell: Shell::Default,
            launchers: true,
            host_key: None,
            client: None,
            env: Vec::new(),
        }
    }
}

struct Remote {
    home: PathBuf,
    sshd: TestSshd,
}

impl Remote {
    fn port(&self) -> u16 {
        self.sshd.port()
    }

    /// `endpoints.json`: `selector` names `state`.
    fn publish(&self, entries: &[(&str, &Path, bool)]) {
        let mut profiles = serde_json::Map::new();
        for (selector, state, networking) in entries {
            profiles.insert(
                (*selector).to_owned(),
                json!({"state": state, "networking": networking}),
            );
        }
        std::fs::write(
            self.home
                .join(".mousse")
                .join("net-engine")
                .join("endpoints.json"),
            json!({ "profiles": profiles }).to_string(),
        )
        .unwrap();
    }
}

/// A selector: 26 characters of `[a-z2-7]`.
const SEL: &str = "abcdefghijklmnopqrstuvwx23";

/// `ssh.resolve` that must work: its route id.
fn resolve(app: &mut App, target: &str) -> String {
    let reply = app.call("ssh.resolve", json!({"target": target}));
    reply["route_id"].as_str().unwrap().to_owned()
}

/// Probe and trust the key a route's server shows; its fingerprint.
fn pin(app: &mut App, route: &str) -> String {
    let probe = app.call("ssh.probe", json!({"route_id": route}));
    let sha = probe["sha256"].as_str().unwrap().to_owned();
    app.call("ssh.trust", json!({"route_id": route, "sha256": sha}));
    sha
}

/// The error a request failed with (`""` if it worked).
fn error_of(reply: &Value) -> String {
    reply["error"].as_str().unwrap_or("").to_owned()
}

fn known_hosts(end: &Endpoint) -> String {
    std::fs::read_to_string(end.dir.join("ssh").join("known_hosts")).unwrap_or_default()
}

/// The lines `known_hosts` holds for a route.
fn pins_of(end: &Endpoint, route: &str) -> Vec<String> {
    let alias = format!("mousse-{route}");
    known_hosts(end)
        .lines()
        .filter(|l| l.split_whitespace().next() == Some(alias.as_str()))
        .map(str::to_owned)
        .collect()
}

/// A host helper (the remote's running Mousse) paired with `caller`: the
/// caller holds its pin and it grants the caller.
/// Also returns the pairing connection's number on the host.
fn host_for(caller: &mut App, tag: &str) -> (Endpoint, App, u64) {
    let end = Endpoint::init(tag);
    let mut host = end.app(tag, &[]);
    host.hello();
    let joined = pair_apps(&mut host, caller);
    // The caller comes in over SSH as well as on the LAN.
    set_ways(&mut host, &caller.identity.clone(), &["lan", "ssh"]);
    (end, host, joined.a_conn)
}

/// `caller` drops `host` and every address of it, and the host, which hears
/// of that, lets it in again: only a route added now reaches it.
fn forget_and_let_in(caller: &mut App, host: &mut App) {
    caller.call("peer.forget", json!({"identity": host.identity}));
    host.event("peer.ended", |m| m["identity"] == caller.identity.as_str());
    let again = json!({"identity": caller.identity, "name": "caller"});
    host.call("grant.add", again);
}

/// `test.ssh_dial`: open a path to `identity` over the SSH route alone.
fn ssh_dial(app: &mut App, route: &str, selector: &str, identity: &str) -> Value {
    app.request(
        "test.ssh_dial",
        json!({"route_id": route, "selector": selector, "identity": identity}),
    )
}

/// Bytes pass over the connection `conn` (caller side) to the host, which
/// takes them on an inbound connection other than `not` (the pairing one).
fn exchange(caller: &mut App, conn: u64, host: &mut App, not: u64, size: usize) {
    let handle = caller.open(conn, "mousse.rpc", "bulk");
    let payload = pattern(size, 7);
    caller.send(handle, &payload, true);
    let (host_conn, host_handle) = host.wait("the stream on the host", WAIT, |st| {
        st.messages
            .iter()
            .find(|m| m["ev"] == "stream.incoming")
            .map(|m| {
                (
                    m["conn"].as_u64().unwrap(),
                    m["handle"].as_u64().unwrap() as u32,
                )
            })
    });
    assert_ne!(
        host_conn, not,
        "the stream came over the pairing connection"
    );
    let up = host.event("conn.up", |m| m["conn"] == host_conn);
    assert_eq!(up["dir"], "in", "{up}");
    assert_eq!(up["identity"], caller.identity.as_str(), "{up}");
    host.accept(host_handle);
    // Credit past the payload plus the helper's read-ahead.
    host.credit(host_handle, 8 << 20);
    let got = host.until_fin(host_handle, WAIT);
    assert_eq!(got.len(), payload.len());
    assert!(got == payload, "the bytes changed on the way");
}

// ---------------------------------------------------------------------
// A loopback forwarder whose target can change: one SSH "server" whose
// host key changes, for probe, trust and rotation.
// ---------------------------------------------------------------------

struct Forward {
    port: u16,
    target: Arc<AtomicU16>,
    stop: Arc<AtomicBool>,
}

impl Forward {
    fn to(port: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let me = listener.local_addr().unwrap().port();
        let target = Arc::new(AtomicU16::new(port));
        let stop = Arc::new(AtomicBool::new(false));
        let (t, s) = (target.clone(), stop.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                if s.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(inbound) = conn else { continue };
                let Ok(outbound) = TcpStream::connect(("127.0.0.1", t.load(Ordering::SeqCst)))
                else {
                    continue;
                };
                splice(inbound, outbound);
            }
        });
        Self {
            port: me,
            target,
            stop,
        }
    }

    fn switch(&self, port: u16) {
        self.target.store(port, Ordering::SeqCst);
    }
}

impl Drop for Forward {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn splice(a: TcpStream, b: TcpStream) {
    for (mut from, mut to) in [(a.try_clone().unwrap(), b.try_clone().unwrap()), (b, a)] {
        std::thread::spawn(move || {
            let mut buf = [0u8; 16384];
            loop {
                match from.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if to.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = to.shutdown(std::net::Shutdown::Write);
        });
    }
}

// ---------------------------------------------------------------------
// ssh.resolve: one constrained config per route.
// ---------------------------------------------------------------------

/// `ssh -G` runs once; the route's config pins the host, port, user and
/// key checking, and keeps the authentication, algorithm and
/// address-family options. It is owner-only.
#[test]
fn resolve_writes_one_constrained_config_with_the_kept_options() {
    let fx = Fx::new("resolve");
    fx.hosts_with(
        &[("box", 2222)],
        "Host box\n  KexAlgorithms curve25519-sha256\n  Ciphers aes256-gcm@openssh.com\n",
    );
    let (end, mut a) = fx.caller("resolve", &[]);
    let reply = a.call("ssh.resolve", json!({"target": "box"}));
    assert_eq!(reply["user"], "tester");
    assert_eq!(reply["hostname"], "127.0.0.1");
    assert_eq!(reply["port"], 2222);
    assert_eq!(reply["pinned"], false);
    let id = reply["route_id"].as_str().unwrap();
    assert_eq!(id.len(), 24, "{reply}");
    let conf_path = end.dir.join("ssh").join(format!("{id}.conf"));
    let conf = std::fs::read_to_string(&conf_path).unwrap();
    for line in [
        format!("Host mousse-{id}"),
        "HostName 127.0.0.1".into(),
        "Port 2222".into(),
        "User \"tester\"".into(),
        format!("HostKeyAlias mousse-{id}"),
        "GlobalKnownHostsFile none".into(),
        "StrictHostKeyChecking yes".into(),
        "IdentitiesOnly yes".into(),
        "IdentityAgent none".into(),
        "KexAlgorithms curve25519-sha256".into(),
        "Ciphers aes256-gcm@openssh.com".into(),
    ] {
        assert!(
            conf.lines().any(|l| l.trim() == line),
            "{line:?} missing:\n{conf}"
        );
    }
    let kh = end.dir.join("ssh").join("known_hosts");
    assert!(
        conf.contains(&format!("UserKnownHostsFile {}", Fx::quoted(&kh))),
        "{conf}"
    );
    assert!(conf.contains("IdentityFile"), "{conf}");
    assert!(
        mousse_net_io::private::is_owner_only(&conf_path).unwrap(),
        "the route's config is not owner-only"
    );
    // Same input, another route: a new id, a new file.
    let again = resolve(&mut a, "box");
    assert_ne!(again, id);
    // Bad targets never reach `ssh`.
    for bad in ["-oProxyCommand=x", "a b", "box;id", "x@"] {
        let reply = a.request("ssh.resolve", json!({"target": bad}));
        assert_eq!(error_of(&reply), "bad_target", "{bad}: {reply}");
    }
}

/// A jump host is refused, and no config is written.
#[test]
fn a_jump_host_is_refused() {
    let fx = Fx::new("jump");
    fx.hosts_with(
        &[("box", 2222)],
        "Host viajump\n  ProxyJump box\nHost viacmd\n  ProxyCommand nc %h %p\n",
    );
    let (end, mut a) = fx.caller("jump", &[]);
    for target in ["viajump", "viacmd"] {
        let reply = a.request("ssh.resolve", json!({"target": target}));
        assert_eq!(error_of(&reply), "ssh_proxy_unsupported", "{reply}");
    }
    let confs = std::fs::read_dir(end.dir.join("ssh"))
        .map(|d| d.flatten().count())
        .unwrap_or(0);
    assert_eq!(confs, 0, "a config was written for a jump host");
}

// ---------------------------------------------------------------------
// Host keys: probe, trust, strict checking, rotation.
// ---------------------------------------------------------------------

/// The probe fetches the server's key; trust writes exactly that key for
/// the route; a strict session then runs.
#[test]
fn probe_fetches_the_key_and_trust_pins_exactly_it() {
    let fx = Fx::new("probe");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let (end, mut a) = fx.caller("probe", &[]);
    let route = resolve(&mut a, "box");
    let probe = a.call("ssh.probe", json!({"route_id": route}));
    assert_eq!(probe["key_type"], "ssh-ed25519");
    assert_eq!(probe["sha256"], r.sshd.host_key_sha256().as_str());
    assert_eq!(probe["in_user_known_hosts"], false);
    assert!(pins_of(&end, &route).is_empty(), "the probe pinned a key");
    a.call(
        "ssh.trust",
        json!({"route_id": route, "sha256": probe["sha256"]}),
    );
    assert_eq!(
        pins_of(&end, &route),
        [format!("mousse-{route} {}", r.sshd.host_key_line())]
    );
    let request = json!({"op": "profiles", "n": 1});
    let reply = a.call("ssh.run", json!({"route_id": route, "request": request}));
    assert_eq!(reply["reply"], request);
}

/// The owner's own `known_hosts` (as `ssh -G` names it) listing the same
/// key is reported as a hint.
#[test]
fn in_user_known_hosts_is_a_hint_from_the_users_own_file() {
    let fx = Fx::new("hint");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    std::fs::write(
        &fx.user_known_hosts,
        format!("[127.0.0.1]:{} {}\n", r.port(), r.sshd.host_key_line()),
    )
    .unwrap();
    let (_end, mut a) = fx.caller("hint", &[]);
    let route = resolve(&mut a, "box");
    let probe = a.call("ssh.probe", json!({"route_id": route}));
    assert_eq!(probe["in_user_known_hosts"], true, "{probe}");
}

/// With no pinned key, ssh refuses the host and adds nothing: never
/// `accept-new`.
#[test]
fn an_unpinned_route_is_refused_and_nothing_is_added() {
    let fx = Fx::new("unpinned");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let (end, mut a) = fx.caller("unpinned", &[]);
    let route = resolve(&mut a, "box");
    let reply = a.request(
        "ssh.run",
        json!({"route_id": route, "request": {"op": "profiles"}}),
    );
    assert_eq!(error_of(&reply), "host_key_unknown", "{reply}");
    assert!(pins_of(&end, &route).is_empty(), "{}", known_hosts(&end));
    // And again: still refused.
    let reply = a.request(
        "ssh.run",
        json!({"route_id": route, "request": {"op": "profiles"}}),
    );
    assert_eq!(error_of(&reply), "host_key_unknown", "{reply}");
}

/// Trust needs the fetched key, kept for SSH_SETUP_TIMEOUT_MS, and its
/// exact fingerprint.
#[test]
fn trust_needs_the_fetched_key_and_its_fingerprint() {
    let fx = Fx::new("trust");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let (end, mut a) = fx.caller("trust", &[("SSH_SETUP_TIMEOUT_MS", "4000")]);
    let route = resolve(&mut a, "box");
    let sha = r.sshd.host_key_sha256();
    let reply = a.request("ssh.trust", json!({"route_id": route, "sha256": sha}));
    assert_eq!(error_of(&reply), "probe_again", "{reply}");
    a.call("ssh.probe", json!({"route_id": route}));
    let other = sshd::sha256(sshd::generate_key().public_key());
    let reply = a.request("ssh.trust", json!({"route_id": route, "sha256": other}));
    assert_eq!(error_of(&reply), "key_mismatch", "{reply}");
    assert!(pins_of(&end, &route).is_empty());
    // Past SSH_SETUP_TIMEOUT_MS the kept key is gone.
    std::thread::sleep(Duration::from_millis(4300));
    let reply = a.request("ssh.trust", json!({"route_id": route, "sha256": sha}));
    assert_eq!(error_of(&reply), "probe_again", "{reply}");
    assert!(pins_of(&end, &route).is_empty());
}

/// Trust writes the bytes the probe fetched, not whatever the server shows
/// now: a key that changed between probe and trust is caught at the next
/// session.
#[test]
fn trust_writes_the_probed_bytes_without_connecting_again() {
    let fx = Fx::new("trustbytes");
    let first = fx.remote("one", RemoteOpts::default());
    let second = fx.remote("two", RemoteOpts::default());
    let fwd = Forward::to(first.port());
    fx.hosts(&[("box", fwd.port)]);
    let (end, mut a) = fx.caller("trustbytes", &[]);
    let route = resolve(&mut a, "box");
    let probe = a.call("ssh.probe", json!({"route_id": route}));
    assert_eq!(probe["sha256"], first.sshd.host_key_sha256().as_str());
    fwd.switch(second.port());
    a.call(
        "ssh.trust",
        json!({"route_id": route, "sha256": probe["sha256"]}),
    );
    assert_eq!(
        pins_of(&end, &route),
        [format!("mousse-{route} {}", first.sshd.host_key_line())]
    );
    let reply = a.request(
        "ssh.run",
        json!({"route_id": route, "request": {"op": "profiles"}}),
    );
    assert_eq!(error_of(&reply), "host_key_changed", "{reply}");
}

/// A changed key fails with `host_key_changed`; checking and trusting
/// again replaces the route's one line, so the old key no longer holds.
#[test]
fn a_changed_key_fails_and_trusting_again_replaces_the_pin() {
    let fx = Fx::new("rotate");
    let first = fx.remote("one", RemoteOpts::default());
    let second = fx.remote("two", RemoteOpts::default());
    let fwd = Forward::to(first.port());
    fx.hosts(&[("box", fwd.port)]);
    let (end, mut a) = fx.caller("rotate", &[]);
    let route = resolve(&mut a, "box");
    let other = resolve(&mut a, "box");
    // Another route to the same server keeps no pin of its own.
    pin(&mut a, &route);
    let request = json!({"op": "profiles"});
    a.call("ssh.run", json!({"route_id": route, "request": request}));
    fwd.switch(second.port());
    let reply = a.request("ssh.run", json!({"route_id": route, "request": request}));
    assert_eq!(error_of(&reply), "host_key_changed", "{reply}");
    let sha = pin(&mut a, &route);
    assert_eq!(sha, second.sshd.host_key_sha256());
    assert_eq!(
        pins_of(&end, &route),
        [format!("mousse-{route} {}", second.sshd.host_key_line())]
    );
    a.call("ssh.run", json!({"route_id": route, "request": request}));
    assert!(pins_of(&end, &other).is_empty());
    // Forget drops the route's pin and files.
    a.call("ssh.forget", json!({"route_id": route}));
    assert!(pins_of(&end, &route).is_empty());
    assert!(!end.dir.join("ssh").join(format!("{route}.conf")).exists());
    let reply = a.request("ssh.probe", json!({"route_id": route}));
    assert_eq!(error_of(&reply), "no_route", "{reply}");
}

// ---------------------------------------------------------------------
// ssh.run: marker, preamble and the reply cap.
// ---------------------------------------------------------------------

/// A login shell's output before the marker is skipped, even when the
/// marker lands mid-line.
#[test]
fn the_reply_follows_the_marker_after_a_preamble() {
    let fx = Fx::new("preamble");
    let r = fx.remote(
        "b",
        RemoteOpts {
            preamble: b"Welcome\r\n\x1b[1mbanner\x1b[0m\nmousse-ssh/1 is not alone on this line\nno newline at end".to_vec(),
            ..RemoteOpts::default()
        },
    );
    fx.hosts(&[("box", r.port())]);
    let (_end, mut a) = fx.caller("preamble", &[]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    let request = json!({"op": "profiles", "pad": "x".repeat(500)});
    let reply = a.call("ssh.run", json!({"route_id": route, "request": request}));
    assert_eq!(reply["reply"], request);
}

/// Output past SSH_PREAMBLE_MAX_BYTES before the marker, or a reply past
/// SSH_REPLY_MAX_BYTES, fails with `remote_failed`.
#[test]
fn a_long_preamble_or_reply_is_remote_failed() {
    let fx = Fx::new("caps");
    let r = fx.remote(
        "b",
        RemoteOpts {
            preamble: vec![b'.'; 300],
            ..RemoteOpts::default()
        },
    );
    fx.hosts(&[("box", r.port())]);
    let (_end, mut a) = fx.caller(
        "caps",
        &[
            ("SSH_PREAMBLE_MAX_BYTES", "200"),
            ("SSH_REPLY_MAX_BYTES", "1024"),
        ],
    );
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    let reply = a.request(
        "ssh.run",
        json!({"route_id": route, "request": {"op": "x"}}),
    );
    assert_eq!(error_of(&reply), "remote_failed", "{reply}");
    assert!(
        reply["reason"]
            .as_str()
            .unwrap()
            .contains("SSH_PREAMBLE_MAX_BYTES"),
        "{reply}"
    );

    let r2 = fx.remote("c", RemoteOpts::default());
    fx.hosts(&[("box", r.port()), ("box2", r2.port())]);
    let route = resolve(&mut a, "box2");
    pin(&mut a, &route);
    let ok = json!({"op": "x", "pad": "y".repeat(900)});
    a.call("ssh.run", json!({"route_id": route, "request": ok}));
    let big = json!({"op": "x", "pad": "y".repeat(1100)});
    let reply = a.request("ssh.run", json!({"route_id": route, "request": big}));
    assert_eq!(error_of(&reply), "remote_failed", "{reply}");
    assert!(
        reply["reason"]
            .as_str()
            .unwrap()
            .contains("SSH_REPLY_MAX_BYTES"),
        "{reply}"
    );
}

/// What the client and the remote say maps to a named reason: a missing
/// launcher (also on a Windows remote whose Mousse writes no `.cmd`
/// launchers yet, under `cmd` or PowerShell), a refused login, nothing
/// listening.
#[test]
fn failures_are_named() {
    let fx = Fx::new("reasons");
    let bare = fx.remote(
        "bare",
        RemoteOpts {
            launchers: false,
            ..RemoteOpts::default()
        },
    );
    let windows = fx.remote(
        "win",
        RemoteOpts {
            shell: Shell::WindowsCmd,
            launchers: false,
            ..RemoteOpts::default()
        },
    );
    let powershell = fx.remote(
        "ps",
        RemoteOpts {
            shell: Shell::WindowsPowershell,
            launchers: false,
            ..RemoteOpts::default()
        },
    );
    let stranger = fx.remote(
        "stranger",
        RemoteOpts {
            client: Some(sshd::generate_key().public_key().clone()),
            ..RemoteOpts::default()
        },
    );
    // A port nothing listens on.
    let dead = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    fx.hosts(&[
        ("bare", bare.port()),
        ("win", windows.port()),
        ("ps", powershell.port()),
        ("stranger", stranger.port()),
        ("dead", dead),
    ]);
    let (_end, mut a) = fx.caller("reasons", &[]);
    let request = json!({"op": "profiles"});
    for (target, want) in [
        ("bare", "remote_not_installed"),
        ("win", "remote_not_installed"),
        ("ps", "remote_not_installed"),
        ("stranger", "auth_denied"),
    ] {
        let route = resolve(&mut a, target);
        pin(&mut a, &route);
        let reply = a.request("ssh.run", json!({"route_id": route, "request": request}));
        assert_eq!(error_of(&reply), want, "{target}: {reply}");
    }
    let route = resolve(&mut a, "dead");
    let reply = a.request("ssh.probe", json!({"route_id": route}));
    assert_eq!(error_of(&reply), "unreachable", "{reply}");
}

// ---------------------------------------------------------------------
// The pipe: SshPipe, the remote `pipe --profile` and the helper's IPC.
// ---------------------------------------------------------------------

/// The route's pipe reaches the remote's running helper and carries the
/// session: step 1 and step 2 pass and stream bytes go both ways, after a
/// preamble whose marker lands mid-line.
#[test]
fn the_pipe_reaches_the_running_helper_and_carries_the_session() {
    let fx = Fx::new("pipe");
    let r = fx.remote(
        "b",
        RemoteOpts {
            preamble: b"motd\nno newline at end".to_vec(),
            ..RemoteOpts::default()
        },
    );
    fx.hosts(&[("box", r.port())]);
    let (_a_end, mut a) = fx.caller("pipea", &[]);
    let (b_end, mut b, pairing) = host_for(&mut a, "pipeb");
    r.publish(&[(SEL, &b_end.dir, true)]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    let reply = ssh_dial(&mut a, &route, SEL, &b.identity);
    let conn = reply["conn"].as_u64().unwrap_or_else(|| panic!("{reply}"));
    let up = a.event("conn.up", |m| m["conn"] == conn);
    assert_eq!(up["route"]["kind"], "ssh", "{up}");
    assert_eq!(up["identity"], b.identity.as_str());
    exchange(&mut a, conn, &mut b, pairing, 200_000);
}

/// The pipe dial reads only the route's config: after the user's config
/// changes, the route still reaches the host and key it was set up with.
#[test]
fn the_pipe_dial_uses_the_routes_config_not_the_users() {
    let fx = Fx::new("ownconf");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let (_a_end, mut a) = fx.caller("ownconfa", &[]);
    let (b_end, b, _) = host_for(&mut a, "ownconfb");
    r.publish(&[(SEL, &b_end.dir, true)]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    // The user's `box` now names a port nothing listens on.
    let dead = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    fx.hosts(&[("box", dead)]);
    let reply = ssh_dial(&mut a, &route, SEL, &b.identity);
    assert!(reply["conn"].is_u64(), "{reply}");
}

/// When the helper goes, the remote `pipe` exits at once though SSH still
/// holds its stdin, so the session ends and the caller sees the path
/// close well before any keepalive would notice.
#[test]
fn the_pipe_ends_when_the_helper_closes() {
    let fx = Fx::new("ending");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    // A's own liveness probe must not close the path inside the bound
    // below, or a pipe that outlives its helper would go unnoticed (the
    // `pipe-outlives-helper` control passed at ~5 s through a 1 s
    // probe plus a 4 s pong wait). Only the pipe ending may close it.
    let (_a_end, mut a) = fx.caller(
        "endinga",
        &[
            ("LIVENESS_CALL_PROBE_MS", "15000"),
            ("LIVENESS_PONG_WAIT_MS", "30000"),
        ],
    );
    let (b_end, mut b, _) = host_for(&mut a, "endingb");
    r.publish(&[(SEL, &b_end.dir, true)]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    let reply = ssh_dial(&mut a, &route, SEL, &b.identity);
    let conn = reply["conn"].as_u64().unwrap_or_else(|| panic!("{reply}"));
    // A hard stop: no GOAWAY, the IPC stream just closes.
    b.kill();
    let start = Instant::now();
    a.wait("the SSH path to close", Duration::from_secs(8), |st| {
        st.messages
            .iter()
            .find(|m| m["ev"] == "conn.down" && m["conn"] == conn)
            .cloned()
    });
    assert!(
        start.elapsed() < Duration::from_secs(6),
        "the path closed only after {:?}",
        start.elapsed()
    );
}

/// The remote `pipe` names why it cannot connect: no helper running for
/// the profile, or no such profile.
#[test]
fn the_pipe_names_the_remote_state() {
    let fx = Fx::new("pipestate");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let (_a_end, mut a) = fx.caller("pipestatea", &[]);
    let (b_end, mut b, _) = host_for(&mut a, "pipestateb");
    let off = "bbcdefghijklmnopqrstuvwx23";
    r.publish(&[(SEL, &b_end.dir, true), (off, &b_end.dir, false)]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    let identity = b.identity.clone();
    let reply = ssh_dial(&mut a, &route, off, &identity);
    assert_eq!(error_of(&reply), "remote_no_endpoint", "{reply}");
    let reply = ssh_dial(&mut a, &route, "zzcdefghijklmnopqrstuvwx23", &identity);
    assert_eq!(error_of(&reply), "remote_no_endpoint", "{reply}");
    b.kill();
    // A hard stop leaves its control file behind; nothing answers there.
    let reply = ssh_dial(&mut a, &route, SEL, &identity);
    assert_eq!(error_of(&reply), "remote_not_running", "{reply}");
}

/// The remote `pipe` works when whatever started it left stdin
/// non-blocking, as a Linux AppImage launcher does (its Electron process
/// sets `O_NONBLOCK` on fd 0, then execs the helper). With no bytes from
/// the caller yet it stays up, then carries the caller's bytes to the
/// helper.
#[cfg(unix)]
#[test]
fn the_pipe_works_on_a_non_blocking_stdin() {
    use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
    use std::process::{Command, Stdio};

    let end = Endpoint::init("pipenb");
    let mut b = end.app("hostB", &[]);
    b.hello();
    let home = temp_dir("pipenbhome");
    std::fs::create_dir_all(home.join("net-engine")).unwrap();
    let profiles = json!({ SEL: {"state": end.dir, "networking": true} });
    std::fs::write(
        home.join("net-engine").join("endpoints.json"),
        json!({ "profiles": profiles }).to_string(),
    )
    .unwrap();

    let (stdin, mut to_pipe) = std::io::pipe().unwrap();
    let flags = fcntl_getfl(&stdin).unwrap();
    fcntl_setfl(&stdin, flags | OFlags::NONBLOCK).unwrap();
    let mut pipe = Command::new(bin())
        .args(["pipe", "--profile", SEL])
        .env("MOUSSE_HOME", &home)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = pipe.stdout.take().unwrap();
    let (got_tx, got) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || got_tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut seen = Vec::new();
    let mut read_until = |done: &dyn Fn(&[u8]) -> bool, within: Duration| {
        let until = Instant::now() + within;
        while !done(&seen) {
            let left = until.saturating_duration_since(Instant::now());
            match got.recv_timeout(left) {
                Ok(bytes) => seen.extend_from_slice(&bytes),
                Err(_) => break,
            }
        }
        seen.clone()
    };
    let marker = b"mousse-ssh/1\n";
    let has_marker = |s: &[u8]| s.starts_with(marker);
    let out = read_until(&has_marker, Duration::from_secs(5));
    assert!(has_marker(&out), "no marker: {out:?}");

    // The caller's ssh has sent nothing yet: the pipe waits for it.
    std::thread::sleep(Duration::from_millis(1_000));
    if let Some(status) = pipe.try_wait().unwrap() {
        let mut err = String::new();
        let _ = pipe.stderr.take().unwrap().read_to_string(&mut err);
        panic!("the pipe ended before the caller wrote ({status}): {err}");
    }

    // A TLS record the helper cannot take: it reaches the helper, whose
    // TLS refuses it (before the fix the pipe had already ended, and the
    // helper saw `tls handshake eof`). The helper then closes, and so
    // does the pipe.
    to_pipe.write_all(b"\x16\x03\x01\x00\x05hello").unwrap();
    let refused = "refused pipe: TLS handshake failed";
    let until = Instant::now() + Duration::from_secs(5);
    while !end.log().contains(refused) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    let log = end.log();
    assert!(
        log.contains(refused) && !log.contains("handshake eof"),
        "{log}"
    );
    let until = Instant::now() + Duration::from_secs(5);
    while pipe.try_wait().unwrap().is_none() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        pipe.try_wait().unwrap().is_some(),
        "the pipe outlived the helper's close"
    );
    drop(to_pipe);
    let _ = pipe.kill();
    let _ = pipe.wait();
    let _ = std::fs::remove_dir_all(&home);
}

/// The helper's IPC hands over a pipe only with the token; in app mode it
/// answers only `pipe` and `status`.
#[test]
fn a_pipe_needs_the_token_and_app_mode_ipc_answers_only_pipe_and_status() {
    let end = Endpoint::init("pipetoken");
    let mut b = end.app("hostB", &[]);
    b.hello();
    let (mut conn, token) = ipc_raw(&end.dir);
    conn.write_all(b"{\"cmd\":\"pipe\",\"token\":\"00\"}\n")
        .unwrap();
    let got = read_line_within(conn, Duration::from_secs(5)).expect("no answer");
    let reply: Value = serde_json::from_slice(&got).unwrap();
    assert_eq!(reply["error"], "refused", "{reply}");

    let (mut conn, _) = ipc_raw(&end.dir);
    conn.write_all(format!("{{\"cmd\":\"grants\",\"token\":\"{token}\"}}\n").as_bytes())
        .unwrap();
    let got = read_line_within(conn, Duration::from_secs(5)).expect("no answer");
    let reply: Value = serde_json::from_slice(&got).unwrap();
    assert!(
        reply["error"].as_str().unwrap().contains("run by Mousse"),
        "{reply}"
    );

    let (mut conn, _) = ipc_raw(&end.dir);
    conn.write_all(format!("{{\"cmd\":\"status\",\"token\":\"{token}\"}}\n").as_bytes())
        .unwrap();
    let got = read_line_within(conn, Duration::from_secs(5)).expect("no answer");
    let reply: Value = serde_json::from_slice(&got).unwrap();
    assert_eq!(reply["identity"], b.identity.as_str(), "{reply}");
    // Nothing waits for authorization on the pipe pool afterwards.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(b.stats()["preauth_open"]["pipe"], 0);
}

/// The connection window is kept per resolved host and port: two routes
/// to one server share it, another server has its own. A connection over
/// it waits, and fails at once if the wait would pass its deadline.
#[test]
fn the_window_is_shared_by_routes_to_one_server() {
    let fx = Fx::new("window");
    let r = fx.remote("b", RemoteOpts::default());
    let other = fx.remote("c", RemoteOpts::default());
    fx.hosts(&[
        ("box", r.port()),
        ("alias", r.port()),
        ("other", other.port()),
    ]);
    let (_end, mut a) = fx.caller(
        "window",
        &[
            ("SSH_TARGET_CONNECTS", "1"),
            ("SSH_SETUP_TIMEOUT_MS", "4000"),
        ],
    );
    let first = resolve(&mut a, "box");
    let second = resolve(&mut a, "alias");
    let third = resolve(&mut a, "other");
    a.call("ssh.probe", json!({"route_id": first}));
    let started = Instant::now();
    let reply = a.request("ssh.probe", json!({"route_id": second}));
    assert_eq!(error_of(&reply), "timeout", "{reply}");
    assert!(
        reply["reason"]
            .as_str()
            .unwrap()
            .contains("SSH_TARGET_CONNECTS"),
        "{reply}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the probe waited"
    );
    a.call("ssh.probe", json!({"route_id": third}));
}

/// A wait in the window is announced, so the dialog can say why.
#[test]
fn a_wait_in_the_window_is_announced() {
    let fx = Fx::new("waiting");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    // A window place frees 30 s after it was taken: allow the wait.
    let (_end, mut a) = fx.caller(
        "waiting",
        &[
            ("SSH_TARGET_CONNECTS", "1"),
            ("SSH_SETUP_TIMEOUT_MS", "40000"),
        ],
    );
    let route = resolve(&mut a, "box");
    a.call("ssh.probe", json!({"route_id": route}));
    a.start("ssh.probe", json!({"route_id": route}));
    let ev = a.event("ssh.waiting", |m| m["route_id"] == route.as_str());
    let ms = ev["ms"].as_u64().unwrap();
    assert!(ms > 20_000 && ms <= 30_000, "{ev}");
    assert_eq!(ev["host"], "127.0.0.1");
}

/// A state directory too long for a Unix socket path: the helper binds and
/// `pipe` connects by the name relative to it (Phase 1b §3.3, S1).
#[test]
fn a_long_state_path_is_reached_by_its_relative_socket_name() {
    let fx = Fx::new("longpath");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let (_a_end, mut a) = fx.caller("longa", &[]);
    let base = temp_dir("longb");
    let mut dir = base.clone();
    while dir.as_os_str().len() < 150 {
        dir = dir.join("a-long-folder-name");
    }
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    let b_end = Endpoint { dir: dir.clone() };
    let mut init = b_end.cli(&["init"], false);
    assert_eq!(init.exit_within(WAIT), Some(0), "init: {}", init.err());
    let mut b = b_end.app("longb", &[]);
    b.hello();
    pair_apps(&mut b, &mut a);
    set_ways(&mut b, &a.identity.clone(), &["lan", "ssh"]);
    assert!(dir.join("control.json").exists());
    r.publish(&[(SEL, &dir, true)]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    let reply = ssh_dial(&mut a, &route, SEL, &b.identity);
    assert!(reply["conn"].is_u64(), "{reply}");
    drop(b);
    drop(b_end);
    let _ = std::fs::remove_dir_all(&base);
}

/// Tighten-only SSH limits cannot be raised (the window only lengthened).
#[test]
fn ssh_limits_can_only_be_tightened() {
    let dir = temp_dir("sshtighten");
    for (name, value, range) in [
        ("MOUSSE_NET_SSH_TARGET_CONNECTS", "6", "1 to 5"),
        (
            "MOUSSE_NET_SSH_TARGET_WINDOW_MS",
            "29999",
            "30000 to 600000",
        ),
        ("MOUSSE_NET_SSH_PREAMBLE_MAX_BYTES", "65537", "0 to 65536"),
        (
            "MOUSSE_NET_SSH_REPLY_MAX_BYTES",
            "1048577",
            "1024 to 1048576",
        ),
    ] {
        let out = std::process::Command::new(bin())
            .arg("--state")
            .arg(&dir)
            .arg("id")
            .env(name, value)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{name}={value}: {stderr}");
        assert!(
            stderr.contains(&format!(
                "{name}={value} is out of range; allowed range is {range}"
            )),
            "{name}={value}: {stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The caller's `ssh` tier: an SSH route the owner added with
/// `peer.route.add {target: {route_id, selector, shell}}` is what `dial`
/// reaches the host over; a shell it does not know is refused;
/// `ssh.forget` drops the route for good.
#[test]
fn the_ssh_tier_dials_an_owner_ssh_address() {
    let fx = Fx::new("tier");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let (_a_end, mut a) = fx.caller("tiera", &[]);
    let (b_end, mut b, _) = host_for(&mut a, "tierb");
    r.publish(&[(SEL, &b_end.dir, true)]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    // B is known by its SSH address alone.
    let identity = b.identity.clone();
    forget_and_let_in(&mut a, &mut b);
    a.call(
        "peer.add",
        json!({"identity": identity, "name": "hostB", "routes": []}),
    );
    let target = |shell: &str| json!({"route_id": route, "selector": SEL, "shell": shell});
    let bash = ask_route(&mut a, &identity, target("bash"), false);
    assert_eq!(error_of(&bash), "bad_route", "{bash}");
    let set = ask_route(&mut a, &identity, target("sh"), false);
    let uri = format!("ssh://mousse-{route}");
    assert_eq!(set["destination"], uri.as_str(), "{set}");
    assert_eq!(set["way"], "ssh", "{set}");
    let listed = routes_in_use(&mut a, &identity);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0]["ssh"], target("sh"), "{listed:?}");
    let reply = a.call("dial", json!({"identity": identity}));
    let conn = reply["conn"].as_u64().unwrap_or_else(|| panic!("{reply}"));
    let up = a.event("conn.up", |m| m["conn"] == conn);
    assert_eq!(up["route"]["kind"], "ssh", "{up}");
    assert_eq!(up["route"]["class"], "ssh", "{up}");
    // The address it dialled (`direct-status`), when the dial names one.
    if let Some(address) = up["route"].get("address") {
        assert!(
            address.as_str().is_some_and(|a| a.starts_with("ssh://")),
            "{up}"
        );
    }
    a.call("ssh.forget", json!({"route_id": route}));
    assert!(routes_in_use(&mut a, &identity).is_empty());
}

/// A caller `a` that reaches the host `b` over SSH alone, through a forwarder
/// that can be cut.
struct OverSsh {
    a: App,
    b: App,
    a_end: Endpoint,
    b_end: Endpoint,
    way: Forward,
    r: Remote,
    route: String,
    /// The binding of the route, as `peer.add` takes it.
    ssh: Value,
    tag: String,
    b_tag: String,
    fx: Fx,
}

/// The end of a pairing is told again soon enough for a test, and seldom
/// enough for the connection window of a host.
const TELL_SOON: [(&str, &str); 2] = [("END_RETRY_FIRST_MS", "2000"), ("END_RETRY_MAX_MS", "2000")];

/// How the two were paired, and what the app says when it adds the host over
/// SSH.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Added {
    /// Over SSH alone, both sides given the receipt of the add.
    WithReceipt,
    /// Only the host was given it.
    HostHasReceipt,
    /// By an invitation first, and then over SSH as [`Added::WithReceipt`].
    AfterCode,
    /// The same as [`Added::HostHasReceipt`].
    AfterCodeHostHasReceipt,
}

/// The receipt of the SSH add number `n`.
fn receipt(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

impl OverSsh {
    fn new(tag: &str) -> Self {
        Self::added(tag, Added::WithReceipt)
    }

    fn added(tag: &str, how: Added) -> Self {
        let fx = Fx::new(tag);
        let r = fx.remote("b", RemoteOpts::default());
        let way = Forward::to(r.port());
        fx.hosts(&[("box", way.port)]);
        let a_tag = format!("{tag}a");
        let (a_end, mut a) = fx.caller(&a_tag, &TELL_SOON);
        let (b_end, b, _) = host_for(&mut a, &format!("{tag}b"));
        r.publish(&[(SEL, &b_end.dir, true)]);
        let route = resolve(&mut a, "box");
        pin(&mut a, &route);
        if matches!(how, Added::WithReceipt | Added::HostHasReceipt) {
            a.call("peer.forget", json!({"identity": b.identity}));
            b.event("peer.ended", |m| m["identity"] == a.identity.as_str());
        } else {
            set_ways(&mut a, &b.identity.clone(), &["ssh"]);
        }
        let ssh = json!({"route_id": route, "selector": SEL, "shell": "sh"});
        let mut over = Self {
            a,
            b,
            a_end,
            b_end,
            way,
            r,
            route,
            ssh,
            tag: a_tag,
            b_tag: format!("{tag}b"),
            fx,
        };
        let both = matches!(how, Added::WithReceipt | Added::AfterCode);
        over.let_in(1);
        let identity = over.b.identity.clone();
        over.add(&identity, both.then_some(1));
        over
    }

    /// The first step of the app's SSH add number `n`: the host lets A in.
    fn let_in(&mut self, n: u8) {
        let grant = json!({"identity": self.a.identity, "name": "caller", "receipt": receipt(n)});
        self.b.call("grant.add", grant);
    }

    /// The second step: A adds the host.
    fn add(&mut self, identity: &str, n: Option<u8>) {
        let mut add = json!({"identity": identity, "name": "hostB", "ssh": self.ssh});
        if let Some(n) = n {
            add["receipt"] = json!(receipt(n));
        }
        self.a.call("peer.add", add);
        until("A is connected", || {
            peer_of(&mut self.a, identity)["dial_state"]["state"] == "connected"
        });
    }

    fn cut(&self) {
        // Nothing listens there.
        self.way.switch(1);
    }

    fn mend(&self) {
        self.way.switch(self.r.port());
    }

    fn unpair(&mut self, identity: &str) -> Value {
        self.a.call("peer.unpair", json!({"identity": identity}))
    }

    /// Whether anything of the route's setup is on the disk.
    fn is_set_up(&self) -> bool {
        let dir = self.a_end.dir.join("ssh");
        ["json", "conf"]
            .iter()
            .any(|ext| dir.join(format!("{}.{ext}", self.route)).exists())
            || !pins_of(&self.a_end, &self.route).is_empty()
    }

    fn restart_a(&mut self) {
        self.a.kill();
        self.a = self.fx.again(&self.a_end, &self.tag, &TELL_SOON);
        self.a.hello();
    }

    fn restart_b(&mut self) {
        self.b.kill();
        self.b = self.b_end.app(&self.b_tag, &[]);
        self.b.hello();
    }

    /// `b` dropped this caller, which has nothing left to tell.
    fn told(&mut self) {
        until("the host drops the caller", || {
            self.b.call("grants.list", json!({}))["grants"] == json!([])
        });
        let heard = self.b.events("peer.ended").pop().unwrap();
        assert_eq!(heard["by"], "device", "{heard}");
        until("nothing is left to tell", || {
            self.a.call("peers.list", json!({}))["ended"] == json!([])
        });
    }
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "never: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A device reached over SSH alone hears that it was removed, and then
/// nothing of its route is left on the disk: at once, when the app forgets
/// the route right after, and when it could not be reached and this computer
/// started again meanwhile. Control `ended-ssh-dropped`.
#[test]
fn a_removal_is_told_over_ssh_and_then_the_route_is_gone() {
    for (tag, forget, cut) in [
        ("toldn", false, false),
        ("toldf", true, false),
        ("toldc", false, true),
        ("toldfc", true, true),
    ] {
        let mut over = OverSsh::new(tag);
        let identity = over.b.identity.clone();
        if cut {
            over.cut();
        }
        assert_eq!(over.unpair(&identity)["unpaired"], true);
        if forget {
            let forget = json!({"route_id": over.route});
            over.a.call("ssh.forget", forget);
        }
        assert_eq!(over.a.call("peers.list", json!({}))["peers"], json!([]));
        if cut {
            for _ in 0..2 {
                over.restart_a();
                let list = over.a.call("peers.list", json!({}));
                assert_eq!(list["ended"][0]["identity"], identity.as_str(), "{list}");
                assert!(over.is_set_up(), "{tag}: the route it is told over");
            }
            over.mend();
        }
        over.told();
        until("the route is gone", || !over.is_set_up());
        over.restart_a();
        assert!(!over.is_set_up());
        let (a, b) = (&mut over.a, &mut over.b);
        assert_eq!(a.call("peers.list", json!({}))["peers"], json!([]));
        assert_eq!(b.call("peers.list", json!({}))["peers"], json!([]));
    }
}

/// A device added over SSH as the app does it hears that it was removed,
/// whatever the two know the pairing by, also when both started again since.
/// `restarted`: so they did.
fn hears_of_the_end(how: Added, restarted: bool) {
    let tag = format!("named{}{}", how as u8, u8::from(restarted));
    let mut over = OverSsh::added(&tag, how);
    let identity = over.b.identity.clone();
    if restarted {
        over.restart_b();
        over.restart_a();
        until("A is connected", || {
            peer_of(&mut over.a, &identity)["dial_state"]["state"] == "connected"
        });
    }
    assert_eq!(over.unpair(&identity)["unpaired"], true);
    over.told();
    let log = over.b_end.log();
    let said = log.matches("ended its pairing with this computer").count();
    let before = usize::from(matches!(how, Added::WithReceipt | Added::HostHasReceipt));
    assert_eq!(said, before + 1, "{log}");
    over.restart_b();
    let b = &mut over.b;
    assert_eq!(b.call("grants.list", json!({}))["grants"], json!([]));
    assert_eq!(b.call("peers.list", json!({}))["peers"], json!([]));
}

/// Control `nameless-end-ignored`.
#[test]
fn an_end_over_ssh_is_heard() {
    for restarted in [false, true] {
        hears_of_the_end(Added::WithReceipt, restarted);
        hears_of_the_end(Added::HostHasReceipt, restarted);
    }
}

#[test]
fn an_end_over_ssh_is_heard_by_a_device_paired_by_code_before() {
    for restarted in [false, true] {
        hears_of_the_end(Added::AfterCode, restarted);
        hears_of_the_end(Added::AfterCodeHostHasReceipt, restarted);
    }
}

/// A device is removed while it is out of reach and added over SSH again at
/// once. This computer says the old end while the host has let it in already
/// and the add is not done here: the host has it say that later, and the new
/// pairing stays on both sides, also after both start again.
#[test]
fn a_device_added_over_ssh_again_at_once_stays() {
    let mut over = OverSsh::new("sshagain");
    let (a_id, identity) = (over.a.identity.clone(), over.b.identity.clone());
    over.cut();
    assert_eq!(over.unpair(&identity)["unpaired"], true);
    over.let_in(2);
    let ins = |b: &App| b.events("conn.up").len();
    let before = ins(&over.b);
    over.mend();
    // Its connection window starts anew.
    over.restart_a();
    // Said, and put off. Control `end-beats-add-under-way`.
    until("A calls to say it", || ins(&over.b) > before);
    std::thread::sleep(Duration::from_millis(500));
    let stays = |over: &mut OverSsh| {
        let row = peer_of(&mut over.b, &a_id);
        assert!(row["grant"].is_u64(), "{row}: {}", over.b.err());
    };
    let ended = over.b.events("peer.ended").len();
    stays(&mut over);
    over.add(&identity, Some(2));
    std::thread::sleep(Duration::from_millis(2500));
    stays(&mut over);
    assert_eq!(over.b.events("peer.ended").len(), ended);
    over.restart_b();
    over.restart_a();
    until("A is connected", || {
        peer_of(&mut over.a, &identity)["dial_state"]["state"] == "connected"
    });
    stays(&mut over);
    let list = over.a.call("peers.list", json!({}));
    assert_eq!(list["ended"], json!([]), "{list}");
    // And its end is heard like any other.
    over.unpair(&identity);
    over.told();
}

/// Two devices with one SSH route: removing one tells it over the route and
/// leaves the route to the other; with the last one it goes.
#[test]
fn a_route_two_devices_share_goes_with_the_last() {
    let mut over = OverSsh::new("share");
    let first = over.b.identity.clone();
    let c_end = Endpoint::init("sharec");
    let mut c = c_end.app("sharec", &[]);
    c.hello();
    let second = c.identity.clone();
    let caller = json!({"identity": over.a.identity, "name": "caller"});
    c.call("grant.add", caller);
    over.r.publish(&[(SEL, &c_end.dir, true)]);
    over.add(&second, None);
    over.r.publish(&[(SEL, &over.b_end.dir, true)]);
    over.restart_a();
    until("A is connected", || {
        peer_of(&mut over.a, &first)["dial_state"]["state"] == "connected"
    });
    over.unpair(&first);
    over.told();
    assert!(over.is_set_up(), "the other device still has the route");
    let left = routes_in_use(&mut over.a, &second);
    assert_eq!(left[0]["ssh"], over.ssh, "{left:?}");
    over.r.publish(&[(SEL, &c_end.dir, true)]);
    over.restart_a();
    // The other computer answered there meanwhile, so only the owner's own
    // try goes there again.
    let up = over.a.call("dial", json!({"identity": second}));
    assert!(up["conn"].is_u64(), "{up}");
    over.unpair(&second);
    over.b = c;
    over.told();
    until("the route is gone", || !over.is_set_up());
}

/// The route goes also without a call over it: once the device was refused,
/// so knows, and once the two paired again some other way.
#[test]
fn a_route_kept_for_an_end_goes_without_the_call() {
    for refused in [true, false] {
        let mut over = OverSsh::new(if refused { "kept1" } else { "kept2" });
        let identity = over.b.identity.clone();
        over.cut();
        over.unpair(&identity);
        assert!(over.is_set_up());
        if refused {
            // B still has a way to A from before, and calls.
            let a_id = over.a.identity.clone();
            let add =
                json!({"identity": a_id, "name": "caller", "routes": [route_of(&mut over.a)]});
            over.b.call("peer.add", add);
            until("B heard", || peer_of(&mut over.b, &a_id).is_null());
        } else {
            pair_apps(&mut over.b, &mut over.a);
            assert_eq!(peer_of(&mut over.a, &identity)["paired"], true);
        }
        until("the route is gone", || !over.is_set_up());
        let list = over.a.call("peers.list", json!({}));
        assert_eq!(list["ended"], json!([]), "{list}");
    }
}

/// An SSH add stopped after the route answered leaves no device; stopped
/// once it is written, it leaves the whole one: paired, with its route and
/// the remote profile, and reached over SSH.
#[test]
fn an_ssh_add_that_stops_leaves_the_whole_device_or_none() {
    let fx = Fx::new("addstop");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let (a_end, mut a) = fx.caller("addstopa", &[]);
    let (b_end, mut b, _) = host_for(&mut a, "addstopb");
    r.publish(&[(SEL, &b_end.dir, true)]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    let identity = b.identity.clone();
    forget_and_let_in(&mut a, &mut b);
    let ssh = json!({"route_id": route, "selector": SEL, "shell": "sh"});
    let add = json!({"identity": identity, "name": "hostB", "ssh": ssh});
    for point in ["ssh-probed", "peer-added"] {
        a.kill();
        let config = fx.user_config.as_path();
        a = a_end.app_raw(
            "addstopa",
            &[],
            0,
            &[
                ("MOUSSE_NET_TEST_SSH_CONFIG", config),
                ("MOUSSE_HELPER_TEST_CRASH", Path::new(point)),
            ],
        );
        a.hello();
        a.start("peer.add", add.clone());
        assert_eq!(a.exit_within(WAIT), Some(86), "{point}: {}", a.err());
        a = fx.again(&a_end, "addstopa", &[]);
        a.hello();
        let list = a.call("peers.list", json!({}))["peers"].clone();
        let kept = route_file(&a_end, &route);
        if point == "ssh-probed" {
            assert_eq!(list, json!([]), "a device from an add that was not written");
            assert_eq!(kept["selector"], Value::Null, "{kept}");
        } else {
            assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
            assert_eq!(list[0]["paired"], true, "{list}");
            assert_eq!(routes_in_use(&mut a, &identity)[0]["ssh"], ssh, "{list}");
            assert_eq!(kept["selector"], SEL, "{kept}");
            let up = a.call("dial", json!({"identity": identity}));
            assert!(up["conn"].is_u64(), "{up}");
        }
    }
}

/// An SSH failure only the owner can fix (here no pinned key) parks the
/// host with its named reason: `retry_ms` is null and keep connected does
/// not log in again, since repeated denied logins trip fail2ban and `ufw
/// limit` (§1.4).
#[test]
fn an_ssh_failure_only_the_owner_can_fix_is_not_retried() {
    let fx = Fx::new("park");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let first = Duration::from_millis(500);
    let wait = first.as_millis().to_string();
    let env = [("KEEP_RETRY_FIRST_MS", wait.as_str())];
    let (a_end, mut a) = fx.caller("parka", &env);
    let (b_end, mut b, _) = host_for(&mut a, "parkb");
    r.publish(&[(SEL, &b_end.dir, true)]);
    let route = resolve(&mut a, "box");
    let identity = b.identity.clone();
    forget_and_let_in(&mut a, &mut b);
    a.call(
        "peer.add",
        json!({"identity": identity, "name": "hostB", "routes": []}),
    );
    // Without a pinned key an add says why and stores nothing: only the
    // owner can fix it, so it is not offered for later either.
    let target = json!({"route_id": route, "selector": SEL, "shell": "sh"});
    let refused = ask_route(&mut a, &identity, target.clone(), true);
    assert_eq!(error_of(&refused), "host_key_unknown", "{refused}");
    assert!(refused.get("can_save_offline").is_none(), "{refused}");
    assert!(routes_in_use(&mut a, &identity).is_empty());
    pin(&mut a, &route);
    let added = ask_route(&mut a, &identity, target, false);
    assert!(added["ms"].is_u64(), "{added}");
    // The key is lost while the helper is down: its next dial fails.
    a.kill();
    std::fs::remove_file(a_end.dir.join("ssh").join("known_hosts")).unwrap();
    let mut a = fx.again(&a_end, "parka", &env);
    a.hello();
    let failed = a.event("dial.failed", |m| {
        m["identity"] == identity.as_str() && m["why"] == "host_key_unknown"
    });
    assert_eq!(failed["retry_ms"], Value::Null, "{failed}");
    // Well past the first wait: no second login.
    std::thread::sleep(first + Duration::from_millis(1000));
    let ssh_failures = a
        .events("dial.failed")
        .into_iter()
        .filter(|m| m["identity"] == identity.as_str() && m["why"] == "host_key_unknown")
        .count();
    assert_eq!(ssh_failures, 1, "keep connected logged in again");
    // It says so for as long as it waits. Trusting the key is all it takes.
    let state = peer_of(&mut a, &identity)["dial_state"].clone();
    assert_eq!(
        (&state["state"], &state["why"]),
        (&json!("parked"), &json!("host_key_unknown")),
        "{state}"
    );
    assert!(state["reason"].is_string(), "{state}");
    pin(&mut a, &route);
    let up = a.event("conn.up", |m| {
        m["dir"] == "out" && m["identity"] == identity.as_str()
    });
    assert_eq!(up["route"]["kind"], "ssh", "{up}");
}

// ---------------------------------------------------------------------
// Windows remotes: `cmd` or PowerShell as OpenSSH's default shell.
// ---------------------------------------------------------------------

/// The `sh` form of `mousse-cli net-engine ssh`.
const SH_CLI: &str = "exec /bin/sh -c '\"$HOME\"/.mousse/bin/mousse-cli net-engine ssh'";

/// The Windows shells the test server stands in for: the shell, its name
/// in replies and route files, and the form of `mousse-cli net-engine ssh`
/// that runs in it.
fn windows_shells() -> [(Shell, &'static str, &'static str); 2] {
    [
        (
            Shell::WindowsCmd,
            "cmd",
            r".\.mousse\bin\mousse-cli.cmd net-engine ssh",
        ),
        (
            Shell::WindowsPowershell,
            "powershell",
            r".\.mousse\bin\mousse-cli.cmd net-engine ssh; exit $LASTEXITCODE",
        ),
    ]
}

/// What `ssh.resolve` keeps for a route (`<state>/ssh/<route_id>.json`).
fn route_file(end: &Endpoint, route: &str) -> Value {
    let text = std::fs::read(end.dir.join("ssh").join(format!("{route}.json"))).unwrap();
    serde_json::from_slice(&text).unwrap()
}

/// `ssh.run` on a route whose shell is not known tries the `sh` form; the
/// Windows shell's answer names it, the route keeps it, and the request
/// runs again in its form. Later runs take one connection, in that form.
/// A route kept as `sh` (an earlier bind) that gets a Windows answer
/// learns the shell again.
#[test]
fn ssh_run_learns_a_windows_shell_once_and_keeps_it() {
    let fx = Fx::new("learn");
    for (shell, name, form) in windows_shells() {
        let r = fx.remote(
            name,
            RemoteOpts {
                shell,
                ..RemoteOpts::default()
            },
        );
        fx.hosts(&[("box", r.port())]);
        let (end, mut a) = fx.caller(&format!("learn{name}"), &[]);
        let route = resolve(&mut a, "box");
        assert_eq!(route_file(&end, &route)["shell"], Value::Null);
        pin(&mut a, &route);
        let request = json!({"op": "profiles"});
        let got = a.call("ssh.run", json!({"route_id": route, "request": request}));
        assert_eq!(got["reply"], request, "{got}");
        assert_eq!(got["shell"], name, "{got}");
        assert_eq!(route_file(&end, &route)["shell"], name);
        assert_eq!(r.sshd.commands(), [SH_CLI, form]);

        let got = a.call("ssh.run", json!({"route_id": route, "request": request}));
        assert_eq!(got["shell"], name, "{got}");
        assert_eq!(r.sshd.commands(), [SH_CLI, form, form]);

        // Kept as `sh`, as an older bind wrote it. (Another caller: this
        // one has used four of its five connections to the server.)
        let (end, mut a) = fx.caller(&format!("learnsh{name}"), &[]);
        let route = resolve(&mut a, "box");
        pin(&mut a, &route);
        let mut file = route_file(&end, &route);
        file["shell"] = json!("sh");
        std::fs::write(
            end.dir.join("ssh").join(format!("{route}.json")),
            file.to_string(),
        )
        .unwrap();
        let got = a.call("ssh.run", json!({"route_id": route, "request": request}));
        assert_eq!(got["shell"], name, "{got}");
        assert_eq!(r.sshd.commands(), [SH_CLI, form, form, SH_CLI, form]);
        assert_eq!(route_file(&end, &route)["shell"], name);
    }
}

/// A Unix remote answers in the `sh` form, says so, and keeps one
/// connection per run.
#[test]
fn ssh_run_names_the_sh_shell() {
    let fx = Fx::new("shname");
    let r = fx.remote("b", RemoteOpts::default());
    fx.hosts(&[("box", r.port())]);
    let (_end, mut a) = fx.caller("shname", &[]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    let got = a.call(
        "ssh.run",
        json!({"route_id": route, "request": {"op": "profiles"}}),
    );
    assert_eq!(got["shell"], "sh", "{got}");
    assert_eq!(r.sshd.commands(), [SH_CLI]);
}

/// Adding a Windows computer stays within the connection window
/// (`SSH_TARGET_CONNECTS`, 5): the key fetch, `profiles` in the `sh` form
/// and again in the Windows form, `prepare`, then the pipe dial, which
/// runs `mousse-helper pipe` in the learned form and carries the session.
/// `peer.route.add` takes the Windows shell.
#[test]
fn a_windows_remote_is_added_and_dialled_within_the_window() {
    let fx = Fx::new("winadd");
    for (shell, name, _) in windows_shells() {
        let r = fx.remote(
            name,
            RemoteOpts {
                shell,
                ..RemoteOpts::default()
            },
        );
        fx.hosts(&[("box", r.port())]);
        let (_a_end, mut a) = fx.caller(&format!("winadda{name}"), &[]);
        let (b_end, mut b, pairing) = host_for(&mut a, &format!("winaddb{name}"));
        r.publish(&[(SEL, &b_end.dir, true)]);
        let route = resolve(&mut a, "box");
        pin(&mut a, &route);
        let profiles = json!({"op": "profiles"});
        let got = a.call("ssh.run", json!({"route_id": route, "request": profiles}));
        assert_eq!(got["shell"], name, "{got}");
        let prepare = json!({"op": "prepare"});
        a.call("ssh.run", json!({"route_id": route, "request": prepare}));
        // SSH is the only way there.
        let identity = b.identity.clone();
        for lan in routes_in_use(&mut a, &identity) {
            a.call(
                "peer.route.remove",
                json!({"identity": identity, "destination": lan["destination"]}),
            );
        }
        a.event("conn.down", |_| true);
        let before = r.sshd.commands().len();
        let target = json!({"route_id": route, "selector": SEL, "shell": name});
        let set = ask_route(&mut a, &identity, target, false);
        assert_eq!(set["destination"], format!("ssh://mousse-{route}"), "{set}");
        let up = a.event("conn.up", |m| {
            m["dir"] == "out" && m["route"]["class"] == "ssh"
        });
        let conn = up["conn"].as_u64().unwrap();
        assert_eq!(
            r.sshd.commands().len(),
            before + 1,
            "the try's connection is the one used"
        );
        assert!(
            a.events("ssh.waiting").is_empty(),
            "the add waited in the window"
        );
        let pipe = r.sshd.commands().pop().unwrap();
        assert!(
            pipe.starts_with(&format!(
                r".\.mousse\bin\mousse-helper.cmd pipe --profile {SEL}"
            )),
            "{pipe}"
        );
        exchange(&mut a, conn, &mut b, pairing, 200_000);
    }
}

/// Resolving a route again keeps its learned shell only while it reaches
/// the same host and port; another server starts unknown again.
#[test]
fn resolving_again_keeps_the_shell_only_for_the_same_server() {
    let fx = Fx::new("reshell");
    let windows = fx.remote(
        "win",
        RemoteOpts {
            shell: Shell::WindowsCmd,
            ..RemoteOpts::default()
        },
    );
    let unix = fx.remote("unix", RemoteOpts::default());
    fx.hosts(&[("box", windows.port())]);
    let (end, mut a) = fx.caller("reshell", &[]);
    let route = resolve(&mut a, "box");
    pin(&mut a, &route);
    let request = json!({"op": "profiles"});
    a.call("ssh.run", json!({"route_id": route, "request": request}));
    assert_eq!(route_file(&end, &route)["shell"], "cmd");
    a.call("ssh.resolve", json!({"target": "box", "route_id": route}));
    assert_eq!(route_file(&end, &route)["shell"], "cmd");

    fx.hosts(&[("box", unix.port())]);
    a.call("ssh.resolve", json!({"target": "box", "route_id": route}));
    assert_eq!(route_file(&end, &route)["shell"], Value::Null);
    pin(&mut a, &route);
    let got = a.call("ssh.run", json!({"route_id": route, "request": request}));
    assert_eq!(got["shell"], "sh", "{got}");
    assert_eq!(unix.sshd.commands(), [SH_CLI]);
}
