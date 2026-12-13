//! UDP address observation is on by default: `run` with no flag binds UDP
//! on the TCP listener's port number (relay protocol version 2);
//! `--udp-port 0` keeps it off (version 1); a port that cannot be bound
//! leaves the relay running on version 1, and `status --json` says why.

use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn temp_dir(tag: &str) -> PathBuf {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("relay-udp-{tag}-{}-{n}", std::process::id()))
}

fn relay(state: &PathBuf) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mousse-relay"));
    cmd.arg("--state").arg(state);
    cmd.env_remove("MOUSSE_NET_RELAY_UDP_PORT");
    // The live checks export MOUSSE_NET_TEST_* to every test; the relay
    // refuses MOUSSE_NET_* names it does not know, so keep them away from it.
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("MOUSSE_NET_TEST_") {
            cmd.env_remove(key);
        }
    }
    cmd
}

/// Reserve UDP on a free TCP port. Keep the socket for the bind-failure
/// case so no other listener can take it between probing and rebinding.
fn reserve_port() -> (u16, UdpSocket) {
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(udp) = UdpSocket::bind(("127.0.0.1", port)) {
            return (port, udp);
        }
    }
}

struct Running {
    child: Child,
    state: PathBuf,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.state);
    }
}

/// Init a relay on `port` and run it with `extra` args, until its status
/// names the observation state.
fn run(tag: &str, port: u16, extra: &[&str]) -> (Running, serde_json::Value) {
    run_on(tag, port, port, extra)
}

/// [`run`], listening on `listen_port` (0: an ephemeral port).
fn run_on(tag: &str, port: u16, listen_port: u16, extra: &[&str]) -> (Running, serde_json::Value) {
    let state = temp_dir(tag);
    let out = relay(&state)
        .args(["init", "--public", &format!("127.0.0.1:{port}")])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listen = format!("127.0.0.1:{listen_port}");
    let child = relay(&state)
        .args(["run", "--listen", &listen])
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let running = Running { child, state };
    let start = Instant::now();
    loop {
        let out = relay(&running.state)
            .args(["status", "--json"])
            .output()
            .unwrap();
        let status: serde_json::Value =
            serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
        let tcp_up =
            listen_port == 0 || TcpStream::connect(listen.parse::<SocketAddr>().unwrap()).is_ok();
        if !status["observe"].is_null() && tcp_up {
            return (running, status);
        }
        assert!(start.elapsed() < Duration::from_secs(20), "{status:#}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn with_no_flag_the_relay_observes_on_its_tcp_port_number() {
    let (port, _) = reserve_port();
    let (_relay, status) = run("default", port, &[]);
    assert_eq!(status["observe"], format!("on {port}"), "{status:#}");
}

#[test]
fn udp_port_zero_keeps_observation_off() {
    let (port, _) = reserve_port();
    let (_relay, status) = run("off", port, &["--udp-port", "0"]);
    assert_eq!(status["observe"], "off", "{status:#}");
}

#[test]
fn a_udp_port_that_cannot_bind_leaves_the_relay_on_version_1() {
    let (port, _taken) = reserve_port();
    // `run` waits until the TCP listener answers: the relay keeps working.
    let (_relay, status) = run("taken", port, &[]);
    let observe = status["observe"].as_str().unwrap_or_default();
    assert!(observe.starts_with("failed: cannot bind"), "{status:#}");
}

/// `--listen` on an ephemeral port with no `--udp-port`: observation is
/// on, at the port TCP bound (not port 0, which would turn it off).
#[test]
fn an_ephemeral_listener_observes_on_the_port_it_bound() {
    let (_relay, status) = run_on("ephemeral", 443, 0, &[]);
    let observe = status["observe"].as_str().unwrap_or_default();
    let port: u16 = observe
        .strip_prefix("on ")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("observation is not on: {status:#}"));
    assert_ne!(port, 0);
    // The same number TCP bound: the relay accepts there.
    assert!(
        TcpStream::connect(("127.0.0.1", port)).is_ok(),
        "{status:#}"
    );
}
