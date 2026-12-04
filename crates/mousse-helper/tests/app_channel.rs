//! E1: `serve --app` on stdin and stdout. Framing, stream handles under
//! equal wire stream ids, FIN in order after a stalled final write, hello,
//! the helper's own log, and exit on EOF.

mod common;

use std::time::{Duration, Instant};

use common::*;
use serde_json::json;

#[test]
fn hello_comes_first_and_the_helpers_own_lines_go_to_its_log() {
    let end = Endpoint::init("hello");
    let mut a = end.app("hostA", &[]);
    assert_eq!(a.request("stats", json!({}))["error"], "no_hello");
    assert_eq!(
        a.request("hello", json!({"proto": [2, 0]}))["error"],
        "unsupported_proto"
    );
    assert_eq!(
        a.request("hello", json!({"proto": [1, 0], "profile": "another"}))["error"],
        "wrong_profile"
    );
    // The lower minor wins.
    let hello = a.call("hello", json!({"proto": [1, 7], "name": "x"}));
    assert_eq!(hello["proto"], json!([1, 2]));
    let identity = hello["identity"].as_str().unwrap();
    assert!(
        !identity.is_empty() && identity.chars().all(|c| c.is_ascii_hexdigit()),
        "{hello}"
    );
    let port = hello["port"].as_u64().unwrap();
    assert!(port > 0);
    let route = format!("tcp://127.0.0.1:{port}");
    assert_eq!(hello["routes"], json!([route]), "{hello}");
    assert!(!hello["build"].as_str().unwrap().is_empty());
    assert_eq!(a.request("nope", json!({}))["error"], "unknown_op");

    // stdout carried frames only (the reader checks every one); the
    // helper's own lines are in its log.
    let log = end.log();
    assert!(
        log.contains("ready ") && log.contains(&format!("port {port}")),
        "{log}"
    );

    a.call("shutdown", json!({}));
    assert_eq!(a.exit_within(WAIT), Some(0), "{}", a.err());
    assert!(a.st().closed);
    assert!(end.log().contains("stopped"));
    a.assert_clean();
}

#[test]
fn stdin_closing_ends_every_connection_cleanly_and_the_helper_exits() {
    let mut p = pair_up("eof", &[], &[]);
    let h = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    p.a.incoming(p.a_conn, 0);
    assert!(h > 0);

    let started = Instant::now();
    p.b.close_stdin();
    assert_eq!(p.b.exit_within(WAIT), Some(0), "{}", p.b.err());
    let down = p.a.event("conn.down", |m| m["conn"] == p.a_conn);
    assert_eq!(down["reason"], "no_error", "{down}");
    assert_eq!(down["identity"], p.b.identity.as_str());
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(p.b_end.log().contains("app channel ended: Eof"));
    p.a.assert_clean();
}

#[test]
fn equal_wire_stream_ids_on_two_connections_get_their_own_handles() {
    let mut p = pair_up("ids", &[], &[]);
    let (_c_end, mut c, a_to_c, c_conn) = another_peer(&mut p.a, "idsc", &[]);
    assert_ne!(a_to_c, p.a_conn);

    // The first stream each caller opens: wire stream ids restart on every
    // connection, so both carry the same one.
    let hb = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    let hc = c.open(c_conn, "mousse.rpc", "interactive");
    let from_b = p.a.incoming(p.a_conn, 0);
    let from_c = p.a.incoming(a_to_c, 0);
    assert_ne!(from_b, from_c);

    for h in [from_b, from_c] {
        p.a.accept(h);
        p.a.credit(h, 1 << 20);
    }
    p.b.credit(hb, 1 << 20);
    c.credit(hc, 1 << 20);
    p.b.send(hb, b"from b", true);
    c.send(hc, b"from c, longer", true);
    assert_eq!(p.a.until_fin(from_b, WAIT), b"from b");
    assert_eq!(p.a.until_fin(from_c, WAIT), b"from c, longer");

    p.a.send(from_b, b"to b", true);
    p.a.send(from_c, b"to c", true);
    assert_eq!(p.b.until_fin(hb, WAIT), b"to b");
    assert_eq!(c.until_fin(hc, WAIT), b"to c");

    // Done both ways: the handles are gone and are never reused.
    let next = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    assert!(next > hb);
    let again = p.a.incoming(p.a_conn, 1);
    assert!(again > from_b.max(from_c), "{again}");
    let start = Instant::now();
    loop {
        let stats = p.a.stats();
        if stats["handles"] == 1 {
            break;
        }
        assert!(start.elapsed() < WAIT, "finished handles stayed: {stats}");
        std::thread::sleep(Duration::from_millis(50));
    }
    for app in [&p.a, &p.b, &c] {
        app.assert_clean();
    }
}

#[test]
fn fin_follows_every_byte_of_a_stalled_final_write() {
    let mut p = pair_up("fin", &[], &[]);
    let body = pattern(2 << 20, 7);
    let hb = p.b.open(p.b_conn, "mousse.blob", "bulk");
    let ha = p.a.incoming(p.a_conn, 0);
    p.a.accept(ha);

    // B's final write: all of it with FIN. A grants no credit, so it
    // stalls with FIN queued behind its bytes.
    p.b.send(hb, &body, true);
    let sent = p.b.settle(Duration::from_millis(500), |b| b.sent(hb));
    assert!(sent < body.len() as u64, "B's write never stalled: {sent}");
    assert!(!p.b.st().tx[&hb].fin_sent);
    assert_eq!(p.a.received(ha), (0, false));

    // A stops reading and then grants it all: its helper queues every byte
    // and the FIN while its writer is stalled.
    p.a.pause();
    p.a.credit(ha, 4 << 20);
    p.b.wait("B's FIN to go", WAIT, |st| {
        st.tx[&hb].fin_sent.then_some(())
    });
    std::thread::sleep(Duration::from_millis(500));
    p.a.resume();

    let got = p.a.until_fin(ha, WAIT);
    assert_eq!(got.len(), body.len());
    assert!(got == body, "the bytes differ");
    p.a.assert_clean();
    p.b.assert_clean();
}

#[test]
fn a_malformed_frame_ends_the_channel_and_the_helper_exits() {
    let end = Endpoint::init("bad");
    let cases: [(Vec<u8>, &str); 3] = [
        (frame(0x09, b""), "unknown frame type"),
        (vec![0, 0, 0, 0], "frame length 0"),
        (
            data_frame(1, false, b"x")
                .into_iter()
                .enumerate()
                .map(|(i, b)| if i == 9 { 0x02 } else { b })
                .collect(),
            "malformed DATA",
        ),
    ];
    for (bytes, why) in cases {
        let mut a = end.app("hostA", &[]);
        a.hello();
        a.raw(&bytes);
        assert_eq!(a.exit_within(WAIT), Some(2), "{why}: {}", a.err());
        assert!(
            a.err().contains("app channel") && a.err().contains(why),
            "{}",
            a.err()
        );
    }
}

#[test]
fn frames_for_unknown_handles_are_dropped_and_data_beyond_credit_ends_the_channel() {
    let mut p = pair_up("drop", &[], &[]);
    p.b.raw(&data_frame(999, false, b"lost"));
    p.b.raw(&credit_frame(999, 10));
    assert_eq!(
        p.b.request("stream.reset", json!({"handle": 999, "code": "cancelled"}))["error"],
        "no_stream"
    );
    let stats = p.b.stats();
    assert_eq!(stats["dropped_frames"], 3, "{stats}");

    // Credit returns as the engine takes bytes, but the engine takes at
    // most its wire window and write queue (512 KiB) beyond the 256 KiB
    // granted: 2 MiB is beyond credit whatever came back meanwhile.
    let h = p.b.open(p.b_conn, "mousse.blob", "bulk");
    p.b.wait("credit on the new stream", WAIT, |st| {
        st.tx.get(&h).filter(|t| t.credit > 0).map(|_| ())
    });
    let mut over = 0;
    while over < 2 << 20 {
        p.b.raw(&data_frame(h, false, &[0; MAX_DATA]));
        over += MAX_DATA as u64;
    }
    assert_eq!(p.b.exit_within(WAIT), Some(2));
    assert!(p.b.err().contains("credit"), "{}", p.b.err());
    p.a.event("conn.down", |m| m["conn"] == p.a_conn);
}

#[test]
fn inbound_passes_only_app_labels_and_outbound_refuses_host_opened_streams() {
    let mut p = pair_up("labels", &[], &[]);
    let term = p.b.open(p.b_conn, "terminal", "interactive");
    let reset = p.b.event("stream.reset", |m| m["handle"] == term);
    assert_eq!(reset["code"], "refused_stream");

    // The host's app opens a stream on its inbound connection: not in
    // 1.0, so the caller's helper refuses it.
    let from_host = p.a.open(p.a_conn, "mousse.rpc", "interactive");
    let reset = p.a.event("stream.reset", |m| m["handle"] == from_host);
    assert_eq!(reset["code"], "refused_stream");

    // An app reset reaches the peer's app with its code.
    let h = p.b.open(p.b_conn, "mousse.sub", "interactive");
    let ha = p.a.incoming(p.a_conn, 0);
    p.a.call("stream.reset", json!({"handle": ha, "code": "cancelled"}));
    let reset = p.b.event("stream.reset", |m| m["handle"] == h);
    assert_eq!(reset["code"], "cancelled");

    // One editor tunnel (Phase 1b §9.2) reaches the app with its label.
    p.b.open(p.b_conn, "mousse.tunnel", "interactive");
    let tunnel = p.a.incoming(p.a_conn, 1);
    let incoming = p.a.event("stream.incoming", |m| m["handle"] == tunnel);
    assert_eq!(incoming["label"], "mousse.tunnel");

    // The bot labels, the live browser view among them, reach the app
    // with their label; a near miss is still refused.
    for (n, label) in ["mousse.botview", "mousse.botsub", "mousse.botrpc"]
        .into_iter()
        .enumerate()
    {
        p.b.open(p.b_conn, label, "bulk");
        let h = p.a.incoming(p.a_conn, 2 + n);
        let incoming = p.a.event("stream.incoming", |m| m["handle"] == h);
        assert_eq!(incoming["label"], label);
    }
    let near = p.b.open(p.b_conn, "mousse.botviewer", "bulk");
    let reset = p.b.event("stream.reset", |m| m["handle"] == near);
    assert_eq!(reset["code"], "refused_stream");

    // The view stream reaches the app with its label, as bulk, also when
    // opened interactive.
    for (n, class) in ["interactive", "bulk"].into_iter().enumerate() {
        p.b.open(p.b_conn, "mousse.view", class);
        let h = p.a.incoming(p.a_conn, 5 + n);
        let incoming = p.a.event("stream.incoming", |m| m["handle"] == h);
        assert_eq!(incoming["label"], "mousse.view");
        assert_eq!(incoming["class"], "bulk", "opened {class}");
    }
    // Near misses are labels the helper does not pass, as `mousse.view`
    // is to a helper without `view-stream`: each is refused alone, and the
    // connection goes on carrying streams.
    for label in ["mousse.viewer", "mousse.views", "Mousse.view", "mousse.vie"] {
        let near = p.b.open(p.b_conn, label, "interactive");
        let reset = p.b.event("stream.reset", |m| m["handle"] == near);
        assert_eq!(reset["code"], "refused_stream", "{label}");
    }
    let sub = p.b.open(p.b_conn, "mousse.sub", "interactive");
    let h = p.a.incoming(p.a_conn, 7);
    let incoming = p.a.event("stream.incoming", |m| m["handle"] == h);
    assert_eq!(incoming["label"], "mousse.sub");
    p.b.send(sub, b"still up", false);
    p.a.accept(h);
    p.a.credit(h, 1 << 20);
    p.a.wait("the data", WAIT, |st| {
        st.rx.get(&h).filter(|r| r.bytes == b"still up").map(|_| ())
    });
    assert!(p.a.events("conn.down").is_empty());
    assert!(p.b.events("conn.down").is_empty());

    assert_eq!(p.a.events("stream.incoming").len(), 8);
    assert!(p.b.events("stream.incoming").is_empty());
    p.a.assert_clean();
    p.b.assert_clean();
}

/// A 1.2 app learns from the `hello` reply that its helper carries the
/// view stream; a 1.0 or 1.1 app gets no feature list.
#[test]
fn the_helper_lists_the_view_stream_in_its_features() {
    let end = Endpoint::init("viewfeat");
    let mut app = end.app("hostA", &[]);
    for minor in [0, 1] {
        let hello = app.call("hello", json!({"proto": [1, minor]}));
        assert!(hello.get("features").is_none(), "{hello}");
    }
    let hello = app.call("hello", json!({"proto": [1, 2]}));
    let features = hello["features"].as_array().cloned().unwrap_or_default();
    assert!(features.contains(&json!("view-stream")), "{hello}");
}

/// An app that stops reading stdout: replies pile up past
/// APP_CONTROL_QUEUE_BYTES, the channel ends, and the helper still exits,
/// although its writer is blocked on the full pipe.
#[test]
fn an_app_that_stops_reading_does_not_keep_the_helper_alive() {
    use std::io::Write as _;
    use std::process::Stdio;

    let end = Endpoint::init("unread");
    let mut cmd = end.command(&["serve", "--app", "--no-mdns", "--port", "0"]);
    cmd.stdin(Stdio::piped())
        .env("MOUSSE_NET_APP_CONTROL_QUEUE_BYTES", "65536");
    let mut child = cmd.spawn().unwrap();
    // stdout is held, never read.
    let _stdout = child.stdout.take().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        // Each request gets a `no_hello` reply of about 60 bytes: far more
        // than the queue limit and any pipe buffer.
        for id in 0..20_000u64 {
            let body = serde_json::to_vec(&json!({"op": "stats", "id": id})).unwrap();
            if stdin.write_all(&frame(0x01, &body)).is_err() {
                return;
            }
        }
        // stdin stays open: only the stuck channel can end the helper.
        std::thread::sleep(WAIT * 2);
    });

    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if started.elapsed() > WAIT {
            break None;
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    if status.is_none() {
        let _ = child.kill();
    }
    let log = end.log();
    assert!(status.is_some(), "the helper did not exit:\n{log}");
    assert!(log.contains("app channel ended: Stuck"), "{log}");
    drop(writer);
}

/// `init --app` (the app's first start) ends with its stdin, as `serve
/// --app` does: an app killed during it leaves no `init` behind. The hold
/// stands for an init still busy, a keystore that is slow to answer.
#[test]
fn init_for_the_app_exits_when_its_stdin_closes() {
    let end = Endpoint {
        dir: temp_dir("initeof"),
    };
    let mut init = end.cli_env(&["init", "--app"], &[("MOUSSE_NET_INIT_HOLD_MS", "30000")]);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(init.exit_within(Duration::ZERO), None, "{}", init.err());
    let closed = Instant::now();
    init.end_stdin();
    assert_eq!(init.exit_within(WAIT), Some(3), "{}", init.err());
    assert!(
        closed.elapsed() < Duration::from_secs(1),
        "{:?}",
        closed.elapsed()
    );
    assert!(!end.dir.join("endpoint.json").exists());

    // With its stdin open it makes the endpoint and exits.
    let mut init = end.cli_env(&["init", "--app"], &[]);
    assert_eq!(init.exit_within(WAIT), Some(0), "{}", init.err());
    assert!(init.out().contains("created endpoint"), "{}", init.out());
}

/// The owner's listener settings in an endpoint folder set aside after its
/// key was lost: LAN and tailnet on, a fixed port, and a pairing that must
/// not be taken over.
fn set_aside_endpoint() -> (Endpoint, serde_json::Value) {
    let old = Endpoint::init("aside");
    let routes = json!({"lan": true, "tailnet": true, "public": [], "tunnels": [], "port": 47123});
    std::fs::write(old.dir.join("routes.json"), routes.to_string()).unwrap();
    let file = old.dir.join("endpoint.json");
    let mut ep: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    ep["fixed_port"] = json!(47123);
    ep["port"] = json!(47999);
    std::fs::write(&file, ep.to_string()).unwrap();
    std::fs::write(old.dir.join("peers.json"), b"{}").unwrap();
    (old, ep)
}

fn read_json(path: std::path::PathBuf) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// `init --app --settings-from`, after an endpoint's key was lost: the new
/// endpoint takes the owner's listener settings from the folder set aside
/// (`routes.json`, the fixed port) before anything binds, and nothing else.
/// Settings that can't be read fail `init` and leave no identity, so the
/// app runs `init` again rather than start without them.
#[test]
fn a_new_endpoint_takes_the_listener_settings_of_the_one_set_aside() {
    let (old, ep) = set_aside_endpoint();
    let new = Endpoint {
        dir: temp_dir("fromaside"),
    };
    let aside = old.dir.to_str().unwrap();
    let mut init = new.cli_env(&["init", "--app", "--settings-from", aside], &[]);
    assert_eq!(init.exit_within(WAIT), Some(0), "{}", init.err());
    let taken = read_json(new.dir.join("routes.json"));
    assert_eq!(taken["lan"], true);
    assert_eq!(taken["tailnet"], true);
    assert_eq!(taken["port"], 47123);
    let made = read_json(new.dir.join("endpoint.json"));
    assert_eq!(made["fixed_port"], 47123);
    assert_eq!(made["port"], serde_json::Value::Null);
    assert_ne!(made["endpoint_id"], ep["endpoint_id"]);
    assert!(new.dir.join("identity.json").exists());
    assert!(!new.dir.join("peers.json").exists());

    // Unreadable settings: init fails and writes no identity.
    for broken in ["routes.json", "endpoint.json"] {
        let (old, _) = set_aside_endpoint();
        std::fs::write(old.dir.join(broken), b"{not json").unwrap();
        let other = Endpoint {
            dir: temp_dir("fromaside2"),
        };
        let aside = old.dir.to_str().unwrap();
        let mut init = other.cli_env(&["init", "--app", "--settings-from", aside], &[]);
        assert_eq!(init.exit_within(WAIT), Some(2), "{broken}: {}", init.err());
        assert!(init.err().contains(broken), "{}", init.err());
        assert!(!other.dir.join("identity.json").exists(), "{broken}");
    }

    // Only for the app.
    let third = Endpoint {
        dir: temp_dir("fromaside3"),
    };
    let mut init = third.cli(&["init", "--settings-from", aside], false);
    assert_eq!(init.exit_within(WAIT), Some(2), "{}", init.err());
}

/// An `init --app --settings-from` ended (the app went away) while it
/// reads the settings leaves no identity record, so the app's next start
/// runs `init` again, which makes the endpoint with the owner's settings.
/// The settings read is held open with a FIFO.
#[cfg(unix)]
#[test]
fn an_init_ended_while_taking_the_settings_runs_again_in_full() {
    let (old, _) = set_aside_endpoint();
    let routes = old.dir.join("routes.json");
    let saved = std::fs::read(&routes).unwrap();
    std::fs::remove_file(&routes).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&routes)
        .status()
        .unwrap();
    assert!(made.success());
    let new = Endpoint {
        dir: temp_dir("fromasidecut"),
    };
    let aside = old.dir.to_str().unwrap();
    let mut init = new.cli_env(&["init", "--app", "--settings-from", aside], &[]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(init.exit_within(Duration::ZERO), None, "{}", init.err());
    init.end_stdin();
    assert_eq!(init.exit_within(WAIT), Some(3), "{}", init.err());
    assert!(!new.dir.join("identity.json").exists());

    std::fs::remove_file(&routes).unwrap();
    std::fs::write(&routes, saved).unwrap();
    let mut init = new.cli_env(&["init", "--app", "--settings-from", aside], &[]);
    assert_eq!(init.exit_within(WAIT), Some(0), "{}", init.err());
    assert!(new.dir.join("identity.json").exists());
    assert_eq!(read_json(new.dir.join("routes.json"))["lan"], true);
    assert_eq!(
        read_json(new.dir.join("endpoint.json"))["fixed_port"],
        47123
    );
}

/// A device with no grant dials in and waits for a proof it never sends:
/// the host's app hears nothing of it, before or after the proof wait
/// closes it (Phase 1b §6.1, the helper's `inbound`).
#[test]
fn a_connection_that_never_becomes_live_is_never_announced() {
    let a_end = Endpoint::init("unlive-a");
    let b_end = Endpoint::init("unlive-b");
    let mut a = a_end.app("hostA", &[("JOIN_PROOF_WAIT_MS", "1000")]);
    let mut b = b_end.app("peerB", &[]);
    a.hello();
    b.hello();
    let route = route_of(&mut a);
    // B pins A, but A never grants B.
    let (identity, name) = (a.identity.clone(), a.name.clone());
    b.call(
        "peer.add",
        json!({"identity": identity, "name": name, "routes": [route]}),
    );
    // Long enough for B's dial, A's proof wait and its close.
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(a.events("conn.up").is_empty(), "{:?}", a.events("conn.up"));
    a.assert_clean();
}

/// Under a check's egress fence (debug builds, Phase 1b §14), a dial off
/// loopback to an address the fence does not list is refused before any
/// packet and logged for the kit.
#[test]
fn under_the_egress_fence_a_dial_off_loopback_is_refused_and_logged() {
    let a_end = Endpoint::init("fence-a");
    let b_end = Endpoint::init("fence-b");
    let log = b_end.dir.join("egress.jsonl");
    let mut a = a_end.app("hostA", &[]);
    let mut b = b_end.app(
        "peerB",
        &[
            ("TEST_EGRESS", "10.255.255.2"),
            ("TEST_EGRESS_LOG", log.to_str().unwrap()),
        ],
    );
    a.hello();
    b.hello();
    let (identity, name) = (a.identity.clone(), a.name.clone());
    // A private address no test network uses; the fence stops the dial first.
    b.call(
        "peer.add",
        json!({"identity": identity, "name": name, "routes": ["tcp://10.255.255.1:9"]}),
    );
    let deadline = Instant::now() + WAIT;
    let logged = loop {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        if text.contains("10.255.255.1:9") || Instant::now() > deadline {
            break text;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(logged.contains("\"helper\""), "{logged}");
    assert!(logged.contains("10.255.255.1:9"), "{logged}");
}

/// The process as the app starts it, on a Keychain that has no item for its
/// key: Keychain dialogs are off before anything runs, and the keystore
/// answer reaches the exit status (22 for a build without a team, which
/// may not read a team build's item) rather than a generic 2. The keychain
/// is a throwaway file, never added to the search list. It runs only where
/// the helper has the hooks it needs for that (never the release profile),
/// so it can't reach the user's keychains.
#[cfg(all(target_os = "macos", mousse_test_hooks))]
#[test]
fn the_helper_never_asks_and_exits_with_the_keystore_status() {
    let endpoint = Endpoint::init("nask");
    let record = endpoint.dir.join("identity.json");
    let mut identity = read_json(record.clone());
    identity["storage"] = json!("own-keychain");
    identity["keyring_user"] = json!("mousse-net-process-test");
    std::fs::write(&record, serde_json::to_vec(&identity).unwrap()).unwrap();
    let keychain = std::env::var_os("MOUSSE_TEST_KEYCHAIN_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| endpoint.dir.clone())
        .join(format!("nask-{}.keychain", std::process::id()));
    let security = |args: &[&str]| {
        let status = std::process::Command::new("/usr/bin/security")
            .args(args)
            .arg(&keychain)
            .status()
            .unwrap();
        assert!(status.success(), "security {args:?}");
    };
    // The helper must take the keychain file (its I/O crate built with the
    // hook too) before it runs on a key; otherwise it would read the
    // user's default keychain.
    let probe = endpoint
        .command(&["serve"])
        .env("MOUSSE_HELPER_TEST_SAY_DIALOGS", "only")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&probe.stderr);
    assert!(said.contains("keychain file hook: on"), "{said}");
    assert_eq!(probe.status.code(), Some(0), "{said}");
    security(&["create-keychain", "-p", "mousse-net-test"]);
    let out = endpoint
        .command(&["serve"])
        .env("MOUSSE_HELPER_TEST_KEYCHAIN_FILE", &keychain)
        .env("MOUSSE_HELPER_TEST_SAY_DIALOGS", "1")
        .output()
        .unwrap();
    security(&["delete-keychain"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("keychain dialogs: off"), "{err}");
    assert_eq!(out.status.code(), Some(22), "{err}");
}
