//! E2: pumps, app credit, engine receive admission (stream caps),
//! read-ahead and priority, both directions.

mod common;

use std::time::{Duration, Instant};

use common::*;
use serde_json::{json, Value};

const KIB: u64 = 1024;
/// The engine's initial credit on every wire stream.
const INITIAL_CREDIT: u64 = 256 * KIB;

/// A caller with room for more than the host's caps.
const ROOMY: [(&str, &str); 3] = [
    ("STREAMS_PER_CONNECTION", "64"),
    ("STREAMS_PER_ENDPOINT", "256"),
    ("APP_CREDIT_BUDGET_BYTES", "67108864"),
];

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

/// Open `n` bulk streams from B.
fn open_bulk(app: &mut App, conn: u64, n: usize) -> Vec<u32> {
    (0..n)
        .map(|_| app.open(conn, "mousse.blob", "bulk"))
        .collect()
}

/// The handles B's app learned were reset, with their codes.
fn resets(app: &App) -> Vec<(u32, String)> {
    app.events("stream.reset")
        .iter()
        .map(|m| {
            (
                u(&m["handle"]) as u32,
                m["code"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

#[test]
fn a_peer_opening_past_the_connection_cap_is_refused() {
    let mut p = pair_up("cap", &[], &ROOMY);
    let opened = open_bulk(&mut p.b, p.b_conn, 40);
    p.a.incoming(p.a_conn, 31);
    let refused = p.b.wait("8 refusals", WAIT, |st| {
        let r: Vec<_> = st
            .messages
            .iter()
            .filter(|m| m["ev"] == "stream.reset")
            .cloned()
            .collect();
        (r.len() >= 8).then_some(r)
    });
    assert!(refused.iter().all(|m| m["code"] == "refused_stream"));
    // The last eight: places go in open order.
    let mut handles: Vec<u32> = refused.iter().map(|m| u(&m["handle"]) as u32).collect();
    handles.sort_unstable();
    assert_eq!(handles, opened[32..]);
    let stats = p.a.stats();
    assert_eq!(stats["open_streams"], 32, "{stats}");
    assert_eq!(stats["refused_streams"], 8, "{stats}");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(p.a.events("stream.incoming").len(), 32);
    p.a.assert_clean();
    p.b.assert_clean();
}

/// Thread streams filling a connection's app places never refuse a bot's
/// feed, chat, call or browser view: bot labels have places of their own,
/// and past those a bot stream is refused rather than taking an app place.
/// A's own cap on peer streams is set to one: the connection raises it to
/// every place A's admission gives (32 app + 3 bot + 8 view + 4 control
/// + 4 engine), so all 35 app and bot streams open.
#[test]
fn thread_streams_filling_their_places_never_block_a_bot_stream() {
    let mut p = pair_up(
        "botroom",
        &[
            ("BOT_STREAMS_PER_CONNECTION", "3"),
            ("MAX_PEER_STREAMS", "1"),
        ],
        &ROOMY,
    );
    let threads: Vec<u32> = (0..33)
        .map(|_| p.b.open(p.b_conn, "mousse.sub", "interactive"))
        .collect();
    p.a.incoming(p.a_conn, 31);
    let r = p.b.event("stream.reset", |_| true);
    assert_eq!(
        (u(&r["handle"]) as u32, r["code"].as_str().unwrap()),
        (threads[32], "refused_stream")
    );
    for (n, label) in ["mousse.botsub", "mousse.botrpc", "mousse.botview"]
        .into_iter()
        .enumerate()
    {
        p.b.open(p.b_conn, label, "interactive");
        let h = p.a.incoming(p.a_conn, 32 + n);
        let incoming = p.a.event("stream.incoming", |m| m["handle"] == h);
        assert_eq!(incoming["label"], label);
    }
    // A's three bot places are full: a fourth bot stream is refused, and
    // so is a thread stream, which can't use a bot place either.
    let bot = p.b.open(p.b_conn, "mousse.botsub", "interactive");
    let r = p.b.event("stream.reset", |m| m["handle"] == bot);
    assert_eq!(r["code"], "refused_stream");
    let thread = p.b.open(p.b_conn, "mousse.sub", "interactive");
    let r = p.b.event("stream.reset", |m| m["handle"] == thread);
    assert_eq!(r["code"], "refused_stream");
    let stats = p.a.stats();
    assert_eq!(stats["open_streams"], 32, "{stats}");
    assert_eq!(stats["bot_streams"], 3, "{stats}");
    assert_eq!(stats["refused_streams"], 3, "{stats}");
    assert_eq!(p.a.events("stream.incoming").len(), 35);
    p.a.assert_clean();
    p.b.assert_clean();
}

/// Wait until A's `stats` shows `n` view streams open.
fn view_streams_settle(app: &mut App, n: u64) {
    let start = Instant::now();
    loop {
        let stats = app.stats();
        if u(&stats["view_streams"]) == n {
            return;
        }
        assert!(start.elapsed() < WAIT, "{stats}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Thread and bot streams filling their places never refuse a view
/// stream: `mousse.view` has places of its own, per connection and per
/// endpoint, and past those a view is refused rather than taking a thread
/// or bot place, which it never does either. A refusal ends only that
/// stream, and a place freed comes back to views only.
#[test]
fn view_streams_have_places_of_their_own_per_connection_and_endpoint() {
    let mut p = pair_up(
        "viewroom",
        &[
            ("BOT_STREAMS_PER_CONNECTION", "2"),
            ("VIEW_STREAMS_PER_CONNECTION", "2"),
            ("VIEW_STREAMS_PER_ENDPOINT", "3"),
            ("MAX_PEER_STREAMS", "1"),
        ],
        &ROOMY,
    );
    // Threads fill A's 32 app places; bots fill its 2 bot places.
    let threads: Vec<u32> = (0..33)
        .map(|_| p.b.open(p.b_conn, "mousse.sub", "interactive"))
        .collect();
    p.a.incoming(p.a_conn, 31);
    let r = p.b.event("stream.reset", |_| true);
    assert_eq!(
        (u(&r["handle"]) as u32, r["code"].as_str().unwrap()),
        (threads[32], "refused_stream")
    );
    for (n, label) in ["mousse.botsub", "mousse.botview"].into_iter().enumerate() {
        p.b.open(p.b_conn, label, "interactive");
        let h = p.a.incoming(p.a_conn, 32 + n);
        assert_eq!(
            p.a.event("stream.incoming", |m| m["handle"] == h)["label"],
            label
        );
    }
    let bot = p.b.open(p.b_conn, "mousse.botrpc", "interactive");
    assert_eq!(
        p.b.event("stream.reset", |m| m["handle"] == bot)["code"],
        "refused_stream"
    );
    // Views still open, up to A's two places on this connection, as bulk
    // however they were opened.
    let mut views = Vec::new();
    for (n, class) in ["interactive", "bulk"].into_iter().enumerate() {
        views.push(p.b.open(p.b_conn, "mousse.view", class));
        let h = p.a.incoming(p.a_conn, 34 + n);
        let incoming = p.a.event("stream.incoming", |m| m["handle"] == h);
        assert_eq!(incoming["label"], "mousse.view");
        assert_eq!(incoming["class"], "bulk", "opened {class}");
    }
    // A third view is refused, and a thread or bot stream can't use a view
    // place.
    for label in ["mousse.view", "mousse.sub", "mousse.botsub"] {
        let h = p.b.open(p.b_conn, label, "interactive");
        assert_eq!(
            p.b.event("stream.reset", |m| m["handle"] == h)["code"],
            "refused_stream",
            "{label}"
        );
    }
    let stats = p.a.stats();
    assert_eq!(stats["open_streams"], 32, "{stats}");
    assert_eq!(stats["bot_streams"], 2, "{stats}");
    assert_eq!(stats["view_streams"], 2, "{stats}");
    assert_eq!(stats["refused_streams"], 5, "{stats}");

    // Another peer, C: one view fits A's endpoint cap of three; the next is
    // refused although C's connection has room. C's thread streams are
    // untouched by the full view room.
    let (_c_end, mut c, a_c, c_conn) = another_peer(&mut p.a, "viewroomc", &[]);
    c.open(c_conn, "mousse.view", "interactive");
    let h = p.a.incoming(a_c, 0);
    assert_eq!(
        p.a.event("stream.incoming", |m| m["handle"] == h)["label"],
        "mousse.view"
    );
    let over = c.open(c_conn, "mousse.view", "bulk");
    assert_eq!(
        c.event("stream.reset", |m| m["handle"] == over)["code"],
        "refused_stream",
        "the endpoint cap"
    );
    c.open(c_conn, "mousse.sub", "interactive");
    let h = p.a.incoming(a_c, 1);
    assert_eq!(
        p.a.event("stream.incoming", |m| m["handle"] == h)["label"],
        "mousse.sub"
    );
    view_streams_settle(&mut p.a, 3);

    // A view ends: its place comes back to views, not to threads.
    let first = p.a.incoming(p.a_conn, 34);
    p.a.call(
        "stream.reset",
        json!({"handle": first, "code": "cancelled"}),
    );
    p.b.event("stream.reset", |m| m["handle"] == views[0]);
    view_streams_settle(&mut p.a, 2);
    let thread = p.b.open(p.b_conn, "mousse.sub", "interactive");
    assert_eq!(
        p.b.event("stream.reset", |m| m["handle"] == thread)["code"],
        "refused_stream"
    );
    let again = p.b.open(p.b_conn, "mousse.view", "interactive");
    let h = p.a.incoming(p.a_conn, 36);
    assert_eq!(
        p.a.event("stream.incoming", |m| m["handle"] == h)["label"],
        "mousse.view"
    );
    view_streams_settle(&mut p.a, 3);
    assert!(p
        .b
        .events("stream.reset")
        .iter()
        .all(|m| m["handle"] != again));
    assert!(p.a.events("conn.down").is_empty());
    assert!(p.b.events("conn.down").is_empty());
    p.a.assert_clean();
    p.b.assert_clean();
    c.assert_clean();
}

/// B's own opens past its view cap fail at once with `stream_limit`,
/// while its thread and bot opens still work; a view that ends gives its
/// place back.
#[test]
fn an_own_view_open_past_the_view_cap_fails_and_leaves_other_opens() {
    let mut p = pair_up("viewown", &[], &[("VIEW_STREAMS_PER_CONNECTION", "1")]);
    let view = p.b.open(p.b_conn, "mousse.view", "interactive");
    let ha = p.a.incoming(p.a_conn, 0);
    let refused = p.b.request(
        "stream.open",
        json!({"conn": p.b_conn, "label": "mousse.view", "class": "bulk"}),
    );
    assert_eq!(refused["error"], "stream_limit", "{refused}");
    for (n, label) in ["mousse.sub", "mousse.botsub"].into_iter().enumerate() {
        p.b.open(p.b_conn, label, "interactive");
        let h = p.a.incoming(p.a_conn, 1 + n);
        assert_eq!(
            p.a.event("stream.incoming", |m| m["handle"] == h)["label"],
            label
        );
    }
    p.b.call("stream.reset", json!({"handle": view, "code": "cancelled"}));
    p.a.event("stream.reset", |m| m["handle"] == ha);
    view_streams_settle(&mut p.b, 0);
    p.b.open(p.b_conn, "mousse.view", "bulk");
    let h = p.a.incoming(p.a_conn, 3);
    assert_eq!(
        p.a.event("stream.incoming", |m| m["handle"] == h)["label"],
        "mousse.view"
    );
    p.a.assert_clean();
    p.b.assert_clean();
}

/// With A's app reading nothing, everything waits in A's engine: at most
/// the initial credit of each admitted stream, and in memory little more,
/// also when B splits its data into the smallest DATA frames it may send
/// (many frames share one receive buffer).
#[test]
fn with_app_reads_stalled_the_engine_queue_stays_within_the_caps() {
    for (tag, frame) in [("queue", None), ("queuefrag", Some("1024"))] {
        let mut b_env = ROOMY.to_vec();
        if let Some(frame) = frame {
            b_env.push(("SEND_CHUNK_BYTES", frame));
        }
        let mut p = pair_up(tag, &[], &b_env);
        let opened = open_bulk(&mut p.b, p.b_conn, 40);
        for &h in &opened {
            p.b.send(h, &pattern(512 * KIB as usize, h as u8), false);
        }
        let total = p.b.settle(Duration::from_millis(700), |b| {
            opened.iter().map(|&h| b.sent(h)).sum::<u64>()
        });
        let stats = p.a.stats();
        let peak = u(&stats["peak_queued_bytes"]);
        let bound = 32 * INITIAL_CREDIT;
        assert!(
            peak <= bound,
            "{tag}: {peak} queued, bound {bound}: {stats}"
        );
        // And the bound was reached: the test filled every admitted stream.
        assert!(peak >= bound - 2 * INITIAL_CREDIT, "{tag}: {peak}: {stats}");
        assert!(total > peak);
        // Memory: the bytes and a buffer's overhead per 16 KiB, not one
        // allocation per frame (256 frames of 1 KiB a stream).
        let held = u(&stats["peak_held_bytes"]);
        let held_bound = bound + 32 * 8 * KIB;
        assert!(
            held <= held_bound,
            "{tag}: {held} held, bound {held_bound}: {stats}"
        );
        assert_eq!(u(&stats["app_buffered_bytes"]), 0);
        p.a.assert_clean();
    }
}

#[test]
fn the_endpoint_cap_counts_every_connection_and_own_opens_wait_for_a_place() {
    let caps = [
        ("STREAMS_PER_CONNECTION", "4"),
        ("STREAMS_PER_ENDPOINT", "6"),
    ];
    let mut p = pair_up("endp", &caps, &[]);
    let (_c_end, mut c, a_to_c, c_conn) = another_peer(&mut p.a, "endpc", &[]);
    let from_b = open_bulk(&mut p.b, p.b_conn, 5);
    // Four per connection.
    p.a.incoming(p.a_conn, 3);
    let r = p.b.event("stream.reset", |_| true);
    assert_eq!(
        (u(&r["handle"]) as u32, r["code"].as_str().unwrap()),
        (from_b[4], "refused_stream")
    );
    // Six in all: C gets two.
    let from_c = open_bulk(&mut c, c_conn, 4);
    p.a.incoming(a_to_c, 1);
    c.wait("two refusals", WAIT, |st| {
        (st.messages
            .iter()
            .filter(|m| m["ev"] == "stream.reset")
            .count()
            >= 2)
            .then_some(())
    });
    let mut refused: Vec<u32> = resets(&c).iter().map(|(h, _)| *h).collect();
    refused.sort_unstable();
    assert_eq!(refused, from_c[2..]);
    assert_eq!(u(&p.a.stats()["refused_streams"]), 3);

    // A's own open finds no place.
    assert_eq!(
        p.a.request(
            "stream.open",
            json!({"conn": p.a_conn, "label": "mousse.rpc", "class": "interactive"})
        )["error"],
        "stream_limit"
    );
    // One ends: its place frees once both sides are done with it.
    p.b.call(
        "stream.reset",
        json!({"handle": from_b[0], "code": "cancelled"}),
    );
    let start = Instant::now();
    loop {
        let reply = p.a.request(
            "stream.open",
            json!({"conn": p.a_conn, "label": "mousse.rpc", "class": "interactive"}),
        );
        if reply.get("handle").is_some() {
            break;
        }
        assert_eq!(reply["error"], "stream_limit");
        assert!(start.elapsed() < WAIT, "the place never freed");
        std::thread::sleep(Duration::from_millis(50));
    }
    p.a.assert_clean();
}

/// A connection's `mousse.hello` stays open as long as the connection. It
/// takes a control place of its own, so with one call place on A, B's
/// first call still opens next to it; a second call is refused at once
/// while the first is open, and opens once it has ended.
#[test]
fn a_held_hello_leaves_the_one_call_place_to_a_call() {
    let mut p = pair_up("hellocap", &[("STREAMS_PER_CONNECTION", "1")], &ROOMY);
    p.b.open(p.b_conn, "mousse.hello", "interactive");
    p.a.incoming(p.a_conn, 0);
    let call = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    let served = p.a.incoming(p.a_conn, 1);
    let incoming = p.a.event("stream.incoming", |m| m["handle"] == served);
    assert_eq!(incoming["label"], "mousse.rpc");

    // The one call place is held: the next call is refused at once.
    let start = Instant::now();
    let second = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    let r = p.b.event("stream.reset", |m| m["handle"] == second);
    assert_eq!(r["code"], "refused_stream");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "refused after {:?}",
        start.elapsed()
    );
    let stats = p.a.stats();
    assert_eq!(stats["open_streams"], 1, "{stats}");
    assert_eq!(stats["refused_streams"], 1, "{stats}");

    // The first call ends; its place is used again.
    p.b.call("stream.reset", json!({"handle": call, "code": "cancelled"}));
    let start = Instant::now();
    loop {
        let again = p.b.open(p.b_conn, "mousse.rpc", "interactive");
        // A is handed it, or B hears it was refused (the place not free yet).
        let served = loop {
            if p.a.events("stream.incoming").len() > 2 {
                break true;
            }
            if p.b
                .events("stream.reset")
                .iter()
                .any(|m| m["handle"] == again)
            {
                break false;
            }
            assert!(start.elapsed() < WAIT, "no answer to the open");
            std::thread::sleep(Duration::from_millis(10));
        };
        if served {
            break;
        }
        assert!(start.elapsed() < WAIT, "the place never freed");
        std::thread::sleep(Duration::from_millis(50));
    }
    p.a.assert_clean();
    p.b.assert_clean();
}

#[test]
fn an_app_opening_past_its_own_cap_gets_stream_limit() {
    let mut p = pair_up("own", &[], &[("STREAMS_PER_CONNECTION", "3")]);
    let opened = open_bulk(&mut p.b, p.b_conn, 3);
    let reply = p.b.request(
        "stream.open",
        json!({"conn": p.b_conn, "label": "mousse.blob", "class": "bulk"}),
    );
    assert_eq!(reply["error"], "stream_limit", "{reply}");
    // The peer never saw a fourth.
    p.a.incoming(p.a_conn, 2);
    p.b.call(
        "stream.reset",
        json!({"handle": opened[1], "code": "cancelled"}),
    );
    let start = Instant::now();
    loop {
        let reply = p.b.request(
            "stream.open",
            json!({"conn": p.b_conn, "label": "mousse.blob", "class": "bulk"}),
        );
        if reply.get("handle").is_some() {
            break;
        }
        assert!(start.elapsed() < WAIT, "the place never freed");
        std::thread::sleep(Duration::from_millis(50));
    }
    p.a.incoming(p.a_conn, 3);
}

#[test]
fn the_helper_reads_ahead_only_within_app_credit_and_the_remote_writer_stalls() {
    let mut p = pair_up("ahead", &[], &[]);
    let body = pattern(4 << 20, 3);
    let hb = p.b.open(p.b_conn, "mousse.blob", "bulk");
    let ha = p.a.incoming(p.a_conn, 0);
    p.a.accept(ha);
    p.a.credit(ha, 64 * KIB as u32);
    p.b.send(hb, &body, true);

    // One read fits: credit covers the read-ahead once. Then nothing
    // more is read, and B's writes stall on wire credit.
    let sent = p.b.settle(Duration::from_millis(700), |b| b.sent(hb));
    let (got, fin) = p.a.received(ha);
    assert!(got as u64 <= 64 * KIB && !fin, "{got}");
    assert!(sent < 2 << 20, "B never stalled: {sent}");
    let stats = p.a.stats();
    assert!(u(&stats["peak_app_buffered_bytes"]) <= 64 * KIB, "{stats}");
    assert!(u(&stats["queued_bytes"]) <= INITIAL_CREDIT, "{stats}");
    p.a.assert_clean();

    // Credit in small steps: never a byte beyond it.
    for _ in 0..20 {
        p.a.credit(ha, 20 * KIB as u32);
        std::thread::sleep(Duration::from_millis(20));
    }
    p.a.assert_clean();
    p.a.credit(ha, 8 << 20);
    let all = p.a.until_fin(ha, WAIT);
    assert!(all == body, "the bytes differ");
    p.a.assert_clean();
    p.b.assert_clean();
}

#[test]
fn credit_comes_from_one_budget_with_a_reserve_for_interactive() {
    // 512 KiB in all, 256 KiB of it for interactive only, 128 KiB a stream.
    let budget = [
        ("APP_CREDIT_BUDGET_BYTES", "524288"),
        ("APP_CREDIT_INTERACTIVE_RESERVE_BYTES", "262144"),
        ("APP_STREAM_CREDIT_BYTES", "131072"),
    ];
    let mut p = pair_up("budget", &[], &budget);
    let bulk = open_bulk(&mut p.b, p.b_conn, 3);
    let total = |app: &App, h: u32| app.st().tx.get(&h).map(|t| t.credit_total).unwrap_or(0);
    p.b.wait("credit on two bulk streams", WAIT, |st| {
        let n = bulk
            .iter()
            .filter(|h| st.tx.get(h).is_some_and(|t| t.credit_total == 128 * KIB))
            .count();
        (n == 2).then_some(())
    });
    assert_eq!(total(&p.b, bulk[2]), 0, "bulk got into the reserve");
    let i1 = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    let i2 = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    p.b.wait("interactive credit from the reserve", WAIT, |st| {
        [i1, i2]
            .iter()
            .all(|h| st.tx.get(h).is_some_and(|t| t.credit_total == 128 * KIB))
            .then_some(())
    });
    assert_eq!(u(&p.b.stats()["app_credit_out_bytes"]), 512 * KIB);

    // The engine takes a bulk stream's bytes: the credit returns, and the
    // stream that had none gets its turn first. Interactive streams with
    // full credit take nothing.
    let first = *bulk.iter().find(|&&h| total(&p.b, h) > 0).unwrap();
    p.b.send(first, &pattern(128 * KIB as usize, 1), false);
    p.b.wait("the waiting bulk stream's turn", WAIT, |st| {
        st.tx
            .get(&bulk[2])
            .is_some_and(|t| t.credit_total > 0)
            .then_some(())
    });
    let start = Instant::now();
    loop {
        let after = total(&p.b, first) + total(&p.b, bulk[2]);
        if after == 256 * KIB {
            break;
        }
        assert!(start.elapsed() < WAIT, "{after}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(total(&p.b, i1) + total(&p.b, i2), 256 * KIB);
    assert_eq!(u(&p.b.stats()["app_credit_out_bytes"]), 512 * KIB);
    p.b.assert_clean();
}

/// Thread streams filling the credit budget never stall a bot's chat: it
/// draws on a pool of its own, which a bot's browser view can't take,
/// whatever class it was opened with.
#[test]
fn threads_filling_the_credit_budget_never_stall_bot_chat() {
    // 512 KiB shared, 128 KiB of it interactive only, 1 MiB for bot chat
    // and calls, 128 KiB a stream.
    let budget = [
        ("APP_CREDIT_BUDGET_BYTES", "524288"),
        ("APP_CREDIT_INTERACTIVE_RESERVE_BYTES", "131072"),
        ("APP_CREDIT_BOT_RESERVE_BYTES", "1048576"),
        ("APP_STREAM_CREDIT_BYTES", "131072"),
    ];
    let mut p = pair_up("botcredit", &[], &budget);
    let total = |app: &App, h: u32| app.st().tx.get(&h).map(|t| t.credit_total).unwrap_or(0);
    let full = |app: &App, hs: &[u32]| {
        app.wait("full credit", WAIT, |st| {
            hs.iter()
                .all(|h| st.tx.get(h).is_some_and(|t| t.credit_total == 128 * KIB))
                .then_some(())
        })
    };
    // Bulk threads take all the budget but the interactive reserve.
    let bulk = open_bulk(&mut p.b, p.b_conn, 3);
    full(&p.b, &bulk);
    // A browser view opened interactive while that reserve is still free
    // gets none of it: pictures count as bulk.
    let early_view = p.b.open(p.b_conn, "mousse.botview", "interactive");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        total(&p.b, early_view),
        0,
        "the view took interactive credit"
    );
    let sub = p.b.open(p.b_conn, "mousse.sub", "interactive");
    full(&p.b, &[sub]);
    let extra = p.b.open(p.b_conn, "mousse.sub", "interactive");
    // Nor bot credit, opened bulk or interactive.
    let views = [
        early_view,
        p.b.open(p.b_conn, "mousse.botview", "bulk"),
        p.b.open(p.b_conn, "mousse.botview", "interactive"),
    ];
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(u(&p.b.stats()["app_credit_out_bytes"]), 512 * KIB);
    assert_eq!(total(&p.b, extra), 0);
    for v in views {
        assert_eq!(total(&p.b, v), 0, "the view took reserved credit");
    }
    // A bot's chat gets credit at once, and its data moves: once the
    // engine takes the bytes, the credit comes back to it.
    let chat = p.b.open(p.b_conn, "mousse.botsub", "interactive");
    full(&p.b, &[chat]);
    p.b.send(chat, &pattern(128 * KIB as usize, 3), false);
    p.b.wait("bot chat credit back", WAIT, |st| {
        st.tx
            .get(&chat)
            .is_some_and(|t| t.credit_total == 256 * KIB)
            .then_some(())
    });
    assert_eq!(total(&p.b, extra), 0, "a thread got bot credit");
    for v in views {
        assert_eq!(total(&p.b, v), 0, "the view got bot credit");
    }
    assert_eq!(u(&p.b.stats()["app_credit_out_bytes"]), 640 * KIB);
    p.b.assert_clean();
}

/// View streams draw on a credit pool of their own, opened interactive or
/// bulk: with threads and bots holding all of their credit, views get
/// theirs at once; views holding all of theirs leave threads and bots
/// nothing less; and credit a view or a thread gives back stays with its
/// own kind.
#[test]
fn view_credit_is_a_pool_of_its_own() {
    // 512 KiB shared, 256 KiB of it interactive only, 1 MiB for bots,
    // 1 MiB for views, 256 KiB a stream: four bot streams fill the bot
    // pool, four views the view pool.
    let budget = [
        ("APP_CREDIT_BUDGET_BYTES", "524288"),
        ("APP_CREDIT_INTERACTIVE_RESERVE_BYTES", "262144"),
        ("APP_CREDIT_BOT_RESERVE_BYTES", "1048576"),
        ("APP_CREDIT_VIEW_RESERVE_BYTES", "1048576"),
        ("APP_STREAM_CREDIT_BYTES", "262144"),
    ];
    let mut p = pair_up("viewcredit", &[], &budget);
    let total = |app: &App, h: u32| app.st().tx.get(&h).map(|t| t.credit_total).unwrap_or(0);
    let sum = |app: &App, hs: &[u32]| hs.iter().map(|h| total(app, *h)).sum::<u64>();
    let full = |app: &App, hs: &[u32]| {
        app.wait("full credit", WAIT, |st| {
            hs.iter()
                .all(|h| st.tx.get(h).is_some_and(|t| t.credit_total == 256 * KIB))
                .then_some(())
        })
    };
    // A thread download and a thread call hold the whole shared budget;
    // four bot streams the whole bot pool.
    let blob = p.b.open(p.b_conn, "mousse.blob", "bulk");
    let sub = p.b.open(p.b_conn, "mousse.sub", "interactive");
    full(&p.b, &[blob, sub]);
    let bots: Vec<u32> = (0..4)
        .map(|_| p.b.open(p.b_conn, "mousse.botsub", "interactive"))
        .collect();
    full(&p.b, &bots);
    // Views still get full credit at once, however they were opened.
    let views: Vec<u32> = ["interactive", "bulk", "interactive", "bulk"]
        .into_iter()
        .map(|class| p.b.open(p.b_conn, "mousse.view", class))
        .collect();
    full(&p.b, &views);
    // Every pool is out: one more of each kind waits.
    let extra_view = p.b.open(p.b_conn, "mousse.view", "interactive");
    let extra_sub = p.b.open(p.b_conn, "mousse.sub", "interactive");
    let extra_bot = p.b.open(p.b_conn, "mousse.botsub", "interactive");
    std::thread::sleep(Duration::from_millis(300));
    for (h, what) in [
        (extra_view, "a view took thread or bot credit"),
        (extra_sub, "a thread took view credit"),
        (extra_bot, "a bot took view credit"),
    ] {
        assert_eq!(total(&p.b, h), 0, "{what}");
    }
    let stats = p.b.stats();
    assert_eq!(u(&stats["app_credit_out_bytes"]), 2560 * KIB, "{stats}");
    assert_eq!(
        u(&stats["app_credit_view_out_bytes"]),
        1024 * KIB,
        "{stats}"
    );

    // A view's picture moves: once the engine takes it, its credit comes
    // back to views, and to no thread or bot.
    let mut all_views = views.clone();
    all_views.push(extra_view);
    p.b.send(views[0], &pattern(256 * KIB as usize, 5), false);
    p.b.wait("view credit back to views", WAIT, |st| {
        let out: u64 = all_views
            .iter()
            .filter_map(|h| st.tx.get(h).map(|t| t.credit_total))
            .sum();
        (out == 1280 * KIB).then_some(())
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(total(&p.b, extra_sub), 0, "a thread got view credit");
    assert_eq!(total(&p.b, extra_bot), 0, "a bot got view credit");

    // A thread download moves: its credit goes back to threads, and to no
    // view.
    p.b.send(blob, &pattern(256 * KIB as usize, 6), false);
    p.b.wait("thread credit back to threads", WAIT, |st| {
        let out: u64 = [blob, sub, extra_sub]
            .iter()
            .filter_map(|h| st.tx.get(h).map(|t| t.credit_total))
            .sum();
        (out == 768 * KIB).then_some(())
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        sum(&p.b, &all_views),
        1280 * KIB,
        "a view got thread credit"
    );
    assert_eq!(total(&p.b, extra_bot), 0);
    p.b.assert_clean();
}

/// Bot streams at their cap leave threads their share: more bot streams
/// than the bot pool holds never take a thread call's credit.
#[test]
fn bot_streams_at_their_cap_leave_a_thread_call_credit() {
    // 512 KiB shared, 256 KiB of it interactive only, 1 MiB for bots,
    // 256 KiB a stream: four bot streams fill the bot pool.
    let budget = [
        ("APP_CREDIT_BUDGET_BYTES", "524288"),
        ("APP_CREDIT_INTERACTIVE_RESERVE_BYTES", "262144"),
        ("APP_CREDIT_BOT_RESERVE_BYTES", "1048576"),
        ("APP_STREAM_CREDIT_BYTES", "262144"),
    ];
    let mut p = pair_up("botcap", &[], &budget);
    let total = |app: &App, h: u32| app.st().tx.get(&h).map(|t| t.credit_total).unwrap_or(0);
    let bots: Vec<u32> = (0..8)
        .map(|n| {
            let class = if n % 2 == 0 { "interactive" } else { "bulk" };
            p.b.open(p.b_conn, "mousse.botsub", class)
        })
        .collect();
    p.b.wait("the bot pool given out", WAIT, |st| {
        let out: u64 = bots
            .iter()
            .filter_map(|h| st.tx.get(h).map(|t| t.credit_total))
            .sum();
        (out == 1024 * KIB).then_some(())
    });
    std::thread::sleep(Duration::from_millis(300));
    let held: u64 = bots.iter().map(|h| total(&p.b, *h)).sum();
    assert_eq!(held, 1024 * KIB, "bots took more than their pool");
    let call = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    p.b.wait("a thread call's credit", WAIT, |st| {
        st.tx
            .get(&call)
            .is_some_and(|t| t.credit_total == 256 * KIB)
            .then_some(())
    });
    p.b.assert_clean();
}

/// A bot stream whose reader stalls holds at most a share of the bot pool:
/// another bot stream still gets credit and moves.
#[test]
fn one_stalled_bot_reader_leaves_other_bot_streams_moving() {
    // The bot pool at its 1 MiB floor; a stream could hold all of it but
    // for its share (a quarter). 2 MiB shared, 1 MiB of it interactive.
    let budget = [
        ("APP_CREDIT_BUDGET_BYTES", "2097152"),
        ("APP_CREDIT_BOT_RESERVE_BYTES", "1048576"),
        ("APP_STREAM_CREDIT_BYTES", "1048576"),
    ];
    let mut p = pair_up("botstall", &[], &budget);
    let full = |app: &App, h: u32| {
        app.wait("full credit", WAIT, |st| {
            st.tx
                .get(&h)
                .is_some_and(|t| t.credit_total == 1024 * KIB)
                .then_some(())
        })
    };
    // Idle threads hold the whole shared budget, so no bot stream can lean
    // on it.
    let blob = p.b.open(p.b_conn, "mousse.blob", "bulk");
    full(&p.b, blob);
    let sub = p.b.open(p.b_conn, "mousse.sub", "interactive");
    full(&p.b, sub);
    let stalled = p.b.open(p.b_conn, "mousse.botsub", "interactive");
    let ha = p.a.incoming(p.a_conn, 2);
    p.a.accept(ha);
    // A's app reads nothing: B's writes stall on wire credit.
    p.b.send(stalled, &pattern(4 << 20, 1), false);
    let sent = p.b.settle(Duration::from_millis(700), |b| b.sent(stalled));
    assert!(sent < 4 << 20, "B never stalled: {sent}");
    let moving = p.b.open(p.b_conn, "mousse.botsub", "interactive");
    p.b.wait("credit for the other bot stream", WAIT, |st| {
        st.tx
            .get(&moving)
            .is_some_and(|t| t.credit_total == 256 * KIB)
            .then_some(())
    });
    p.b.send(moving, &pattern(128 * KIB as usize, 2), false);
    p.b.wait("its credit back", WAIT, |st| {
        st.tx
            .get(&moving)
            .is_some_and(|t| t.credit_total >= 384 * KIB)
            .then_some(())
    });
    p.b.assert_clean();
}

#[test]
fn interactive_data_overtakes_bulk_queued_for_a_stalled_app() {
    let mut p = pair_up("prio", &[], &[]);
    let hi = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    let hk = p.b.open(p.b_conn, "mousse.blob", "bulk");
    let ai = p.a.incoming(p.a_conn, 0);
    let ak = p.a.incoming(p.a_conn, 1);
    for (h, credit) in [(ai, 1 << 20), (ak, 16 << 20)] {
        p.a.accept(h);
        p.a.credit(h, credit);
    }
    // A's app stops reading; 6 MiB of bulk queues up in its helper.
    p.a.pause();
    let bulk = 6 << 20;
    p.b.send(hk, &pattern(bulk, 9), false);
    p.b.wait("the bulk to go", WAIT, |st| {
        (st.tx[&hk].sent == bulk as u64).then_some(())
    });
    std::thread::sleep(Duration::from_millis(500));
    p.b.send(hi, b"ping", false);
    std::thread::sleep(Duration::from_millis(300));
    let resumed = Instant::now();
    p.a.resume();
    let at = p.a.wait("the ping", WAIT, |st| {
        st.rx
            .get(&ai)
            .and_then(|r| r.arrivals.first().map(|(t, _)| *t))
    });
    let before: usize =
        p.a.st()
            .rx
            .get(&ak)
            .map(|r| {
                r.arrivals
                    .iter()
                    .filter(|(t, _)| *t <= at)
                    .map(|(_, n)| n)
                    .sum()
            })
            .unwrap_or(0);
    eprintln!(
        "interactive DATA arrived {:?} after the app resumed, behind {before} bulk bytes",
        at.saturating_duration_since(resumed)
    );
    // Behind at most the frame being written and the pipe's buffer.
    assert!(before <= 1 << 20, "{before} bulk bytes went first");
    p.a.wait("all the bulk", WAIT, |st| {
        st.rx.get(&ak).filter(|r| r.bytes.len() == bulk).map(|_| ())
    });
    p.a.assert_clean();
}

#[test]
fn interactive_keeps_moving_while_bulk_is_stalled_both_ways() {
    // Small budgets so stalled bulk uses up all but the reserve.
    let budget = [
        ("APP_CREDIT_BUDGET_BYTES", "1048576"),
        ("APP_CREDIT_INTERACTIVE_RESERVE_BYTES", "262144"),
        ("APP_STREAM_CREDIT_BYTES", "262144"),
    ];
    let mut p = pair_up("both", &budget, &budget);
    let bulk_b = open_bulk(&mut p.b, p.b_conn, 4);
    let bulk_a: Vec<u32> = (0..4).map(|n| p.a.incoming(p.a_conn, n)).collect();
    for &h in &bulk_a {
        p.a.accept(h);
    }
    // Neither app grants bulk credit; both send more than fits.
    for (&hb, &ha) in bulk_b.iter().zip(&bulk_a) {
        p.b.send(hb, &pattern(1 << 20, 1), false);
        p.a.send(ha, &pattern(1 << 20, 2), false);
    }
    p.b.settle(Duration::from_millis(500), |b| {
        bulk_b.iter().map(|&h| b.sent(h)).sum::<u64>()
    });
    p.a.settle(Duration::from_millis(500), |a| {
        bulk_a.iter().map(|&h| a.sent(h)).sum::<u64>()
    });
    // The budget is used up for bulk on both sides.
    for app in [&mut p.a, &mut p.b] {
        let stats = app.stats();
        assert!(u(&stats["app_credit_out_bytes"]) >= 768 * KIB, "{stats}");
    }

    let hi = p.b.open(p.b_conn, "mousse.rpc", "interactive");
    let ai = p.a.incoming(p.a_conn, 4);
    p.a.accept(ai);
    p.a.credit(ai, 1 << 20);
    p.b.credit(hi, 1 << 20);
    let start = Instant::now();
    for round in 0..20u8 {
        p.b.send(hi, &[round; 100], false);
        p.a.wait("B's message", WAIT, |st| {
            (st.rx.get(&ai).map_or(0, |r| r.bytes.len()) == 100 * (round as usize + 1))
                .then_some(())
        });
        p.a.send(ai, &[round; 50], false);
        p.b.wait("A's answer", WAIT, |st| {
            (st.rx.get(&hi).map_or(0, |r| r.bytes.len()) == 50 * (round as usize + 1)).then_some(())
        });
    }
    let took = start.elapsed();
    eprintln!("20 interactive round trips with bulk stalled both ways: {took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    p.a.assert_clean();
    p.b.assert_clean();
}
