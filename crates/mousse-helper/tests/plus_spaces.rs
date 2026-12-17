//! `plus.spaces`: the app reaches Plus's hosted-Group routes through the
//! helper, which adds its bearer and passes back any HTTP answer.

mod common;

use common::plus_standin::{PlusStandIn, ReturnLinks};
use common::*;
use serde_json::json;

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn plus_app(end: &Endpoint, url: &str) -> App {
    let mut app = end.app("plus", &[("PLUS_URL", url), ("PLUS_RETRY_FIRST_MS", "100")]);
    let hello = app.call("hello", json!({"proto": [1, 2], "name": "spaces"}));
    let features = hello["features"].as_array().expect("features at 1.2");
    assert!(features.contains(&json!("plus-spaces")), "{hello}");
    assert!(features.contains(&json!("plus-spaces-resolve")), "{hello}");
    assert!(features.contains(&json!("plus-spaces-issuers")), "{hello}");
    app
}

fn link(app: &mut App, standin: &PlusStandIn) {
    standin.set_return_links(ReturnLinks::NoBrowserUrl);
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(link["user_code"].as_str().unwrap())
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
}

#[test]
fn plus_spaces_refuses_before_sending_when_unlinked_or_the_input_is_bad() {
    let standin = PlusStandIn::start();
    standin.serve_minor(2);
    let end = Endpoint::init("plusspacesno");
    let mut app = plus_app(&end, &standin.url());
    let body = b64(&[0xa0]);

    let reply = app.request("plus.spaces", json!({"route": "list", "body": body}));
    assert_eq!(reply["error"], "not_linked", "{reply}");

    link(&mut app, &standin);
    let reply = app.request("plus.spaces", json!({"route": "../token", "body": body}));
    assert_eq!(reply["error"], "invalid", "{reply}");
    let reply = app.request("plus.spaces", json!({"route": "list"}));
    assert_eq!(reply["error"], "invalid", "{reply}");
    let big = b64(&vec![0u8; 16385]);
    let reply = app.request("plus.spaces", json!({"route": "group", "body": big}));
    assert_eq!(reply["error"], "too_large", "{reply}");
    assert!(standin.spaces_seen().is_empty());
}

#[test]
fn plus_spaces_posts_with_the_bearer_at_1_2_and_passes_back_any_answer() {
    let standin = PlusStandIn::start();
    standin.serve_minor(2);
    let end = Endpoint::init("plusspaces");
    let mut app = plus_app(&end, &standin.url());
    link(&mut app, &standin);
    let ep = standin.linked_endpoints();

    // {1: "hello"}: the stand-in answers with the body it got.
    let body = [0xa1, 0x01, 0x65, b'h', b'e', b'l', b'l', b'o'];
    let reply = app.call(
        "plus.spaces",
        json!({"route": "status", "body": b64(&body)}),
    );
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], b64(&body));
    let seen = standin.spaces_seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/v1/spaces/status");
    assert_eq!(seen[0].api, "1.2");
    assert_eq!(seen[0].content_type, "application/cbor");
    assert!(
        ep.contains(&seen[0].endpoint),
        "posted with the endpoint's bearer"
    );
    assert_eq!(seen[0].body, body);

    // A Plus error is an answer too: `{status, body}`, the app reads it.
    standin.refuse_path("/v1/spaces/group", Some("quota"));
    let reply = app.call("plus.spaces", json!({"route": "group", "body": b64(&body)}));
    assert_eq!(reply["status"], 409, "{reply}");
    // {1: "quota"}
    assert_eq!(
        reply["body"],
        b64(&[0xa1, 0x01, 0x65, b'q', b'u', b'o', b't', b'a'])
    );

    // Plus gone: no HTTP answer.
    drop(standin);
    let reply = app.request("plus.spaces", json!({"route": "list", "body": b64(&body)}));
    assert_eq!(reply["error"], "unavailable", "{reply}");
}

#[test]
fn plus_spaces_resolve_posts_to_its_own_route_at_1_2() {
    let standin = PlusStandIn::start();
    standin.serve_minor(2);
    let end = Endpoint::init("plusspacesresolve");
    let mut app = plus_app(&end, &standin.url());
    link(&mut app, &standin);
    let ep = standin.linked_endpoints();

    // {1: h'01'}: the stand-in answers with the body it got.
    let body = [0xa1, 0x01, 0x41, 0x01];
    let reply = app.call(
        "plus.spaces",
        json!({"route": "resolve", "body": b64(&body)}),
    );
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], b64(&body));
    let seen = standin.spaces_seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/v1/spaces/resolve");
    assert_eq!(seen[0].api, "1.2");
    assert_eq!(seen[0].content_type, "application/cbor");
    assert!(
        ep.contains(&seen[0].endpoint),
        "posted with the endpoint's bearer"
    );
    assert_eq!(seen[0].body, body);
}

#[test]
fn plus_spaces_issuers_posts_to_its_own_route_at_1_2() {
    let standin = PlusStandIn::start();
    standin.serve_minor(2);
    let end = Endpoint::init("plusspacesissuers");
    let mut app = plus_app(&end, &standin.url());
    link(&mut app, &standin);
    let ep = standin.linked_endpoints();

    // {}: the stand-in answers with the body it got.
    let body = [0xa0];
    let reply = app.call(
        "plus.spaces",
        json!({"route": "issuers", "body": b64(&body)}),
    );
    assert_eq!(reply["status"], 200, "{reply}");
    assert_eq!(reply["body"], b64(&body));
    let seen = standin.spaces_seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/v1/spaces/issuers");
    assert_eq!(seen[0].api, "1.2");
    assert_eq!(seen[0].content_type, "application/cbor");
    assert!(
        ep.contains(&seen[0].endpoint),
        "posted with the endpoint's bearer"
    );
    assert_eq!(seen[0].body, body);
}
