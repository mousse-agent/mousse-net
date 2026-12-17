//! `plus.spaces {route, body}`: the app's way to Plus's hosted-Group routes
//! (`/v1/spaces/*`, API 1.2). The helper adds the endpoint's bearer, posts
//! the CBOR body as given to its configured Plus origin, and passes back
//! the HTTP answer as it came, `{status, body}`; the app reads Plus's
//! answers and error maps itself. The bearer never leaves the helper, the
//! route is one of a closed set, and bodies are bounded and never logged.

use super::{Failure, Plus};

/// The API minor the spaces routes need (`Mousse-Plus-Api: 1.2`).
pub const SPACES_MINOR: u32 = 2;

/// Largest request body, decoded (Plus's 16 KiB request limit).
pub const BODY_MAX: usize = 16384;

/// The routes the app may ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Group,
    Status,
    List,
    Reserve,
    Resolve,
    Issuers,
}

impl Route {
    /// From the app's `route`; `None` for any other text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "group" => Some(Self::Group),
            "status" => Some(Self::Status),
            "list" => Some(Self::List),
            "reserve" => Some(Self::Reserve),
            "resolve" => Some(Self::Resolve),
            "issuers" => Some(Self::Issuers),
            _ => None,
        }
    }

    /// The path on Plus.
    pub fn path(self) -> &'static str {
        match self {
            Self::Group => "/v1/spaces/group",
            Self::Status => "/v1/spaces/status",
            Self::List => "/v1/spaces/list",
            Self::Reserve => "/v1/spaces/reserve",
            Self::Resolve => "/v1/spaces/resolve",
            Self::Issuers => "/v1/spaces/issuers",
        }
    }
}

/// Why a request got no HTTP answer: the error word the app sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpacesError {
    /// `route` or `body` missing or malformed.
    Invalid,
    /// `body` over [`BODY_MAX`] bytes decoded.
    TooLarge,
    /// This profile is not linked to Plus.
    NotLinked,
    /// Plus could not be reached, or this side failed before sending.
    Unavailable,
}

impl SpacesError {
    /// The fixed error code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::TooLarge => "too_large",
            Self::NotLinked => "not_linked",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Check the app's input: a known `route` and a base64 `body` of at most
/// [`BODY_MAX`] decoded bytes.
pub fn parse(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<(Route, Vec<u8>), SpacesError> {
    let route = map
        .get("route")
        .and_then(serde_json::Value::as_str)
        .and_then(Route::parse)
        .ok_or(SpacesError::Invalid)?;
    let text = map
        .get("body")
        .and_then(serde_json::Value::as_str)
        .ok_or(SpacesError::Invalid)?;
    // Refused before decoding when even the text is too long.
    if text.len() > BODY_MAX.div_ceil(3) * 4 + 4 {
        return Err(SpacesError::TooLarge);
    }
    let body = crate::ssh::b64_decode(text).ok_or(SpacesError::Invalid)?;
    if body.len() > BODY_MAX {
        return Err(SpacesError::TooLarge);
    }
    Ok((route, body))
}

/// Standard base64 with padding (the reply's `body`).
pub fn b64(bytes: &[u8]) -> String {
    let mut out = crate::ssh::b64_encode(bytes);
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// Post `body` to `route` with the linked endpoint's bearer: the HTTP
/// status and raw body of whatever Plus answered.
pub async fn post(plus: &Plus, route: Route, body: &[u8]) -> Result<(u16, Vec<u8>), SpacesError> {
    if !plus.is_linked() {
        return Err(SpacesError::NotLinked);
    }
    plus.post_bearer_raw(route.path(), body, SPACES_MINOR)
        .await
        .map_err(|e| match e {
            Failure::NotLinked => SpacesError::NotLinked,
            _ => SpacesError::Unavailable,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn input(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        v.as_object().unwrap().clone()
    }

    fn b64(n: usize) -> String {
        super::b64(&vec![0xa0; n])
    }

    #[test]
    fn every_route_maps_to_its_own_path_and_nothing_else_is_taken() {
        for (name, path) in [
            ("group", "/v1/spaces/group"),
            ("status", "/v1/spaces/status"),
            ("list", "/v1/spaces/list"),
            ("reserve", "/v1/spaces/reserve"),
            ("resolve", "/v1/spaces/resolve"),
            ("issuers", "/v1/spaces/issuers"),
        ] {
            let (route, body) = parse(&input(json!({"route": name, "body": "oA=="}))).unwrap();
            assert_eq!(route.path(), path);
            assert_eq!(body, vec![0xa0]);
        }
        for bad in ["", "Group", "group/../x", "/v1/spaces/group", "delete"] {
            let got = parse(&input(json!({"route": bad, "body": "oA=="})));
            assert_eq!(got.unwrap_err(), SpacesError::Invalid, "{bad:?}");
        }
        assert_eq!(
            parse(&input(json!({"route": 1, "body": "oA=="}))).unwrap_err(),
            SpacesError::Invalid
        );
    }

    #[test]
    fn a_missing_or_malformed_body_is_invalid() {
        for body in [json!(null), json!(5), json!("not base64!"), json!("a")] {
            let got = parse(&input(json!({"route": "list", "body": body})));
            assert_eq!(got.unwrap_err(), SpacesError::Invalid, "{body}");
        }
        assert_eq!(
            parse(&input(json!({"route": "list"}))).unwrap_err(),
            SpacesError::Invalid
        );
    }

    #[test]
    fn a_body_over_16384_bytes_is_too_large() {
        let (_, body) = parse(&input(json!({"route": "group", "body": b64(BODY_MAX)}))).unwrap();
        assert_eq!(body.len(), BODY_MAX);
        let over = parse(&input(json!({"route": "group", "body": b64(BODY_MAX + 1)})));
        assert_eq!(over.unwrap_err(), SpacesError::TooLarge);
        let huge = parse(&input(
            json!({"route": "group", "body": "A".repeat(1 << 20)}),
        ));
        assert_eq!(huge.unwrap_err(), SpacesError::TooLarge);
    }

    #[test]
    fn the_error_codes_are_fixed() {
        let codes = [
            SpacesError::Invalid,
            SpacesError::TooLarge,
            SpacesError::NotLinked,
            SpacesError::Unavailable,
        ]
        .map(SpacesError::code);
        assert_eq!(codes, ["invalid", "too_large", "not_linked", "unavailable"]);
    }
}
