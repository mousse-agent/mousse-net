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
}

impl Route {
    /// From the app's `route`; `None` for any other text.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "group" => Some(Self::Group),
            "status" => Some(Self::Status),
            "list" => Some(Self::List),
            "reserve" => Some(Self::Reserve),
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
