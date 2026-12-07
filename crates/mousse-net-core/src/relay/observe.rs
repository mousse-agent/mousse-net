//! Relay UDP observation (spec `relay.md` section 15, protocol version 2).
//!
//! A leg of an admitted `CALL` circuit on a version 2 connection gets a
//! fresh 32-byte observe secret in `SPLICED`. From it both ends derive a
//! token id and a MAC key. The client sends a 64-byte probe to the relay's
//! UDP port; the relay answers with a 64-byte response naming the probe's
//! source address, MAC'd under the same key. Pure: no sockets here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Size of a probe and of a response.
pub const OBSERVE_DATAGRAM_LEN: usize = 64;
/// Probe magic, `\x01MNO`.
pub const PROBE_MAGIC: [u8; 4] = [0x01, 0x4d, 0x4e, 0x4f];
/// Response magic, `\x01MNR`.
pub const RESPONSE_MAGIC: [u8; 4] = [0x01, 0x4d, 0x4e, 0x52];
/// Datagram format version.
pub const OBSERVE_VERSION: u8 = 1;
/// Probe type.
pub const PROBE_TYPE: u8 = 1;
/// Response type.
pub const RESPONSE_TYPE: u8 = 2;
/// HKDF info for the token id.
pub const TOKEN_ID_INFO: &[u8] = b"mousse-relay-observe-v1 id";
/// HKDF info for the MAC key.
pub const MAC_KEY_INFO: &[u8] = b"mousse-relay-observe-v1 mac";
/// MAC domain of a probe.
pub const PROBE_DOMAIN: &[u8] = b"mousse-relay-observe-v1 probe";
/// MAC domain of a response.
pub const RESPONSE_DOMAIN: &[u8] = b"mousse-relay-observe-v1 response";
/// The per-token refill interval after the burst (fixed).
pub const OBSERVE_TOKEN_REFILL_MS: u64 = 2_000;

/// The 32-byte observe secret of one leg. Zeroized on drop, never printed.
#[derive(Clone)]
pub struct ObserveSecret([u8; 32]);

impl Drop for ObserveSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ObserveSecret {
    /// Wrap secret bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes, for encoding `SPLICED` only.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// The token id and MAC key derived from this secret.
    pub fn keys(&self) -> ObserveKeys {
        let hk = Hkdf::<Sha256>::new(None, &self.0);
        let mut id = [0u8; 16];
        let mut mac_key = MacKey([0u8; 32]);
        // Both lengths are far below HKDF-SHA256's 8160-byte maximum.
        let _ = hk.expand(TOKEN_ID_INFO, &mut id);
        let _ = hk.expand(MAC_KEY_INFO, &mut mac_key.0);
        ObserveKeys {
            token_id: id,
            mac_key,
        }
    }
}

impl PartialEq for ObserveSecret {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for ObserveSecret {}

impl core::fmt::Debug for ObserveSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ObserveSecret(..)")
    }
}

/// The MAC key of one leg. Zeroized on drop, never printed.
#[derive(Clone)]
pub struct MacKey([u8; 32]);

impl Drop for MacKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl MacKey {
    /// The key bytes (vectors only).
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    fn tag(&self, domain: &[u8], body: &[u8]) -> [u8; 16] {
        let Ok(mut m) = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0) else {
            unreachable!("HMAC takes any key length")
        };
        m.update(domain);
        m.update(body);
        let full = m.finalize().into_bytes();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}

impl core::fmt::Debug for MacKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MacKey(..)")
    }
}

/// What both ends derive from an [`ObserveSecret`].
#[derive(Clone, Debug)]
pub struct ObserveKeys {
    /// Names the leg in a probe; not secret.
    pub token_id: [u8; 16],
    /// Authenticates probe and response.
    pub mac_key: MacKey,
}

/// Build a probe for `keys` with a fresh random `nonce` (client side).
pub fn build_probe(keys: &ObserveKeys, nonce: &[u8; 16]) -> [u8; OBSERVE_DATAGRAM_LEN] {
    let mut p = [0u8; OBSERVE_DATAGRAM_LEN];
    p[0..4].copy_from_slice(&PROBE_MAGIC);
    p[4] = OBSERVE_VERSION;
    p[5] = PROBE_TYPE;
    p[8..24].copy_from_slice(&keys.token_id);
    p[24..40].copy_from_slice(nonce);
    let tag = keys.mac_key.tag(PROBE_DOMAIN, &p[..48]);
    p[48..].copy_from_slice(&tag);
    p
}

/// A probe whose layout is valid; its MAC is not checked yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeHeader {
    /// Token id.
    pub token_id: [u8; 16],
    /// Nonce to echo.
    pub nonce: [u8; 16],
}

/// Read a probe's layout: size, magic, version, type and zero bytes. `None`
/// for anything else (the relay drops it silently).
pub fn parse_probe(bytes: &[u8]) -> Option<ProbeHeader> {
    let p: &[u8; OBSERVE_DATAGRAM_LEN] = bytes.try_into().ok()?;
    if p[0..4] != PROBE_MAGIC
        || p[4] != OBSERVE_VERSION
        || p[5] != PROBE_TYPE
        || p[6..8] != [0, 0]
        || p[40..48] != [0; 8]
    {
        return None;
    }
    let mut token_id = [0u8; 16];
    let mut nonce = [0u8; 16];
    token_id.copy_from_slice(&p[8..24]);
    nonce.copy_from_slice(&p[24..40]);
    Some(ProbeHeader { token_id, nonce })
}

/// Whether a probe's MAC is right under `mac_key`.
pub fn probe_mac_ok(mac_key: &MacKey, bytes: &[u8; OBSERVE_DATAGRAM_LEN]) -> bool {
    let tag = mac_key.tag(PROBE_DOMAIN, &bytes[..48]);
    tag.ct_eq(&bytes[48..]).into()
}

/// The address a response reports: an IPv4-mapped IPv6 source as IPv4.
pub fn reported(source: SocketAddr) -> SocketAddr {
    match source.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), source.port()),
            None => source,
        },
        IpAddr::V4(_) => source,
    }
}

/// Build the response to a probe with `nonce` from `source` (relay side).
pub fn build_response(
    mac_key: &MacKey,
    nonce: &[u8; 16],
    source: SocketAddr,
) -> [u8; OBSERVE_DATAGRAM_LEN] {
    let mut r = [0u8; OBSERVE_DATAGRAM_LEN];
    r[0..4].copy_from_slice(&RESPONSE_MAGIC);
    r[4] = OBSERVE_VERSION;
    r[5] = RESPONSE_TYPE;
    r[8..24].copy_from_slice(nonce);
    let source = reported(source);
    match source.ip() {
        IpAddr::V4(v4) => {
            r[24] = 4;
            r[25..29].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            r[24] = 6;
            r[25..41].copy_from_slice(&v6.octets());
        }
    }
    r[41..43].copy_from_slice(&source.port().to_be_bytes());
    let tag = mac_key.tag(RESPONSE_DOMAIN, &r[..48]);
    r[48..].copy_from_slice(&tag);
    r
}

/// Why the client rejected a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserveError {
    /// Not 64 bytes, or bad magic, version, type, family or zero bytes.
    Malformed,
    /// The echoed nonce is not this probe's.
    WrongNonce,
    /// The MAC does not check.
    BadMac,
}

impl core::fmt::Display for ObserveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed observe response",
            Self::WrongNonce => "observe response for another probe",
            Self::BadMac => "observe response MAC does not check",
        })
    }
}

impl std::error::Error for ObserveError {}

/// Check a response to the probe sent with `nonce` and return the address
/// the relay saw (client side).
pub fn verify_response(
    keys: &ObserveKeys,
    nonce: &[u8; 16],
    bytes: &[u8],
) -> Result<SocketAddr, ObserveError> {
    let r: &[u8; OBSERVE_DATAGRAM_LEN] = bytes.try_into().map_err(|_| ObserveError::Malformed)?;
    if r[0..4] != RESPONSE_MAGIC
        || r[4] != OBSERVE_VERSION
        || r[5] != RESPONSE_TYPE
        || r[6..8] != [0, 0]
        || r[43..48] != [0; 5]
    {
        return Err(ObserveError::Malformed);
    }
    let ip = match r[24] {
        4 if r[29..41] == [0; 12] => IpAddr::V4(Ipv4Addr::new(r[25], r[26], r[27], r[28])),
        6 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&r[25..41]);
            let v6 = Ipv6Addr::from(o);
            if v6.to_ipv4_mapped().is_some() {
                return Err(ObserveError::Malformed);
            }
            IpAddr::V6(v6)
        }
        _ => return Err(ObserveError::Malformed),
    };
    // Must-fail control (phase7.relay `observe-skip-mac`): any well-formed
    // response is believed.
    if !cfg!(mousse_control = "observe-skip-mac") {
        let tag = keys.mac_key.tag(RESPONSE_DOMAIN, &r[..48]);
        if !bool::from(tag.ct_eq(&r[48..])) {
            return Err(ObserveError::BadMac);
        }
    }
    if !bool::from(r[8..24].ct_eq(nonce)) {
        return Err(ObserveError::WrongNonce);
    }
    Ok(SocketAddr::new(ip, u16::from_be_bytes([r[41], r[42]])))
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    fn keys() -> ObserveKeys {
        ObserveSecret::from_bytes([7; 32]).keys()
    }

    #[test]
    fn probe_round_trips_and_response_verifies() {
        let k = keys();
        let p = build_probe(&k, &[9; 16]);
        let h = parse_probe(&p).unwrap();
        assert_eq!(h.token_id, k.token_id);
        assert!(probe_mac_ok(&k.mac_key, &p));
        let src: SocketAddr = "[::ffff:198.51.100.7]:4433".parse().unwrap();
        let r = build_response(&k.mac_key, &h.nonce, src);
        assert_eq!(r[24], 4);
        assert_eq!(
            verify_response(&k, &[9; 16], &r),
            Ok("198.51.100.7:4433".parse().unwrap())
        );
        assert_eq!(
            verify_response(&k, &[8; 16], &r),
            Err(ObserveError::WrongNonce)
        );
    }

    #[test]
    fn a_response_under_another_key_is_refused() {
        let k = keys();
        let other = ObserveSecret::from_bytes([8; 32]).keys();
        let src: SocketAddr = "[2001:db8::1]:9".parse().unwrap();
        let forged = build_response(&other.mac_key, &[9; 16], src);
        // Fails under observe-skip-mac.
        assert_eq!(
            verify_response(&k, &[9; 16], &forged),
            Err(ObserveError::BadMac)
        );
    }

    #[test]
    fn malformed_probes_are_dropped() {
        let k = keys();
        let p = build_probe(&k, &[9; 16]);
        assert!(parse_probe(&p[..63]).is_none());
        for i in [0, 4, 5, 6, 40, 47] {
            let mut bad = p;
            bad[i] ^= 0x10;
            assert!(parse_probe(&bad).is_none(), "byte {i}");
        }
    }
}
