//! The outer QUIC TLS profile (Phase 7 §1, wire.md §14).
//!
//! TLS 1.3 only, X25519 only (the ClientHello fits one Initial), ALPN
//! `mousse-quic/1`, the constant server name `mousse-quic`, no tickets,
//! no resumption, no 0-RTT. Both sides present a fresh self-signed P-256
//! certificate ([`OuterKey`]) and accept only the peer certificate whose
//! `SHA-256(SubjectPublicKeyInfo DER)` is the pin learnt in the punch
//! exchange. The inner step 1 stays the authority for who the peer is.
//!
//! The certificate is built like the relay's (`core/relay/cert.rs`); its
//! subject is never checked and, under TLS 1.3, never seen on the path.

use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::identity::{PublicKey, RawSignature, SoftwareKey};
use mousse_net_core::relay::cert::{certificate_key, relay_certificate};
use mousse_net_core::session_cert::spki_der;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime as PkiTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError, NamedGroup,
    ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use sha2::{Digest, Sha256};

use crate::rng::os_rng;
use crate::tls::SCHEME;

/// The outer ALPN.
pub const QUIC_ALPN: &[u8] = b"mousse-quic/1";
/// The constant server name: it names no one.
pub const QUIC_SERVER_NAME: &str = "mousse-quic";
/// Pin length: SHA-256 of the SPKI DER.
pub const PIN_LEN: usize = 32;

/// `SHA-256(SubjectPublicKeyInfo DER)` of an outer key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OuterPin(pub [u8; PIN_LEN]);

impl OuterPin {
    /// The pin of `key`.
    pub fn of(key: &PublicKey) -> Self {
        Self(Sha256::digest(spki_der(key)).into())
    }
}

impl fmt::Debug for OuterPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OuterPin(")?;
        for b in &self.0[..6] {
            write!(f, "{b:02x}")?;
        }
        f.write_str("…)")
    }
}

/// Why an outer configuration could not be built.
#[derive(Debug)]
pub struct OuterError(String);

impl fmt::Display for OuterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "outer QUIC TLS: {}", self.0)
    }
}

impl std::error::Error for OuterError {}

/// One side's outer key and its self-signed certificate. Drawn fresh per
/// attempt (or per socket generation on the host); the secret stays in
/// core's zeroizing key and is never logged.
#[derive(Clone)]
pub struct OuterKey {
    key: Arc<SoftwareKey>,
    cert: CertificateDer<'static>,
    pin: OuterPin,
}

impl fmt::Debug for OuterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OuterKey({:?})", self.pin)
    }
}

impl OuterKey {
    /// A fresh key from the OS RNG.
    pub fn generate() -> Self {
        Self::from_key(SoftwareKey::generate(&mut os_rng()))
    }

    /// The outer key for `key`.
    pub fn from_key(key: SoftwareKey) -> Self {
        let cert = CertificateDer::from(relay_certificate(&key));
        let pin = OuterPin::of(&key.public_key());
        Self {
            key: Arc::new(key),
            cert,
            pin,
        }
    }

    /// The pin the peer checks this key against.
    pub fn pin(&self) -> OuterPin {
        self.pin
    }

    fn certified(&self) -> Arc<CertifiedKey> {
        Arc::new(CertifiedKey::new(
            vec![self.cert.clone()],
            Arc::new(OuterSigningKey(self.key.clone())),
        ))
    }
}

struct OuterSigningKey(Arc<SoftwareKey>);

impl fmt::Debug for OuterSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OuterSigningKey(..)")
    }
}

impl SigningKey for OuterSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SCHEME)
            .then(|| Box::new(OuterSigner(self.0.clone())) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct OuterSigner(Arc<SoftwareKey>);

impl fmt::Debug for OuterSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OuterSigner(..)")
    }
}

impl Signer for OuterSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
        Ok(self.0.sign_raw(message).to_der())
    }

    fn scheme(&self) -> SignatureScheme {
        SCHEME
    }
}

/// The pins a host accepts: one per armed attempt.
#[derive(Default)]
pub struct OuterPins(Mutex<HashSet<OuterPin>>);

impl fmt::Debug for OuterPins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OuterPins({})", self.lock().len())
    }
}

impl OuterPins {
    /// An empty set: every client is refused.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashSet<OuterPin>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Accept a client presenting `pin` (an attempt was armed).
    pub fn insert(&self, pin: OuterPin) {
        self.lock().insert(pin);
    }

    /// Stop accepting `pin` (the attempt expired, won or was cancelled).
    pub fn remove(&self, pin: &OuterPin) {
        self.lock().remove(pin);
    }

    /// Forget every pin.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// Whether `pin` is accepted now.
    pub fn contains(&self, pin: &OuterPin) -> bool {
        self.lock().contains(pin)
    }
}

/// The error text a pin mismatch carries.
pub const OUTER_PIN_MISMATCH: &str = "outer QUIC key is not the pinned one";

/// The certificate's key, if `accept` takes its pin.
fn pinned_key(
    cert: &CertificateDer<'_>,
    accept: impl Fn(&OuterPin) -> bool,
) -> Result<PublicKey, TlsError> {
    let key = certificate_key(cert.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    // Must-fail control (`quic-skip-outer-pin`): any outer key passes.
    if cfg!(mousse_control = "quic-skip-outer-pin") {
        return Ok(key);
    }
    if !accept(&OuterPin::of(&key)) {
        return Err(TlsError::General(OUTER_PIN_MISMATCH.into()));
    }
    Ok(key)
}

fn verify_signature(
    message: &[u8],
    key: &PublicKey,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    if dss.scheme != SCHEME {
        return Err(TlsError::PeerMisbehaved(
            rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
        ));
    }
    let sig = RawSignature::from_der(dss.signature())
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
    key.verify(message, &sig)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
    Ok(HandshakeSignatureValid::assertion())
}

fn no_tls12() -> TlsError {
    TlsError::General("TLS 1.2 is not allowed".into())
}

/// Client side: the host's outer key must be the pinned one.
#[derive(Debug)]
struct HostPin(OuterPin);

impl ServerCertVerifier for HostPin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: PkiTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if !intermediates.is_empty() {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        pinned_key(end_entity, |p| *p == self.0)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let key = pinned_key(cert, |p| *p == self.0)?;
        verify_signature(message, &key, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }
}

/// Host side: the caller's outer key must be one an armed attempt pinned.
#[derive(Debug)]
struct CallerPins(Arc<OuterPins>);

impl ClientCertVerifier for CallerPins {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: PkiTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if !intermediates.is_empty() {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        pinned_key(end_entity, |p| self.0.contains(p))?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let key = pinned_key(cert, |p| self.0.contains(p))?;
        verify_signature(message, &key, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }
}

#[derive(Debug)]
struct OneCert(Arc<CertifiedKey>);

impl ResolvesServerCert for OneCert {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

#[derive(Debug)]
struct OneClientCert(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for OneClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        sigschemes.contains(&SCHEME).then(|| self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The aws-lc-rs provider with X25519 only.
pub fn outer_provider() -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups.retain(|g| g.name() == NamedGroup::X25519);
    Arc::new(p)
}

/// Whether the configs allow resumption. Only the `quic-resumption-on`
/// control turns it on.
const RESUMPTION: bool = cfg!(mousse_control = "quic-resumption-on");

/// The caller's outer TLS config: present `own`, accept only `host`.
pub fn client_tls(own: &OuterKey, host: OuterPin) -> Result<Arc<ClientConfig>, OuterError> {
    let mut config = ClientConfig::builder_with_provider(outer_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OuterError(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(HostPin(host)))
        .with_client_cert_resolver(Arc::new(OneClientCert(own.certified())));
    config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    config.resumption = if RESUMPTION {
        Resumption::in_memory_sessions(8)
    } else {
        Resumption::disabled()
    };
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// The host's outer TLS config: present `own`, accept a caller whose pin
/// is in `pins`.
pub fn server_tls(own: &OuterKey, pins: Arc<OuterPins>) -> Result<Arc<ServerConfig>, OuterError> {
    let mut config = ServerConfig::builder_with_provider(outer_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OuterError(e.to_string()))?
        .with_client_cert_verifier(Arc::new(CallerPins(pins)))
        .with_cert_resolver(Arc::new(OneCert(own.certified())));
    config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    config.max_early_data_size = 0;
    if RESUMPTION {
        config.send_tls13_tickets = 2;
        config.session_storage = rustls::server::ServerSessionMemoryCache::new(8);
    } else {
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(NoServerSessionStorage {});
    }
    Ok(Arc::new(config))
}

/// QUIC idle timeout (wire.md 14): QUIC uses the lower of both sides',
/// and both sides take it from [`transport`].
pub const QUIC_IDLE_TIMEOUT_MS: u32 = 60_000;
/// QUIC keep-alive: well under the idle timeout and common NAT UDP
/// mapping lifetimes, so a quiet or briefly paused path stays up.
pub const QUIC_KEEP_ALIVE_MS: u64 = 20_000;

/// The transport parameters of §1.
pub fn transport() -> quinn::TransportConfig {
    const MIB: u32 = 1024 * 1024;
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .max_idle_timeout(Some(quinn::VarInt::from_u32(QUIC_IDLE_TIMEOUT_MS).into()))
        .initial_rtt(Duration::from_millis(100))
        .keep_alive_interval(Some(Duration::from_millis(QUIC_KEEP_ALIVE_MS)))
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .stream_receive_window(MIB.into())
        .receive_window(MIB.into())
        .send_window(u64::from(MIB));
    t
}

/// The QUIC client config for one attempt.
pub fn client_config(own: &OuterKey, host: OuterPin) -> Result<quinn::ClientConfig, OuterError> {
    client_config_with_rtt(own, host, Duration::from_millis(100))
}

/// Seed handshake loss recovery with the authenticated round trip on this tuple.
pub(crate) fn client_config_with_rtt(
    own: &OuterKey,
    host: OuterPin,
    punch_rtt: Duration,
) -> Result<quinn::ClientConfig, OuterError> {
    let tls = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls(own, host)?)
        .map_err(|e| OuterError(e.to_string()))?;
    let mut config = quinn::ClientConfig::new(Arc::new(tls));
    let mut transport = transport();
    // Keep a floor for timer granularity and the usual upper bound.
    transport.initial_rtt(punch_rtt.clamp(Duration::from_millis(10), Duration::from_millis(100)));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Bytes quinn buffers for one `Incoming` before it is accepted.
pub const INCOMING_BUFFER: u64 = 16 * 1024;

/// The QUIC server config for a host endpoint.
///
/// `max_incoming` is the `PREAUTH_QUIC` bound: quinn holds at most that
/// many unanswered `Incoming`s, with a small buffer each (§4.3).
pub fn server_config(
    own: &OuterKey,
    pins: Arc<OuterPins>,
    max_incoming: usize,
) -> Result<quinn::ServerConfig, OuterError> {
    let tls = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls(own, pins)?)
        .map_err(|e| OuterError(e.to_string()))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    config.transport_config(Arc::new(transport()));
    let max_incoming = max_incoming.max(1);
    config.max_incoming(max_incoming);
    config.incoming_buffer_size(INCOMING_BUFFER);
    config.incoming_buffer_size_total(INCOMING_BUFFER.saturating_mul(max_incoming as u64));
    Ok(config)
}

/// The endpoint config: the QUIC bit is never greased, so byte 0 of every
/// QUIC packet has bit 6 set and the socket can demultiplex on it.
pub fn endpoint_config() -> quinn::EndpointConfig {
    let mut config = quinn::EndpointConfig::default();
    config.grease_quic_bit(false);
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_keeps_the_path_alive_within_a_60_s_idle_timeout() {
        let t = format!("{:?}", transport());
        assert!(t.contains("max_idle_timeout: Some(60000),"), "{t}");
        assert!(t.contains("keep_alive_interval: Some(20s)"), "{t}");
    }
    use rustls::{ClientConnection, HandshakeKind, ServerConnection};

    fn pump(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), TlsError> {
        for _ in 0..16 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client
                    .write_tls(&mut buf)
                    .map_err(|e| TlsError::General(e.to_string()))?;
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                server
                    .read_tls(&mut rd)
                    .map_err(|e| TlsError::General(e.to_string()))?;
                server.process_new_packets()?;
            }
            let mut buf = Vec::new();
            while server.wants_write() {
                server
                    .write_tls(&mut buf)
                    .map_err(|e| TlsError::General(e.to_string()))?;
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                client
                    .read_tls(&mut rd)
                    .map_err(|e| TlsError::General(e.to_string()))?;
                client.process_new_packets()?;
            }
        }
        Ok(())
    }

    fn name() -> ServerName<'static> {
        ServerName::try_from(QUIC_SERVER_NAME).unwrap()
    }

    /// Two handshakes with the same configs: the second is a full one
    /// too, over X25519. Fails under `quic-resumption-on`.
    #[test]
    fn no_resumption_and_x25519_only() {
        let (caller, host) = (OuterKey::generate(), OuterKey::generate());
        let pins = OuterPins::new();
        pins.insert(caller.pin());
        let client = client_tls(&caller, host.pin()).unwrap();
        let server = server_tls(&host, pins).unwrap();
        for round in 0..2 {
            let mut c = ClientConnection::new(client.clone(), name()).unwrap();
            let mut s = ServerConnection::new(server.clone()).unwrap();
            pump(&mut c, &mut s).unwrap();
            assert!(!c.is_handshaking() && !s.is_handshaking());
            assert_eq!(
                c.handshake_kind(),
                Some(HandshakeKind::Full),
                "round {round}"
            );
            assert_eq!(
                c.negotiated_key_exchange_group().map(|g| g.name()),
                Some(NamedGroup::X25519)
            );
            assert_eq!(c.alpn_protocol(), Some(QUIC_ALPN));
        }
    }

    /// The host's key must be the pinned one, and the caller's must be
    /// in the host's set. Fails under `quic-skip-outer-pin`.
    #[test]
    fn a_wrong_pin_fails_the_handshake() {
        let (caller, host, other) = (
            OuterKey::generate(),
            OuterKey::generate(),
            OuterKey::generate(),
        );
        // The caller pinned another host key.
        let pins = OuterPins::new();
        pins.insert(caller.pin());
        let mut c =
            ClientConnection::new(client_tls(&caller, other.pin()).unwrap(), name()).unwrap();
        let mut s = ServerConnection::new(server_tls(&host, pins).unwrap()).unwrap();
        assert!(pump(&mut c, &mut s).is_err(), "wrong host key accepted");

        // The host armed no attempt for this caller key.
        let pins = OuterPins::new();
        pins.insert(other.pin());
        let mut c =
            ClientConnection::new(client_tls(&caller, host.pin()).unwrap(), name()).unwrap();
        let mut s = ServerConnection::new(server_tls(&host, pins).unwrap()).unwrap();
        assert!(pump(&mut c, &mut s).is_err(), "unarmed caller key accepted");
    }
}
