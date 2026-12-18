//! A short id for one inner session that both ends log the same way.
//!
//! Each end exports [`CONN_ID_EXPORTER_LABEL`] from the inner TLS session
//! (step 1) and keeps the first four bytes. A TLS 1.3 exporter comes from
//! the exporter master secret, which hashes the whole handshake transcript,
//! so the caller and the host get the same value and no other session does
//! (bar a 1 in 2^32 collision, fine for matching logs). Shown as 8 lower
//! case hex digits. It names a session in logs only: never a key, never
//! checked by the peer, and it carries nothing about the session's secrets.

use std::fmt;

/// The TLS exporter label the id is taken from.
pub const CONN_ID_EXPORTER_LABEL: &str = "EXPORTER-mousse-conn-id-v1";

/// The id: the first four bytes of the exporter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConnId(pub [u8; 4]);

impl ConnId {
    /// The id from the 32-byte exporter value: its first four bytes.
    pub fn from_exporter(exporter: &[u8; 32]) -> Self {
        Self([exporter[0], exporter[1], exporter[2], exporter[3]])
    }
}

impl fmt::Display for ConnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shown_as_eight_hex_digits() {
        let mut e = [0x11u8; 32];
        e[..4].copy_from_slice(&[0x0a, 0xbc, 0x00, 0xff]);
        let id = ConnId::from_exporter(&e);
        assert_eq!(id.to_string(), "0abc00ff");
        assert_eq!(ConnId::default().to_string(), "00000000");
    }
}
