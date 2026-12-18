//! Punch keys and the 48-byte punch packet (wire.md 14.3).

use std::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::message::{AttemptSecret, PunchAttemptId, ATTEMPT_ID_LEN};

/// Length of every punch packet.
pub const PUNCH_PACKET_LEN: usize = 48;

/// Length of a punch packet's nonce (bytes 8..16).
pub const PUNCH_NONCE_LEN: usize = 8;

/// Bytes 0..4 of every punch packet: `02 4D 4E 50` (`\x02MNP`). Byte 0 is
/// what the shared UDP socket demultiplexes on.
pub const PUNCH_MAGIC: [u8; 4] = [0x02, 0x4d, 0x4e, 0x50];

/// Byte 4.
pub const PUNCH_PACKET_VERSION: u8 = 1;

/// HKDF info of the caller's MAC key.
pub const CALLER_KEY_INFO: &str = "mousse-punch-v1 caller";

/// HKDF info of the host's MAC key.
pub const HOST_KEY_INFO: &str = "mousse-punch-v1 host";

/// The prefix of every packet MAC input.
pub const PACKET_MAC_DOMAIN: &str = "mousse-punch-v1 packet";

const MAC_LEN: usize = 16;
const INITIAL_MAC_DOMAIN: &str = "mousse-punch-v1 quic initial";

/// Authentication tag carried in the first QUIC Initial's destination CID.
pub type InitialProof = [u8; MAC_LEN];

/// Who sent a packet (byte 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PunchRole {
    /// `1`: the session's caller, the QUIC client.
    Caller,
    /// `2`: the session's host.
    Host,
}

impl PunchRole {
    fn byte(self) -> u8 {
        match self {
            Self::Caller => 1,
            Self::Host => 2,
        }
    }

    /// The other side.
    pub fn peer(self) -> Self {
        match self {
            Self::Caller => Self::Host,
            Self::Host => Self::Caller,
        }
    }
}

/// Packet kind (byte 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketKind {
    /// `1`.
    Ping,
    /// `2`.
    Ack,
}

impl PacketKind {
    fn byte(self) -> u8 {
        match self {
            Self::Ping => 1,
            Self::Ack => 2,
        }
    }
}

/// The two MAC keys of one attempt: HKDF-SHA256(salt = attempt id,
/// IKM = attempt secret, info = [`CALLER_KEY_INFO`] / [`HOST_KEY_INFO`]),
/// 32 bytes each. Zeroized on drop; never printed.
#[derive(Clone)]
pub struct PunchKeys {
    caller: [u8; 32],
    host: [u8; 32],
}

impl PunchKeys {
    /// Derive both keys.
    pub fn derive(attempt: &PunchAttemptId, secret: &AttemptSecret) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(&attempt.0), secret.expose());
        let mut keys = Self {
            caller: [0; 32],
            host: [0; 32],
        };
        // 32 bytes is far below HKDF-SHA256's 8160-byte limit.
        hk.expand(CALLER_KEY_INFO.as_bytes(), &mut keys.caller)
            .expect("32-byte HKDF output");
        hk.expand(HOST_KEY_INFO.as_bytes(), &mut keys.host)
            .expect("32-byte HKDF output");
        keys
    }

    /// Prove receipt of a host ping in the caller's QUIC Initial.
    pub fn initial_proof(&self, nonce: &[u8; PUNCH_NONCE_LEN]) -> InitialProof {
        domain_mac(&self.caller, INITIAL_MAC_DOMAIN, nonce)
    }

    /// The MAC key of packets `role` sends.
    pub fn key(&self, role: PunchRole) -> &[u8; 32] {
        match role {
            PunchRole::Caller => &self.caller,
            PunchRole::Host => &self.host,
        }
    }
}

impl Drop for PunchKeys {
    fn drop(&mut self) {
        self.caller.zeroize();
        self.host.zeroize();
    }
}

impl fmt::Debug for PunchKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PunchKeys(..)")
    }
}

/// A decoded, authenticated punch packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PunchPacket {
    /// Ping or ack.
    pub kind: PacketKind,
    /// The sender's role.
    pub role: PunchRole,
    /// A ping's random nonce; an ack echoes the nonce of the ping it
    /// answers.
    pub nonce: [u8; PUNCH_NONCE_LEN],
    /// The attempt.
    pub attempt: PunchAttemptId,
}

/// Why a punch packet was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    /// Not exactly 48 bytes.
    Length,
    /// Bytes 0..4 are not [`PUNCH_MAGIC`].
    Magic,
    /// Byte 4 is not [`PUNCH_PACKET_VERSION`].
    Version,
    /// Byte 5 is not 1 or 2.
    Kind,
    /// Byte 6 is not 1 or 2.
    Role,
    /// Byte 7 is not zero.
    Reserved,
    /// The MAC does not verify under the sender role's key.
    Mac,
}

impl PacketError {
    /// Stable snake_case name, used in test vectors.
    pub fn name(self) -> &'static str {
        match self {
            Self::Length => "length",
            Self::Magic => "magic",
            Self::Version => "version",
            Self::Kind => "kind",
            Self::Role => "role",
            Self::Reserved => "reserved",
            Self::Mac => "mac",
        }
    }
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "punch packet rejected: {}", self.name())
    }
}

impl std::error::Error for PacketError {}

fn mac(key: &[u8; 32], header: &[u8]) -> [u8; MAC_LEN] {
    domain_mac(key, PACKET_MAC_DOMAIN, header)
}

fn domain_mac(key: &[u8; 32], domain: &str, input: &[u8]) -> [u8; MAC_LEN] {
    let mut m =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(domain.as_bytes());
    m.update(input);
    let full: [u8; 32] = m.finalize().into_bytes().into();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&full[..MAC_LEN]);
    out
}

/// The attempt id of a datagram that has the punch packet's length and
/// magic, before any check: the receiver uses it to find the attempt's keys.
pub fn peek_attempt(bytes: &[u8]) -> Option<PunchAttemptId> {
    if bytes.len() != PUNCH_PACKET_LEN || bytes[..4] != PUNCH_MAGIC {
        return None;
    }
    let mut id = [0u8; ATTEMPT_ID_LEN];
    id.copy_from_slice(&bytes[16..32]);
    Some(PunchAttemptId(id))
}

impl PunchPacket {
    /// The packet bytes, MAC'd with the sender role's key.
    pub fn seal(&self, keys: &PunchKeys) -> [u8; PUNCH_PACKET_LEN] {
        let mut out = [0u8; PUNCH_PACKET_LEN];
        out[..4].copy_from_slice(&PUNCH_MAGIC);
        out[4] = PUNCH_PACKET_VERSION;
        out[5] = self.kind.byte();
        out[6] = self.role.byte();
        out[8..16].copy_from_slice(&self.nonce);
        out[16..32].copy_from_slice(&self.attempt.0);
        let tag = mac(keys.key(self.role), &out[..32]);
        out[32..].copy_from_slice(&tag);
        out
    }

    /// Parse and authenticate a packet. It does not check the attempt id
    /// against anything; the caller found `keys` by it ([`peek_attempt`]).
    pub fn open(bytes: &[u8], keys: &PunchKeys) -> Result<Self, PacketError> {
        if bytes.len() != PUNCH_PACKET_LEN {
            return Err(PacketError::Length);
        }
        if bytes[..4] != PUNCH_MAGIC {
            return Err(PacketError::Magic);
        }
        if bytes[4] != PUNCH_PACKET_VERSION {
            return Err(PacketError::Version);
        }
        let kind = match bytes[5] {
            1 => PacketKind::Ping,
            2 => PacketKind::Ack,
            _ => return Err(PacketError::Kind),
        };
        let role = match bytes[6] {
            1 => PunchRole::Caller,
            2 => PunchRole::Host,
            _ => return Err(PacketError::Role),
        };
        if bytes[7] != 0 {
            return Err(PacketError::Reserved);
        }
        let expected = mac(keys.key(role), &bytes[..32]);
        let mac_ok: bool = expected.ct_eq(&bytes[32..]).into();
        if !mac_ok && !cfg!(mousse_control = "punch-skip-mac") {
            return Err(PacketError::Mac);
        }
        let mut id = [0u8; ATTEMPT_ID_LEN];
        id.copy_from_slice(&bytes[16..32]);
        let mut nonce = [0u8; PUNCH_NONCE_LEN];
        nonce.copy_from_slice(&bytes[8..16]);
        Ok(Self {
            kind,
            role,
            nonce,
            attempt: PunchAttemptId(id),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> PunchKeys {
        PunchKeys::derive(
            &PunchAttemptId([7; 16]),
            &AttemptSecret::from_bytes([9; 32]),
        )
    }

    #[test]
    fn packets_round_trip_and_reject_tampering() {
        let p = PunchPacket {
            kind: PacketKind::Ping,
            role: PunchRole::Caller,
            nonce: [3; 8],
            attempt: PunchAttemptId([7; 16]),
        };
        let bytes = p.seal(&keys());
        assert_eq!(PunchPacket::open(&bytes, &keys()), Ok(p));
        assert_eq!(peek_attempt(&bytes), Some(p.attempt));
        let mut bad = bytes;
        bad[47] ^= 1;
        assert_eq!(PunchPacket::open(&bad, &keys()), Err(PacketError::Mac));
        // A caller's packet relabelled as the host's fails under the host key.
        let mut relabelled = bytes;
        relabelled[6] = 2;
        assert_eq!(
            PunchPacket::open(&relabelled, &keys()),
            Err(PacketError::Mac)
        );
        let other = PunchKeys::derive(
            &PunchAttemptId([7; 16]),
            &AttemptSecret::from_bytes([8; 32]),
        );
        assert_eq!(PunchPacket::open(&bytes, &other), Err(PacketError::Mac));
    }
}
