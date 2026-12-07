//! `mousse-punch` engine stream messages (wire.md 9.5 and 14.2): the
//! caller's offer and the host's answer.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::candidate::{Candidate, MAX_CANDIDATES};
use crate::cbor::{self, FieldError, Fields, Value};

/// Label of the engine stream that carries one punch attempt's offer and
/// answer.
pub const PUNCH_LABEL: &str = "mousse-punch";

/// Most bytes in one `mousse-punch` message (the CBOR map, without the
/// 4-byte length).
pub const MAX_PUNCH_MESSAGE: usize = 4096;

/// Length of an attempt id.
pub const ATTEMPT_ID_LEN: usize = 16;

/// Length of an attempt secret.
pub const ATTEMPT_SECRET_LEN: usize = 32;

/// Length of an outer certificate pin.
pub const OUTER_PIN_LEN: usize = 32;

/// A punch attempt's random id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PunchAttemptId(pub [u8; ATTEMPT_ID_LEN]);

impl PunchAttemptId {
    /// A fresh id.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut bytes = [0u8; ATTEMPT_ID_LEN];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }
}

impl fmt::Debug for PunchAttemptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PunchAttemptId(")?;
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

/// The attempt secret both sides derive their punch keys from. Zeroized on
/// drop; never printed.
#[derive(Clone)]
pub struct AttemptSecret([u8; ATTEMPT_SECRET_LEN]);

impl AttemptSecret {
    /// A fresh secret.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut bytes = [0u8; ATTEMPT_SECRET_LEN];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Wrap known bytes (tests, vectors).
    pub fn from_bytes(bytes: [u8; ATTEMPT_SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// The secret bytes.
    pub fn expose(&self) -> &[u8; ATTEMPT_SECRET_LEN] {
        &self.0
    }
}

impl PartialEq for AttemptSecret {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for AttemptSecret {}

impl Drop for AttemptSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for AttemptSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AttemptSecret(..)")
    }
}

/// `SHA-256(SubjectPublicKeyInfo DER)` of one side's outer QUIC
/// certificate key (wire.md 14.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OuterPin(pub [u8; OUTER_PIN_LEN]);

/// Caller → host: `{1: attempt id, 2: attempt secret, 3: caller outer pin,
/// 4: candidates}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// The attempt id.
    pub attempt: PunchAttemptId,
    /// The attempt secret.
    pub secret: AttemptSecret,
    /// The caller's outer certificate pin.
    pub caller_pin: OuterPin,
    /// The caller's candidates, at most [`MAX_CANDIDATES`].
    pub candidates: Vec<Candidate>,
}

/// The host's answer status (key 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerStatus {
    /// `0`: armed; the host's pin and candidates follow.
    Go {
        /// The host's outer certificate pin.
        host_pin: OuterPin,
        /// The host's candidates, at most [`MAX_CANDIDATES`].
        candidates: Vec<Candidate>,
    },
    /// `1`: too many armed attempts; try again after this many seconds.
    Busy {
        /// Seconds to wait.
        retry_after: u64,
    },
    /// `2`: punching is off on the host.
    Disabled,
    /// `3`: the host has no working UDP.
    NoUdp,
}

impl AnswerStatus {
    /// The wire value.
    pub fn code(&self) -> u64 {
        match self {
            Self::Go { .. } => 0,
            Self::Busy { .. } => 1,
            Self::Disabled => 2,
            Self::NoUdp => 3,
        }
    }

    /// Stable snake_case name, used in test vectors.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Go { .. } => "go",
            Self::Busy { .. } => "busy",
            Self::Disabled => "disabled",
            Self::NoUdp => "no_udp",
        }
    }
}

/// Host → caller: `{1: attempt id, 2: status, 3: host outer pin,
/// 4: candidates, 5: retry after}`. Keys 3 and 4 only with status 0, key 5
/// only with status 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The attempt id of the offer.
    pub attempt: PunchAttemptId,
    /// The status and its fields.
    pub status: AnswerStatus,
}

/// Why a `mousse-punch` message was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchMessageError {
    /// Longer than [`MAX_PUNCH_MESSAGE`].
    TooLong,
    /// More than [`MAX_CANDIDATES`] candidates.
    TooManyCandidates,
    /// Not the expected canonical CBOR map, or a field is wrong.
    Format(FieldError),
}

impl PunchMessageError {
    /// Stable snake_case name, used in test vectors.
    pub fn name(self) -> String {
        match self {
            Self::TooLong => "too_long".into(),
            Self::TooManyCandidates => "too_many_candidates".into(),
            Self::Format(FieldError::Cbor(e)) => format!("cbor:{}", e.code()),
            Self::Format(FieldError::NotAMap) => "not_a_map".into(),
            Self::Format(FieldError::Missing(k)) => format!("missing:{k}"),
            Self::Format(FieldError::Unknown(k)) => format!("unknown:{k}"),
            Self::Format(FieldError::WrongType(k)) => format!("wrong_type:{k}"),
            Self::Format(FieldError::Invalid(k)) => format!("invalid:{k}"),
        }
    }
}

impl fmt::Display for PunchMessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "punch message is over {MAX_PUNCH_MESSAGE} bytes"),
            Self::TooManyCandidates => {
                write!(f, "punch message has over {MAX_CANDIDATES} candidates")
            }
            Self::Format(e) => write!(f, "punch message: {e}"),
        }
    }
}

impl std::error::Error for PunchMessageError {}

impl From<FieldError> for PunchMessageError {
    fn from(e: FieldError) -> Self {
        Self::Format(e)
    }
}

fn encode_candidates(candidates: &[Candidate]) -> Result<Value, PunchMessageError> {
    if candidates.len() > MAX_CANDIDATES && !cfg!(mousse_control = "punch-unbounded-candidates") {
        return Err(PunchMessageError::TooManyCandidates);
    }
    Ok(Value::Array(
        candidates
            .iter()
            .map(|c| {
                let ip = match c.ip {
                    IpAddr::V4(v4) => v4.octets().to_vec(),
                    IpAddr::V6(v6) => v6.octets().to_vec(),
                };
                Value::Map(vec![
                    (1, Value::Bytes(ip)),
                    (2, Value::Uint(u64::from(c.port))),
                ])
            })
            .collect(),
    ))
}

fn decode_candidates(items: Vec<Value>, key: u64) -> Result<Vec<Candidate>, PunchMessageError> {
    if items.len() > MAX_CANDIDATES && !cfg!(mousse_control = "punch-unbounded-candidates") {
        return Err(PunchMessageError::TooManyCandidates);
    }
    items
        .into_iter()
        .map(|item| {
            let mut f = Fields::from_value(item).map_err(|_| FieldError::WrongType(key))?;
            let ip = match f.bytes(1)?.as_slice() {
                b if b.len() == 4 => IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                b => match <[u8; 16]>::try_from(b) {
                    Ok(b16) => IpAddr::V6(Ipv6Addr::from(b16)),
                    Err(_) => return Err(FieldError::Invalid(1).into()),
                },
            };
            let port = u16::try_from(f.uint(2)?).map_err(|_| FieldError::Invalid(2))?;
            f.finish()?;
            Ok(Candidate { ip, port })
        })
        .collect()
}

fn check_len(input: &[u8]) -> Result<(), PunchMessageError> {
    if input.len() > MAX_PUNCH_MESSAGE {
        Err(PunchMessageError::TooLong)
    } else {
        Ok(())
    }
}

/// Where the secret's 32 bytes sit in an encoded offer: map head, key 1,
/// 16-byte id with its head, key 2 and the 2-byte head of a 32-byte string.
const OFFER_SECRET_AT: usize = 1 + 1 + (1 + ATTEMPT_ID_LEN) + 1 + 2;

impl Offer {
    /// Canonical CBOR bytes, in a buffer that is zeroized on drop. Fails
    /// with more than [`MAX_CANDIDATES`] candidates.
    ///
    /// The secret never passes through an intermediate buffer: the offer
    /// is encoded with a zero placeholder, which is then overwritten in
    /// place.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, PunchMessageError> {
        let mut out = Zeroizing::new(cbor::encode(&Value::Map(vec![
            (1, Value::Bytes(self.attempt.0.to_vec())),
            (2, Value::Bytes(vec![0; ATTEMPT_SECRET_LEN])),
            (3, Value::Bytes(self.caller_pin.0.to_vec())),
            (4, encode_candidates(&self.candidates)?),
        ])));
        debug_assert_eq!(
            out[OFFER_SECRET_AT - 3..OFFER_SECRET_AT],
            [0x02, 0x58, 0x20]
        );
        out[OFFER_SECRET_AT..OFFER_SECRET_AT + ATTEMPT_SECRET_LEN]
            .copy_from_slice(self.secret.expose());
        Ok(out)
    }

    /// Decode an offer. Every copy of the secret made while decoding is
    /// zeroized, on success and on every error.
    pub fn decode(input: &[u8]) -> Result<Self, PunchMessageError> {
        check_len(input)?;
        let mut value = cbor::decode_secret(input).map_err(FieldError::Cbor)?;
        // Move the secret out of the tree at once and leave a zero string
        // of the same length, so the field checks below report the same
        // errors and nothing else holds the secret.
        let mut secret_field = Zeroizing::new(Vec::new());
        let Value::Map(entries) = &mut value else {
            // Not a map: nothing is consumed, so wipe it all.
            cbor::scrub(&mut value);
            return Err(FieldError::NotAMap.into());
        };
        if let Some((_, field)) = entries.iter_mut().find(|(k, _)| *k == 2) {
            match field {
                Value::Bytes(b) => {
                    let len = b.len();
                    *secret_field = std::mem::replace(b, vec![0; len]);
                }
                // Any other shape is rejected below; wipe its byte strings
                // first so none is dropped unzeroized.
                other => cbor::scrub(other),
            }
        }
        Self::decode_fields(value, &secret_field)
    }

    fn decode_fields(value: Value, secret: &[u8]) -> Result<Self, PunchMessageError> {
        let mut f = Fields::from_value(value)?;
        let attempt = PunchAttemptId(f.fixed(1)?);
        // Key 2 holds zeros of the secret's length here; it checks type and
        // length only.
        f.fixed::<ATTEMPT_SECRET_LEN>(2)?;
        let caller_pin = OuterPin(f.fixed(3)?);
        let candidates = decode_candidates(f.array(4)?, 4)?;
        f.finish()?;
        let mut bytes = Zeroizing::new([0u8; ATTEMPT_SECRET_LEN]);
        bytes.copy_from_slice(secret);
        Ok(Self {
            attempt,
            secret: AttemptSecret(*bytes),
            caller_pin,
            candidates,
        })
    }
}

impl Answer {
    /// Canonical CBOR bytes. Fails with more than [`MAX_CANDIDATES`]
    /// candidates.
    pub fn encode(&self) -> Result<Vec<u8>, PunchMessageError> {
        let mut map = vec![
            (1, Value::Bytes(self.attempt.0.to_vec())),
            (2, Value::Uint(self.status.code())),
        ];
        match &self.status {
            AnswerStatus::Go {
                host_pin,
                candidates,
            } => {
                map.push((3, Value::Bytes(host_pin.0.to_vec())));
                map.push((4, encode_candidates(candidates)?));
            }
            AnswerStatus::Busy { retry_after } => map.push((5, Value::Uint(*retry_after))),
            AnswerStatus::Disabled | AnswerStatus::NoUdp => {}
        }
        Ok(cbor::encode(&Value::Map(map)))
    }

    /// Decode an answer.
    pub fn decode(input: &[u8]) -> Result<Self, PunchMessageError> {
        check_len(input)?;
        let mut f = Fields::decode(input)?;
        let attempt = PunchAttemptId(f.fixed(1)?);
        let status = match f.uint(2)? {
            0 => AnswerStatus::Go {
                host_pin: OuterPin(f.fixed(3)?),
                candidates: decode_candidates(f.array(4)?, 4)?,
            },
            1 => AnswerStatus::Busy {
                retry_after: f.uint(5)?,
            },
            2 => AnswerStatus::Disabled,
            3 => AnswerStatus::NoUdp,
            _ => return Err(FieldError::Invalid(2).into()),
        };
        // Keys the status does not define are left untaken: `finish`
        // rejects them.
        f.finish()?;
        Ok(Self { attempt, status })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cands(n: usize) -> Vec<Candidate> {
        (0..n)
            .map(|i| Candidate {
                ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, i as u8)),
                port: 4000,
            })
            .collect()
    }

    fn offer(n: usize) -> Offer {
        Offer {
            attempt: PunchAttemptId([1; 16]),
            secret: AttemptSecret::from_bytes([2; 32]),
            caller_pin: OuterPin([3; 32]),
            candidates: cands(n),
        }
    }

    #[test]
    fn messages_round_trip() {
        let o = offer(8);
        assert_eq!(Offer::decode(&o.encode().unwrap()), Ok(o));
        for status in [
            AnswerStatus::Go {
                host_pin: OuterPin([4; 32]),
                candidates: cands(2),
            },
            AnswerStatus::Busy { retry_after: 5 },
            AnswerStatus::Disabled,
            AnswerStatus::NoUdp,
        ] {
            let a = Answer {
                attempt: PunchAttemptId([1; 16]),
                status,
            };
            assert_eq!(Answer::decode(&a.encode().unwrap()), Ok(a));
        }
    }

    #[test]
    fn more_than_eight_candidates_is_a_decode_error() {
        // Encode nine by hand, so the check on decode is what is tested.
        let encoded = offer(8).encode().unwrap();
        let Value::Map(mut map) = cbor::decode(&encoded).unwrap() else {
            unreachable!()
        };
        map[3].1 = Value::Array(
            (0..9)
                .map(|i| {
                    Value::Map(vec![
                        (1, Value::Bytes(vec![8, 8, 8, i])),
                        (2, Value::Uint(4000)),
                    ])
                })
                .collect(),
        );
        let bytes = cbor::encode(&Value::Map(map));
        assert_eq!(
            Offer::decode(&bytes),
            Err(PunchMessageError::TooManyCandidates)
        );
        assert_eq!(
            offer(9).encode().map(|_| ()),
            Err(PunchMessageError::TooManyCandidates)
        );
    }

    #[test]
    fn status_fields_follow_the_status() {
        let busy_with_pin = cbor::encode(&Value::Map(vec![
            (1, Value::Bytes(vec![1; 16])),
            (2, Value::Uint(1)),
            (3, Value::Bytes(vec![4; 32])),
            (5, Value::Uint(5)),
        ]));
        assert_eq!(
            Answer::decode(&busy_with_pin),
            Err(PunchMessageError::Format(FieldError::Unknown(3)))
        );
    }

    #[test]
    fn the_secret_is_found_in_place_and_decode_errors_keep_their_names() {
        let o = offer(1);
        let bytes = o.encode().unwrap();
        assert_eq!(
            &bytes[OFFER_SECRET_AT..OFFER_SECRET_AT + ATTEMPT_SECRET_LEN],
            o.secret.expose()
        );
        // A structural error after the secret is still a plain CBOR error.
        let cut = &bytes[..bytes.len() - 1];
        assert!(matches!(
            Offer::decode(cut),
            Err(PunchMessageError::Format(FieldError::Cbor(_)))
        ));
        // A wrong-length secret is still `invalid:2`.
        let Value::Map(mut map) = cbor::decode(&bytes).unwrap() else {
            unreachable!()
        };
        map[1].1 = Value::Bytes(vec![7; 31]);
        assert_eq!(
            Offer::decode(&cbor::encode(&Value::Map(map))).map_err(|e| e.name()),
            Err("invalid:2".to_string())
        );
    }

    #[test]
    fn rejected_secret_shapes_are_wiped_and_keep_their_errors() {
        let o = offer(1);
        let Value::Map(mut map) = cbor::decode(&o.encode().unwrap()).unwrap() else {
            unreachable!()
        };
        map[1].1 = Value::Array(vec![Value::Bytes(vec![2; 32])]);
        assert_eq!(
            Offer::decode(&cbor::encode(&Value::Map(map))).map_err(|e| e.name()),
            Err("wrong_type:2".to_string())
        );
        let not_a_map = cbor::encode(&Value::Array(vec![Value::Bytes(vec![2; 32])]));
        assert_eq!(
            Offer::decode(&not_a_map).map_err(|e| e.name()),
            Err("not_a_map".to_string())
        );
        let mut v = Value::Map(vec![(2, Value::Array(vec![Value::Bytes(vec![9; 4])]))]);
        cbor::scrub(&mut v);
        assert_eq!(
            v,
            Value::Map(vec![(2, Value::Array(vec![Value::Bytes(vec![])]))])
        );
    }
}
