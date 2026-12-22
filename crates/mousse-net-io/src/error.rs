use std::fmt;

use mousse_net_core::pairing::JoinerError;
use mousse_net_core::session_cert::CertError;
use mousse_net_core::ErrorCode;

use crate::conn::CloseReason;

/// Errors from the I/O layer.
#[derive(Debug)]
pub enum NetError {
    /// The pipe failed.
    Io(std::io::Error),
    /// Our step 1 check refused the peer's session certificate.
    PeerCertificate(CertError),
    /// An unpinned Pair with IP dial (wire.md 5.4) refused the far end's
    /// identity before this device's certificate went out: it is this
    /// endpoint's own key, or one this profile denied.
    PairPeer(crate::tls::UnpinnedRefusal),
    /// The TLS handshake failed for another reason (the peer refused our
    /// certificate, no common protocol, a wrong key exchange group). No
    /// common ALPN is [`NetError::Version`].
    Tls(String),
    /// The connection was closed before it reached the expected state.
    Closed(CloseReason),
    /// The two sides share no version: one side needs an update. Either
    /// side closed with `UNSUPPORTED_VERSION` after the peer's `HELLO` was
    /// read (another major version, or a minor version older than the
    /// oldest one spoken), or the TLS handshake found no common ALPN, which
    /// names the major version (another major version, before any `HELLO`).
    Version {
        /// How it closed: `Local` or `Peer` `UNSUPPORTED_VERSION`.
        reason: CloseReason,
        /// The newest minor version the peer's `HELLO` named; `None` when
        /// the handshake ended at the ALPN, before any `HELLO`.
        peer_minor: Option<u64>,
    },
    /// A step took too long.
    Timeout(&'static str),
    /// The pairing ticket cannot be used (bad form).
    Ticket(String),
    /// The pairing flow refused to start or go on. `JoinerError::code` is
    /// the error code to report, when it has one.
    Join(JoinerError),
    /// Our identity signer failed.
    Signer(String),
    /// A local state file or the keystore failed.
    Store(String),
    /// The endpoint's secrets can't be used, for a reason the app acts on
    /// (macOS only for now): see [`KeystoreFailure`](crate::keystore::KeystoreFailure).
    /// `detail` says what each place answered, for diagnostics only.
    Keystore {
        /// What was decided.
        failure: crate::keystore::KeystoreFailure,
        /// What each place answered.
        detail: String,
    },
    /// The peer reset the stream with this code.
    StreamReset(mousse_net_core::ErrorCode),
    /// A local call was refused (unknown stream, wrong state).
    Refused(String),
    /// A search had no route it may dial. Nothing was tried.
    NoRoutes,
    /// No place for another stream: the connection or the endpoint has as
    /// many open as its limit allows. Open it once one ends.
    StreamLimit,
    /// Reaching the host through a relay failed before the peer TLS.
    Relay(crate::relay::RelayError),
    /// An `ssh` call or pipe failed before the pipe carried anything
    /// (Phase 1b §3.1). `detail` is the kept stderr, for a tooltip only.
    Ssh {
        /// What the app shows.
        reason: crate::pipe::ssh::SshReason,
        /// The stderr text or what was missing; never shown raw.
        detail: String,
    },
    /// The route names, or resolved only to, addresses that are never
    /// dialled (Phase 1b §1.2), or it is not approved for this peer.
    Forbidden(String),
}

impl NetError {
    /// How much this failure tells the person who dialled, to choose which
    /// of several failed tries to report: the one rule every place that
    /// combines failures uses. In order:
    ///
    /// 1. a version refusal (an update is required);
    /// 2. an identity failure: another device's key where this host was
    ///    expected, a far end refused before this device's certificate went
    ///    out, or a relay whose key is not the pinned one (never shown as a
    ///    reachability problem);
    /// 3. any other certificate failure, the clock window first;
    /// 4. the host refusing the way it was reached on (`ROUTE_NOT_ALLOWED`);
    /// 5. anything else: a timeout, an address that did not answer;
    /// 6. that there was nothing to try.
    pub fn telling(&self) -> u8 {
        match self {
            NetError::Version { .. } => 6,
            NetError::PeerCertificate(CertError::PinMismatch)
            | NetError::PairPeer(_)
            | NetError::Relay(crate::relay::RelayError::WrongRelay) => 5,
            NetError::PeerCertificate(CertError::OutsideWindow) => 4,
            NetError::PeerCertificate(_) => 3,
            NetError::Closed(CloseReason::Peer(ErrorCode::RouteNotAllowed)) => 2,
            NetError::NoRoutes => 0,
            _ => 1,
        }
    }

    /// Of the failure kept so far and a new one, the more telling
    /// ([`NetError::telling`]); the new one on a tie.
    pub fn more_telling(kept: Option<NetError>, now: NetError) -> NetError {
        match kept {
            Some(kept) if kept.telling() > now.telling() => kept,
            _ => now,
        }
    }

    /// The most telling of `errors` ([`NetError::more_telling`], in order).
    pub fn most_telling(errors: impl IntoIterator<Item = NetError>) -> Option<NetError> {
        errors
            .into_iter()
            .fold(None, |kept, now| Some(Self::more_telling(kept, now)))
    }

    /// The failure came before step 1 completed: the address was not
    /// reached, or the TLS handshake (its ALPN included) or its certificate
    /// check failed. Such a failure says nothing about the host, so another
    /// of its addresses may still pass.
    pub fn is_step1(&self) -> bool {
        matches!(
            self,
            NetError::Io(_)
                | NetError::Tls(_)
                | NetError::Version {
                    peer_minor: None,
                    ..
                }
                | NetError::Timeout(_)
                | NetError::PeerCertificate(_)
                | NetError::PairPeer(_)
                | NetError::Relay(_)
                | NetError::Ssh { .. }
                | NetError::Forbidden(_)
        )
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Io(e) => write!(f, "connection failed: {e}"),
            NetError::PeerCertificate(e) => write!(f, "peer certificate refused: {e}"),
            NetError::PairPeer(e) => write!(f, "peer refused: {e}"),
            NetError::Tls(e) => write!(f, "TLS handshake failed: {e}"),
            NetError::Closed(reason) => write!(f, "connection closed: {reason}"),
            NetError::Version {
                reason,
                peer_minor: Some(peer_minor),
            } => write!(
                f,
                "connection closed: {reason}; the peer speaks minor versions up to {peer_minor}"
            ),
            NetError::Version {
                reason,
                peer_minor: None,
            } => write!(
                f,
                "connection closed: {reason}; the peer speaks another major version (no common ALPN)"
            ),
            NetError::Timeout(what) => write!(f, "timed out: {what}"),
            NetError::Ticket(e) => write!(f, "pairing ticket: {e}"),
            NetError::Join(e) => match e.code() {
                Some(code) => write!(f, "pairing: {e} ({})", code.name()),
                None => write!(f, "pairing: {e}"),
            },
            NetError::Signer(e) => write!(f, "identity signer: {e}"),
            NetError::Store(e) => write!(f, "local state: {e}"),
            NetError::Keystore { failure, detail } => {
                write!(f, "local state: keystore: {}: {detail}", failure.text())
            }
            NetError::StreamReset(c) => write!(f, "stream reset ({})", c.name()),
            NetError::Refused(e) => write!(f, "refused: {e}"),
            NetError::StreamLimit => f.write_str("too many open streams"),
            NetError::NoRoutes => f.write_str("no route to try"),
            NetError::Relay(e) => write!(f, "{e}"),
            NetError::Ssh { reason, detail } if detail.is_empty() => write!(f, "ssh: {reason}"),
            NetError::Ssh { reason, detail } => write!(f, "ssh: {reason} ({detail})"),
            NetError::Forbidden(e) => write!(f, "forbidden address: {e}"),
        }
    }
}

impl NetError {
    /// The helper's exit status for this error, when it has its own (the
    /// app acts on it); `None` for an ordinary failure.
    pub fn exit_status(&self) -> Option<i32> {
        match self {
            NetError::Keystore { failure, .. } => Some(failure.exit_status()),
            _ => None,
        }
    }
}

impl std::error::Error for NetError {}

impl From<crate::relay::RelayError> for NetError {
    fn from(e: crate::relay::RelayError) -> Self {
        NetError::Relay(e)
    }
}

impl From<std::io::Error> for NetError {
    fn from(e: std::io::Error) -> Self {
        NetError::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alpn() -> NetError {
        NetError::Version {
            reason: CloseReason::Peer(ErrorCode::UnsupportedVersion),
            peer_minor: None,
        }
    }

    /// The order, from most to least telling, whatever order the failures
    /// came in: a version refusal, another device's key, the clock window,
    /// another certificate failure, a refused way, a timeout.
    #[test]
    fn the_most_telling_failure_wins_in_any_order() {
        let ranked = || {
            vec![
                alpn(),
                NetError::PeerCertificate(CertError::PinMismatch),
                NetError::PeerCertificate(CertError::OutsideWindow),
                NetError::PeerCertificate(CertError::Malformed),
                NetError::Closed(CloseReason::Peer(ErrorCode::RouteNotAllowed)),
                NetError::Timeout("search"),
            ]
        };
        for drop_top in 0..5 {
            let expected = ranked()[drop_top].to_string();
            for rotate in 0..(6 - drop_top) {
                let mut list: Vec<NetError> = ranked().into_iter().skip(drop_top).collect();
                list.rotate_left(rotate);
                let found = NetError::most_telling(list).unwrap();
                assert_eq!(found.to_string(), expected, "rotated {rotate}");
            }
        }
        assert!(matches!(
            NetError::more_telling(Some(NetError::Timeout("a")), NetError::Timeout("b")),
            NetError::Timeout("b")
        ));
    }

    /// A timeout, then another device's key: the key is reported, never as
    /// a reachability problem; and the other way round.
    #[test]
    fn a_key_mismatch_after_a_timeout_is_reported() {
        let mismatch = || NetError::PeerCertificate(CertError::PinMismatch);
        assert!(matches!(
            NetError::more_telling(Some(NetError::Timeout("relay")), mismatch()),
            NetError::PeerCertificate(CertError::PinMismatch)
        ));
        assert!(matches!(
            NetError::more_telling(Some(mismatch()), NetError::Timeout("relay")),
            NetError::PeerCertificate(CertError::PinMismatch)
        ));
    }
}
