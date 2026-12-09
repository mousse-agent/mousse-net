//! Direct QUIC transport (Phase 7 §5.1, feature `quic`).
//!
//! QUIC is only a carrier: one bidirectional stream ([`QuicPipe`]) carries
//! the existing `mousse/1` TLS session and mux, as a relay circuit does.
//! [`outer`] is the outer TLS profile with its pin verifiers, [`socket`]
//! the shared UDP socket and its byte-0 demultiplexer. The punch that
//! finds a path, and the host's armed attempts that feed
//! [`Socket::allow_source`] and [`outer::OuterPins`], live elsewhere.
//!
//! Host side: each `Incoming` takes a [`ListenerKind::Quic`] place
//! (`PREAUTH_QUIC`) through [`Admission::admit`] before its handshake, or
//! is ignored; the place then goes to [`crate::Host::accept_admitted`].
//!
//! [`ListenerKind::Quic`]: crate::preauth::ListenerKind::Quic

mod admit;
pub mod front;
pub mod outer;
mod pipe;
pub mod socket;

pub use admit::{Admission, Admitted, SourceHold};
pub use front::{FrontLink, FrontPeer, FrontToken};
pub use outer::{OuterKey, OuterPin, OuterPins};
pub use pipe::QuicPipe;
pub use quinn;
pub use socket::{Datagram, Inbound, Rebound, Socket, SocketConfig, SocketError};
