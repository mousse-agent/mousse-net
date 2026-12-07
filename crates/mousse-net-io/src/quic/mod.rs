//! Direct QUIC transport (Phase 7 §5.1, feature `quic`).
//!
//! QUIC is only a carrier: one bidirectional stream ([`QuicPipe`]) carries
//! the existing `mousse/1` TLS session and mux, as a relay circuit does.
//! [`outer`] is the outer TLS profile with its pin verifiers, [`socket`]
//! the shared UDP socket and its byte-0 demultiplexer. The punch that
//! finds a path, and the host's armed attempts that feed
//! [`Socket::allow_source`] and [`outer::OuterPins`], live elsewhere.
//!
//! Host side: an accepted connection takes a [`ListenerKind::Quic`]
//! place (`PREAUTH_QUIC`) with [`crate::Host::admit`] before its stream
//! goes to [`crate::Host::accept_admitted`].
//!
//! [`ListenerKind::Quic`]: crate::preauth::ListenerKind::Quic

pub mod outer;
mod pipe;
pub mod socket;

pub use outer::{OuterKey, OuterPin, OuterPins};
pub use pipe::QuicPipe;
pub use quinn;
pub use socket::{Datagram, Inbound, Socket, SocketConfig, SocketError};
