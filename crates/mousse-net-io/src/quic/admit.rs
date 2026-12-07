//! Host admission of a QUIC `Incoming` before its handshake (§4.3).
//!
//! Each `Incoming` takes a `PREAUTH_QUIC` place and, while it holds it,
//! its source tuple is marked busy so one tuple holds at most one place
//! (an attempt's parallel candidates each get their own). QUIC does not
//! draw on TCP's per-IP count: its sources are punched tuples already. With
//! no place, or a busy source, the `Incoming` is ignored (no answer).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use quinn::{Connection, ConnectionError, Incoming};

use crate::preauth::{ListenerKind, PreAuthSlot};
use crate::Host;

/// Sources holding a place now.
#[derive(Debug, Default, Clone)]
pub struct Admission(Arc<Mutex<HashSet<SocketAddr>>>);

/// An `Incoming` that holds a place; the place goes with the connection.
#[derive(Debug)]
pub struct Admitted {
    incoming: Incoming,
    slot: PreAuthSlot,
    busy: SourceHold,
}

/// Keeps a source tuple busy; drop it once the connection is live or gone.
#[derive(Debug)]
pub struct SourceHold {
    set: Admission,
    source: SocketAddr,
}

impl Drop for SourceHold {
    fn drop(&mut self) {
        self.set.lock().remove(&self.source);
    }
}

impl Admission {
    /// A new, empty set.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashSet<SocketAddr>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reserve a place for `incoming`, or ignore it and return `None`.
    pub fn admit(&self, host: &Host, incoming: Incoming) -> Option<Admitted> {
        let source = incoming.remote_address();
        if !self.lock().insert(source) {
            incoming.ignore();
            return None;
        }
        let busy = SourceHold {
            set: self.clone(),
            source,
        };
        match host.admit(ListenerKind::Quic, None) {
            Ok(slot) => Some(Admitted {
                incoming,
                slot,
                busy,
            }),
            Err(_) => {
                incoming.ignore();
                None
            }
        }
    }

    /// Sources holding a place now.
    pub fn busy(&self) -> usize {
        self.lock().len()
    }
}

impl Admitted {
    /// Run the outer handshake. The place goes to
    /// [`Host::accept_admitted`]; keep the [`SourceHold`] until that ends.
    /// On error or drop both are released.
    pub async fn accept(self) -> Result<(Connection, PreAuthSlot, SourceHold), ConnectionError> {
        let conn = self.incoming.await?;
        Ok((conn, self.slot, self.busy))
    }
}
