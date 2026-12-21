//! Host admission of a QUIC `Incoming` before its handshake (§4.3).
//!
//! The host arms each punched source tuple for exactly one attempt, with
//! that attempt's server config (whose verifier pins only the attempt's
//! caller key) and a tag (the attempt's expected inner identity). Each
//! `Incoming` from an armed tuple takes a `PREAUTH_QUIC` place and marks
//! its tuple busy, so one tuple holds at most one place (an attempt's
//! parallel candidates each get their own). Anything else is ignored
//! without an answer. QUIC does not draw on TCP's per-IP count: its
//! sources are punched tuples already.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use quinn::{Connection, ConnectionError, Incoming, ServerConfig};

use crate::preauth::{ListenerKind, PreAuthSlot};
use crate::Host;

struct Armed<A> {
    config: Arc<ServerConfig>,
    tag: A,
}

struct Inner<A> {
    armed: HashMap<SocketAddr, Armed<A>>,
    busy: HashSet<SocketAddr>,
}

/// Armed source tuples and the ones holding a place now.
pub struct Admission<A>(Arc<Mutex<Inner<A>>>);

impl<A> Clone for Admission<A> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<A> Default for Admission<A> {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Inner {
            armed: HashMap::new(),
            busy: HashSet::new(),
        })))
    }
}

impl<A> fmt::Debug for Admission<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission").finish_non_exhaustive()
    }
}

/// An `Incoming` that holds a place; the place goes with the connection.
pub struct Admitted<A> {
    incoming: Incoming,
    config: Arc<ServerConfig>,
    tag: A,
    slot: PreAuthSlot,
    busy: SourceHold,
}

impl<A> fmt::Debug for Admitted<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admitted").finish_non_exhaustive()
    }
}

/// Keeps a source tuple busy; drop it once the connection is live or gone.
pub struct SourceHold {
    set: Box<dyn Fn() + Send + Sync>,
}

impl fmt::Debug for SourceHold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceHold").finish_non_exhaustive()
    }
}

impl Drop for SourceHold {
    fn drop(&mut self) {
        (self.set)();
    }
}

impl<A: Clone + Send + 'static> Admission<A> {
    /// A new, empty set.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner<A>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Arm `source` for one attempt: its handshakes use `config` and carry
    /// `tag`. Arming it again replaces the attempt.
    pub fn arm(&self, source: SocketAddr, config: ServerConfig, tag: A) {
        self.lock().armed.insert(
            source,
            Armed {
                config: Arc::new(config),
                tag,
            },
        );
    }

    /// Disarm `source`; a handshake already admitted goes on.
    pub fn disarm(&self, source: SocketAddr) {
        self.lock().armed.remove(&source);
    }

    /// Disarm every source.
    pub fn disarm_all(&self) {
        self.lock().armed.clear();
    }

    /// Disarm the sources whose attempt tag matches `gone`; returns them.
    pub fn disarm_where(&self, gone: impl Fn(&A) -> bool) -> Vec<SocketAddr> {
        let mut removed = Vec::new();
        self.lock().armed.retain(|addr, a| {
            let drop_it = gone(&a.tag);
            if drop_it {
                removed.push(*addr);
            }
            !drop_it
        });
        removed
    }

    /// How many sources are armed.
    pub fn armed(&self) -> usize {
        self.lock().armed.len()
    }

    /// Reserve a place for `incoming`, or ignore it and return `None`.
    pub fn admit(&self, host: &Host, incoming: Incoming) -> Option<Admitted<A>> {
        let source = incoming.remote_address();
        let (config, tag) = {
            let mut inner = self.lock();
            let Some(armed) = inner.armed.get(&source) else {
                drop(inner);
                incoming.ignore();
                return None;
            };
            let found = (armed.config.clone(), armed.tag.clone());
            if !inner.busy.insert(source) {
                drop(inner);
                incoming.ignore();
                return None;
            }
            found
        };
        let me = self.clone();
        let busy = SourceHold {
            set: Box::new(move || {
                me.lock().busy.remove(&source);
            }),
        };
        match host.admit(ListenerKind::Quic, None) {
            Ok(slot) => Some(Admitted {
                incoming,
                config,
                tag,
                slot,
                busy,
            }),
            Err(_) => {
                incoming.ignore();
                None
            }
        }
    }

    /// Hold `source`'s place again, for a connection from it that
    /// registered: `None` when another handshake from it holds it now.
    pub fn hold(&self, source: SocketAddr) -> Option<SourceHold> {
        if !self.lock().busy.insert(source) {
            return None;
        }
        let me = self.clone();
        Some(SourceHold {
            set: Box::new(move || {
                me.lock().busy.remove(&source);
            }),
        })
    }

    /// Tests: hold every armed source's place that is free now, as
    /// handshakes from each would. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn hold_armed_for_tests(&self) -> Vec<SourceHold> {
        let sources: Vec<SocketAddr> = self.lock().armed.keys().copied().collect();
        sources.into_iter().filter_map(|s| self.hold(s)).collect()
    }

    /// Tuples holding a place now.
    pub fn busy(&self) -> usize {
        self.lock().busy.len()
    }
}

impl<A> Admitted<A> {
    /// The attempt's tag, to recheck the live grant before registering.
    pub fn tag(&self) -> &A {
        &self.tag
    }

    /// Run the outer handshake with the attempt's config. Returns the
    /// connection, the attempt's tag, the place for
    /// [`Host::accept_admitted`], and the [`SourceHold`] to keep until
    /// that ends. On error or drop both are released.
    pub async fn accept(self) -> Result<(Connection, A, PreAuthSlot, SourceHold), ConnectionError> {
        let conn = self.incoming.accept_with(self.config)?.await?;
        Ok((conn, self.tag, self.slot, self.busy))
    }
}
