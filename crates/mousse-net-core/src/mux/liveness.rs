//! Whether the peer still answers.
//!
//! The idle timeout (wire.md 9.4) closes a connection only after 45 s
//! without receiving, so a peer that vanished without a word (a sleeping
//! laptop, a pulled cable, a paused machine) leaves a waiting call hanging
//! that long. This check is local and changes nothing on the wire: it asks
//! with the `PING` every peer must answer, and closes sooner when nothing at
//! all comes back:
//!
//! - a call waiting for the peer (this side sent on a stream the peer has
//!   not finished, and has heard nothing since) sends a probe `PING` after
//!   [`Limits::liveness_call_probe_ms`]. A frame on the call's own stream
//!   (data, `FIN`, `CREDIT`) answers it. Any other frame that arrives within
//!   that time of a still unanswered call's first send may have left the
//!   peer before the call reached it, so it only restarts the wait; later,
//!   any frame counts as before;
//! - a quiet link probes with the keepalive `PING` (wire.md 9.4);
//! - after a probe, the peer has [`Limits::liveness_pong_wait_ms`] to send
//!   anything (its `PONG`, or any other frame) before the connection is
//!   closed as unresponsive, plus the time the data still queued ahead of
//!   the `PING` takes at [`Limits::liveness_slow_link_bytes_per_sec`].
//!
//! Any frame counts as an answer, so a link busy carrying the peer's data
//! never trips, and a slow handler does not either: the peer's mux answers
//! `PING` itself.
//!
//! The `PING` goes out on the same byte stream as this side's data, behind
//! whatever the socket and the network already hold. That is at most the
//! data the peer has not yet returned as credit ([`Queued`]): several
//! uploads on a slow uplink can hold megabytes, and the peer's first
//! `CREDIT` comes only once 64 KiB of one stream got through. The wait is
//! lengthened by the time those bytes take on a slow link, so a healthy
//! upload never trips the check; a dead link during one is noticed later by
//! the same amount.

use crate::limits::Limits;
use crate::time::Millis;

/// Why a probe `PING` went out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// A call sent to the peer and heard nothing back.
    Call,
    /// The keepalive on a quiet link.
    Quiet,
}

/// The peer sent nothing within the wait after a probe `PING`: the link is
/// dead. The mux closes with `GOAWAY(IDLE_TIMEOUT)`, but the cause is this,
/// not the idle timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LivenessFailure {
    /// The probe that went unanswered.
    pub probe: Probe,
    /// Milliseconds from the start of the wait (the call's first unanswered
    /// send, or the keepalive) to the failure.
    pub waited_ms: u64,
}

/// Where the check stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Liveness {
    /// Heard from the peer since this side last needed an answer.
    Heard,
    /// A call has waited since `since` with nothing heard.
    Waiting {
        /// This side's first send after it last heard from the peer.
        since: Millis,
        /// When the probe wait runs from: `since`, or a later frame that
        /// may have been on its way before the call reached the peer.
        from: Millis,
    },
    /// A probe `PING` is queued or out; the peer must be heard from by
    /// `deadline`.
    Probing {
        /// Why.
        probe: Probe,
        /// When the wait started (reported in the failure).
        since: Millis,
        /// The last moment an answer counts.
        deadline: Millis,
    },
    /// No answer in time. Final: the connection is closing.
    Dead,
}

/// Stream bytes this side sent that the peer has not returned as credit:
/// at most what is still queued ahead of a `PING` sent now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Queued(pub u64);

/// What happened, as the check sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// A frame arrived from the peer at `now`; after it, `call_waiting` says
    /// whether a stream this side sent on less than a probe wait ago still has
    /// nothing back from the peer.
    Received { now: Millis, call_waiting: bool },
    /// This side sent on a stream the peer has not finished.
    SentCall(Millis),
    /// The keepalive `PING` is due, with this much queued ahead of it.
    Keepalive(Millis, Queued),
    /// A timer ran; a probe sent now would have this much queued ahead.
    Timer(Millis, Queued),
}

/// What the mux must do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Nothing,
    /// Make sure a `PING` is queued or out.
    Ping,
    /// Close the connection as unresponsive.
    Fail(LivenessFailure),
}

/// The limits the check uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Waits {
    pub call_probe_ms: u64,
    pub pong_wait_ms: u64,
    pub slow_link_bytes_per_sec: u64,
}

impl Waits {
    pub(crate) fn from_limits(limits: &Limits) -> Self {
        Self {
            call_probe_ms: limits.liveness_call_probe_ms(),
            pong_wait_ms: limits.liveness_pong_wait_ms(),
            slow_link_bytes_per_sec: limits.liveness_slow_link_bytes_per_sec(),
        }
    }

    /// The deadline of a probe sent at `now` with `queued` ahead of it.
    pub(crate) fn deadline(self, now: Millis, Queued(queued): Queued) -> Millis {
        let rate = self.slow_link_bytes_per_sec.max(1);
        let drain_ms = queued.saturating_mul(1_000).div_ceil(rate);
        now.plus(self.pong_wait_ms).plus(drain_ms)
    }
}

impl Liveness {
    /// The one transition function: every change of state goes through it.
    pub(crate) fn step(self, step: Step, waits: Waits) -> (Self, Action) {
        use Liveness::*;
        match (self, step) {
            (Dead, _) => (Dead, Action::Nothing),
            // Soon after a call's first send, a frame not on its stream may
            // have left the peer before the call reached it: the call waits
            // on, from now. Later frames count as an answer (the mux says
            // `call_waiting` only within a probe wait of a call's send), so a
            // stream the peer never sends on does not keep a call waiting.
            (
                Waiting { since, .. },
                Step::Received {
                    now,
                    call_waiting: true,
                },
            ) => (Waiting { since, from: now }, Action::Nothing),
            (_, Step::Received { .. }) => (Heard, Action::Nothing),
            (Heard, Step::SentCall(now)) => (
                Waiting {
                    since: now,
                    from: now,
                },
                Action::Nothing,
            ),
            (Heard | Waiting { .. }, Step::Keepalive(now, queued)) => (
                Probing {
                    probe: Probe::Quiet,
                    since: now,
                    deadline: waits.deadline(now, queued),
                },
                Action::Ping,
            ),
            (Waiting { since, from }, Step::Timer(now, queued))
                if now.since(from) >= waits.call_probe_ms =>
            {
                (
                    Probing {
                        probe: Probe::Call,
                        since,
                        deadline: waits.deadline(now, queued),
                    },
                    Action::Ping,
                )
            }
            (
                Probing {
                    probe,
                    since,
                    deadline,
                },
                Step::Timer(now, _),
            ) if now >= deadline => (
                Dead,
                Action::Fail(LivenessFailure {
                    probe,
                    waited_ms: now.since(since),
                }),
            ),
            (state, _) => (state, Action::Nothing),
        }
    }

    /// When [`Step::Timer`] must next run, if the state has a timer.
    pub(crate) fn wake_at(self, waits: Waits) -> Option<Millis> {
        match self {
            Liveness::Waiting { from, .. } => Some(from.plus(waits.call_probe_ms)),
            Liveness::Probing { deadline, .. } => Some(deadline),
            Liveness::Heard | Liveness::Dead => None,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    const W: Waits = Waits {
        call_probe_ms: 1_000,
        pong_wait_ms: 4_000,
        slow_link_bytes_per_sec: 32_768,
    };
    const NONE: Queued = Queued(0);

    fn ms(t: u64) -> Millis {
        Millis(t)
    }

    /// Every transition: (state, step) -> (state, action).
    #[test]
    fn transition_table() {
        use Action::*;
        use Liveness::*;
        let call = |since, deadline| Probing {
            probe: Probe::Call,
            since: ms(since),
            deadline: ms(deadline),
        };
        let quiet = |since, deadline| Probing {
            probe: Probe::Quiet,
            since: ms(since),
            deadline: ms(deadline),
        };
        let waiting = |since| Waiting {
            since: ms(since),
            from: ms(since),
        };
        let restarted = |since, from| Waiting {
            since: ms(since),
            from: ms(from),
        };
        let fail = |probe, waited_ms| Fail(LivenessFailure { probe, waited_ms });
        let heard = |now, call_waiting| Step::Received {
            now: ms(now),
            call_waiting,
        };
        let table: &[(Liveness, Step, Liveness, Action)] = &[
            // Heard: a send starts the wait; the keepalive starts a quiet probe.
            (Heard, heard(20, false), Heard, Nothing),
            (Heard, heard(20, true), Heard, Nothing),
            (Heard, Step::SentCall(ms(10)), waiting(10), Nothing),
            (
                Heard,
                Step::Keepalive(ms(15_000), NONE),
                quiet(15_000, 19_000),
                Ping,
            ),
            (Heard, Step::Timer(ms(99_999), NONE), Heard, Nothing),
            // Waiting: more sends keep the first; an answer ends it; the
            // probe goes out once the call has waited long enough.
            (waiting(10), Step::SentCall(ms(500)), waiting(10), Nothing),
            (waiting(10), heard(20, false), Heard, Nothing),
            // A frame soon after the send, with the call still unanswered,
            // restarts its wait; one a probe wait later answers it.
            (waiting(10), heard(20, true), restarted(10, 20), Nothing),
            (
                waiting(10),
                heard(1_500, true),
                restarted(10, 1_500),
                Nothing,
            ),
            (
                restarted(10, 20),
                Step::Timer(ms(1_019), NONE),
                restarted(10, 20),
                Nothing,
            ),
            (
                restarted(10, 20),
                Step::Timer(ms(1_020), NONE),
                call(10, 5_020),
                Ping,
            ),
            (
                waiting(10),
                Step::Timer(ms(1_009), NONE),
                waiting(10),
                Nothing,
            ),
            (
                waiting(10),
                Step::Timer(ms(1_010), NONE),
                call(10, 5_010),
                Ping,
            ),
            (
                waiting(10),
                Step::Keepalive(ms(15_000), NONE),
                quiet(15_000, 19_000),
                Ping,
            ),
            // Probing: anything heard ends it; nothing by the deadline fails.
            (call(10, 5_010), heard(20, false), Heard, Nothing),
            (call(10, 5_010), heard(20, true), Heard, Nothing),
            (quiet(15_000, 19_000), heard(15_020, true), Heard, Nothing),
            (
                call(10, 5_010),
                Step::SentCall(ms(2_000)),
                call(10, 5_010),
                Nothing,
            ),
            (
                call(10, 5_010),
                Step::Keepalive(ms(5_000), NONE),
                call(10, 5_010),
                Nothing,
            ),
            (
                call(10, 5_010),
                Step::Timer(ms(5_009), NONE),
                call(10, 5_010),
                Nothing,
            ),
            (
                call(10, 5_010),
                Step::Timer(ms(5_010), NONE),
                Dead,
                fail(Probe::Call, 5_000),
            ),
            (
                quiet(15_000, 19_000),
                Step::Timer(ms(19_000), NONE),
                Dead,
                fail(Probe::Quiet, 4_000),
            ),
            // Data queued ahead of the probe lengthens its wait by the time it
            // takes on a slow link: 64 KiB at 32 KiB/s is 2 s more.
            (
                waiting(10),
                Step::Timer(ms(1_010), Queued(65_536)),
                call(10, 7_010),
                Ping,
            ),
            (
                Heard,
                Step::Keepalive(ms(15_000), Queued(1)),
                quiet(15_000, 19_001),
                Ping,
            ),
            // Dead is final: a late answer changes nothing.
            (Dead, heard(1, false), Dead, Nothing),
            (Dead, heard(1, true), Dead, Nothing),
            (Dead, Step::SentCall(ms(1)), Dead, Nothing),
            (Dead, Step::Keepalive(ms(1), NONE), Dead, Nothing),
            (Dead, Step::Timer(ms(1), NONE), Dead, Nothing),
        ];
        for &(from, step, to, action) in table {
            assert_eq!(from.step(step, W), (to, action), "{from:?} on {step:?}");
        }
    }

    #[test]
    fn timers_follow_the_state() {
        assert_eq!(Liveness::Heard.wake_at(W), None);
        assert_eq!(Liveness::Dead.wake_at(W), None);
        assert_eq!(
            Liveness::Waiting {
                since: ms(10),
                from: ms(10)
            }
            .wake_at(W),
            Some(ms(1_010))
        );
        assert_eq!(
            Liveness::Waiting {
                since: ms(10),
                from: ms(300)
            }
            .wake_at(W),
            Some(ms(1_300))
        );
        assert_eq!(
            Liveness::Probing {
                probe: Probe::Call,
                since: ms(10),
                deadline: ms(5_010)
            }
            .wake_at(W),
            Some(ms(5_010))
        );
    }
}
