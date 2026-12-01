//! The shared egress ceiling (`RELAY_EGRESS_BPS`) with interactive
//! circuits first (spec `relay.md` 13): a token bucket holding one second
//! of traffic. A bulk write waits while any interactive write is waiting.
//! An interactive write that is dropped while it waits (a close linger runs
//! out) stops counting as waiting, so bulk writes carry on.

use std::sync::Mutex;
use std::time::Duration;

use mousse_net_core::relay::Class;
use tokio::sync::Notify;
use tokio::time::Instant;

/// The egress scheduler.
#[derive(Debug)]
pub struct Egress {
    rate: f64,
    state: Mutex<State>,
    turn: Notify,
}

#[derive(Debug)]
struct State {
    tokens: f64,
    last: Instant,
    interactive_waiting: usize,
}

impl Egress {
    /// A scheduler for `bytes_per_sec`, starting full.
    pub fn new(bytes_per_sec: u64) -> Self {
        let rate = bytes_per_sec as f64;
        Self {
            rate,
            state: Mutex::new(State {
                tokens: rate,
                last: Instant::now(),
                interactive_waiting: 0,
            }),
            turn: Notify::new(),
        }
    }

    /// Wait until `bytes` may be written for a circuit of `class`.
    pub async fn take(&self, bytes: usize, class: Class) {
        let interactive = class == Class::Interactive;
        // Counted from here until it takes the bucket or is dropped.
        let mut waiting = interactive.then(|| Waiting::new(self));
        loop {
            let wait = {
                let mut s = self.state.lock().expect("egress");
                let now = Instant::now();
                let elapsed = now.duration_since(s.last).as_secs_f64();
                s.tokens = (s.tokens + elapsed * self.rate).min(self.rate);
                s.last = now;
                // Must-fail control (phase4.relay-leases `fifo-egress`):
                // bulk does not wait for interactive writes.
                if !interactive
                    && s.interactive_waiting > 0
                    && !cfg!(mousse_control = "fifo-egress")
                {
                    None
                } else if s.tokens > 0.0 {
                    // A message may take the bucket below zero; the next
                    // writer waits for it to refill.
                    s.tokens -= bytes as f64;
                    if let Some(w) = waiting.as_mut() {
                        w.done(&mut s);
                    }
                    break;
                } else {
                    Some(Duration::from_secs_f64(-s.tokens / self.rate + 0.000_1))
                }
            };
            match wait {
                Some(d) => tokio::time::sleep(d).await,
                None => {
                    let notified = self.turn.notified();
                    tokio::select! {
                        _ = notified => {}
                        _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                    }
                }
            }
        }
        // Dropping `waiting` wakes the bulk writers.
    }
}

/// An interactive write's place in `interactive_waiting`. It leaves when
/// the write takes the bucket or when its future is dropped mid-wait, and
/// either way wakes the bulk writers held behind it.
struct Waiting<'a> {
    egress: &'a Egress,
    counted: bool,
}

impl<'a> Waiting<'a> {
    fn new(egress: &'a Egress) -> Self {
        egress.state.lock().expect("egress").interactive_waiting += 1;
        Self {
            egress,
            counted: true,
        }
    }

    /// The write took the bucket, under the same lock.
    fn done(&mut self, s: &mut State) {
        s.interactive_waiting -= 1;
        self.counted = false;
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if self.counted {
            // No panic in drop: a poisoned lock still holds the count.
            let mut s = match self.egress.state.lock() {
                Ok(s) => s,
                Err(poisoned) => poisoned.into_inner(),
            };
            s.interactive_waiting -= 1;
        }
        self.egress.turn.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test(start_paused = true)]
    async fn the_ceiling_holds_and_interactive_goes_first() {
        let egress = Arc::new(Egress::new(100_000));
        let start = Instant::now();
        for _ in 0..3 {
            egress.take(100_000, Class::Bulk).await;
        }
        // A write may take the bucket below zero; the next one waits until
        // it is back above. A full bucket, then 100 000 bytes a second.
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(990), "{took:?}");
        assert!(took < Duration::from_millis(1_100), "{took:?}");

        // The bucket is empty: a bulk and an interactive write both wait,
        // and the interactive one goes first.
        let order = Arc::new(Mutex::new(Vec::new()));
        let bulk = {
            let (e, o) = (egress.clone(), order.clone());
            tokio::spawn(async move {
                e.take(10, Class::Bulk).await;
                o.lock().unwrap().push("bulk");
            })
        };
        tokio::task::yield_now().await;
        let inter = {
            let (e, o) = (egress.clone(), order.clone());
            tokio::spawn(async move {
                e.take(10, Class::Interactive).await;
                o.lock().unwrap().push("interactive");
            })
        };
        bulk.await.unwrap();
        inter.await.unwrap();
        assert_eq!(*order.lock().unwrap(), ["interactive", "bulk"]);
    }

    /// An interactive write dropped while it waits (the relay writer's
    /// close linger ran out) no longer holds bulk writes back; one that is
    /// still waiting does. Rows: interactive writers still waiting beside
    /// the dropped one.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_interactive_wait_lets_bulk_go_on() {
        for still_waiting in [0, 1] {
            let egress = Arc::new(Egress::new(100_000));
            // Empty the bucket: it is back above zero in one second.
            egress.take(200_000, Class::Bulk).await;
            let start = Instant::now();

            let order = Arc::new(Mutex::new(Vec::new()));
            let dropped = {
                let e = egress.clone();
                tokio::spawn(async move { e.take(1, Class::Interactive).await })
            };
            tokio::task::yield_now().await;
            let live: Vec<_> = (0..still_waiting)
                .map(|_| {
                    let (e, o) = (egress.clone(), order.clone());
                    tokio::spawn(async move {
                        e.take(1, Class::Interactive).await;
                        o.lock().unwrap().push("interactive");
                    })
                })
                .collect();
            tokio::time::sleep(Duration::from_millis(10)).await;
            dropped.abort();
            assert!(dropped.await.unwrap_err().is_cancelled());

            let bulk = tokio::time::timeout(Duration::from_secs(2), {
                let (e, o) = (egress.clone(), order.clone());
                async move {
                    e.take(1, Class::Bulk).await;
                    o.lock().unwrap().push("bulk");
                }
            })
            .await;
            assert!(bulk.is_ok(), "bulk still held with {still_waiting} live");
            let took = start.elapsed();
            assert!(took < Duration::from_millis(1_100), "{took:?}");
            for task in live {
                task.await.unwrap();
            }
            let mut expected = vec!["interactive"; still_waiting];
            expected.push("bulk");
            assert_eq!(*order.lock().unwrap(), expected);
        }
    }
}
