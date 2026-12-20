//! Reaching one thing through several addresses: an [`EndpointPool`]
//! remembers how each target did and races them Happy Eyeballs style.
//!
//! One pool per thing being reached (one per Plus origin, one relay pool per
//! process). It is cheap to clone and share. Time is
//! [`tokio::time::Instant`], so tests can pause the clock and move it on.
//!
//! - Dial order: [`TargetHealth::Healthy`] by lowest RTT, then
//!   [`TargetHealth::Untried`], then [`TargetHealth::Degraded`] whose cool-off
//!   has passed, then the still-cooling ones, soonest-expiring first. A pool
//!   never says "nothing to try" while targets exist.
//! - [`EndpointPool::race`]: start the first target; whenever the most
//!   recently started attempt is not ready within [`STAGGER`], or any
//!   attempt fails, start the next one. The first ready wins and is recorded
//!   healthy; attempts that failed, timed out or were overtaken (started
//!   before the winner and still not ready) cool off for [`COOL_OFF`].
//! - [`EndpointPool::ended`]: a connection that ends with an error, or that
//!   the far end drops within [`EARLY_DROP`] of being made, cools its target
//!   off too. That is what stops flapping between a good and a bad target.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::time::Instant;

/// How long the most recently started attempt has before the next starts.
pub const STAGGER: Duration = Duration::from_millis(750);
/// How long a target that failed stays at the back of the order.
pub const COOL_OFF: Duration = Duration::from_secs(300);
/// A connection the far end drops sooner than this cools its target off.
pub const EARLY_DROP: Duration = Duration::from_secs(60);

/// What a pool knows about one target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetHealth {
    /// Never tried, or forgotten.
    Untried,
    /// Its last attempt was ready; `ewma_rtt_ms` is the smoothed time to
    /// ready (alpha 1/4).
    Healthy {
        /// Smoothed time from start to ready, in milliseconds.
        ewma_rtt_ms: u32,
    },
    /// It failed, timed out, was overtaken or dropped early; it goes to the
    /// back of the order until `until`.
    Degraded {
        /// When the cool-off ends.
        until: Instant,
    },
}

/// Why one attempt of a race failed.
#[derive(Debug)]
pub enum Failure<E> {
    /// The target failed or did not answer: it cools off.
    Target(E),
    /// The target worked but answered no for this request (an unknown
    /// handle, a refusal): its health stays as it is.
    Answer(E),
    /// An answer that no other target changes: the race ends with it.
    Final(E),
}

/// How a connection a race made ended (see [`EndpointPool::ended`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// This side closed it, or its work was done: health stays.
    Closed,
    /// The far end closed it: the target cools off if it lived less than
    /// [`EARLY_DROP`].
    Dropped,
    /// It broke with an I/O error or a timeout: the target cools off.
    Failed,
}

/// The winner of a race.
#[derive(Debug)]
pub struct Won<I, C> {
    /// The target that was ready first.
    pub target: I,
    /// What its attempt gave.
    pub conn: C,
    /// From its start to ready.
    pub rtt: Duration,
    /// When it was ready; pass it to [`EndpointPool::ended`] later.
    pub established: Instant,
}

/// How a race ended without a winner.
#[derive(Debug)]
pub enum RaceError<I, E> {
    /// There was nothing to try.
    NoTargets,
    /// Every attempt failed, or the budget ran out (`timed_out`) first.
    /// `errors` are in the order the attempts ended.
    Failed {
        /// Each failed attempt's target and error.
        errors: Vec<(I, E)>,
        /// The race's budget ran out.
        timed_out: bool,
    },
    /// An attempt's [`Failure::Final`] answer.
    Stopped {
        /// The target that answered.
        target: I,
        /// Its answer.
        error: E,
    },
}

impl<I, E> RaceError<I, E> {
    /// The error to report: the final answer, else the last attempt's.
    pub fn last(&self) -> Option<&E> {
        match self {
            Self::NoTargets => None,
            Self::Failed { errors, .. } => errors.last().map(|(_, e)| e),
            Self::Stopped { error, .. } => Some(error),
        }
    }

    /// Whether the budget ran out before any target was ready.
    pub fn timed_out(&self) -> bool {
        matches!(
            self,
            Self::Failed {
                timed_out: true,
                ..
            }
        )
    }
}

/// See the module docs.
pub struct EndpointPool<T> {
    health: Arc<Mutex<HashMap<T, TargetHealth>>>,
}

impl<T> Clone for EndpointPool<T> {
    fn clone(&self) -> Self {
        Self {
            health: self.health.clone(),
        }
    }
}

impl<T: Clone + Eq + Hash> Default for EndpointPool<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> std::fmt::Debug for EndpointPool<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EndpointPool")
    }
}

/// Order rank: healthy, untried, cooled-off degraded, still cooling.
fn rank(h: TargetHealth, now: Instant) -> (u8, u64) {
    match h {
        TargetHealth::Healthy { ewma_rtt_ms } => (0, u64::from(ewma_rtt_ms)),
        TargetHealth::Untried => (1, 0),
        TargetHealth::Degraded { until } if until <= now => (2, 0),
        TargetHealth::Degraded { until } => (
            3,
            u64::try_from(until.duration_since(now).as_millis()).unwrap_or(u64::MAX),
        ),
    }
}

fn millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

impl<T: Clone + Eq + Hash> EndpointPool<T> {
    /// An empty pool: every target untried.
    pub fn new() -> Self {
        Self {
            health: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<T, TargetHealth>> {
        self.health.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What the pool knows about `target`.
    pub fn health(&self, target: &T) -> TargetHealth {
        self.lock()
            .get(target)
            .copied()
            .unwrap_or(TargetHealth::Untried)
    }

    /// `targets` without repeats, in dial order.
    pub fn order(&self, targets: impl IntoIterator<Item = T>) -> Vec<T> {
        let mut seen = Vec::new();
        for t in targets {
            if !seen.contains(&t) {
                seen.push(t);
            }
        }
        self.order_by(seen, |t| t.clone())
    }

    /// `items` in dial order by their target `key`; items of one target
    /// keep their given order, and none is dropped.
    pub fn order_by<I>(&self, mut items: Vec<I>, key: impl Fn(&I) -> T) -> Vec<I> {
        let now = Instant::now();
        let health = self.lock();
        items.sort_by_cached_key(|i| {
            rank(
                health
                    .get(&key(i))
                    .copied()
                    .unwrap_or(TargetHealth::Untried),
                now,
            )
        });
        items
    }

    /// `target` was ready `rtt` after its start.
    pub fn ready(&self, target: &T, rtt: Duration) {
        let rtt = millis(rtt);
        let mut health = self.lock();
        let ewma_rtt_ms = match health.get(target) {
            Some(TargetHealth::Healthy { ewma_rtt_ms }) => {
                let old = i64::from(*ewma_rtt_ms);
                u32::try_from(old + (i64::from(rtt) - old) / 4).unwrap_or(rtt)
            }
            _ => rtt,
        };
        health.insert(target.clone(), TargetHealth::Healthy { ewma_rtt_ms });
    }

    /// `target` failed: it cools off for [`COOL_OFF`] from now.
    pub fn degrade(&self, target: &T) {
        self.lock().insert(
            target.clone(),
            TargetHealth::Degraded {
                until: Instant::now() + COOL_OFF,
            },
        );
    }

    /// A connection to `target`, ready at `established`, ended `how`.
    pub fn ended(&self, target: &T, established: Instant, how: Ended) {
        let early = established.elapsed() < EARLY_DROP;
        match how {
            Ended::Failed => self.degrade(target),
            Ended::Dropped if early => self.degrade(target),
            Ended::Dropped | Ended::Closed => {}
        }
    }

    /// Race `targets` (repeats dropped) within `budget`; see the module docs.
    pub async fn race<C, E, F, Fut>(
        &self,
        targets: Vec<T>,
        budget: Duration,
        attempt: F,
    ) -> Result<Won<T, C>, RaceError<T, E>>
    where
        F: FnMut(T) -> Fut,
        Fut: Future<Output = Result<C, Failure<E>>>,
    {
        let mut unique = Vec::new();
        for t in targets {
            if !unique.contains(&t) {
                unique.push(t);
            }
        }
        self.race_by(unique, |t| t.clone(), budget, attempt).await
    }

    /// [`EndpointPool::race`] of `items` whose health is their target
    /// `key`'s. Several items may share a target (for example two handles on
    /// one relay address); a winner's target never cools off.
    pub async fn race_by<I, C, E, K, F, Fut>(
        &self,
        items: Vec<I>,
        key: K,
        budget: Duration,
        mut attempt: F,
    ) -> Result<Won<I, C>, RaceError<I, E>>
    where
        I: Clone,
        K: Fn(&I) -> T,
        F: FnMut(I) -> Fut,
        Fut: Future<Output = Result<C, Failure<E>>>,
    {
        let deadline = Instant::now() + budget;
        let mut queue = self.order_by(items, &key).into_iter().enumerate();
        // Each started attempt: its item and start, until it ends.
        let mut started: Vec<Option<(I, Instant)>> = Vec::new();
        let mut running = FuturesUnordered::new();
        let mut errors = Vec::new();
        let mut last_start = Instant::now();
        let mut start = |queue: &mut std::iter::Enumerate<std::vec::IntoIter<I>>,
                         started: &mut Vec<Option<(I, Instant)>>,
                         running: &mut FuturesUnordered<_>,
                         last_start: &mut Instant|
         -> bool {
            let Some((index, item)) = queue.next() else {
                return false;
            };
            let at = Instant::now();
            *last_start = at;
            started.push(Some((item.clone(), at)));
            let fut = attempt(item);
            running.push(async move { (index, fut.await) });
            true
        };
        if !start(&mut queue, &mut started, &mut running, &mut last_start) {
            return Err(RaceError::NoTargets);
        }
        loop {
            if running.is_empty() && !start(&mut queue, &mut started, &mut running, &mut last_start)
            {
                return Err(RaceError::Failed {
                    errors,
                    timed_out: false,
                });
            }
            let more = queue.len() > 0;
            tokio::select! {
                biased;
                Some((index, result)) = running.next() => {
                    let Some((item, at)) = started[index].take() else {
                        continue;
                    };
                    match result {
                        Ok(conn) => {
                            let established = Instant::now();
                            let rtt = established.duration_since(at);
                            let won = key(&item);
                            self.ready(&won, rtt);
                            // Overtaken: started before the winner, not ready.
                            for (other, _) in started[..index].iter().flatten() {
                                let k = key(other);
                                if k != won {
                                    self.degrade(&k);
                                }
                            }
                            return Ok(Won { target: item, conn, rtt, established });
                        }
                        Err(Failure::Target(e)) => {
                            self.degrade(&key(&item));
                            errors.push((item, e));
                        }
                        Err(Failure::Answer(e)) => errors.push((item, e)),
                        Err(Failure::Final(error)) => {
                            return Err(RaceError::Stopped { target: item, error });
                        }
                    }
                    start(&mut queue, &mut started, &mut running, &mut last_start);
                }
                () = tokio::time::sleep_until(last_start + STAGGER), if more => {
                    start(&mut queue, &mut started, &mut running, &mut last_start);
                }
                () = tokio::time::sleep_until(deadline) => {
                    for (item, _) in started.iter().flatten() {
                        self.degrade(&key(item));
                    }
                    return Err(RaceError::Failed { errors, timed_out: true });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A scripted attempt: after `ms`, ready or failing.
    #[derive(Clone, Copy, Debug)]
    enum Script {
        Ready(u64),
        Fail(u64),
        Refuse(u64),
        Stall,
    }

    async fn run(script: Script) -> Result<&'static str, Failure<&'static str>> {
        match script {
            Script::Ready(ms) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok("conn")
            }
            Script::Fail(ms) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Err(Failure::Target("broken"))
            }
            Script::Refuse(ms) => {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Err(Failure::Answer("refused"))
            }
            Script::Stall => std::future::pending().await,
        }
    }

    type Attempt =
        std::pin::Pin<Box<dyn Future<Output = Result<&'static str, Failure<&'static str>>>>>;

    fn scripted(scripts: &'static [(&'static str, Script)]) -> impl FnMut(&'static str) -> Attempt {
        move |name| {
            let script = scripts.iter().find(|(n, _)| *n == name).unwrap().1;
            Box::pin(run(script))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn order_is_healthy_by_rtt_then_untried_then_cooled_then_cooling() {
        let pool = EndpointPool::new();
        pool.ready(&"slow", Duration::from_millis(80));
        pool.ready(&"fast", Duration::from_millis(20));
        pool.degrade(&"cooled");
        tokio::time::advance(COOL_OFF + Duration::from_secs(1)).await;
        pool.degrade(&"late");
        tokio::time::advance(Duration::from_secs(10)).await;
        pool.degrade(&"soon_after");
        let order = pool.order(["soon_after", "late", "cooled", "new", "slow", "fast", "new"]);
        assert_eq!(
            order,
            vec!["fast", "slow", "new", "cooled", "late", "soon_after"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rtt_is_smoothed() {
        let pool = EndpointPool::new();
        pool.ready(&"a", Duration::from_millis(100));
        pool.ready(&"a", Duration::from_millis(20));
        assert_eq!(pool.health(&"a"), TargetHealth::Healthy { ewma_rtt_ms: 80 });
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_first_target_is_overtaken_after_the_stagger_and_cools_off() {
        static S: &[(&str, Script)] = &[("stall", Script::Stall), ("ok", Script::Ready(30))];
        let pool = EndpointPool::new();
        let t0 = Instant::now();
        let won = pool
            .race(vec!["stall", "ok"], Duration::from_secs(10), scripted(S))
            .await
            .unwrap();
        assert_eq!(won.target, "ok");
        assert_eq!(won.established - t0, STAGGER + Duration::from_millis(30));
        assert_eq!(won.rtt, Duration::from_millis(30));
        assert_eq!(
            pool.health(&"ok"),
            TargetHealth::Healthy { ewma_rtt_ms: 30 }
        );
        assert_eq!(
            pool.health(&"stall"),
            TargetHealth::Degraded {
                until: won.established + COOL_OFF
            }
        );
        // The next race starts with the healthy one and never waits.
        let t1 = Instant::now();
        let again = pool
            .race(vec!["stall", "ok"], Duration::from_secs(10), scripted(S))
            .await
            .unwrap();
        assert_eq!(again.target, "ok");
        assert_eq!(again.established - t1, Duration::from_millis(30));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_starts_the_next_at_once() {
        static S: &[(&str, Script)] = &[("bad", Script::Fail(5)), ("ok", Script::Ready(10))];
        let pool = EndpointPool::new();
        let t0 = Instant::now();
        let won = pool
            .race(vec!["bad", "ok"], Duration::from_secs(10), scripted(S))
            .await
            .unwrap();
        assert_eq!(won.target, "ok");
        assert_eq!(won.established - t0, Duration::from_millis(15));
        assert!(matches!(pool.health(&"bad"), TargetHealth::Degraded { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_run_in_parallel_and_the_first_ready_wins() {
        // a is slow but not stalled; b starts at the stagger and wins first.
        static S: &[(&str, Script)] = &[
            ("a", Script::Ready(2000)),
            ("b", Script::Ready(100)),
            ("c", Script::Ready(10)),
        ];
        let pool = EndpointPool::new();
        let t0 = Instant::now();
        let won = pool
            .race(vec!["a", "b", "c"], Duration::from_secs(10), scripted(S))
            .await
            .unwrap();
        assert_eq!(won.target, "b");
        assert_eq!(won.established - t0, STAGGER + Duration::from_millis(100));
        // a started before b and was overtaken; c never started.
        assert!(matches!(pool.health(&"a"), TargetHealth::Degraded { .. }));
        assert_eq!(pool.health(&"c"), TargetHealth::Untried);
    }

    #[tokio::test(start_paused = true)]
    async fn an_attempt_started_after_the_winner_is_not_blamed() {
        // a stalls, b starts at 750 and is slow, c starts at 1500 and wins
        // at 1510; b (before c) is overtaken, a too.
        static S: &[(&str, Script)] = &[
            ("a", Script::Stall),
            ("b", Script::Ready(5000)),
            ("c", Script::Ready(10)),
            ("d", Script::Ready(1)),
        ];
        let pool = EndpointPool::new();
        let won = pool
            .race(
                vec!["a", "b", "c", "d"],
                Duration::from_secs(10),
                scripted(S),
            )
            .await
            .unwrap();
        assert_eq!(won.target, "c");
        assert!(matches!(pool.health(&"a"), TargetHealth::Degraded { .. }));
        assert!(matches!(pool.health(&"b"), TargetHealth::Degraded { .. }));
        assert_eq!(pool.health(&"d"), TargetHealth::Untried);
    }

    #[tokio::test(start_paused = true)]
    async fn the_cool_off_lasts_five_minutes() {
        let pool = EndpointPool::new();
        pool.ready(&"b", Duration::from_millis(10));
        pool.degrade(&"a");
        assert_eq!(pool.order(["a", "b", "c"]), vec!["b", "c", "a"]);
        tokio::time::advance(COOL_OFF - Duration::from_secs(1)).await;
        assert_eq!(pool.order(["a", "c"]), vec!["c", "a"]);
        assert!(matches!(
            pool.health(&"a"),
            TargetHealth::Degraded { until } if until > Instant::now()
        ));
        tokio::time::advance(Duration::from_secs(2)).await;
        // Cooled off: after untried targets, before still-cooling ones.
        pool.degrade(&"d");
        assert_eq!(pool.order(["d", "a", "c"]), vec!["c", "a", "d"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_dropped_within_a_minute_cools_its_target_off() {
        let pool = EndpointPool::new();
        let t0 = Instant::now();
        pool.ready(&"early", Duration::from_millis(10));
        pool.ready(&"late", Duration::from_millis(10));
        pool.ready(&"mine", Duration::from_millis(10));
        pool.ready(&"broken", Duration::from_millis(10));
        tokio::time::advance(EARLY_DROP - Duration::from_secs(1)).await;
        pool.ended(&"early", t0, Ended::Dropped);
        pool.ended(&"mine", t0, Ended::Closed);
        tokio::time::advance(Duration::from_secs(2)).await;
        pool.ended(&"late", t0, Ended::Dropped);
        pool.ended(&"broken", t0, Ended::Failed);
        assert!(matches!(
            pool.health(&"early"),
            TargetHealth::Degraded { .. }
        ));
        assert!(matches!(
            pool.health(&"broken"),
            TargetHealth::Degraded { .. }
        ));
        assert!(matches!(pool.health(&"late"), TargetHealth::Healthy { .. }));
        assert!(matches!(pool.health(&"mine"), TargetHealth::Healthy { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn the_order_is_never_empty_and_cooling_targets_are_still_raced() {
        static S: &[(&str, Script)] = &[("a", Script::Ready(10)), ("b", Script::Ready(10))];
        let pool = EndpointPool::new();
        pool.degrade(&"b");
        tokio::time::advance(Duration::from_secs(1)).await;
        pool.degrade(&"a");
        assert_eq!(pool.order(["a", "b"]), vec!["b", "a"]);
        let won = pool
            .race(vec!["a", "b"], Duration::from_secs(10), scripted(S))
            .await
            .unwrap();
        assert_eq!(won.target, "b");
        assert!(matches!(
            pool.race(Vec::new(), Duration::from_secs(1), scripted(S))
                .await,
            Err(RaceError::NoTargets)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn the_budget_ends_the_race_and_every_started_attempt_cools_off() {
        static S: &[(&str, Script)] = &[("a", Script::Stall), ("b", Script::Stall)];
        let pool = EndpointPool::new();
        let t0 = Instant::now();
        let err = pool
            .race(vec!["a", "b"], Duration::from_secs(2), scripted(S))
            .await
            .unwrap_err();
        assert!(err.timed_out());
        assert_eq!(Instant::now() - t0, Duration::from_secs(2));
        assert!(matches!(pool.health(&"a"), TargetHealth::Degraded { .. }));
        assert!(matches!(pool.health(&"b"), TargetHealth::Degraded { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn answers_keep_health_and_a_final_answer_stops_the_race() {
        static S: &[(&str, Script)] = &[
            ("no", Script::Refuse(5)),
            ("bad", Script::Fail(5)),
            ("ok", Script::Ready(5)),
        ];
        let pool = EndpointPool::new();
        let won = pool
            .race(
                vec!["no", "bad", "ok"],
                Duration::from_secs(10),
                scripted(S),
            )
            .await
            .unwrap();
        assert_eq!(won.target, "ok");
        assert_eq!(pool.health(&"no"), TargetHealth::Untried);
        assert!(matches!(pool.health(&"bad"), TargetHealth::Degraded { .. }));

        let tried = Arc::new(AtomicUsize::new(0));
        let counted = tried.clone();
        let err = EndpointPool::new()
            .race(vec!["x", "y"], Duration::from_secs(10), move |t| {
                counted.fetch_add(1, Ordering::SeqCst);
                async move { Err::<(), _>(Failure::Final(t)) }
            })
            .await
            .unwrap_err();
        assert!(matches!(err, RaceError::Stopped { target: "x", .. }));
        assert_eq!(tried.load(Ordering::SeqCst), 1);

        let all: RaceError<&str, &str> = EndpointPool::new()
            .race(vec!["p", "q"], Duration::from_secs(10), |_| async {
                Err::<(), _>(Failure::Target("down"))
            })
            .await
            .unwrap_err();
        match all {
            RaceError::Failed { errors, timed_out } => {
                assert!(!timed_out);
                assert_eq!(errors.len(), 2);
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn items_sharing_a_target_never_blame_the_winner() {
        let pool: EndpointPool<u8> = EndpointPool::new();
        // Two items on target 1: the first stalls, the second wins.
        let won = pool
            .race_by(
                vec![(1u8, "stall"), (1u8, "ok")],
                |i| i.0,
                Duration::from_secs(10),
                |(_, what)| async move {
                    if what == "stall" {
                        std::future::pending::<()>().await;
                    }
                    Ok::<_, Failure<()>>(what)
                },
            )
            .await
            .unwrap();
        assert_eq!(won.conn, "ok");
        assert!(matches!(pool.health(&1), TargetHealth::Healthy { .. }));
    }
}
