//! Path upgrade policy shared by the desktop helper and the phone: when a
//! direct path takes over from a relayed one, when to probe again, and how
//! long a path that flapped is held off.
//!
//! Everything here but [`round_trip`] is pure: the caller passes in the
//! time and, for [`jitter_with`], the randomness.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::sync::Mutex;
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use tokio::time::Instant;

use crate::Connection;

/// Whether the direct path takes over: unless the relayed one is quicker
/// by more than `margin`. A path that did not answer is never quicker.
pub fn direct_wins(direct: Option<Duration>, relayed: Option<Duration>, margin: Duration) -> bool {
    match (direct, relayed) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(d), Some(r)) => r + margin >= d,
    }
}

/// The best of three `PING` round trips on `conn`, each answered within
/// `within`, or `None` if it did not answer.
pub async fn round_trip(conn: &Connection, within: Duration) -> Option<Duration> {
    let mut best: Option<Duration> = None;
    for _ in 0..3 {
        let start = Instant::now();
        if !conn.ping(within).await {
            return None;
        }
        let took = start.elapsed();
        best = Some(best.map_or(took, |b| b.min(took)));
    }
    best
}

/// `wait`, within a fifth either way, picked by `random`.
pub fn jitter_with(wait: Duration, random: u64) -> Duration {
    // 80 % to 120 %.
    let percent = 80 + random % 41;
    wait * u32::try_from(percent).unwrap_or(100) / 100
}

/// `wait`, within a fifth either way.
pub fn jitter(wait: Duration) -> Duration {
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    jitter_with(wait, random)
}

/// The wait after a probe found nothing: doubled, at most `longest`.
pub fn next_wait(wait: Duration, longest: Duration) -> Duration {
    wait.saturating_mul(2).min(longest)
}

/// When a host's probes start over after a network change or a wake: the
/// first wait capped at half a second, then jittered, so 80 % to 120 % of
/// the capped wait (up to 600 ms). This matches the helper's behaviour
/// before the policy moved here.
pub fn rearm_delay(first: Duration) -> Duration {
    jitter(first.min(Duration::from_millis(500)))
}

/// The kind of direct path a flap is tracked for. Each kind is held off on
/// its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathKind {
    /// A path on the local network.
    Lan,
    /// A punched QUIC path.
    Quic,
}

/// How flaps are counted and held off.
#[derive(Clone, Copy, Debug)]
pub struct FlapLimits {
    /// A path that lasted at least this long was not a flap.
    pub stable: Duration,
    /// The hold-off of a first flap.
    pub first: Duration,
    /// The longest hold-off; each next flap doubles it up to this.
    pub longest: Duration,
}

#[derive(Clone, Copy)]
struct Flaps {
    /// No probe before this.
    until: Instant,
    /// The hold-off the next flap sets.
    next: Duration,
}

/// Each peer's flaps per path kind.
#[derive(Default)]
pub struct PathFlaps {
    map: Mutex<HashMap<(IdentityPublicKey, PathKind), Flaps>>,
}

impl PathFlaps {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(IdentityPublicKey, PathKind), Flaps>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A `kind` path to `pin` ended after `lasted`. `now` is read under the
    /// lock, so a late update cannot shorten a newer hold-off. Returns the
    /// hold-off it set, or `None` if the path was stable (its flaps are
    /// forgotten).
    pub fn down(
        &self,
        pin: IdentityPublicKey,
        kind: PathKind,
        lasted: Duration,
        limits: FlapLimits,
        now: impl FnOnce() -> Instant,
    ) -> Option<Duration> {
        let mut flaps = self.lock();
        let now = now();
        if lasted >= limits.stable {
            flaps.remove(&(pin, kind));
            return None;
        }
        let entry = flaps.entry((pin, kind)).or_insert(Flaps {
            until: now,
            next: limits.first.min(limits.longest),
        });
        entry.next = entry.next.min(limits.longest);
        let set = entry.next;
        entry.until = now + set;
        entry.next = next_wait(entry.next, limits.longest);
        Some(set)
    }

    /// Until when `pin`'s `kind` path is held off, if it is at `now`.
    pub fn held_off(
        &self,
        pin: &IdentityPublicKey,
        kind: PathKind,
        now: Instant,
    ) -> Option<Instant> {
        self.lock()
            .get(&(*pin, kind))
            .map(|f| f.until)
            .filter(|until| *until > now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::os_rng;
    use mousse_net_core::identity::SoftwareKey;

    const MS: Duration = Duration::from_millis(1);

    fn pin() -> IdentityPublicKey {
        SoftwareKey::generate(&mut os_rng()).public_key()
    }

    #[test]
    fn direct_wins_unless_relay_quicker_by_margin() {
        let m = 20 * MS;
        assert!(!direct_wins(None, None, m));
        assert!(!direct_wins(None, Some(MS), m));
        assert!(direct_wins(Some(500 * MS), None, m));
        assert!(direct_wins(Some(30 * MS), Some(10 * MS), m));
        assert!(!direct_wins(Some(31 * MS), Some(10 * MS), m));
        assert!(direct_wins(Some(5 * MS), Some(10 * MS), m));
    }

    #[test]
    fn jitter_stays_within_a_fifth() {
        let w = 1000 * MS;
        assert_eq!(jitter_with(w, 0), 800 * MS);
        assert_eq!(jitter_with(w, 40), 1200 * MS);
        assert_eq!(jitter_with(w, 41), 800 * MS);
        for _ in 0..100 {
            let j = jitter(w);
            assert!(j >= 800 * MS && j <= 1200 * MS);
        }
        let r = rearm_delay(10_000 * MS);
        assert!(r >= 400 * MS && r <= 600 * MS);
    }

    #[test]
    fn waits_double_up_to_longest() {
        assert_eq!(next_wait(5 * MS, 300 * MS), 10 * MS);
        assert_eq!(next_wait(200 * MS, 300 * MS), 300 * MS);
        assert_eq!(next_wait(Duration::MAX, 300 * MS), 300 * MS);
    }

    #[test]
    fn hold_off_shrinks_with_lowered_longest() {
        let flaps = PathFlaps::default();
        let mut limits = FlapLimits {
            stable: 60_000 * MS,
            first: 2_000 * MS,
            longest: 8_000 * MS,
        };
        let now = Instant::now();
        let a = pin();
        let short = 10 * MS;
        assert_eq!(
            flaps.down(a, PathKind::Lan, short, limits, || now),
            Some(2_000 * MS)
        );
        assert_eq!(
            flaps.down(a, PathKind::Lan, short, limits, || now),
            Some(4_000 * MS)
        );
        limits.longest = 3_000 * MS;
        assert_eq!(
            flaps.down(a, PathKind::Lan, short, limits, || now),
            Some(3_000 * MS)
        );
    }

    #[test]
    fn first_hold_off_is_capped_at_longest() {
        let flaps = PathFlaps::default();
        let limits = FlapLimits {
            stable: 60_000 * MS,
            first: 5_000 * MS,
            longest: 3_000 * MS,
        };
        let now = Instant::now();
        let a = pin();
        assert_eq!(
            flaps.down(a, PathKind::Lan, 10 * MS, limits, || now),
            Some(3_000 * MS)
        );
        assert_eq!(
            flaps.down(a, PathKind::Lan, 10 * MS, limits, || now),
            Some(3_000 * MS)
        );
    }

    #[test]
    fn flaps_double_hold_off_per_peer_and_kind() {
        let flaps = PathFlaps::default();
        let limits = FlapLimits {
            stable: 60_000 * MS,
            first: 1_000 * MS,
            longest: 3_000 * MS,
        };
        let now = Instant::now();
        let short = 10 * MS;
        let (a, b) = (pin(), pin());
        assert_eq!(
            flaps.down(a, PathKind::Lan, short, limits, || now),
            Some(1_000 * MS)
        );
        assert_eq!(
            flaps.held_off(&a, PathKind::Lan, now),
            Some(now + 1_000 * MS)
        );
        // Other peers and other kinds are not held off.
        assert_eq!(flaps.held_off(&b, PathKind::Lan, now), None);
        assert_eq!(flaps.held_off(&a, PathKind::Quic, now), None);
        // Over once its time is up.
        assert_eq!(flaps.held_off(&a, PathKind::Lan, now + 1_000 * MS), None);
        assert_eq!(
            flaps.down(a, PathKind::Lan, short, limits, || now),
            Some(2_000 * MS)
        );
        assert_eq!(
            flaps.down(a, PathKind::Lan, short, limits, || now),
            Some(3_000 * MS)
        );
        assert_eq!(
            flaps.down(a, PathKind::Lan, short, limits, || now),
            Some(3_000 * MS)
        );
        // A stable path forgets the flaps.
        assert_eq!(
            flaps.down(a, PathKind::Lan, limits.stable, limits, || now),
            None
        );
        assert_eq!(flaps.held_off(&a, PathKind::Lan, now), None);
        assert_eq!(
            flaps.down(a, PathKind::Lan, short, limits, || now),
            Some(1_000 * MS)
        );
    }
}
