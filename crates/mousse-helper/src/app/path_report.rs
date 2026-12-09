//! Path reports (N5, Plus API minor 1): aggregate counters of this
//! computer's outbound paths by kind, and the relay connect times of the
//! first home pick, sent to `POST /v1/paths/report` once per
//! `MOUSSE_NET_PLUS_PATH_REPORT_SECS` (and at the end of each UTC day) and
//! only while linked to Plus. Each report is one window's counters, which
//! Plus adds to the day's.
//!
//! Only aggregates leave the computer: per kind the number of sessions,
//! bytes each way, how sessions ended (by close word) and connect time
//! percentiles. No peer, address or time of day is sent.

use std::collections::BTreeMap;

use mousse_net_core::plus::{
    PathKind, PathReport, PathStat, RelayRtt, PATH_REPORT_CAUSES_MAX, PATH_REPORT_TEXT_MAX,
};

/// Connect times kept per kind for the percentiles.
const CONNECT_SAMPLES_MAX: usize = 1024;
/// The cause that collects causes past [`PATH_REPORT_CAUSES_MAX`].
const OTHER_CAUSE: &str = "other";

#[derive(Clone, Debug, Default)]
struct Acc {
    sessions: u64,
    up: u64,
    down: u64,
    causes: BTreeMap<String, u64>,
    connect_ms: Vec<u64>,
}

/// The counters of the current report window.
#[derive(Clone, Debug, Default)]
pub struct PathStats {
    /// When the window began (Unix seconds); `None` while nothing counted.
    since: Option<u64>,
    kinds: BTreeMap<PathKind, Acc>,
}

impl PathStats {
    /// A path of `kind` ended at `now` after carrying `up` and `down`
    /// bytes; `cause` is how it ended, `connect_ms` how long it took to
    /// open, when known.
    pub fn record(
        &mut self,
        now: u64,
        kind: PathKind,
        up: u64,
        down: u64,
        cause: &str,
        connect_ms: Option<u64>,
    ) {
        self.since.get_or_insert(now);
        let acc = self.kinds.entry(kind).or_default();
        acc.sessions = acc.sessions.saturating_add(1);
        acc.up = acc.up.saturating_add(up);
        acc.down = acc.down.saturating_add(down);
        let mut cause: String = cause.chars().take(PATH_REPORT_TEXT_MAX).collect();
        if cause.is_empty() {
            cause = OTHER_CAUSE.into();
        }
        // Keep room for "other" so the list never passes the maximum.
        if !acc.causes.contains_key(&cause) && acc.causes.len() + 1 >= PATH_REPORT_CAUSES_MAX {
            cause = OTHER_CAUSE.into();
        }
        *acc.causes.entry(cause).or_default() += 1;
        if let Some(ms) = connect_ms {
            if acc.connect_ms.len() < CONNECT_SAMPLES_MAX {
                acc.connect_ms.push(ms);
            }
        }
    }

    /// Start the window now if it has not started (relay samples count as
    /// something to report).
    pub fn touch(&mut self, now: u64) {
        self.since.get_or_insert(now);
    }

    /// The report of the window, once `interval` seconds have passed since
    /// it began or its UTC day has ended; the counters start again. `None`
    /// while not due or when there is nothing to say. Each report carries
    /// only its window's counters: Plus adds a day's windows up.
    pub fn take_due(
        &mut self,
        now: u64,
        interval: u64,
        relays: Vec<RelayRtt>,
        request_id: [u8; 32],
    ) -> Option<PathReport> {
        let since = self.since?;
        if now < since.saturating_add(interval) && now / 86_400 == since / 86_400 {
            return None;
        }
        let taken = std::mem::take(self);
        if taken.kinds.is_empty() && relays.is_empty() {
            return None;
        }
        let paths = taken
            .kinds
            .into_iter()
            .map(|(kind, mut acc)| {
                acc.connect_ms.sort_unstable();
                PathStat {
                    kind: kind.name().into(),
                    sessions: acc.sessions,
                    bytes_up: acc.up,
                    bytes_down: acc.down,
                    causes: acc.causes.into_iter().collect(),
                    connect_p50_ms: percentile(&acc.connect_ms, 50),
                    connect_p95_ms: percentile(&acc.connect_ms, 95),
                }
            })
            .collect();
        Some(PathReport {
            request_id,
            day: day_text(since),
            paths,
            relays,
        })
    }
}

/// The `p`th percentile of sorted `values` (nearest rank), 0 when empty.
fn percentile(sorted: &[u64], p: u64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let n = sorted.len() as u64;
    let rank = (p * n).div_ceil(100).clamp(1, n);
    sorted[usize::try_from(rank - 1).unwrap_or(0)]
}

/// The UTC day of `secs` as `YYYYMMDD`.
pub fn day_text(secs: u64) -> String {
    // Howard Hinnant's civil-from-days, for days since 1970-01-01.
    let z = i64::try_from(secs / 86_400).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_utc_calendar_days() {
        assert_eq!(day_text(0), "19700101");
        assert_eq!(day_text(1_790_000_000), "20260921");
        assert_eq!(day_text(951_782_400), "20000229");
        assert_eq!(day_text(1_798_761_599), "20261231");
    }

    #[test]
    fn a_window_reports_once_it_is_due_and_then_starts_again() {
        let mut s = PathStats::default();
        assert!(s.take_due(100, 60, Vec::new(), [1; 32]).is_none());
        s.record(1_790_000_000, PathKind::Lan, 10, 20, "closed", Some(5));
        s.record(1_790_000_001, PathKind::Lan, 1, 2, "timeout", Some(9));
        s.record(1_790_000_002, PathKind::HostedRelay, 3, 4, "closed", None);
        assert!(s.take_due(1_790_000_059, 60, Vec::new(), [1; 32]).is_none());
        let r = s
            .take_due(1_790_000_060, 60, Vec::new(), [1; 32])
            .expect("due");
        assert_eq!(r.day, "20260921");
        let lan = r.paths.iter().find(|p| p.kind == "lan").unwrap();
        assert_eq!((lan.sessions, lan.bytes_up, lan.bytes_down), (2, 11, 22));
        assert_eq!(
            lan.causes,
            vec![("closed".to_string(), 1), ("timeout".to_string(), 1)]
        );
        assert_eq!((lan.connect_p50_ms, lan.connect_p95_ms), (5, 9));
        // The body is one a strict server accepts.
        assert_eq!(PathReport::decode(&r.encode()), Ok(r.clone()));
        assert!(s.take_due(1_800_000_000, 60, Vec::new(), [2; 32]).is_none());
    }

    /// A window ends with its UTC day too, so a day's report carries only
    /// that day's paths (Plus adds a day's windows up).
    #[test]
    fn a_window_ends_at_the_end_of_its_day() {
        let midnight = 1_790_035_200; // 2026-09-22 00:00:00 UTC
        let mut s = PathStats::default();
        s.record(midnight - 10, PathKind::Lan, 1, 1, "closed", None);
        let r = s
            .take_due(midnight + 10, 86_400, Vec::new(), [1; 32])
            .expect("the day ended");
        assert_eq!(r.day, "20260921");
        s.record(midnight + 20, PathKind::Lan, 2, 2, "closed", None);
        assert!(s
            .take_due(midnight + 30, 86_400, Vec::new(), [2; 32])
            .is_none());
    }

    #[test]
    fn causes_past_the_maximum_fold_into_other() {
        let mut s = PathStats::default();
        for i in 0..100 {
            s.record(0, PathKind::Tailnet, 0, 0, &format!("c{i:03}"), None);
        }
        let r = s.take_due(60, 60, Vec::new(), [0; 32]).unwrap();
        let causes = &r.paths[0].causes;
        assert!(causes.len() <= PATH_REPORT_CAUSES_MAX);
        assert!(causes.iter().any(|(c, _)| c == OTHER_CAUSE));
        assert_eq!(causes.iter().map(|(_, n)| n).sum::<u64>(), 100);
        assert!(PathReport::decode(&r.encode()).is_ok());
    }
}
