//! Where the helper's own lines go. On the command line they go to stdout.
//! In app mode stdout carries only app-channel frames, so they go to
//! `<state>/helper.log` instead, rotated at `APP_LOG_MAX_BYTES` with
//! `APP_LOG_FILES` files kept (`helper.log`, `helper.log.1`, ...).
//!
//! The file is written so that logging can never stall the helper or wear
//! the disk out, whatever a bug or a hostile peer makes it log:
//!
//! - **No caller waits.** [`line`] puts the line on a bounded queue
//!   ([`QUEUE_LINES`]) and returns; one writer thread owns the file. A
//!   line that finds the queue full is dropped and counted.
//! - **Bounded bytes.** The writer takes at most [`BYTES_PER_SEC`] a
//!   second (a token bucket with one second of burst); lines past it are
//!   dropped and counted, and the count is written once the budget is back
//!   (`applog: dropped N lines`). Rotation then caps what stays on disk at
//!   `APP_LOG_MAX_BYTES` x `APP_LOG_FILES` (1 MiB x 2 by default).
//! - **Repeats are counted.** A line that keeps coming back (a device
//!   retrying every few seconds for days) is written [`REPEAT_FIRST`]
//!   times, then counted: one line per [`REPEAT_EVERY`] says how often it
//!   came again (`... [repeated 199x since <time>]`).
//! - **No fsync.** Lines go to the page cache in one `write` each; the
//!   kernel writes them back in its own time.
//!
//! [`flush`] waits (bounded) until the queue is written, for tests and for
//! the exit path.
//!
//! Lines never carry secrets: no keys, tickets or pairing codes.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Lines the queue holds before new ones are dropped.
pub const QUEUE_LINES: usize = 1_024;

/// Bytes one line keeps at most; the rest is cut and marked.
pub const LINE_MAX: usize = 8 * 1_024;

/// Bytes a second the writer puts in the file at most, after a burst of
/// as much again.
pub const BYTES_PER_SEC: u64 = 64 * 1_024;

/// How often one line's text is written before its repeats are counted.
pub const REPEAT_FIRST: u32 = 3;

/// How long repeats are counted before their number is written. A text not
/// seen for as long starts over.
pub const REPEAT_EVERY: Duration = Duration::from_secs(600);

/// Different texts whose repeats are followed at once.
const REPEAT_TEXTS: usize = 16;

/// The log file's name in the state directory.
pub const LOG_FILE: &str = "helper.log";

struct FileLog {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    max: u64,
    files: u64,
}

impl FileLog {
    fn open(path: PathBuf, max: u64, files: u64) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path,
            file: Some(file),
            size,
            max,
            files,
        })
    }

    fn rotated(&self, n: u64) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".{n}"));
        PathBuf::from(name)
    }

    /// Start a new file: `helper.log` becomes `helper.log.1`, and so on;
    /// the oldest beyond `files` goes.
    fn rotate(&mut self) {
        self.file = None;
        let keep = self.files.saturating_sub(1);
        if keep == 0 {
            let _ = std::fs::remove_file(&self.path);
        } else {
            let _ = std::fs::remove_file(self.rotated(keep));
            for n in (1..keep).rev() {
                let _ = std::fs::rename(self.rotated(n), self.rotated(n + 1));
            }
            let _ = std::fs::rename(&self.path, self.rotated(1));
        }
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .ok();
        // A failed rename leaves the old file in place: count what it holds
        // (`write` then starts it over rather than grow past the cap).
        self.size = self
            .file
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .map_or(0, |m| m.len());
    }

    fn write(&mut self, line: &str) {
        let len = line.len() as u64;
        if self.size > 0 && self.size.saturating_add(len) > self.max {
            self.rotate();
            if self.size > 0 && self.size.saturating_add(len) > self.max {
                if let Some(f) = self.file.as_ref() {
                    if f.set_len(0).is_ok() {
                        self.size = 0;
                    }
                }
            }
        }
        if let Some(file) = self.file.as_mut() {
            if file.write_all(line.as_bytes()).is_ok() {
                self.size = self.size.saturating_add(len);
            }
        }
    }
}

enum Msg {
    Line(String),
    Flush(mpsc::Sender<()>),
    /// Write what is pending and end the writer.
    Stop,
}

/// A token bucket of bytes: `rate` a second, `rate` at most saved up.
struct Budget {
    rate: u64,
    tokens: f64,
    last: Instant,
}

impl Budget {
    fn new(rate: u64, now: Instant) -> Self {
        Self {
            rate,
            tokens: rate as f64,
            last: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let gained = now.duration_since(self.last).as_secs_f64() * self.rate as f64;
        self.tokens = (self.tokens + gained).min(self.rate as f64);
        self.last = now;
    }

    /// Take `len` bytes if they are there.
    fn take(&mut self, len: u64, now: Instant) -> bool {
        self.refill(now);
        if self.tokens >= len as f64 {
            self.tokens -= len as f64;
            true
        } else {
            false
        }
    }
}

/// One text the writer wrote lately.
struct Recent {
    text: String,
    /// When its period began, on this clock and as the log's time.
    began: Instant,
    began_secs: String,
    /// Times written, up to [`REPEAT_FIRST`].
    written: u32,
    /// Times it came again since `began` and was only counted.
    repeats: u64,
    /// The log's time of the last one.
    last_secs: String,
}

impl Recent {
    /// The line that stands for the repeats counted so far, which it takes.
    fn note(&mut self) -> Option<String> {
        let n = std::mem::take(&mut self.repeats);
        (n > 0).then(|| {
            format!(
                "{} {} [repeated {n}x since {}]\n",
                self.last_secs, self.text, self.began_secs
            )
        })
    }
}

/// Counts lines whose text keeps coming back instead of writing each. Holds
/// at most [`REPEAT_TEXTS`] texts, the one seen longest ago first.
#[derive(Default)]
struct Repeats(VecDeque<Recent>);

impl Repeats {
    /// Whether `line` is only counted, because its text was written
    /// [`REPEAT_FIRST`] times already.
    fn counted(&mut self, line: &str) -> bool {
        let (secs, text) = split(line);
        let Some(at) = self.0.iter().position(|r| r.text == text) else {
            return false;
        };
        let Some(mut r) = self.0.remove(at) else {
            return false;
        };
        let counted = r.written >= REPEAT_FIRST;
        if counted {
            r.repeats += 1;
            secs.clone_into(&mut r.last_secs);
        }
        self.0.push_back(r);
        counted
    }

    /// `line` was written at `now`. The count of the text this pushes out,
    /// if it has one.
    fn wrote(&mut self, line: &str, now: Instant) -> Option<String> {
        let (secs, text) = split(line);
        if let Some(r) = self.0.iter_mut().find(|r| r.text == text) {
            r.written += 1;
            return None;
        }
        self.0.push_back(Recent {
            text: text.to_owned(),
            began: now,
            began_secs: secs.to_owned(),
            written: 1,
            repeats: 0,
            last_secs: secs.to_owned(),
        });
        if self.0.len() <= REPEAT_TEXTS {
            return None;
        }
        self.0.pop_front()?.note()
    }

    /// The counts whose period is over at `now`; the next period begins. A
    /// text with no repeat in its period is forgotten.
    fn due(&mut self, now: Instant) -> Vec<String> {
        let mut out = Vec::new();
        self.0.retain_mut(|r| {
            if now.saturating_duration_since(r.began) < REPEAT_EVERY {
                return true;
            }
            let Some(note) = r.note() else {
                return false;
            };
            out.push(note);
            r.began = now;
            r.began_secs.clone_from(&r.last_secs);
            true
        });
        out
    }

    /// When the next count is due; `None` while nothing is counted, so an
    /// idle log never wakes the writer.
    fn next_due(&self) -> Option<Instant> {
        let counting = self.0.iter().filter(|r| r.repeats > 0);
        counting.map(|r| r.began + REPEAT_EVERY).min()
    }

    /// Every count so far, on a flush or a stop.
    fn all(&mut self) -> Vec<String> {
        self.0.iter_mut().filter_map(Recent::note).collect()
    }
}

/// A line's time and its text.
fn split(line: &str) -> (&str, &str) {
    let line = line.trim_end_matches('\n');
    line.split_once(' ').unwrap_or(("", line))
}

/// The queue into the writer thread.
struct Queue {
    tx: SyncSender<Msg>,
    /// Lines dropped since the writer last reported a count (queue full or
    /// over the byte budget).
    dropped: Arc<AtomicU64>,
    /// Every line ever dropped (tests).
    #[cfg_attr(not(test), allow(dead_code))]
    dropped_total: Arc<AtomicU64>,
    /// The writer thread, joined by [`Queue::stop`].
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Queue {
    /// A writer thread for `log`, `queue` lines deep, `rate` bytes a second.
    fn start(mut log: FileLog, queue: usize, rate: u64) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<Msg>(queue);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_total = Arc::new(AtomicU64::new(0));
        let (d, dt) = (dropped.clone(), dropped_total.clone());
        let thread = std::thread::Builder::new()
            .name("applog".into())
            .spawn(move || writer(&mut log, &rx, rate, &d, &dt))?;
        Ok(Self {
            tx,
            dropped,
            dropped_total,
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Write what is queued and pending, end the writer and join it, so
    /// the file is closed before another writer opens it.
    fn stop(&self) {
        let _ = self.tx.send(Msg::Stop);
        let thread = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(t) = thread {
            let _ = t.join();
        }
    }

    /// Never blocks: a full queue drops the line.
    fn push(&self, line: String) {
        match self.tx.try_send(Msg::Line(line)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                self.dropped_total.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Wait up to `within` for every line queued before this call.
    fn flush(&self, within: Duration) {
        let (done, wait) = mpsc::channel();
        let deadline = Instant::now() + within;
        let mut msg = Msg::Flush(done);
        loop {
            match self.tx.try_send(msg) {
                Ok(()) => break,
                Err(TrySendError::Full(m)) if Instant::now() < deadline => {
                    msg = m;
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => return,
            }
        }
        let _ = wait.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
}

/// Write the count of lines dropped since the last one, if any. `force`
/// writes it past the budget (one short line), on a flush or a stop, so the
/// end of a burst never goes unreported.
fn note_drops(log: &mut FileLog, budget: &mut Budget, dropped: &AtomicU64, force: bool) {
    let missed = dropped.load(Ordering::Relaxed);
    if missed == 0 {
        return;
    }
    let note = format!("{} applog: dropped {missed} lines\n", unix_secs());
    if budget.take(note.len() as u64, Instant::now()) || force {
        dropped.fetch_sub(missed, Ordering::Relaxed);
        log.write(&note);
    }
}

fn writer(
    log: &mut FileLog,
    rx: &Receiver<Msg>,
    rate: u64,
    dropped: &AtomicU64,
    total: &AtomicU64,
) {
    let mut budget = Budget::new(rate, Instant::now());
    let mut repeats = Repeats::default();
    // Writes `line` if the budget allows it, else counts it as dropped.
    let put = |log: &mut FileLog, budget: &mut Budget, line: &str| {
        let fits = budget.take(line.len() as u64, Instant::now());
        if fits {
            log.write(line);
        } else {
            dropped.fetch_add(1, Ordering::Relaxed);
            total.fetch_add(1, Ordering::Relaxed);
        }
        fits
    };
    loop {
        let msg = match repeats.next_due() {
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(at) => rx.recv_timeout(at.saturating_duration_since(Instant::now())),
        };
        for note in repeats.due(Instant::now()) {
            put(log, &mut budget, &note);
        }
        match msg {
            Ok(Msg::Line(line)) => {
                note_drops(log, &mut budget, dropped, false);
                if !repeats.counted(&line) && put(log, &mut budget, &line) {
                    if let Some(note) = repeats.wrote(&line, Instant::now()) {
                        put(log, &mut budget, &note);
                    }
                }
            }
            Ok(Msg::Flush(done)) => {
                for note in repeats.all() {
                    put(log, &mut budget, &note);
                }
                note_drops(log, &mut budget, dropped, true);
                let _ = done.send(());
            }
            Err(RecvTimeoutError::Timeout) => {}
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    for note in repeats.all() {
        put(log, &mut budget, &note);
    }
    note_drops(log, &mut budget, dropped, true);
}

/// `text` cut to [`LINE_MAX`] bytes at a character boundary, marked.
fn capped(text: &str) -> std::borrow::Cow<'_, str> {
    if text.len() <= LINE_MAX {
        return text.into();
    }
    let cut = text.floor_char_boundary(LINE_MAX);
    format!("{}... [cut, {} bytes]", &text[..cut], text.len()).into()
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sink() -> &'static Mutex<Option<Arc<Queue>>> {
    static SINK: OnceLock<Mutex<Option<Arc<Queue>>>> = OnceLock::new();
    SINK.get_or_init(|| Mutex::new(None))
}

fn queue() -> Option<Arc<Queue>> {
    sink().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Send every later line to `<dir>/helper.log` instead of stdout.
pub fn to_file(dir: &Path) -> Result<(), String> {
    let limits = crate::limits::helper();
    let mut sink = sink().lock().unwrap_or_else(|e| e.into_inner());
    // The old writer ends and closes its file before the new one opens the
    // same path.
    if let Some(old) = sink.take() {
        old.stop();
    }
    let log = FileLog::open(
        dir.join(LOG_FILE),
        limits.app_log_max_bytes(),
        limits.app_log_files(),
    )
    .map_err(|e| format!("cannot open {LOG_FILE}: {e}"))?;
    let queue = Queue::start(log, QUEUE_LINES, BYTES_PER_SEC)
        .map_err(|e| format!("cannot start the {LOG_FILE} writer: {e}"))?;
    *sink = Some(Arc::new(queue));
    Ok(())
}

/// One line of the helper's own output. Never waits on the disk.
pub fn line(text: impl AsRef<str>) {
    let text = text.as_ref();
    match queue() {
        Some(q) => q.push(format!("{} {}\n", unix_secs(), capped(text))),
        None => {
            let mut out = std::io::stdout();
            let _ = writeln!(out, "{text}");
            let _ = out.flush();
        }
    }
}

/// Wait up to `within` until the lines logged so far are in the file.
pub fn flush(within: Duration) {
    if let Some(q) = queue() {
        q.flush(within);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("mousse-helper-log-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_log_rotates_and_keeps_its_file_count() {
        let d = dir("rotate");
        let mut log = FileLog::open(d.join(LOG_FILE), 100, 2).unwrap();
        for i in 0..10 {
            log.write(&format!("line {i:02} {}\n", "x".repeat(30)));
        }
        let current = std::fs::read_to_string(d.join(LOG_FILE)).unwrap();
        let older = std::fs::read_to_string(d.join("helper.log.1")).unwrap();
        assert!(current.len() <= 100 && older.len() <= 100);
        assert!(current.contains("line 09"), "{current}");
        assert!(older.contains("line 08") || older.contains("line 07"));
        assert!(!d.join("helper.log.2").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A burst of 5,000 lines in well under a second (a log storm): no
    /// call waits on the disk, what reaches the files stays within the
    /// byte budget and the rotation cap, and the dropped lines are counted
    /// and reported in the file.
    #[test]
    fn a_burst_never_blocks_and_stays_bounded() {
        let d = dir("burst");
        let max = 16 * 1_024;
        let rate = 8 * 1_024;
        let log = FileLog::open(d.join(LOG_FILE), max, 2).unwrap();
        let q = Queue::start(log, 64, rate).unwrap();
        // Every line differs: a repeated one would only be counted.
        let text = |n: u32| format!("{} burst line {n:04} {}\n", unix_secs(), "z".repeat(80));
        let mut slowest = Duration::ZERO;
        let started = Instant::now();
        for n in 0..5_000 {
            let line = text(n);
            let t = Instant::now();
            q.push(line);
            slowest = slowest.max(t.elapsed());
        }
        let took = started.elapsed();
        q.flush(Duration::from_secs(5));
        // A blocking write would take the disk's time; a push takes a
        // queue slot or nothing.
        assert!(slowest < Duration::from_millis(50), "{slowest:?}");
        assert!(took < Duration::from_secs(1), "{took:?}");
        let on_disk: u64 = [LOG_FILE, "helper.log.1"]
            .iter()
            .map(|n| std::fs::metadata(d.join(n)).map(|m| m.len()).unwrap_or(0))
            .sum();
        assert!(!d.join("helper.log.2").exists());
        // One second of burst plus what refilled while it ran, never the
        // 500 KB pushed.
        let allowed = rate + (rate as f64 * (took.as_secs_f64() + 0.5)) as u64;
        assert!(on_disk <= allowed.min(2 * max), "{on_disk} > {allowed}");
        let dropped = q.dropped_total.load(Ordering::Relaxed);
        let written = on_disk / text(0).len() as u64;
        assert!(
            dropped >= 5_000 - written - 64,
            "{dropped} dropped, {written} written"
        );
        // Once the budget is back, the count is written.
        std::thread::sleep(Duration::from_millis(1_100));
        q.push(text(5_000));
        q.flush(Duration::from_secs(5));
        let current = std::fs::read_to_string(d.join(LOG_FILE)).unwrap();
        assert!(current.contains("applog: dropped "), "{current}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Drops at the very end of a burst are reported by the flush, and a
    /// stop writes what is pending and joins the writer.
    #[test]
    fn the_last_drops_are_reported_on_flush_and_stop_joins() {
        let d = dir("tail");
        let log = FileLog::open(d.join(LOG_FILE), 1 << 20, 2).unwrap();
        let q = Queue::start(log, 4, 64).unwrap();
        for _ in 0..50 {
            q.push(format!("{} {}\n", unix_secs(), "q".repeat(60)));
        }
        q.flush(Duration::from_secs(5));
        let text = std::fs::read_to_string(d.join(LOG_FILE)).unwrap();
        assert!(text.contains("applog: dropped "), "{text}");
        q.stop();
        assert!(q.thread.lock().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A device refused every 3 s for an hour: three lines, then one count
    /// per ten minutes, and every refusal is in one of them.
    #[test]
    fn a_line_that_keeps_coming_back_is_counted_not_written() {
        let t0 = Instant::now();
        let mut repeats = Repeats::default();
        let mut wrote = Vec::new();
        for n in 0..1_200_u64 {
            let now = t0 + Duration::from_secs(3 * n);
            wrote.extend(repeats.due(now));
            let line = format!("{} refused ab12cd34: not live\n", 1_000 + 3 * n);
            if !repeats.counted(&line) {
                assert_eq!(repeats.wrote(&line, now), None);
                wrote.push(line);
            }
        }
        wrote.extend(repeats.all());
        assert_eq!(wrote.len(), 3 + 6, "{wrote:?}");
        assert_eq!(wrote[0], "1000 refused ab12cd34: not live\n");
        assert_eq!(
            wrote[3],
            "1597 refused ab12cd34: not live [repeated 197x since 1000]\n"
        );
        let count = |l: &String| -> u64 {
            let n = l
                .split("[repeated ")
                .nth(1)
                .and_then(|n| n.split('x').next());
            n.map_or(1, |n| n.parse().unwrap())
        };
        assert_eq!(wrote.iter().map(count).sum::<u64>(), 1_200);
    }

    /// Texts taking turns are each counted, a text pushed out leaves its
    /// count behind, and one that stopped is forgotten and wakes no one.
    #[test]
    fn several_repeating_lines_are_counted_side_by_side() {
        let t0 = Instant::now();
        let mut repeats = Repeats::default();
        let mut say = |text: &str| {
            let line = format!("7 {text}\n");
            let counted = repeats.counted(&line);
            let note = (!counted).then(|| repeats.wrote(&line, t0)).flatten();
            (counted, note)
        };
        for _ in 0..REPEAT_FIRST {
            assert_eq!(say("a"), (false, None));
            assert_eq!(say("b"), (false, None));
        }
        assert_eq!(say("a"), (true, None));
        for n in 0..REPEAT_TEXTS - 2 {
            assert_eq!(say(&format!("other {n}")), (false, None));
        }
        // `b` was seen longest ago but has no count; then `a` goes.
        assert_eq!(say("c"), (false, None));
        let gone = "7 a [repeated 1x since 7]\n".to_owned();
        assert_eq!(say("d"), (false, Some(gone)));
        assert_eq!(repeats.next_due(), None);
        assert!(repeats.due(t0 + REPEAT_EVERY).is_empty());
        assert!(repeats.0.is_empty());
    }

    /// The writer thread: repeats reach the file as a count, by the flush.
    #[test]
    fn a_flush_writes_the_count_of_repeats() {
        let d = dir("repeat");
        let log = FileLog::open(d.join(LOG_FILE), 1 << 20, 2).unwrap();
        let q = Queue::start(log, 64, BYTES_PER_SEC).unwrap();
        for _ in 0..10 {
            q.push("5 same\n".into());
        }
        q.push("6 other\n".into());
        q.flush(Duration::from_secs(5));
        let text = std::fs::read_to_string(d.join(LOG_FILE)).unwrap();
        let want = "5 same\n5 same\n5 same\n6 other\n5 same [repeated 7x since 5]\n";
        assert_eq!(text, want);
        q.stop();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_huge_line_is_cut() {
        let big = "\u{e9}".repeat(10_000);
        let c = capped(&big);
        assert!(c.len() < LINE_MAX + 64, "{}", c.len());
        assert!(c.ends_with(&format!("[cut, {} bytes]", big.len())));
        assert_eq!(capped("short"), "short");
    }

    /// A rotation whose rename fails keeps counting the file it could not
    /// move, and starts it over instead of growing past the cap.
    #[test]
    fn a_failed_rotation_never_grows_past_the_cap() {
        let d = dir("norename");
        let mut log = FileLog::open(d.join(LOG_FILE), 100, 2).unwrap();
        // `helper.log.1` as a non-empty directory: the rename onto it fails.
        std::fs::create_dir_all(d.join("helper.log.1").join("x")).unwrap();
        for i in 0..20 {
            log.write(&format!("line {i:02} {}\n", "x".repeat(30)));
            let len = std::fs::metadata(d.join(LOG_FILE)).unwrap().len();
            assert!(len <= 100, "{len}");
            assert_eq!(log.size, len);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_token_bucket_saves_one_second_at_most() {
        let t0 = Instant::now();
        let mut b = Budget::new(100, t0);
        assert!(b.take(100, t0));
        assert!(!b.take(1, t0));
        assert!(b.take(50, t0 + Duration::from_millis(500)));
        assert!(!b.take(150, t0 + Duration::from_secs(10)));
        assert!(b.take(100, t0 + Duration::from_secs(10)));
    }

    #[test]
    fn one_file_means_the_log_starts_over() {
        let d = dir("one");
        let mut log = FileLog::open(d.join(LOG_FILE), 50, 1).unwrap();
        for i in 0..5 {
            log.write(&format!("line {i} {}\n", "y".repeat(30)));
        }
        let current = std::fs::read_to_string(d.join(LOG_FILE)).unwrap();
        assert!(current.contains("line 4") && !current.contains("line 3"));
        assert!(!d.join("helper.log.1").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
