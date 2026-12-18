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
//! - **No fsync.** Lines go to the page cache in one `write` each; the
//!   kernel writes them back in its own time.
//!
//! [`flush`] waits (bounded) until the queue is written, for tests and for
//! the exit path.
//!
//! Lines never carry secrets: no keys, tickets or pairing codes.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Lines the queue holds before new ones are dropped.
pub const QUEUE_LINES: usize = 1_024;

/// Bytes one line keeps at most; the rest is cut and marked.
pub const LINE_MAX: usize = 8 * 1_024;

/// Bytes a second the writer puts in the file at most, after a burst of
/// as much again.
pub const BYTES_PER_SEC: u64 = 64 * 1_024;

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
    while let Ok(msg) = rx.recv() {
        match msg {
            Msg::Line(line) => {
                note_drops(log, &mut budget, dropped, false);
                if budget.take(line.len() as u64, Instant::now()) {
                    log.write(&line);
                } else {
                    dropped.fetch_add(1, Ordering::Relaxed);
                    total.fetch_add(1, Ordering::Relaxed);
                }
            }
            Msg::Flush(done) => {
                note_drops(log, &mut budget, dropped, true);
                let _ = done.send(());
            }
            Msg::Stop => break,
        }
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
        let text = format!("{} burst line {}\n", unix_secs(), "z".repeat(80));
        let mut slowest = Duration::ZERO;
        let started = Instant::now();
        for _ in 0..5_000 {
            let t = Instant::now();
            q.push(text.clone());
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
        let written = on_disk / text.len() as u64;
        assert!(
            dropped >= 5_000 - written - 64,
            "{dropped} dropped, {written} written"
        );
        // Once the budget is back, the count is written.
        std::thread::sleep(Duration::from_millis(1_100));
        q.push(text.clone());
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
