//! group-gate.py's opened log (`OpenedLog`, ~2513–2990; contract §4
//! "Opened log", §8.2, §20.10): the first allowed request per (session,
//! host) this process sees appends one JSON line to
//! `<dir>/<YYYY-MM-DD>.jsonl` (UTC day), which the Hub reads; the log port
//! (`log_server.rs`) serves the same files and the gate prunes them when
//! `GATE_OPENED_PRUNE_DAYS` is set.
//!
//! Exactly Python's model:
//!
//! - `record()` never touches the disk: it builds the line, then (under one
//!   lock) skips a pair already written (`seen`, an LRU of `capacity`,
//!   refreshed) or queued (`pending`), else queues it on a bounded channel
//!   of `QUEUE_MAX` (1000, Python's `queue.Queue(QUEUE_MAX)`: one line being
//!   written plus 1000 waiting); a full queue drops the line and counts a
//!   failure. One dedicated writer thread does every write, so under normal
//!   load the same lines are written in the same order as Python's.
//! - A pair is remembered only once its line is written: a failed write is
//!   tried again on a later request. Nothing resets at midnight (a pair seen
//!   yesterday is not logged again today unless the LRU evicted it) and
//!   nothing survives a restart (every pair logs again) — both as Python.
//! - Each line is one `write(2)` on an `O_APPEND | O_NOFOLLOW | O_NONBLOCK`
//!   descriptor opened per line; the directory is 2770 with group `gid`,
//!   each file 0640; a day file stops at `DAY_FILE_MAX` bytes.
//! - Every failure is counted (`group_gate_opened_log_failures_total`) and
//!   logged at most once per `LOG_EVERY` with Python's `Type: message`
//!   text; never a deny, never a panic on the request's path.
//!
//! Reads and pruning go through the directory's descriptor (`openat`,
//! `fstatat`, `unlinkat` via rustix), as Python's `dir_fd=` calls do.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use crate::metrics::Metrics;
use crate::policy::{py_os_error, py_os_error_name};
use crate::pydatetime::{
    civil_from_days, days_from_epoch, utc_fields, utc_iso_seconds, valid_date,
};
use crate::pyjson::{
    py_json_dumps_str, py_json_loads_bytes_marked_depth, JsonError, DEPTH_INVALID_UNSUPPORTED,
    PY_NESTING_FLOOR,
};
use crate::pyunicode::{py_decimal, py_lower, py_strip};
use crate::rules::MethodSet;

/// `OpenedLog.DAY_FILE_MAX`: the Hub's per-day read window.
pub const DAY_FILE_MAX: u64 = 8 << 20;
/// `OpenedLog.FIELD_MAX`.
pub const FIELD_MAX: usize = 256;
/// `OpenedLog.QUEUE_MAX`.
pub const QUEUE_MAX: usize = 1000;
/// `OpenedLog.LOG_EVERY`.
pub const LOG_EVERY: Duration = Duration::from_secs(60);
/// `OpenedLog(capacity=10000)`.
pub const CAPACITY: usize = 10000;
/// `OpenedLog.LINE_MAX`: a longer line is not one `record()` wrote.
pub const LINE_MAX: usize = 64 << 10;
/// `prune_forever(every=86400.0)`.
pub const PRUNE_EVERY: Duration = Duration::from_secs(86400);

const FAILURES: &str = "group_gate_opened_log_failures_total";

/// Where log lines go (one call per Python `print`, without the newline).
pub type LogSink = Arc<dyn Fn(String) + Send + Sync>;

/// The process's stdout, one line per call (`print(..., flush=True)`); a
/// write error is ignored (never a panic).
pub fn stdout_log() -> LogSink {
    Arc::new(|line: String| {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    })
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `_LOG_CTRL_RE`: `[\x00-\x1f\x7f-\x9f\u2028\u2029]`.
fn log_ctrl(c: char) -> bool {
    matches!(u32::from(c), 0x00..=0x1f | 0x7f..=0x9f | 0x2028 | 0x2029)
}

/// `_log_field(value, limit)`: control characters removed, at most `limit`
/// characters (code points, as Python's slice).
pub fn log_field(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|&c| !log_ctrl(c))
        .take(limit)
        .collect()
}

/// `os.path.join(a, b)` for a relative `b` without a leading `/`.
fn py_join(a: &str, b: &str) -> String {
    if a.is_empty() || a.ends_with('/') {
        format!("{a}{b}")
    } else {
        format!("{a}/{b}")
    }
}

/// `f"{type(e).__name__}: {e}"` of the `OSError` Python raises.
fn os_err(e: &std::io::Error, filename: Option<&str>) -> String {
    format!("{}: {}", py_os_error_name(e), py_os_error(e, filename))
}

/// One `os.write` / `os.read`: retried while it fails with EINTR (PEP 475),
/// as CPython does.
fn retry_eintr<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    loop {
        match f() {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

fn errno_err(e: rustix::io::Errno, filename: Option<&str>) -> String {
    os_err(&std::io::Error::from(e), filename)
}

/// `os.strerror(errno)` of an error (its text without ` (os error N)`).
fn strerror(e: &std::io::Error) -> String {
    let text = e.to_string();
    match e.raw_os_error() {
        Some(code) => text
            .strip_suffix(&format!(" (os error {code})"))
            .unwrap_or(&text)
            .to_string(),
        None => text,
    }
}

/// Whole seconds since the epoch (floor), now.
pub fn unix_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => {
            let back = e.duration();
            let whole = i64::try_from(back.as_secs()).unwrap_or(i64::MAX);
            let extra = i64::from(back.subsec_nanos() > 0);
            whole
                .checked_neg()
                .and_then(|n| n.checked_sub(extra))
                .unwrap_or(i64::MIN)
        }
    }
}

/// The VPN fields of a line (contract §4 "The opened log (VPN)").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnFields {
    /// `vpn.get("provider", "")`.
    pub provider: String,
    /// `vpn.get("device_id", "")`.
    pub device: String,
}

/// One `record()` call's arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenedEntry {
    pub user: String,
    pub session: String,
    pub host: String,
    pub app: String,
    pub methods: MethodSet,
    pub ip: String,
    pub ua: String,
    pub act: String,
    /// Unix seconds; None = now.
    pub now: Option<i64>,
    /// A request that passed the VPN binding.
    pub vpn: Option<VpnFields>,
}

type Key = (String, String);

/// `record()`'s line for an entry: (key, unix time, bytes), None when the
/// session or the host is empty after cleaning (no line, no failure), or
/// the failure's text.
pub fn entry_line(entry: &OpenedEntry) -> Result<Option<(Key, i64, Vec<u8>)>, String> {
    let session = log_field(&entry.session, FIELD_MAX);
    let host = py_lower(&log_field(&entry.host, 253));
    if session.is_empty() || host.is_empty() {
        return Ok(None);
    }
    let now = entry.now.unwrap_or_else(unix_now);
    let time = utc_iso_seconds(now)
        .ok_or_else(|| "OverflowError: timestamp out of range for platform time_t".to_string())?;
    let methods: Vec<String> = entry
        .methods
        .ids()
        .into_iter()
        .map(py_json_dumps_str)
        .collect();
    let mut line = String::new();
    line.push_str("{\"time\":");
    line.push_str(&py_json_dumps_str(&time));
    let mut field = |name: &str, value: &str| {
        line.push_str(",\"");
        line.push_str(name);
        line.push_str("\":");
        line.push_str(&py_json_dumps_str(value));
    };
    field("user", &py_lower(&log_field(&entry.user, FIELD_MAX)));
    field("session", &session);
    field("host", &host);
    field("app", &log_field(&entry.app, FIELD_MAX));
    line.push_str(",\"methods\":[");
    line.push_str(&methods.join(","));
    line.push(']');
    let mut field = |name: &str, value: &str| {
        line.push_str(",\"");
        line.push_str(name);
        line.push_str("\":");
        line.push_str(&py_json_dumps_str(value));
    };
    field("ip", &log_field(&entry.ip, 64));
    field("ua", &log_field(&entry.ua, FIELD_MAX));
    field("act", &log_field(&entry.act, FIELD_MAX));
    if let Some(vpn) = &entry.vpn {
        field("via", "vpn");
        field("provider", &log_field(&vpn.provider, FIELD_MAX));
        field("device", &log_field(&vpn.device, FIELD_MAX));
    }
    line.push_str("}\n");
    Ok(Some(((session, host), now, line.into_bytes())))
}

/// The `seen` LRU (`collections.OrderedDict`).
struct Lru {
    capacity: usize,
    next: u64,
    at: HashMap<Key, u64>,
    order: BTreeMap<u64, Key>,
}

impl Lru {
    fn new(capacity: usize) -> Lru {
        Lru {
            capacity: capacity.max(1),
            next: 0,
            at: HashMap::new(),
            order: BTreeMap::new(),
        }
    }

    fn contains(&self, key: &Key) -> bool {
        self.at.contains_key(key)
    }

    fn tick(&mut self) -> u64 {
        self.next = self.next.saturating_add(1);
        self.next
    }

    /// `move_to_end(key)` when present.
    fn refresh(&mut self, key: &Key) -> bool {
        let Some(old) = self.at.get(key).copied() else {
            return false;
        };
        let seq = self.tick();
        self.order.remove(&old);
        self.order.insert(seq, key.clone());
        self.at.insert(key.clone(), seq);
        true
    }

    /// `seen[key] = None` (an existing key keeps its place), then the
    /// oldest evicted down to `capacity`.
    fn insert(&mut self, key: Key) {
        if !self.at.contains_key(&key) {
            let seq = self.tick();
            self.order.insert(seq, key.clone());
            self.at.insert(key, seq);
        }
        while self.at.len() > self.capacity {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.at.remove(&oldest);
        }
    }
}

struct State {
    seen: Lru,
    pending: HashSet<Key>,
}

struct Report {
    last_error: Option<String>,
    last_log: Option<Instant>,
    unlogged: u64,
}

/// A hook run by the writer thread before each line (tests: a hung volume).
pub type WriteHook = Arc<dyn Fn() + Send + Sync>;

/// `OpenedLog(...)`'s parameters; `OpenedLog::start` uses the defaults.
#[derive(Clone)]
pub struct OpenedLogOptions {
    pub dir: String,
    pub gid: u32,
    /// Write `.<day>.gen` before each new day file (the log port is on).
    pub generation: bool,
    pub capacity: usize,
    pub queue_max: usize,
    pub day_file_max: u64,
    /// Prune day files older than this many days, at start and every
    /// `prune_every` (`GATE_OPENED_PRUNE_DAYS`); None = off.
    pub prune_days: Option<u32>,
    pub prune_every: Duration,
    pub log_every: Duration,
    pub before_write: Option<WriteHook>,
    /// Shadow mode: `record` writes nothing (the upstream gate keeps the log).
    pub disabled: bool,
}

impl OpenedLogOptions {
    pub fn new(dir: &str, gid: u32) -> OpenedLogOptions {
        OpenedLogOptions {
            dir: dir.to_string(),
            gid,
            generation: false,
            capacity: CAPACITY,
            queue_max: QUEUE_MAX,
            day_file_max: DAY_FILE_MAX,
            prune_days: None,
            prune_every: PRUNE_EVERY,
            log_every: LOG_EVERY,
            before_write: None,
            disabled: false,
        }
    }
}

struct Job {
    key: Key,
    now: i64,
    line: Vec<u8>,
}

struct Shared {
    opts: OpenedLogOptions,
    files: OpenedDir,
    state: Mutex<State>,
    report: Mutex<Report>,
    /// `queue.unfinished_tasks`.
    unfinished: Mutex<usize>,
    done: Condvar,
    /// `_dir_ok`: only the writer thread reads or writes it.
    dir_ok: Mutex<bool>,
    metrics: Metrics,
    log: LogSink,
}

/// The opened log's writer (`OpenedLog`).
pub struct OpenedLog {
    shared: Arc<Shared>,
    tx: SyncSender<Job>,
    /// Dropping it stops the prune thread.
    _prune_stop: Option<Sender<()>>,
}

impl OpenedLog {
    /// `OpenedLog(dir, gid=gid, generation=generation)` with its writer
    /// thread, and the prune thread when `prune_days` is set.
    pub fn start(
        dir: &str,
        gid: u32,
        prune_days: Option<u32>,
        generation: bool,
        metrics: Metrics,
        log: LogSink,
    ) -> OpenedLog {
        let mut opts = OpenedLogOptions::new(dir, gid);
        opts.prune_days = prune_days;
        opts.generation = generation;
        OpenedLog::start_with(opts, metrics, log)
    }

    pub fn start_with(opts: OpenedLogOptions, metrics: Metrics, log: LogSink) -> OpenedLog {
        // sync_channel(n) holds n waiting jobs besides the one the writer
        // took, like queue.Queue(n); 0 would be a rendezvous: keep ≥ 1.
        let (tx, rx) = mpsc::sync_channel::<Job>(opts.queue_max.max(1));
        let shared = Arc::new(Shared {
            files: OpenedDir::new(&opts.dir),
            state: Mutex::new(State {
                seen: Lru::new(opts.capacity),
                pending: HashSet::new(),
            }),
            report: Mutex::new(Report {
                last_error: None,
                last_log: None,
                unlogged: 0,
            }),
            unfinished: Mutex::new(0),
            done: Condvar::new(),
            dir_ok: Mutex::new(false),
            metrics,
            log,
            opts,
        });
        let writer = Arc::clone(&shared);
        // A failed spawn leaves every line queued and then dropped as
        // "queue full": counted, never a deny.
        let _ = thread::Builder::new()
            .name("opened-log".into())
            .spawn(move || writer.run(rx));
        let prune_stop = shared.opts.prune_days.map(|days| {
            let (stop_tx, stop_rx) = mpsc::channel::<()>();
            let pruner = Arc::clone(&shared);
            let _ = thread::Builder::new()
                .name("opened-prune".into())
                .spawn(move || {
                    let dir = pruner.files.clone();
                    let every = pruner.opts.prune_every;
                    prune_loop(
                        &mut || dir.prune(days, None, &pruner.metrics, &pruner.log),
                        days,
                        every,
                        &stop_rx,
                        &pruner.metrics,
                        &pruner.log,
                    );
                });
            stop_tx
        });
        OpenedLog {
            shared,
            tx,
            _prune_stop: prune_stop,
        }
    }

    /// The directory's reader (the log port and pruning).
    pub fn files(&self) -> &OpenedDir {
        &self.shared.files
    }

    /// `seen(session, host)`: the pair has its line, or it is queued.
    pub fn seen(&self, session: &str, host: &str) -> bool {
        let key = (session.to_string(), host.to_string());
        let st = lock(&self.shared.state);
        st.seen.contains(&key) || st.pending.contains(&key)
    }

    /// `record(...)`: queue the line for (session, host) unless this process
    /// already wrote or queued it. Never blocks on the disk, never fails.
    pub fn record(&self, entry: &OpenedEntry) {
        if self.shared.opts.disabled {
            return;
        }
        let (key, now, line) = match entry_line(entry) {
            Ok(Some(x)) => x,
            Ok(None) => return,
            Err(e) => return self.shared.failed(e),
        };
        let full = {
            let mut st = lock(&self.shared.state);
            if st.seen.refresh(&key) || st.pending.contains(&key) {
                return;
            }
            // put_nowait counts the task before the writer can finish it.
            {
                let mut n = lock(&self.shared.unfinished);
                *n = n.saturating_add(1);
            }
            match self.tx.try_send(Job {
                key: key.clone(),
                now,
                line,
            }) {
                Ok(()) => {
                    st.pending.insert(key);
                    false
                }
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                    self.shared.task_done();
                    true
                }
            }
        };
        if full {
            self.shared.failed(format!(
                "queue full ({} lines waiting): line dropped",
                self.shared.opts.queue_max
            ));
        }
    }

    /// `flush(timeout)`: wait until every queued line was handled.
    pub fn flush(&self, timeout: Duration) -> bool {
        // A timeout past what Instant can hold waits without a deadline.
        let deadline = Instant::now().checked_add(timeout);
        let mut n = lock(&self.shared.unfinished);
        while *n > 0 {
            let step = match deadline {
                Some(d) => match d.checked_duration_since(Instant::now()) {
                    Some(left) if !left.is_zero() => left.min(Duration::from_millis(5)),
                    _ => return false,
                },
                None => Duration::from_millis(5),
            };
            n = match self.shared.done.wait_timeout(n, step) {
                Ok((g, _)) => g,
                Err(e) => e.into_inner().0,
            };
        }
        true
    }

    /// `_last_error`.
    pub fn last_error(&self) -> Option<String> {
        lock(&self.shared.report).last_error.clone()
    }

    /// Tests: `_last_log -= by` (the next failure is reported).
    #[doc(hidden)]
    pub fn backdate_last_report(&self, by: Duration) {
        let mut r = lock(&self.shared.report);
        r.last_log = r.last_log.and_then(|t| t.checked_sub(by));
    }
}

impl Shared {
    fn task_done(&self) {
        let mut n = lock(&self.unfinished);
        *n = n.saturating_sub(1);
        self.done.notify_all();
    }

    /// `_failed(err)`: count; log at most once per `log_every`.
    fn failed(&self, err: String) {
        self.metrics.inc(FAILURES, &[]);
        let now = Instant::now();
        let count = {
            let mut r = lock(&self.report);
            r.last_error = Some(err.clone());
            r.unlogged = r.unlogged.saturating_add(1);
            if let Some(last) = r.last_log {
                if now.saturating_duration_since(last) < self.opts.log_every {
                    return;
                }
            }
            let count = r.unlogged;
            r.unlogged = 0;
            r.last_log = Some(now);
            count
        };
        (self.log)(format!(
            "group-gate: opened log write failed ({err}); {count} failure(s) since the last report"
        ));
    }

    /// `_run`: one line at a time, until the log is dropped.
    fn run(&self, rx: Receiver<Job>) {
        while let Ok(job) = rx.recv() {
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                if let Some(hook) = &self.opts.before_write {
                    hook();
                }
                self.write(job.now, &job.line)
            }));
            let ok = match outcome {
                Ok(Ok(())) => true,
                Ok(Err(e)) => {
                    self.failed(e);
                    false
                }
                Err(_) => {
                    self.failed("RuntimeError: the opened log writer panicked".to_string());
                    false
                }
            };
            {
                let mut st = lock(&self.state);
                st.pending.remove(&job.key);
                if ok {
                    st.seen.insert(job.key);
                }
            }
            self.task_done();
        }
    }

    /// `_ensure_dir()`.
    fn ensure_dir(&self) -> Result<(), String> {
        if *lock(&self.dir_ok) {
            return Ok(());
        }
        let dir = self.opts.dir.as_str();
        if let Err(e) = std::fs::DirBuilder::new().mode(0o2770).create(dir) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(os_err(&e, Some(dir)));
            }
        }
        let st = std::fs::symlink_metadata(dir).map_err(|e| os_err(&e, Some(dir)))?;
        if !st.file_type().is_dir() {
            return Err(format!("OSError: {dir} is not a directory"));
        }
        if st.gid() != self.opts.gid {
            std::os::unix::fs::lchown(dir, None, Some(self.opts.gid))
                .map_err(|e| os_err(&e, Some(dir)))?;
        }
        if st.mode() & 0o7777 != 0o2770 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o2770))
                .map_err(|e| os_err(&e, Some(dir)))?;
        }
        *lock(&self.dir_ok) = true;
        Ok(())
    }

    /// `_write(now, line)`.
    fn write(&self, now: i64, line: &[u8]) -> Result<(), String> {
        self.ensure_dir()?;
        let day = utc_day(now).ok_or_else(|| "ValueError: year out of range".to_string())?;
        let path = py_join(&self.opts.dir, &format!("{day}.jsonl"));
        if self.opts.generation && std::fs::symlink_metadata(&path).is_err() {
            self.write_gen(&day)?;
        }
        let flags = OFlags::WRONLY
            | OFlags::APPEND
            | OFlags::CREATE
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC;
        let fd = match rustix::fs::open(path.as_str(), flags, Mode::from_raw_mode(0o640)) {
            Ok(fd) => fd,
            Err(e) => {
                *lock(&self.dir_ok) = false; // re-check the directory next time
                return Err(errno_err(e, Some(&path)));
            }
        };
        let mut file = File::from(fd);
        let st = file.metadata().map_err(|e| os_err(&e, None))?;
        if !st.file_type().is_file() {
            return Err(format!("OSError: {path} is not a regular file"));
        }
        let len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        if st.len().saturating_add(len) > self.opts.day_file_max {
            return Err(format!(
                "OSError: {path} reached {} bytes",
                self.opts.day_file_max
            ));
        }
        if st.mode() & 0o7777 != 0o640 {
            file.set_permissions(std::fs::Permissions::from_mode(0o640))
                .map_err(|e| os_err(&e, None))?;
        }
        if st.gid() != self.opts.gid {
            std::os::unix::fs::fchown(&file, None, Some(self.opts.gid))
                .map_err(|e| os_err(&e, None))?;
        }
        let n = retry_eintr(|| file.write(line)).map_err(|e| os_err(&e, None))?;
        if n != line.len() {
            return Err(format!("OSError: short write to {path}"));
        }
        Ok(())
    }

    /// `_write_gen(day)`: a new random generation, atomically, 0640.
    fn write_gen(&self, day: &str) -> Result<(), String> {
        let tmp = py_join(&self.opts.dir, &format!(".{day}.gen.tmp"));
        let dst = py_join(&self.opts.dir, &format!(".{day}.gen"));
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::open(tmp.as_str(), flags, Mode::from_raw_mode(0o640))
            .map_err(|e| errno_err(e, Some(&tmp)))?;
        let mut file = File::from(fd);
        let token = token_hex16()?;
        retry_eintr(|| file.write(token.as_bytes())).map_err(|e| os_err(&e, None))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o640))
            .map_err(|e| os_err(&e, None))?;
        let st = file.metadata().map_err(|e| os_err(&e, None))?;
        if st.gid() != self.opts.gid {
            std::os::unix::fs::fchown(&file, None, Some(self.opts.gid))
                .map_err(|e| os_err(&e, None))?;
        }
        drop(file);
        std::fs::rename(&tmp, &dst).map_err(|e| {
            let text = py_os_error(&e, None);
            format!(
                "{}: {text}: {} -> {}",
                py_os_error_name(&e),
                crate::pyfmt::py_repr_str(&tmp),
                crate::pyfmt::py_repr_str(&dst)
            )
        })
    }
}

/// `secrets.token_hex(16)`.
fn token_hex16() -> Result<String, String> {
    use ring::rand::SecureRandom;
    let mut raw = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| "OSError: no random bytes".to_string())?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// `now.strftime("%Y-%m-%d")` (UTC).
fn utc_day(unix: i64) -> Option<String> {
    let (y, m, d, _, _, _) = utc_fields(unix)?;
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

/// The log port's position (contract §20.10): (day, byte offset, unix
/// time, the day file's generation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub day: String,
    pub offset: u64,
    pub time: i64,
    pub generation: String,
}

/// Why `read` gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// `CursorExpired`: 410 `cursor_expired`.
    Expired,
    /// Any other exception: `type(e).__name__` (the 500's log line) and
    /// the whole `Type: message`.
    Failed { type_name: String, text: String },
}

fn failed(text: String) -> ReadError {
    let type_name = text.split(':').next().unwrap_or("OSError").to_string();
    ReadError::Failed { type_name, text }
}

/// `datetime.strptime(key, "%Y-%m-%dT%H:%M:%SZ")…timestamp()` (`_unix`):
/// ValueError for a key that isn't a valid UTC time.
pub fn key_unix(key: &str) -> Result<i64, String> {
    let bad = || {
        format!(
            "ValueError: time data {} does not match format '%Y-%m-%dT%H:%M:%SZ'",
            crate::pyfmt::py_repr_str(key)
        )
    };
    let b = key.as_bytes();
    if b.len() != 20 {
        return Err(bad());
    }
    let num = |from: usize, to: usize| -> Option<i64> {
        let s = key.get(from..to)?;
        if !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let shape = b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && b.get(10) == Some(&b'T')
        && b.get(13) == Some(&b':')
        && b.get(16) == Some(&b':')
        && b.get(19) == Some(&b'Z');
    if !shape {
        return Err(bad());
    }
    let (Some(y), Some(m), Some(d), Some(hh), Some(mm), Some(ss)) = (
        num(0, 4),
        num(5, 7),
        num(8, 10),
        num(11, 13),
        num(14, 16),
        num(17, 19),
    ) else {
        return Err(bad());
    };
    if !valid_date(y, m, d) || hh > 23 || mm > 59 || ss > 59 {
        return Err("ValueError: day is out of range for month".to_string());
    }
    let days = days_from_epoch(y, m, d).ok_or_else(bad)?;
    days.checked_mul(86400)
        .and_then(|s| s.checked_add(hh.checked_mul(3600)?))
        .and_then(|s| s.checked_add(mm.checked_mul(60)?))
        .and_then(|s| s.checked_add(ss))
        .ok_or_else(bad)
}

/// `LINE_HEAD_RE`: `^\{"time":"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"[,}]`
/// (a bytes pattern: ASCII digits).
fn line_head_time(raw: &[u8]) -> Option<&str> {
    let rest = raw.strip_prefix(b"{\"time\":\"")?;
    let t = rest.get(..20)?;
    let shape: &[u8; 20] = b"dddd-dd-ddTdd:dd:ddZ";
    let ok = t.iter().zip(shape.iter()).all(|(&c, &s)| {
        if s == b'd' {
            c.is_ascii_digit()
        } else {
            c == s
        }
    });
    if !ok || rest.get(20) != Some(&b'"') || !matches!(rest.get(21), Some(b',' | b'}')) {
        return None;
    }
    std::str::from_utf8(t).ok()
}

/// `f.readline(limit)` of a buffered binary file: up to `limit` bytes,
/// through the first newline.
pub(crate) fn readline<R: BufRead>(r: &mut R, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while out.len() < limit {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            break;
        }
        let room = limit.saturating_sub(out.len());
        let window = buf.get(..room.min(buf.len())).unwrap_or(buf);
        let (take, done) = match window.iter().position(|&c| c == b'\n') {
            Some(i) => (i.saturating_add(1), true),
            None => (window.len(), false),
        };
        out.extend_from_slice(window.get(..take).unwrap_or(window));
        r.consume(take);
        if done {
            break;
        }
    }
    Ok(out)
}

fn as_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// One whole line of `_lines`: (offset after it, the line without its
/// newline, its time when `record()` could have written it).
struct Line {
    pos: u64,
    body: Vec<u8>,
    time: Option<String>,
}

/// `_lines(f, start)`, one step: None at the end (or a torn last line).
///
/// A record-headed line whose scan nests deeper than
/// `pyjson::PY_NESTING_FLOOR` (4096), valid JSON or not, fails the whole
/// read as Python's `RecursionError` (its 500): CPython 3.15.2 raises it on
/// the way down past ~7000 levels in a handler thread (host-dependent;
/// PORTING.md "JSON nesting depth") and `_lines` catches only ValueError,
/// so between 4097 and Python's limit this gate fails a read Python serves
/// (fail closed, a recorded deny-side window), past it both fail; up to
/// 4096 a valid line's bytes are served like Python's and an invalid one
/// is no record, like Python's ValueError.
fn next_line(r: &mut BufReader<File>, pos: &mut u64) -> Result<Option<Line>, ReadError> {
    let io = |e: std::io::Error| failed(os_err(&e, None));
    let limit = LINE_MAX.saturating_add(1);
    loop {
        let mut raw = readline(r, limit).map_err(io)?;
        if !raw.ends_with(b"\n") {
            if raw.len() <= LINE_MAX {
                return Ok(None);
            }
            while !raw.is_empty() && !raw.ends_with(b"\n") {
                *pos = pos.saturating_add(as_u64(raw.len()));
                raw = readline(r, limit).map_err(io)?;
            }
            if raw.is_empty() {
                return Ok(None);
            }
            *pos = pos.saturating_add(as_u64(raw.len()));
            continue;
        }
        *pos = pos.saturating_add(as_u64(raw.len()));
        raw.pop();
        let time = match line_head_time(&raw) {
            None => None,
            // isinstance(json.loads(body), dict): the head says it opens
            // an object, so "json.loads accepts it" is the whole test (a
            // value this crate wouldn't hold is still one Python reads).
            Some(t) => match py_json_loads_bytes_marked_depth(&raw) {
                // Valid or not: past the floor Python may raise
                // RecursionError on the way down (fix round 2, N3).
                (_, depth) if depth > PY_NESTING_FLOOR => {
                    return Err(failed(
                        "RecursionError: maximum recursion depth exceeded".to_string(),
                    ));
                }
                (Ok(_), _) => Some(t.to_string()),
                // A text json.loads refuses (below Python's limit: its
                // ValueError), whatever the depth reached.
                (Err(JsonError::Unsupported(what)), _) if what == DEPTH_INVALID_UNSUPPORTED => None,
                (Err(JsonError::Unsupported(_)), _) => Some(t.to_string()),
                (Err(JsonError::Python(_)), _) => None,
            },
        };
        return Ok(Some(Line {
            pos: *pos,
            body: raw,
            time,
        }));
    }
}

/// `_start_of(f, from_key)`.
fn start_of(r: &mut BufReader<File>, from_key: &str) -> std::io::Result<u64> {
    r.seek(SeekFrom::Start(0))?;
    let limit = LINE_MAX.saturating_add(1);
    let mut pos: u64 = 0;
    loop {
        let mut raw = readline(r, limit)?;
        if !raw.ends_with(b"\n") {
            if raw.len() <= LINE_MAX {
                return Ok(pos);
            }
            while !raw.is_empty() && !raw.ends_with(b"\n") {
                pos = pos.saturating_add(as_u64(raw.len()));
                raw = readline(r, limit)?;
            }
            if raw.is_empty() {
                return Ok(pos);
            }
            pos = pos.saturating_add(as_u64(raw.len()));
            continue;
        }
        if line_head_time(&raw).is_some_and(|t| t >= from_key) {
            return Ok(pos);
        }
        pos = pos.saturating_add(as_u64(raw.len()));
    }
}

/// `DAY_FILE_RE` (`^(\d{4}-\d{2}-\d{2})\.jsonl$`, `$` also before a final
/// `\n`) plus `date.fromisoformat` (ASCII digits, a real date): the day.
fn day_of_name(name: &str) -> Option<String> {
    let core = name.strip_suffix('\n').unwrap_or(name);
    let day = core.strip_suffix(".jsonl")?;
    if !day_shape(day, |c| c.is_ascii_digit()) {
        return None;
    }
    let num = |a: usize, b: usize| day.get(a..b).and_then(|s| s.parse::<i64>().ok());
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    valid_date(y, m, d).then(|| day.to_string())
}

/// `\d{4}-\d{2}-\d{2}` with `digit` as `\d`.
fn day_shape(day: &str, digit: impl Fn(char) -> bool) -> bool {
    let c: Vec<char> = day.chars().collect();
    c.len() == 10
        && c.iter().enumerate().all(|(i, &ch)| {
            if i == 4 || i == 7 {
                ch == '-'
            } else {
                digit(ch)
            }
        })
}

/// `GEN_FILE_RE` (`^\.(\d{4}-\d{2}-\d{2})\.gen$`, a `str` pattern: `\d`
/// any Unicode decimal; `$` also before a final `\n`): the day text.
fn gen_file_day(name: &str) -> Option<&str> {
    let core = name.strip_suffix('\n').unwrap_or(name);
    let day = core.strip_prefix('.')?.strip_suffix(".gen")?;
    day_shape(day, |c| c.is_ascii_digit() || py_decimal(c).is_some()).then_some(day)
}

/// The opened log's directory, for reading and pruning.
#[derive(Debug, Clone)]
pub struct OpenedDir {
    dir: String,
}

impl OpenedDir {
    pub fn new(dir: &str) -> OpenedDir {
        OpenedDir {
            dir: dir.to_string(),
        }
    }

    pub fn path(&self) -> &str {
        &self.dir
    }

    /// `_open_dir()`: the directory's descriptor (never through a
    /// symlink), None when it doesn't exist; the error's `OSError` text.
    fn open_dir(&self) -> Result<Option<OwnedFd>, String> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match rustix::fs::open(self.dir.as_str(), flags, Mode::empty()) {
            Ok(fd) => Ok(Some(fd)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(e) => Err(format!(
                "{} is not a directory ({})",
                self.dir,
                strerror(&std::io::Error::from(e))
            )),
        }
    }

    /// `os.listdir(dfd)`. Its OSError carries the descriptor as the
    /// filename, an int: `PermissionError: [Errno 13] Permission denied: 3`
    /// (the number is this process's own descriptor, as in Python).
    fn listdir(dfd: &OwnedFd) -> Result<Vec<String>, String> {
        let fd = std::os::fd::AsRawFd::as_raw_fd(dfd);
        let fail = |e: rustix::io::Errno| format!("{}: {fd}", errno_err(e, None));
        let dir = rustix::fs::Dir::read_from(dfd).map_err(fail)?;
        let mut out = Vec::new();
        for entry in dir {
            let entry = entry.map_err(fail)?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            // A name that isn't UTF-8 matches no pattern below (Python
            // sees surrogate escapes there).
            if let Ok(s) = std::str::from_utf8(name) {
                out.push(s.to_string());
            }
        }
        Ok(out)
    }

    /// `_day_files(dfd)`: (day, name), oldest first.
    fn day_files(dfd: &OwnedFd) -> Result<Vec<(String, String)>, String> {
        let mut out: Vec<(String, String)> = OpenedDir::listdir(dfd)?
            .into_iter()
            .filter_map(|name| day_of_name(&name).map(|day| (day, name)))
            .collect();
        out.sort();
        Ok(out)
    }

    /// `_open_day(dfd, name)`.
    fn open_day(dfd: &OwnedFd, name: &str) -> Result<Option<File>, String> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(dfd, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::ISDIR) => return Ok(None),
            Err(e) => return Err(errno_err(e, Some(name))),
        };
        let file = File::from(fd);
        let st = file.metadata().map_err(|e| os_err(&e, None))?;
        if st.file_type().is_dir() {
            return Ok(None);
        }
        if !st.file_type().is_file() {
            return Err(format!("OSError: {name} is not a regular file"));
        }
        Ok(Some(file))
    }

    /// `_read_gen(dfd, day)`: "" when there is none.
    fn read_gen(dfd: &OwnedFd, day: &str) -> Result<String, String> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let Ok(fd) = rustix::fs::openat(dfd, format!(".{day}.gen"), flags, Mode::empty()) else {
            return Ok(String::new());
        };
        let mut buf = [0u8; 64];
        let n = retry_eintr(|| rustix::io::read(&fd, &mut buf).map_err(std::io::Error::from))
            .map_err(|e| os_err(&e, None))?;
        let text: String = buf
            .get(..n)
            .unwrap_or_default()
            .iter()
            .map(|&b| if b < 0x80 { char::from(b) } else { '\u{fffd}' })
            .collect();
        let tok = py_strip(&text);
        let ok = tok.len() == 32 && tok.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        Ok(if ok { tok.to_string() } else { String::new() })
    }

    /// `read(from_key, cursor, limit, max_bytes)`: (body, next cursor,
    /// truncated); see the Python docstring (contract §20.10).
    pub fn read(
        &self,
        from_key: Option<&str>,
        cursor: Option<&Cursor>,
        limit: usize,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Cursor, bool), ReadError> {
        let dfd = self
            .open_dir()
            .map_err(|e| failed(format!("OSError: {e}")))?;
        let (day, off, t, gen, from_key) = match (cursor, from_key) {
            (Some(c), _) => (
                c.day.clone(),
                Some(c.offset),
                c.time,
                c.generation.clone(),
                None,
            ),
            (None, Some(k)) => {
                let day: String = k.chars().take(10).collect();
                (
                    day,
                    None,
                    key_unix(k).map_err(failed)?,
                    String::new(),
                    Some(k),
                )
            }
            (None, None) => ("0001-01-01".to_string(), Some(0), 0, String::new(), None),
        };
        let mut out: Vec<u8> = Vec::new();
        let mut lines: usize = 0;
        let mut nxt = Cursor {
            day: day.clone(),
            offset: off.unwrap_or(0),
            time: t,
            generation: gen.clone(),
        };
        let Some(dfd) = dfd else {
            if cursor.is_some() && !gen.is_empty() {
                return Err(ReadError::Expired);
            }
            return Ok((out, nxt, false));
        };
        for (fday, name) in OpenedDir::day_files(&dfd).map_err(failed)? {
            if fday < day {
                continue;
            }
            let Some(file) = OpenedDir::open_day(&dfd, &name).map_err(failed)? else {
                continue;
            };
            let size = file.metadata().map(|m| m.len());
            let mut r = BufReader::with_capacity(1 << 16, file);
            let fgen = OpenedDir::read_gen(&dfd, &fday).map_err(failed)?;
            let io = |e: std::io::Error| failed(os_err(&e, None));
            let mut start: u64 = 0;
            if fday == day {
                match off {
                    None => start = start_of(&mut r, from_key.unwrap_or("")).map_err(io)?,
                    Some(off) => {
                        let end = size.map_err(io)?;
                        let mut ok = fgen == gen && off <= end;
                        if ok && off > 0 {
                            r.seek(SeekFrom::Start(off.saturating_sub(1))).map_err(io)?;
                            let mut one = [0u8; 1];
                            let n = retry_eintr(|| r.read(&mut one)).map_err(io)?;
                            ok = n == 1 && one == *b"\n";
                        }
                        if !ok {
                            return Err(ReadError::Expired);
                        }
                        start = off;
                    }
                }
            }
            nxt = Cursor {
                day: fday.clone(),
                offset: start,
                time: nxt.time,
                generation: fgen.clone(),
            };
            r.seek(SeekFrom::Start(start)).map_err(io)?;
            let mut pos = start;
            while let Some(line) = next_line(&mut r, &mut pos)? {
                let Some(lt) = line.time else {
                    nxt = Cursor {
                        day: fday.clone(),
                        offset: line.pos,
                        time: nxt.time,
                        generation: fgen.clone(),
                    };
                    continue;
                };
                let grown = out.len().saturating_add(line.body.len()).saturating_add(1);
                if lines >= limit || grown > max_bytes {
                    return Ok((out, nxt, true));
                }
                out.extend_from_slice(&line.body);
                out.push(b'\n');
                lines = lines.saturating_add(1);
                nxt = Cursor {
                    day: fday.clone(),
                    offset: line.pos,
                    time: key_unix(&lt).map_err(failed)?,
                    generation: fgen.clone(),
                };
            }
        }
        Ok((out, nxt, false))
    }

    /// `prune(days, now)`: the day files (and generation files) whose day
    /// is before today − days and before today (UTC; `today` = None: now)
    /// deleted; how many day files. A failure on one file is logged and
    /// counted; Err = what Python lets escape (`prune_forever` reports it).
    pub fn prune(
        &self,
        days: u32,
        today: Option<(i64, i64, i64)>,
        metrics: &Metrics,
        log: &LogSink,
    ) -> Result<usize, String> {
        let (ty, tm, td) = match today {
            Some(t) => t,
            None => {
                let (y, m, d, _, _, _) = utc_fields(unix_now())
                    .ok_or_else(|| "OverflowError: date value out of range".to_string())?;
                (y, m, d)
            }
        };
        let today_days = days_from_epoch(ty, tm, td)
            .ok_or_else(|| "OverflowError: date value out of range".to_string())?;
        let cutoff = today_days
            .checked_sub(i64::from(days))
            .and_then(civil_from_days)
            .filter(|&(y, _, _)| y >= 1)
            .ok_or_else(|| "OverflowError: date value out of range".to_string())?;
        let cutoff = format!("{:04}-{:02}-{:02}", cutoff.0, cutoff.1, cutoff.2);
        let today = format!("{ty:04}-{tm:02}-{td:02}");
        let dfd = match self.open_dir() {
            Ok(Some(fd)) => fd,
            Ok(None) => return Ok(0),
            Err(e) => {
                log(format!("group-gate: opened log prune: {e}"));
                metrics.inc(FAILURES, &[]);
                return Ok(0);
            }
        };
        for name in OpenedDir::listdir(&dfd)? {
            if let Some(day) = gen_file_day(&name) {
                if day < cutoff.as_str() && day < today.as_str() {
                    let _ = rustix::fs::unlinkat(&dfd, name.as_str(), AtFlags::empty());
                }
            }
        }
        let mut removed: usize = 0;
        for (day, name) in OpenedDir::day_files(&dfd)? {
            if !(day < cutoff && day < today) {
                continue;
            }
            let st = match rustix::fs::statat(&dfd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(e) => {
                    let e = std::io::Error::from(e);
                    log(format!(
                        "group-gate: opened log prune: {name}: {}",
                        py_os_error(&e, Some(&name))
                    ));
                    metrics.inc(FAILURES, &[]);
                    continue;
                }
            };
            if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
                continue;
            }
            match rustix::fs::unlinkat(&dfd, name.as_str(), AtFlags::empty()) {
                Ok(()) => removed = removed.saturating_add(1),
                Err(rustix::io::Errno::NOENT) => continue,
                Err(e) => {
                    let e = std::io::Error::from(e);
                    log(format!(
                        "group-gate: opened log prune: {name}: {}",
                        py_os_error(&e, Some(&name))
                    ));
                    metrics.inc(FAILURES, &[]);
                }
            }
        }
        Ok(removed)
    }
}

/// `prune_forever(days, every, stop)` around any prune function: prune now
/// and then every `every` until `stop` is signalled or dropped; a failure
/// is logged and counted, never the end of it.
pub fn prune_loop(
    prune: &mut dyn FnMut() -> Result<usize, String>,
    days: u32,
    every: Duration,
    stop: &Receiver<()>,
    metrics: &Metrics,
    log: &LogSink,
) {
    loop {
        match catch_unwind(AssertUnwindSafe(&mut *prune)) {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => log(format!(
                "group-gate: pruned {n} opened log day file(s) older than {days} days"
            )),
            Ok(Err(e)) => {
                log(format!("group-gate: opened log prune failed ({e})"));
                metrics.inc(FAILURES, &[]);
            }
            Err(_) => {
                log(
                    "group-gate: opened log prune failed (RuntimeError: prune panicked)"
                        .to_string(),
                );
                metrics.inc(FAILURES, &[]);
            }
        }
        match stop.recv_timeout(every) {
            Err(RecvTimeoutError::Timeout) => continue,
            Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_and_names() {
        assert_eq!(log_field("a\u{1}b\u{85}c\u{2028}", 10), "abc");
        assert_eq!(log_field("abcdef", 3), "abc");
        assert_eq!(
            day_of_name("2026-11-18.jsonl").as_deref(),
            Some("2026-11-18")
        );
        assert_eq!(
            day_of_name("2026-11-18.jsonl\n").as_deref(),
            Some("2026-11-18")
        );
        assert_eq!(day_of_name("2026-02-30.jsonl"), None);
        assert_eq!(day_of_name("0000-01-01.jsonl"), None);
        assert_eq!(gen_file_day(".2026-11-18.gen"), Some("2026-11-18"));
        assert_eq!(gen_file_day(".2026-11-18.gen.tmp"), None);
        assert_eq!(key_unix("1970-01-01T00:00:01Z"), Ok(1));
        assert!(key_unix("2026-13-01T00:00:00Z").is_err());
        assert_eq!(
            line_head_time(b"{\"time\":\"2026-11-18T10:00:00Z\"}"),
            Some("2026-11-18T10:00:00Z")
        );
        assert_eq!(
            line_head_time(b"{\"time\":\"2026-11-18T10:00:00Z\" }"),
            None
        );
    }

    #[test]
    fn lru_order() {
        let k = |s: &str| (s.to_string(), "h".to_string());
        let mut l = Lru::new(2);
        l.insert(k("a"));
        l.insert(k("b"));
        assert!(l.refresh(&k("a")));
        l.insert(k("c"));
        assert!(l.contains(&k("a")) && l.contains(&k("c")) && !l.contains(&k("b")));
    }
}
