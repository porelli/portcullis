//! log.go: the gate's access log (contract §15.8): one JSON line per MCP
//! request in `mcp_gate_data/access.jsonl`, 0640 with group 10001 so the
//! Hub can read it through its read-only mount (G29), lines older than
//! the retention (90 days) pruned by an atomic rewrite.
//!
//! [`Log::write`] never holds a request for more than 50 ms: lines go
//! through a queue to one writer task, which retries a failed line until
//! it is written (every write on tokio's blocking pool). [`Log::healthy`]
//! is false while the writer has been failing for more than 30 s or the
//! queue is full. A tools/call is admitted only with a [`Reservation`]
//! (G28, final review I2): a queue slot taken before the call is
//! forwarded, refused while the writer is failing or stuck on one write,
//! so the line of an admitted call can never be dropped. Every string
//! field is redacted (the gate's known secrets), then clipped.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use gocompat::gotime::Time;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;

use super::read::{create_temp, read_gen};
use super::wire::{encode, parse_line, Line};
use crate::limits::rate;
use crate::secret::Secret;

/// `DefaultRetention`.
pub const DEFAULT_RETENTION: Duration = Duration::from_secs(90 * 24 * 3600);
/// `DefaultGroup`.
pub const DEFAULT_GROUP: i64 = 10001;
/// `DefaultQueue`.
pub const DEFAULT_QUEUE: usize = 4096;
/// `DefaultFailAfter`.
pub const DEFAULT_FAIL_AFTER: Duration = Duration::from_secs(30);
/// `writeWait`.
pub const WRITE_WAIT: Duration = Duration::from_millis(50);
/// `fileMode`.
pub const FILE_MODE: u32 = 0o640;
/// `dirMode`.
pub const DIR_MODE: u32 = 0o750;
/// `lowPerSecond`: lines of refused requests per second.
pub const LOW_PER_SECOND: i64 = 50;
/// `stallAfter`: a writer stuck this long on one line refuses new
/// reservations.
pub const STALL_AFTER: Duration = Duration::from_secs(5);

const LOG_EVERY_NS: i64 = 10_000_000_000;

/// The log's refusals (Go's sentinel errors, their texts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogError {
    /// `ErrQueueFull`: the line was dropped (counted).
    QueueFull,
    /// `ErrUnloggable`: no reservation, the writer is failing or stuck.
    Unloggable,
    /// `ErrClosed`.
    Closed,
}

impl std::fmt::Display for LogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            LogError::QueueFull => "access log queue full",
            LogError::Unloggable => "access log writer failing",
            LogError::Closed => "access log closed",
        })
    }
}

impl std::error::Error for LogError {}

/// The snapshot's secrets, read per line (keep it cheap).
pub type SecretsFn = Arc<dyn Fn() -> Arc<Vec<Secret>> + Send + Sync>;
/// The log's clock (Go's `Options.Now`).
pub type ClockFn = Arc<dyn Fn() -> Time + Send + Sync>;
/// `Options.WriteHook` (tests only): runs before each write under the
/// file lock; an error fails that write, blocking stalls the writer.
pub type WriteHook = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;
/// log.go's `chown` variable (tests replace it).
pub type ChownFn = Arc<dyn Fn(&Path, i64) -> io::Result<()> + Send + Sync>;

/// `Options`; zero values are the defaults.
#[derive(Clone, Default)]
pub struct Options {
    pub retention: Duration,
    /// Owns the file and the directory (G29); < 0 leaves them alone.
    pub group: i64,
    pub queue_size: usize,
    pub fail_after: Duration,
    pub secrets: Option<SecretsFn>,
    pub now: Option<ClockFn>,
    pub write_hook: Option<WriteHook>,
    /// Keep the generation file `<path>.gen` (the log port's cursors).
    pub generation: bool,
    /// Test hooks: log.go's `chown` override.
    #[cfg(feature = "test-hooks")]
    pub chown: Option<ChownFn>,
}

/// `os.Chown(path, -1, gid)`.
pub(crate) fn chown_group(path: &Path, gid: i64) -> io::Result<()> {
    let gid = u32::try_from(gid).map_err(|_| io::Error::from_raw_os_error(22))?;
    std::os::unix::fs::chown(path, None, Some(gid))
}

/// Go's `*PathError` text: `<op> <path>: <errno text>`.
pub(crate) fn path_err(op: &str, path: &Path, e: &io::Error) -> String {
    let why = match e.raw_os_error() {
        Some(n) => gocompat::syscall::errno_text(n),
        None => e.to_string(),
    };
    format!("{op} {}: {why}", path.display())
}

fn real_now_ns() -> i64 {
    Time::from_system_time(SystemTime::now()).unix_nano()
}

struct FileState {
    f: Option<File>,
    /// A failed write may have left a partial line.
    torn: bool,
    /// The file was replaced but reopening it failed.
    stale: bool,
}

struct Inner {
    path: PathBuf,
    retention: Duration,
    group: i64,
    cap: usize,
    fail_after: Duration,
    secrets: Option<SecretsFn>,
    now: ClockFn,
    generation: bool,
    chown: ChownFn,
    file: Mutex<FileState>,
    write_hook: Mutex<Option<WriteHook>>,
    /// One permit per free slot: a line queued or reserved holds one
    /// until the writer takes it (Go's `slots` channel, len = cap − free).
    slots: Semaphore,
    q: mpsc::UnboundedSender<Vec<u8>>,
    writing_since: AtomicI64,
    last_drop_log: AtomicI64,
    pending: AtomicI64,
    failing_since: AtomicI64,
    errs: AtomicI64,
    dropped: AtomicI64,
    last_err_log: AtomicI64,
    low: rate::Limiter,
    closed: AtomicBool,
    /// Task 17W fix 3 (m-2): the writer ended after a cancelled write
    /// ([`Joined::Cancelled`]): nothing writes the queue any more, so the
    /// log is unhealthy and refuses reservations (fail closed, G28), while
    /// `errs` / `failing_since` stay Go's write-error state.
    writer_gone: AtomicBool,
    /// The line the writer holds (taken off the queue, not yet written):
    /// a writer restarted after a panic (E1, [`crate::supervise`]) writes
    /// it first, so no queued line is lost.
    current: Mutex<Option<Arc<Vec<u8>>>>,
    /// Test hooks: the writer panics once, holding its next line.
    #[cfg(feature = "test-hooks")]
    panic_writer: AtomicBool,
}

/// The access log. Safe for concurrent use (share it in an `Arc`).
pub struct Log {
    inner: Arc<Inner>,
    stop: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

fn add(t: Time, d: Duration, neg: bool) -> Time {
    let ns = i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
    let ns = if neg { ns.wrapping_neg() } else { ns };
    let total = i128::from(t.unix)
        .saturating_mul(1_000_000_000)
        .saturating_add(i128::from(t.nsec))
        .saturating_add(i128::from(ns));
    let sec = i64::try_from(total.div_euclid(1_000_000_000)).unwrap_or(i64::MAX);
    let nsec = i64::try_from(total.rem_euclid(1_000_000_000)).unwrap_or(0);
    Time::from_unix(sec, nsec)
}

impl Log {
    /// `Open`: the defaults (group 10001, file 0640, directory 0750).
    pub async fn open(path: &Path, retention: Duration) -> Result<Log, String> {
        Log::open_with(
            path,
            Options {
                retention,
                ..Options::default()
            },
        )
        .await
    }

    /// `OpenWith`: enforces the file's and the directory's mode and group
    /// (an error if it can't: the Hub must be able to read the log),
    /// prunes once, starts the writer and the hourly prune.
    pub async fn open_with(path: &Path, o: Options) -> Result<Log, String> {
        #[cfg(feature = "test-hooks")]
        let chown: ChownFn = o.chown.clone().unwrap_or_else(|| Arc::new(chown_group));
        #[cfg(not(feature = "test-hooks"))]
        let chown: ChownFn = Arc::new(chown_group);
        let queue = if o.queue_size == 0 {
            DEFAULT_QUEUE
        } else {
            o.queue_size
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Inner {
            path: path.to_path_buf(),
            retention: if o.retention.is_zero() {
                DEFAULT_RETENTION
            } else {
                o.retention
            },
            group: if o.group == 0 { DEFAULT_GROUP } else { o.group },
            cap: queue,
            fail_after: if o.fail_after.is_zero() {
                DEFAULT_FAIL_AFTER
            } else {
                o.fail_after
            },
            secrets: o.secrets,
            now: o
                .now
                .unwrap_or_else(|| Arc::new(|| Time::from_system_time(SystemTime::now()))),
            generation: o.generation,
            chown,
            file: Mutex::new(FileState {
                f: None,
                torn: false,
                stale: false,
            }),
            write_hook: Mutex::new(o.write_hook),
            slots: Semaphore::new(queue),
            q: tx,
            writing_since: AtomicI64::new(0),
            last_drop_log: AtomicI64::new(0),
            pending: AtomicI64::new(0),
            failing_since: AtomicI64::new(0),
            errs: AtomicI64::new(0),
            dropped: AtomicI64::new(0),
            last_err_log: AtomicI64::new(0),
            low: rate::Limiter::new(50.0, LOW_PER_SECOND),
            closed: AtomicBool::new(false),
            writer_gone: AtomicBool::new(false),
            current: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            panic_writer: AtomicBool::new(false),
        });
        let i2 = Arc::clone(&inner);
        tokio::task::spawn_blocking(move || i2.open_blocking())
            .await
            .map_err(|_| "access log: open failed".to_string())??;
        let (stop, srx) = watch::channel(false);
        // Both tasks are supervised (E1): a panic restarts them.
        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        let (wi, ws) = (Arc::clone(&inner), srx.clone());
        let w = crate::supervise::spawn("access log writer", move || {
            writer(Arc::clone(&wi), Arc::clone(&rx), ws.clone())
        });
        let pi = Arc::clone(&inner);
        let p = crate::supervise::spawn("access log pruner", move || {
            pruner(Arc::clone(&pi), srx.clone())
        });
        Ok(Log {
            inner,
            stop,
            tasks: Mutex::new(vec![w, p]),
        })
    }

    /// `Write`: queues a line; waits at most 50 ms for room, else drops
    /// the line (counted) and returns [`LogError::QueueFull`].
    ///
    /// Dropping the returned future during that wait loses the line
    /// (neither queued nor counted), where Go's synchronous `Write` always
    /// finishes: callers must run it to completion (Task 19 wires them).
    pub async fn write(&self, ln: Line) -> Result<(), LogError> {
        let l = &self.inner;
        if l.closed.load(Ordering::SeqCst) {
            return Err(LogError::Closed);
        }
        let b = l.encode(&ln);
        if !l.take_slot() {
            // The timer first: a slot that frees at or after the 50 ms
            // wait is a drop, as when Go's timer case wins (tokio's
            // `timeout` would poll the slot first and keep the line).
            let now = tokio::time::Instant::now();
            let deadline = now.checked_add(WRITE_WAIT).unwrap_or(now);
            let got = tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => None,
                r = l.slots.acquire() => r.ok(),
            };
            match got {
                Some(p) => p.forget(),
                None => {
                    l.dropped.fetch_add(1, Ordering::SeqCst);
                    l.log_drop();
                    return Err(LogError::QueueFull);
                }
            }
        }
        l.enqueue(b);
        Ok(())
    }

    /// [`Log::write`]'s first step only: the line is queued when a slot is
    /// free right now (true), else nothing happens (false; the caller
    /// then runs [`Log::write`], which waits up to 50 ms). For callers
    /// that can't wait (the bridge's synchronous `OnEvent`).
    pub fn try_write(&self, ln: &Line) -> bool {
        let l = &self.inner;
        if l.closed.load(Ordering::SeqCst) || !l.take_slot() {
            return false;
        }
        l.enqueue(l.encode(ln));
        true
    }

    /// Test hooks: the writer panics once, holding the next line it
    /// takes (E1: the supervisor restarts it and the line is written).
    #[cfg(feature = "test-hooks")]
    pub fn panic_writer_once_for_tests(&self) {
        self.inner.panic_writer.store(true, Ordering::SeqCst);
    }

    /// `Reserve`: a slot for the line of a call about to be forwarded.
    /// [`LogError::Unloggable`] while the writer is failing at all or has
    /// been stuck on one write for 5 s, [`LogError::QueueFull`] when no
    /// slot is free. Never waits.
    pub fn reserve(&self) -> Result<Reservation, LogError> {
        let l = &self.inner;
        if l.closed.load(Ordering::SeqCst) {
            return Err(LogError::Closed);
        }
        if !l.writer_ok() {
            return Err(LogError::Unloggable);
        }
        if l.take_slot() {
            Ok(Reservation {
                l: Some(Arc::clone(l)),
            })
        } else {
            Err(LogError::QueueFull)
        }
    }

    /// `WriteLow`: the line of a refused request: at most 50 per second
    /// and never into the second half of the queue. Never waits.
    pub fn write_low(&self, ln: Line) -> Result<(), LogError> {
        let l = &self.inner;
        if l.closed.load(Ordering::SeqCst) {
            return Err(LogError::Closed);
        }
        if l.slots_len() >= l.cap / 2 || !l.low.allow_n(rate::mono_now(), 1) {
            l.dropped.fetch_add(1, Ordering::SeqCst);
            return Err(LogError::QueueFull);
        }
        let b = l.encode(&ln);
        if l.take_slot() {
            l.enqueue(b);
            Ok(())
        } else {
            l.dropped.fetch_add(1, Ordering::SeqCst);
            Err(LogError::QueueFull)
        }
    }

    /// `Healthy`: false while the writer has failed for longer than
    /// FailAfter (30 s), or the queue is full.
    pub fn healthy(&self) -> bool {
        let l = &self.inner;
        if l.closed.load(Ordering::SeqCst) || l.writer_gone.load(Ordering::SeqCst) {
            return false;
        }
        let fs = l.failing_since.load(Ordering::SeqCst);
        if fs != 0 && l.since(fs) > i64::try_from(l.fail_after.as_nanos()).unwrap_or(i64::MAX) {
            return false;
        }
        l.slots_len() < l.cap
    }

    /// `Errors`: failed writes.
    pub fn errors(&self) -> i64 {
        self.inner.errs.load(Ordering::SeqCst)
    }

    /// `Dropped`: lines never queued.
    pub fn dropped(&self) -> i64 {
        self.inner.dropped.load(Ordering::SeqCst)
    }

    /// The log file's path.
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// `Flush`: waits until every queued line is written, at most `max`;
    /// false on the timeout.
    pub async fn flush(&self, max: Duration) -> bool {
        let deadline = tokio::time::Instant::now().checked_add(max);
        while self.inner.pending.load(Ordering::SeqCst) > 0 {
            if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        true
    }

    /// `Close`: writes what is queued (up to 2 s), stops the writer and
    /// the pruner, closes the file.
    pub async fn close(&self) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.flush(Duration::from_secs(2)).await;
        let _ = self.stop.send(true);
        let tasks = std::mem::take(&mut *lock(&self.tasks));
        for t in tasks {
            let _ = t.await;
        }
        let inner = Arc::clone(&self.inner);
        let _ = tokio::task::spawn_blocking(move || {
            lock(&inner.file).f = None;
        })
        .await;
    }

    /// `Prune`: removes lines older than the retention (and torn or
    /// malformed lines) by rewriting the file atomically with the same
    /// mode and group. Nothing to remove: no rewrite.
    pub async fn prune(&self) -> Result<(), String> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.prune_blocking())
            .await
            .map_err(|_| "access log prune failed".to_string())?
    }

    /// Test hooks: `l.writeHook = …` after open.
    #[cfg(feature = "test-hooks")]
    pub fn set_write_hook_for_tests(&self, h: Option<WriteHook>) {
        *lock(&self.inner.write_hook) = h;
    }

    /// Test hooks (m-2): what the writer does on a cancelled write, which
    /// only a runtime shutdown makes.
    #[cfg(feature = "test-hooks")]
    pub fn writer_gone_for_tests(&self) {
        self.inner.writer_gone();
    }

    /// Test hooks: `l.writingSince.Load()`.
    #[cfg(feature = "test-hooks")]
    pub fn writing_since_for_tests(&self) -> i64 {
        self.inner.writing_since.load(Ordering::SeqCst)
    }

    /// Test hooks: `l.failingSince.Load()`.
    #[cfg(feature = "test-hooks")]
    pub fn failing_since_for_tests(&self) -> i64 {
        self.inner.failing_since.load(Ordering::SeqCst)
    }

    /// Test hooks: `len(l.slots)`.
    #[cfg(feature = "test-hooks")]
    pub fn slots_len_for_tests(&self) -> usize {
        self.inner.slots_len()
    }
}

impl Drop for Log {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// `Reservation`: a queue slot taken before a tools/call is forwarded
/// (G28): its line goes into the slot and is never dropped. Writing
/// consumes it; dropping it unwritten gives the slot back (`Release`).
#[must_use = "a reservation holds a queue slot: write its line or drop it"]
pub struct Reservation {
    l: Option<Arc<Inner>>,
}

impl Reservation {
    /// `Reservation.Write`: the line into the reserved slot.
    pub fn write(mut self, ln: Line) {
        if let Some(l) = self.l.take() {
            let b = l.encode(&ln);
            l.enqueue(b);
        }
    }

    /// `Release`: gives the unused slot back (what dropping does).
    pub fn release(self) {}
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(l) = self.l.take() {
            l.slots.add_permits(1);
        }
    }
}

impl Inner {
    fn now_ns(&self) -> i64 {
        (self.now)().unix_nano()
    }

    /// `o.Now().Sub(time.Unix(0, ns))`, saturating like Go's Sub.
    fn since(&self, ns: i64) -> i64 {
        let now = (self.now)();
        let d = i128::from(now.unix)
            .saturating_mul(1_000_000_000)
            .saturating_add(i128::from(now.nsec))
            .saturating_sub(i128::from(ns));
        i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
    }

    fn slots_len(&self) -> usize {
        self.cap.saturating_sub(self.slots.available_permits())
    }

    fn take_slot(&self) -> bool {
        match self.slots.try_acquire() {
            Ok(p) => {
                p.forget();
                true
            }
            Err(_) => false,
        }
    }

    fn encode(&self, ln: &Line) -> Vec<u8> {
        let secrets = self.secrets.as_ref().map(|f| f());
        let s: &[Secret] = secrets.as_deref().map(Vec::as_slice).unwrap_or_default();
        encode(ln, s, (self.now)())
    }

    /// `enqueue`: a line whose slot is held; never blocks.
    fn enqueue(&self, b: Vec<u8>) {
        self.pending.fetch_add(1, Ordering::SeqCst);
        if self.q.send(b).is_err() {
            // The writer is gone (closed): the line is never written.
            self.pending.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn log_drop(&self) {
        let last = self.last_drop_log.load(Ordering::SeqCst);
        let now = real_now_ns();
        if now.saturating_sub(last) > LOG_EVERY_NS
            && self
                .last_drop_log
                .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            gocompat::log::printf(&format!(
                "mcp-gate: ACCESS LOG QUEUE FULL: a line of an allowed request was dropped ({} dropped so far)",
                self.dropped.load(Ordering::SeqCst)
            ));
        }
    }

    /// Task 17W fix 3 (m-2): the writer ends after a cancelled write; from
    /// now on the log is unhealthy and refuses reservations (said once).
    fn writer_gone(&self) {
        if !self.writer_gone.swap(true, Ordering::SeqCst) {
            gocompat::log::printf(
                "mcp-gate: access log write cancelled (shutting down): the line it held is not written; the log refuses every reservation from now on",
            );
        }
    }

    fn writer_ok(&self) -> bool {
        if self.writer_gone.load(Ordering::SeqCst) || self.failing_since.load(Ordering::SeqCst) != 0
        {
            return false;
        }
        let ws = self.writing_since.load(Ordering::SeqCst);
        ws == 0 || self.since(ws) < i64::try_from(STALL_AFTER.as_nanos()).unwrap_or(i64::MAX)
    }

    fn set_mode(&self, path: &Path) -> Result<(), String> {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(FILE_MODE))
            .map_err(|e| format!("access log mode: {}", path_err("chmod", path, &e)))?;
        if self.group >= 0 {
            (self.chown)(path, self.group).map_err(|e| {
                format!(
                    "access log group {}: {}",
                    self.group,
                    path_err("chown", path, &e)
                )
            })?;
        }
        Ok(())
    }

    fn open_file(&self) -> Result<File, String> {
        let f = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(FILE_MODE)
            .open(&self.path)
            .map_err(|e| format!("access log: {}", path_err("open", &self.path, &e)))?;
        self.set_mode(&self.path)?;
        Ok(f)
    }

    fn open_blocking(&self) -> Result<(), String> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(dir)
            .map_err(|e| format!("access log directory: {}", path_err("mkdir", dir, &e)))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(DIR_MODE))
            .map_err(|e| format!("access log directory mode: {}", path_err("chmod", dir, &e)))?;
        if self.group >= 0 {
            (self.chown)(dir, self.group).map_err(|e| {
                format!(
                    "access log directory group {}: {}",
                    self.group,
                    path_err("chown", dir, &e)
                )
            })?;
        }
        let f = self.open_file()?;
        lock(&self.file).f = Some(f);
        self.ensure_gen();
        if let Err(e) = self.prune_blocking() {
            gocompat::log::printf(&format!("mcp-gate: access log prune: {e}"));
        }
        Ok(())
    }

    fn write_gen(&self) -> io::Result<()> {
        let chown = Arc::clone(&self.chown);
        super::read::write_gen_with(&self.path, self.group, &*chown)
    }

    /// `ensureGen`: a new generation when the generation file is missing
    /// or names another file; a failure is logged (the log port answers
    /// 503 until it is written).
    fn ensure_gen(&self) {
        if !self.generation || read_gen(&self.path).is_ok() {
            return;
        }
        if let Err(e) = self.write_gen() {
            gocompat::log::printf(&format!(
                "mcp-gate: access log generation: {}",
                path_err_plain(&e)
            ));
        }
    }

    /// `writeLine`, under the file lock.
    fn write_line(&self, b: &[u8]) -> Result<(), String> {
        let mut guard = lock(&self.file);
        let st = &mut *guard;
        let hook = lock(&self.write_hook).clone();
        if let Some(h) = hook {
            h()?;
        }
        if st.stale {
            let f = self.open_file()?;
            st.f = Some(f);
            st.stale = false;
        }
        let Some(f) = st.f.as_mut() else {
            return Err("access log closed".to_string());
        };
        if st.torn {
            // End the partial line so the next one stands on its own.
            write_all(f, b"\n").map_err(|(_, e)| path_err("write", &self.path, &e))?;
            st.torn = false;
        }
        match write_all(f, b) {
            Ok(()) => Ok(()),
            Err((n, e)) => {
                if n > 0 {
                    st.torn = true;
                }
                Err(path_err("write", &self.path, &e))
            }
        }
    }

    fn prune_blocking(&self) -> Result<(), String> {
        self.ensure_gen();
        let ioe = |e: io::Error| path_err_plain(&e);
        let cut = add((self.now)(), self.retention, true);
        let size = {
            let st = lock(&self.file);
            let f =
                st.f.as_ref()
                    .ok_or_else(|| "access log closed".to_string())?;
            f.metadata().map_err(ioe)?.len()
        };
        let mut src = File::open(&self.path).map_err(|e| path_err("open", &self.path, &e))?;
        // Quick check: a first line inside the retention means nothing
        // to do (lines are appended in time order).
        let mut first = Vec::new();
        BufReader::new((&src).take(size))
            .read_until(b'\n', &mut first)
            .map_err(ioe)?;
        if size == 0 || (first.last() == Some(&b'\n') && fresh(&first, cut)) {
            return Ok(());
        }
        src.seek(SeekFrom::Start(0)).map_err(ioe)?;
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        let (tmp_path, tmp) = create_temp(dir, ".access-", ".tmp").map_err(ioe)?;
        let res = self.prune_into(&mut src, size, cut, &tmp_path, tmp);
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        res
    }

    fn prune_into(
        &self,
        src: &mut File,
        size: u64,
        cut: Time,
        tmp_path: &Path,
        tmp: File,
    ) -> Result<(), String> {
        let ioe = |e: io::Error| path_err_plain(&e);
        self.set_mode(tmp_path)?;
        let mut bw = BufWriter::new(tmp);
        {
            let mut r = BufReader::new((&*src).take(size));
            loop {
                let mut line = Vec::new();
                r.read_until(b'\n', &mut line).map_err(ioe)?;
                if line.last() != Some(&b'\n') {
                    break; // a final line without '\n' is torn: dropped
                }
                if fresh(&line, cut) {
                    bw.write_all(&line).map_err(ioe)?;
                }
            }
        }
        let mut tmp = bw.into_inner().map_err(|e| path_err_plain(e.error()))?;
        let mut st = lock(&self.file);
        // The tail written since the stat, as is.
        src.seek(SeekFrom::Start(size)).map_err(ioe)?;
        io::copy(src, &mut tmp).map_err(ioe)?;
        tmp.sync_all().map_err(ioe)?;
        drop(tmp);
        std::fs::rename(tmp_path, &self.path).map_err(|e| {
            format!(
                "rename {} {}: {}",
                tmp_path.display(),
                self.path.display(),
                path_err_plain(&e)
            )
        })?;
        if self.generation {
            // Rewritten: every cursor into the old file is expired.
            if let Err(e) = self.write_gen() {
                gocompat::log::printf(&format!(
                    "mcp-gate: access log generation: {}",
                    path_err_plain(&e)
                ));
            }
        }
        if let Some(dir) = self.path.parent() {
            if let Ok(d) = File::open(dir) {
                let _ = d.sync_all();
            }
        }
        match self.open_file() {
            Ok(f) => {
                st.f = Some(f);
                Ok(())
            }
            Err(e) => {
                st.stale = true; // the writer retries the open
                Err(e)
            }
        }
    }
}

fn path_err_plain(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => gocompat::syscall::errno_text(n),
        None => e.to_string(),
    }
}

/// `f.Write(b)`: everything or the bytes written before the error.
fn write_all(f: &mut File, b: &[u8]) -> Result<(), (usize, io::Error)> {
    let mut n = 0usize;
    while let Some(rest) = b.get(n..).filter(|r| !r.is_empty()) {
        match f.write(rest) {
            Ok(0) => return Err((n, io::Error::from(io::ErrorKind::WriteZero))),
            Ok(k) => n = n.saturating_add(k),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err((n, e)),
        }
    }
    Ok(())
}

/// `fresh`: a complete, valid line not older than cut.
fn fresh(line: &[u8], cut: Time) -> bool {
    let l = line.strip_suffix(b"\n").unwrap_or(line);
    parse_line(l).is_ok_and(|ln| !ln.time.before(cut))
}

/// `<-l.stop`: ready once Close (or the Log's drop) asked to stop.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|v| *v).await;
}

/// What a blocking write's join gave ([`joined`]).
#[derive(Debug, PartialEq, Eq)]
enum Joined {
    /// It ran: the write's own result (a panic is a failed write).
    Done(Result<(), String>),
    /// It was cancelled before it ran (the runtime shutting down).
    Cancelled,
}

/// Task 17W fix 2 (N-3): a cancelled blocking write is not a panic.
fn joined(r: Result<Result<(), String>, tokio::task::JoinError>) -> Joined {
    match r {
        Ok(res) => Joined::Done(res),
        Err(e) if e.is_cancelled() => Joined::Cancelled,
        Err(_) => Joined::Done(Err("access log write panicked".to_string())),
    }
}

/// The writer task (supervised: run again after a panic, with the line it
/// held in `l.current` written first).
async fn writer(
    l: Arc<Inner>,
    rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let held = lock(&l.current).clone();
        let b = match held {
            Some(b) => b,
            None => {
                let next = {
                    let mut rx = rx.lock().await;
                    tokio::select! {
                        _ = stopped(&mut stop) => return,
                        b = rx.recv() => b,
                    }
                };
                let Some(b) = next else { return };
                l.slots.add_permits(1); // the line is the writer's now
                let b = Arc::new(b);
                *lock(&l.current) = Some(Arc::clone(&b));
                b
            }
        };
        #[cfg(feature = "test-hooks")]
        if l.panic_writer.swap(false, Ordering::SeqCst) {
            #[allow(clippy::panic)]
            {
                panic!("test hook: the access log writer panics");
            }
        }
        let mut backoff = Duration::from_millis(50);
        loop {
            l.writing_since.store(l.now_ns(), Ordering::SeqCst);
            let (l2, b2) = (Arc::clone(&l), Arc::clone(&b));
            let joined = joined(tokio::task::spawn_blocking(move || l2.write_line(&b2)).await);
            l.writing_since.store(0, Ordering::SeqCst);
            let res = match joined {
                Joined::Done(res) => res,
                // Task 17W fix 2 (N-3): the runtime is shutting down (the
                // only way a blocking task is cancelled here). Not a write
                // failure: nothing was written or refused by the file (Go's
                // failure counts a write error), so neither `errs` nor
                // `failing_since` moves; the line stays held and the writer
                // ends (a retry would only be cancelled again).
                Joined::Cancelled => {
                    l.writer_gone();
                    return;
                }
            };
            let Err(err) = res else {
                l.failing_since.store(0, Ordering::SeqCst);
                *lock(&l.current) = None;
                l.pending.fetch_sub(1, Ordering::SeqCst);
                break;
            };
            l.errs.fetch_add(1, Ordering::SeqCst);
            let _ =
                l.failing_since
                    .compare_exchange(0, l.now_ns(), Ordering::SeqCst, Ordering::SeqCst);
            let last = l.last_err_log.load(Ordering::SeqCst);
            let now = real_now_ns();
            if now.saturating_sub(last) > LOG_EVERY_NS
                && l.last_err_log
                    .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                gocompat::log::printf(&format!(
                    "mcp-gate: access log write failed ({} failures, {} dropped): {err}",
                    l.errs.load(Ordering::SeqCst),
                    l.dropped.load(Ordering::SeqCst)
                ));
            }
            tokio::select! {
                _ = stopped(&mut stop) => {
                    *lock(&l.current) = None;
                    l.pending.fetch_sub(1, Ordering::SeqCst);
                    return;
                }
                _ = tokio::time::sleep(backoff) => {}
            }
            if backoff < Duration::from_secs(1) {
                backoff = backoff.saturating_mul(2);
            }
        }
    }
}

async fn pruner(l: Arc<Inner>, mut stop: watch::Receiver<bool>) {
    let hour = Duration::from_secs(3600);
    let start = tokio::time::Instant::now().checked_add(hour);
    let Some(start) = start else { return };
    let mut t = tokio::time::interval_at(start, hour);
    loop {
        tokio::select! {
            _ = stopped(&mut stop) => return,
            _ = t.tick() => {
                let l2 = Arc::clone(&l);
                let res = tokio::task::spawn_blocking(move || l2.prune_blocking())
                    .await
                    .unwrap_or_else(|_| Err("access log prune failed".to_string()));
                if let Err(e) = res {
                    gocompat::log::printf(&format!("mcp-gate: access log prune: {e}"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::{joined, Joined};

    /// N-3: a cancelled blocking task is told apart from a panicking one;
    /// a finished one gives its own result.
    #[tokio::test]
    async fn cancelled_write_is_not_a_panic() {
        let h = tokio::spawn(std::future::pending::<Result<(), String>>());
        h.abort();
        let e = h.await.unwrap_err();
        assert_eq!(joined(Err(e)), Joined::Cancelled);

        let h = tokio::spawn(async { panic!("boom") });
        let e = h.await.unwrap_err();
        assert_eq!(
            joined(Err(e)),
            Joined::Done(Err("access log write panicked".to_string()))
        );

        assert_eq!(joined(Ok(Ok(()))), Joined::Done(Ok(())));
        assert_eq!(
            joined(Ok(Err("x".to_string()))),
            Joined::Done(Err("x".to_string()))
        );
    }
}
