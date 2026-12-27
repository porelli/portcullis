//! statusport.go: the status port (contract §20.10, Kubernetes HA).
//! `GET /v1/status` answers status.json exactly as wg last wrote it, every
//! other method 405 (`Allow: GET`), every other path 404, all with
//! `Cache-Control: no-store`; no auth of its own (only the Hub pod reaches
//! it: NetworkPolicy). The server is `newStatusServer` (ReadHeaderTimeout
//! 5 s, ReadTimeout 10 s, WriteTimeout 30 s, MaxHeaderBytes 16 KiB,
//! keep-alives off) behind `newBoundedListener` (4 slots, a further
//! connection waits for one before it is accepted; each connection's
//! deadlines clamped to 30 s after its accept): gocompat's server with
//! [`options`] (G-W1, pinned by gocompat's http_server_wg "status" cases).
//! The handler and [`read_status`] are pinned by `tests/vectors/
//! statusport.json` (statusport_oracle_test.go).
//!
//! D24: the handler runs under `catch_unwind` (the read in
//! `spawn_blocking`, whose panic is caught by its join): a panic answers
//! 500 `internal error\n`, logs `wg: ERROR: request handler panicked
//! (/v1/status)` and counts `task="statusport"` when a registry is given.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::net::SocketAddrV4;
use std::os::unix::fs::OpenOptionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gocompat::http::server::{
    self, Body, Config, Handler, HandlerFuture, Reply, Request, ServerOptions,
};
use gocompat::http::{Answer, Header};
use gocompat::log;
use tokio::net::TcpListener;

use crate::metrics::{self, Metrics};

/// Go `statusPath`.
pub const STATUS_PATH: &str = "/v1/status";
/// Go `statusMax`: the largest status file served (4 MiB).
pub const STATUS_MAX: u64 = 4 << 20;
/// Go `statusMaxConns`.
pub const STATUS_MAX_CONNS: usize = 4;
/// Go `statusDeadline`: each connection ends this long after its accept.
pub const STATUS_DEADLINE: Duration = Duration::from_secs(30);

/// The open(2) flags Go adds (`syscall.O_NOFOLLOW | syscall.O_NONBLOCK`),
/// by target: the crate has no libc dependency and forbids unsafe code,
/// so the values are the kernel's own (asm-generic / arm64 fcntl.h,
/// Darwin sys/fcntl.h). `tests/statusport.rs` proves them on each host
/// (a symlink refused, a FIFO that doesn't block).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4_000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos"
)))]
compile_error!(
    "statusport: O_NOFOLLOW / O_NONBLOCK are defined for linux x86_64 / aarch64 and macOS only"
);

/// Why [`read_status`] refused.
#[derive(Debug)]
pub enum StatusReadError {
    /// open(2) failed (ENOENT is Go's `fs.ErrNotExist`; a symlink is ELOOP).
    Open(io::Error),
    /// fstat(2) failed.
    Stat(io::Error),
    /// Go `status: not a regular file`.
    NotRegular,
    /// read(2) failed.
    Read(io::Error),
    /// Go `status: larger than 4 MiB`.
    TooLarge,
}

impl StatusReadError {
    /// Go `errors.Is(err, fs.ErrNotExist)`: ENOENT from the open.
    pub fn is_not_exist(&self) -> bool {
        matches!(self, StatusReadError::Open(e) if e.kind() == io::ErrorKind::NotFound)
    }
}

impl std::fmt::Display for StatusReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StatusReadError::Open(e) | StatusReadError::Stat(e) | StatusReadError::Read(e) => {
                write!(f, "status: {e}")
            }
            StatusReadError::NotRegular => f.write_str("status: not a regular file"),
            StatusReadError::TooLarge => f.write_str("status: larger than 4 MiB"),
        }
    }
}

impl std::error::Error for StatusReadError {}

/// Go `readStatus`: the file's bytes, never through a symlink
/// (`O_NOFOLLOW`), never blocking on a FIFO (`O_NONBLOCK`), a regular
/// file (fstat of the opened file) of at most [`STATUS_MAX`] bytes (read
/// up to one byte more, as `io.LimitReader(f, statusMax+1)`).
pub fn read_status(path: &Path) -> Result<Vec<u8>, StatusReadError> {
    let f: File = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(StatusReadError::Open)?;
    let md = f.metadata().map_err(StatusReadError::Stat)?;
    if !md.file_type().is_file() {
        return Err(StatusReadError::NotRegular);
    }
    let mut b = Vec::new();
    f.take(STATUS_MAX.saturating_add(1))
        .read_to_end(&mut b)
        .map_err(StatusReadError::Read)?;
    if u64::try_from(b.len()).unwrap_or(u64::MAX) > STATUS_MAX {
        return Err(StatusReadError::TooLarge);
    }
    Ok(b)
}

/// `newStatusServer(file)` on `newBoundedListener(ln, statusMaxConns,
/// deadline)` as gocompat server options.
pub fn options(deadline: Duration) -> ServerOptions {
    ServerOptions {
        config: Config {
            read_header_timeout: Some(Duration::from_secs(5)),
            max_conns: Some(STATUS_MAX_CONNS),
            ..Config::default()
        },
        read_timeout: Some(Duration::from_secs(10)),
        write_timeout: Some(Duration::from_secs(30)),
        max_header_bytes: Some(16 << 10),
        disable_keep_alives: true,
        per_conn_deadline: Some(deadline),
        ..ServerOptions::default()
    }
}

/// Go `statusHandler(file)`.
struct StatusHandler {
    file: PathBuf,
    metrics: Option<Arc<Metrics>>,
}

/// What the handler decided before the read.
enum Pre {
    Answer(Answer),
    Read,
}

impl StatusHandler {
    /// The method and path checks (they come before the read).
    fn pre(req: &Request) -> Pre {
        let mut h = Header::new();
        h.set(b"Cache-Control", b"no-store");
        if req.method != b"GET" {
            h.set(b"Allow", b"GET");
            return Pre::Answer(gocompat::http::error(h, b"method not allowed", 405));
        }
        if req.url.path != STATUS_PATH.as_bytes()
            || !req.url.raw_path.is_empty()
            || !req.url.raw_query.is_empty()
        {
            // http.NotFound(w, r) on the same writer.
            return Pre::Answer(gocompat::http::error(h, b"404 page not found", 404));
        }
        Pre::Read
    }

    /// The answer for the read's outcome.
    fn read_answer(r: Result<Vec<u8>, StatusReadError>) -> Answer {
        let mut h = Header::new();
        h.set(b"Cache-Control", b"no-store");
        match r {
            Err(e) if e.is_not_exist() => gocompat::http::error(h, b"no status yet", 503),
            Err(_) => gocompat::http::error(h, b"the status can't be read", 500),
            Ok(b) => {
                h.set(b"Content-Type", b"application/json");
                h.set(b"Content-Length", b.len().to_string().as_bytes());
                Answer {
                    status: 200,
                    header: h,
                    body: gocompat::http::Body::Plain(b),
                }
            }
        }
    }

    /// D24: a panic's answer, line and count.
    fn panicked(&self) -> Reply {
        log::printf("wg: ERROR: request handler panicked (/v1/status)");
        if let Some(m) = &self.metrics {
            m.panicked("statusport");
        }
        // Go's handler sets Cache-Control first, before anything can fail.
        let mut h = Header::new();
        h.set(b"Cache-Control", b"no-store");
        gocompat::http::error(h, b"internal error", 500).into()
    }
}

/// test-hooks: a status file named [`PANIC_FILE_NAME`] makes the read
/// panic (the D24 path; tests/statusport.rs `panic_in_handler_500_and_
/// counted`). Per path, so parallel tests don't see it.
#[cfg(feature = "test-hooks")]
pub const PANIC_FILE_NAME: &str = "wg-test-hook-panic.json";

#[cfg(feature = "test-hooks")]
#[allow(clippy::panic)]
fn test_hook_panic(file: &Path) {
    if file.file_name().and_then(|n| n.to_str()) == Some(PANIC_FILE_NAME) {
        panic!("statusport test hook");
    }
}

#[cfg(not(feature = "test-hooks"))]
fn test_hook_panic(_file: &Path) {}

impl Handler for StatusHandler {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, _body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            match catch_unwind(AssertUnwindSafe(|| Self::pre(req))) {
                Err(_) => return self.panicked(),
                Ok(Pre::Answer(a)) => return a.into(),
                Ok(Pre::Read) => {}
            }
            let file = self.file.clone();
            let read = move || {
                test_hook_panic(&file);
                Self::read_answer(read_status(&file))
            };
            match tokio::task::spawn_blocking(read).await {
                Ok(a) => a.into(),
                Err(_) => self.panicked(),
            }
        })
    }
}

/// The status port's handler for `file` (`metrics`: where a panic is
/// counted).
pub fn handler(file: PathBuf, metrics: Option<Arc<Metrics>>) -> Arc<dyn Handler> {
    Arc::new(StatusHandler { file, metrics })
}

/// `srv.Serve(newBoundedListener(ln, statusMaxConns, deadline))`: returns
/// Serve's error. Production uses [`STATUS_DEADLINE`]; tests shorten it
/// as statusport_test.go shortens `statusDeadline`.
pub async fn serve_listener(
    ln: TcpListener,
    file: PathBuf,
    deadline: Duration,
    metrics: Option<Arc<Metrics>>,
) -> io::Error {
    server::serve(ln, handler(file, metrics), options(deadline)).await
}

/// Go `serveStatusPort(ctx, addr, file)`: listens (a failure is logged
/// and ends it), logs the start line and serves until the listener fails
/// (logged). Ending it on shutdown is the caller's (`srv.Close` on ctx).
/// It counts no panic (no registry): the daemon (Task 18) calls
/// [`serve_with`]`(addr, file, Some(metrics))` instead.
pub async fn serve(addr: SocketAddrV4, file: PathBuf) {
    serve_with(addr, file, None).await;
}

/// [`serve`] with the registry that counts a handler panic.
pub async fn serve_with(addr: SocketAddrV4, file: PathBuf, metrics: Option<Arc<Metrics>>) {
    let ln = match metrics::listen(addr) {
        Ok(l) => l,
        Err(e) => {
            log::printf(&format!("wg: status port: {e}"));
            return;
        }
    };
    log::printf(&format!("wg: status port on {addr} (GET {STATUS_PATH})"));
    let e = serve_listener(ln, file, STATUS_DEADLINE, metrics).await;
    log::printf(&format!("wg: status port: {e}"));
}
