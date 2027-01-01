//! logport.go: the log port (contract §20.10). `GET /v1/log?cursor=<c>|
//! from=<RFC 3339>&limit=<n>` answers the access log's lines as they are
//! on disk (JSONL, file order, at most limit lines — 1–10000, default
//! 1000 — and 4 MiB) with `X-Portcullis-Next` (the exclusive cursor of the
//! next page) and `X-Portcullis-Truncated`; a cursor of another
//! generation is 410 `cursor_expired`; every other method is 405. At most
//! 4 connections (a further one waits in the backlog), each within 30 s of
//! its accept, one read at a time held until its answer is written. No
//! auth of its own: only the Hub pod may reach it (NetworkPolicy). The
//! gate's own listener never serves it.
//!
//! Go's `boundedListener` + `slotConn` are gocompat's server
//! `Config::max_conns` (a permit before Accept, released when the socket
//! closes) and `ServerOptions::per_conn_deadline` (every deadline clamped
//! to the connection's end). [`log_query`] is pinned by
//! `tests/vectors/oracle/log_query.json.gz` (outcome sets where Go's map
//! order picks the error, D3).

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gocompat::gotime::{self, Time};
use gocompat::http::server::{
    self, Body, Config, Handler, HandlerFuture, Reply, Request, ServerOptions,
};
use gocompat::http::{error, Answer, Header};
use gocompat::url::{parse_query, values_get};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::accesslog::{self, parse_cursor, Cursor, ReadError};

/// `logPath`.
pub const LOG_PATH: &[u8] = b"/v1/log";
/// `logAnswerMax`.
pub const LOG_ANSWER_MAX: usize = 4 << 20;
/// `logLimitDefault`.
pub const LOG_LIMIT_DEFAULT: i64 = 1000;
/// `logLimitMax`.
pub const LOG_LIMIT_MAX: i64 = 10000;
/// `logMaxConns`.
pub const LOG_MAX_CONNS: usize = 4;

/// `logDeadline`: a whole connection's bound (tests shorten it through
/// [`serve_listener_for_tests`]).
pub const LOG_DEADLINE: Duration = Duration::from_secs(30);
/// `logQuery`: cursor or from, and limit; anything else is an error, the
/// 400's text. Where Go's map order picks between two errors, the first
/// key in byte order (one of Go's possible answers).
pub fn log_query(raw: &[u8]) -> Result<(Option<Cursor>, Time, i64), String> {
    let (q, err) = parse_query(raw);
    if err.is_some() {
        return Err("malformed query".to_string());
    }
    for (k, v) in &q {
        if k.as_slice() != b"from" && k.as_slice() != b"cursor" && k.as_slice() != b"limit" {
            return Err(format!(
                "unknown parameter {}",
                gocompat::strconv::quote_bytes(k)
            ));
        }
        if v.len() != 1 {
            return Err(format!("{} given twice", String::from_utf8_lossy(k)));
        }
    }
    let has = |k: &[u8]| q.contains_key(k);
    if has(b"from") && has(b"cursor") {
        return Err("from and cursor together".to_string());
    }
    let mut from = Time::ZERO;
    if has(b"from") {
        match gotime::parse_rfc3339_nano(values_get(&q, b"from")) {
            Ok(t) if !t.is_zero() => from = t,
            _ => return Err("from must be an RFC 3339 timestamp".to_string()),
        }
    }
    let mut cur = None;
    if has(b"cursor") {
        cur = Some(parse_cursor(values_get(&q, b"cursor")).map_err(str::to_string)?);
    }
    let mut limit = LOG_LIMIT_DEFAULT;
    if has(b"limit") {
        let s = values_get(&q, b"limit");
        match gocompat::strconv::atoi(s) {
            Ok(n) if (1..=LOG_LIMIT_MAX).contains(&n) && n.to_string().as_bytes() == s => {
                limit = n;
            }
            _ => return Err(format!("limit must be 1-{LOG_LIMIT_MAX}")),
        }
    }
    Ok((cur, from, limit))
}

/// `newLogHandler`.
pub struct LogHandler {
    log_file: PathBuf,
    /// `one`: one read at a time, held until its answer is written. The
    /// permit moves into the blocking read and comes back with its page,
    /// so a handler future dropped mid-read still holds it until that
    /// read ends.
    one: Arc<Semaphore>,
}

impl LogHandler {
    pub fn new(log_file: PathBuf) -> LogHandler {
        LogHandler {
            log_file,
            one: Arc::new(Semaphore::new(1)),
        }
    }
}

fn base_header() -> Header {
    let mut h = Header::new();
    h.set(b"Cache-Control", b"no-store");
    h
}

fn answer(a: Answer) -> Reply {
    Reply::from(a)
}

impl Handler for LogHandler {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            if req.method.as_slice() != b"GET" {
                let mut h = base_header();
                h.set(b"Allow", b"GET");
                return answer(error(h, b"method not allowed", 405));
            }
            if req.url.path.as_slice() != LOG_PATH || !req.url.raw_path.is_empty() {
                return answer(error(base_header(), b"404 page not found", 404));
            }
            let (cur, from, limit) = match log_query(&req.url.raw_query) {
                Ok(q) => q,
                Err(e) => return answer(error(base_header(), e.as_bytes(), 400)),
            };
            let held = tokio::select! {
                p = Arc::clone(&self.one).acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => return Reply::default(),
                },
                _ = req.client_gone() => return Reply::default(),
            };
            let path = self.log_file.clone();
            let limit = usize::try_from(limit).unwrap_or(0);
            let (_held, pg) = match tokio::task::spawn_blocking(move || {
                let pg = accesslog::read(&path, cur.as_ref(), from, limit, LOG_ANSWER_MAX);
                (held, pg)
            })
            .await
            {
                Ok(r) => r,
                // The closure panicked: its permit was dropped with it,
                // after the read.
                Err(_) => {
                    return answer(error(base_header(), b"the access log can't be read", 500))
                }
            };
            let pg = match pg {
                Ok(pg) => pg,
                Err(ReadError::CursorExpired) => {
                    return answer(error(base_header(), b"cursor_expired", 410))
                }
                Err(ReadError::GenUnknown) => return answer(error(base_header(), b"busy", 503)),
                Err(ReadError::Io(_)) => {
                    return answer(error(base_header(), b"the access log can't be read", 500))
                }
            };
            let mut w = body.writer();
            let h = w.header();
            h.set(b"Cache-Control", b"no-store");
            h.set(b"Content-Type", b"application/x-ndjson");
            h.set(b"Content-Length", pg.body.len().to_string().as_bytes());
            h.set(b"X-Portcullis-Next", pg.next.to_string().as_bytes());
            h.set(
                b"X-Portcullis-Truncated",
                if pg.truncated { b"true" } else { b"false" },
            );
            w.write_header(200).await;
            let _ = w.write(&pg.body).await;
            Reply::default()
        })
    }
}

/// `newLogServer` on the bounded listener: serves until Accept fails.
pub async fn serve_listener(listener: TcpListener, log_file: PathBuf) -> io::Error {
    serve_with(listener, log_file, LOG_DEADLINE).await
}

/// Test hooks: logport.go's `logDeadline = …` (a Go test `var`), per
/// server so parallel tests don't share it.
#[cfg(feature = "test-hooks")]
pub async fn serve_listener_for_tests(
    listener: TcpListener,
    log_file: PathBuf,
    deadline: Duration,
) -> io::Error {
    serve_with(listener, log_file, deadline).await
}

async fn serve_with(listener: TcpListener, log_file: PathBuf, deadline: Duration) -> io::Error {
    let opts = ServerOptions {
        config: Config {
            read_header_timeout: Some(Duration::from_secs(10)),
            idle_timeout: None,
            max_conns: Some(LOG_MAX_CONNS),
        },
        max_header_bytes: Some(16 << 10),
        read_timeout: Some(Duration::from_secs(10)),
        write_timeout: Some(Duration::from_secs(30)),
        disable_keep_alives: true,
        per_conn_deadline: Some(deadline),
        ..ServerOptions::default()
    };
    // E1: a panic answers 500 (Go's net/http aborts the connection).
    let h = crate::supervise::Guarded {
        inner: LogHandler::new(log_file),
        route: "GET /v1/log",
    };
    server::serve(listener, Arc::new(h), opts).await
}

/// `serve(addr, log)`: binds `addr` and serves the log port.
pub async fn serve(addr: &str, log_file: PathBuf) -> io::Error {
    match TcpListener::bind(addr).await {
        Ok(l) => serve_listener(l, log_file).await,
        Err(e) => e,
    }
}
