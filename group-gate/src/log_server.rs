//! group-gate.py's log port (contract §20.10, ~4595–4820): `GET /v1/log`
//! on its own listener (`GATE_LOG_PORT`, Kubernetes HA only), serving the
//! opened log's lines as they are on disk with a cursor; every other method
//! 405. `parse_rfc3339`, `encode_cursor`, `decode_cursor` and `log_query`
//! are the Python functions of the same names; `LogServer` is `LogServer`
//! with `LogHandler` on `http.server` (HTTP/1.0, one request per connection,
//! at most `LOG_MAX_CONNECTIONS` at once, the whole of each within
//! `LOG_REQUEST_DEADLINE` of its accept, 10 s per socket operation).
//!
//! The answers are http.server's bytes: the status line, `Date`, then the
//! handler's headers in its order, the body (none for HEAD, no status line
//! or headers for an HTTP/0.9 request), and `send_error`'s HTML pages for
//! the request-line and header refusals. The one difference: no `Server`
//! header (ruling R7; the harness ignores `Server` and `Date`).

use std::io::{BufReader, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::opened_log::{readline, unix_now, Cursor, LogSink, OpenedDir, ReadError};
use crate::paths::{py_unquote, DecodeErrors};
use crate::pydatetime::{
    days_from_epoch, days_in_month, http_date, utc_fields, utc_iso_seconds, valid_date,
};
use crate::pyfmt::py_repr_str;
use crate::pyunicode::{py_decimal, py_split};
use crate::pyurl::urlsplit;

/// `LOG_PATH`.
pub const LOG_PATH: &str = "/v1/log";
/// `LOG_ANSWER_MAX`.
pub const LOG_ANSWER_MAX: usize = 4 << 20;
/// `LOG_LIMIT_DEFAULT`.
pub const LOG_LIMIT_DEFAULT: usize = 1000;
/// `LOG_LIMIT_MAX`.
pub const LOG_LIMIT_MAX: usize = 10000;
/// `LOG_MAX_CONNECTIONS`.
pub const LOG_MAX_CONNECTIONS: usize = 4;
/// `LOG_REQUEST_DEADLINE`, from the connection's accept.
pub const LOG_REQUEST_DEADLINE: Duration = Duration::from_secs(30);
/// `LogHandler.timeout`: per socket operation.
pub const LOG_SOCKET_TIMEOUT: Duration = Duration::from_secs(10);

// ── parse_rfc3339 ─────────────────────────────────────────────────────

const MICROS_PER_DAY: i128 = 86_400_000_000;

/// An aware datetime: its local wall time (microseconds since
/// 1970-01-01T00:00 of that wall clock) and its UTC offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwareTime {
    pub local_micros: i128,
    pub offset_secs: i64,
}

fn min_micros() -> i128 {
    i128::from(days_from_epoch(1, 1, 1).unwrap_or(i64::MIN)).saturating_mul(MICROS_PER_DAY)
}

fn max_micros() -> i128 {
    i128::from(days_from_epoch(9999, 12, 31).unwrap_or(i64::MAX))
        .saturating_add(1)
        .saturating_mul(MICROS_PER_DAY)
        .saturating_sub(1)
}

fn in_range(micros: i128) -> bool {
    (min_micros()..=max_micros()).contains(&micros)
}

impl AwareTime {
    /// `.astimezone(timezone.utc)` as microseconds since the epoch; None =
    /// OverflowError (outside years 1–9999 in UTC).
    pub fn utc_micros(&self) -> Option<i128> {
        let utc = self
            .local_micros
            .checked_sub(i128::from(self.offset_secs).checked_mul(1_000_000)?)?;
        in_range(utc).then_some(utc)
    }

    /// `.isoformat()`.
    pub fn isoformat(&self) -> String {
        let micros = self.local_micros;
        let secs = i64::try_from(micros.div_euclid(1_000_000)).unwrap_or(0);
        let frac = micros.rem_euclid(1_000_000);
        let Some((y, m, d, hh, mm, ss)) = utc_fields(secs) else {
            return String::new();
        };
        let mut out = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}");
        if frac != 0 {
            out.push_str(&format!(".{frac:06}"));
        }
        let sign = if self.offset_secs < 0 { '-' } else { '+' };
        let abs = self.offset_secs.unsigned_abs();
        out.push_str(&format!(
            "{sign}{:02}:{:02}",
            abs.checked_div(3600).unwrap_or(0),
            abs.checked_rem(3600)
                .unwrap_or(0)
                .checked_div(60)
                .unwrap_or(0)
        ));
        out
    }
}

fn is_dec(c: char) -> bool {
    c.is_ascii_digit() || py_decimal(c).is_some()
}

/// `RFC3339_RE` (`^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d{1,9})?([Zz]|[+-]\d{2}:\d{2})$`,
/// a `str` pattern: `\d` any Unicode decimal; `$` also before a final `\n`).
fn rfc3339_re(c: &[char]) -> bool {
    let c = match c.split_last() {
        Some(('\n', rest)) => rest,
        _ => c,
    };
    let at = |i: usize| c.get(i).copied();
    let digits =
        |from: usize, n: usize| (from..from.saturating_add(n)).all(|i| at(i).is_some_and(is_dec));
    if !(digits(0, 4)
        && at(4) == Some('-')
        && digits(5, 2)
        && at(7) == Some('-')
        && digits(8, 2)
        && matches!(at(10), Some('T' | 't'))
        && digits(11, 2)
        && at(13) == Some(':')
        && digits(14, 2)
        && at(16) == Some(':')
        && digits(17, 2))
    {
        return false;
    }
    let mut i = 19;
    if at(i) == Some('.') {
        let n = c.iter().skip(20).take_while(|&&ch| is_dec(ch)).count();
        if !(1..=9).contains(&n) {
            return false;
        }
        i = 20usize.saturating_add(n);
    }
    match at(i) {
        Some('Z' | 'z') => c.len() == i.saturating_add(1),
        Some('+' | '-') => {
            digits(i.saturating_add(1), 2)
                && at(i.saturating_add(3)) == Some(':')
                && digits(i.saturating_add(4), 2)
                && c.len() == i.saturating_add(6)
        }
        _ => false,
    }
}

/// ASCII digits only (`fromisoformat` reads no other).
fn ascii_num(c: &[char]) -> Option<i64> {
    if c.is_empty() || !c.iter().all(char::is_ascii_digit) {
        return None;
    }
    c.iter().collect::<String>().parse().ok()
}

/// `datetime.fromisoformat(text)` for `YYYY-MM-DDTHH:MM:SS±HH:MM` (the
/// only shape `parse_rfc3339` passes it): CPython 3.15's acceptance,
/// hour 24 (zero minutes and seconds) rolling to the next day.
fn fromisoformat(c: &[char]) -> Option<AwareTime> {
    if c.len() != 25 {
        return None;
    }
    let part = |a: usize, b: usize| c.get(a..b).and_then(ascii_num);
    let sep = |i: usize, ch: char| c.get(i) == Some(&ch);
    if !(sep(4, '-') && sep(7, '-') && sep(10, 'T') && sep(13, ':') && sep(16, ':') && sep(22, ':'))
    {
        return None;
    }
    let sign: i64 = match c.get(19) {
        Some('+') => 1,
        Some('-') => -1,
        _ => return None,
    };
    let (y, m, d) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    let (hh, mm, ss) = (part(11, 13)?, part(14, 16)?, part(17, 19)?);
    let (oh, om) = (part(20, 22)?, part(23, 25)?);
    if mm > 59 || ss > 59 || oh > 23 || om > 59 {
        return None;
    }
    // CPython 3.15.2 (the production image) rolls hour 24 before checking
    // the date, for any month 1–12 and day 0 to the month's last (year 0
    // counted as a leap year): 0000-12-31T24:00:00 is 0001-01-01T00:00:00,
    // 2030-01-00T24:00:00 is 2030-01-01T00:00:00 (pydatetime.rs).
    let (mut y, mut m, mut d, mut hh) = (y, m, d, hh);
    if hh == 24 && (1..=12).contains(&m) && (0..=days_in_month(y, m)).contains(&d) {
        if mm != 0 || ss != 0 {
            return None;
        }
        hh = 0;
        d = d.checked_add(1)?;
        if d > days_in_month(y, m) {
            d = 1;
            m = m.checked_add(1)?;
            if m > 12 {
                m = 1;
                y = y.checked_add(1)?;
            }
        }
    }
    if !valid_date(y, m, d) || hh > 23 {
        return None;
    }
    let days = days_from_epoch(y, m, d)?;
    let hour = hh;
    let secs = days
        .checked_mul(86400)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(mm.checked_mul(60)?)?
        .checked_add(ss)?;
    let local_micros = i128::from(secs).checked_mul(1_000_000)?;
    if !in_range(local_micros) {
        return None; // 9999-12-31T24:00:00: year 10000
    }
    Some(AwareTime {
        local_micros,
        offset_secs: sign.checked_mul(oh.checked_mul(3600)?.checked_add(om.checked_mul(60)?)?)?,
    })
}

/// `parse_rfc3339(text)`: an RFC 3339 timestamp (seconds required, any
/// fraction, Z or an offset), or None. A fraction finer than a microsecond
/// rounds up.
pub fn parse_rfc3339(text: &str) -> Option<AwareTime> {
    let c: Vec<char> = text.chars().collect();
    if !rfc3339_re(&c) {
        return None;
    }
    let head: Vec<char> = c
        .iter()
        .take(19)
        .map(|&ch| if ch == 't' { 'T' } else { ch })
        .collect();
    let mut zone: &[char] = c.get(19..).unwrap_or_default();
    let mut frac: &[char] = &[];
    if zone.first() == Some(&'.') {
        // while zone[k].isdigit(): the fraction is decimals (the pattern)
        // and Z / z / + / - ends it.
        let k = zone
            .iter()
            .skip(1)
            .take_while(|&&ch| is_dec(ch))
            .count()
            .saturating_add(1);
        frac = zone.get(1..k).unwrap_or_default();
        zone = zone.get(k..).unwrap_or_default();
    }
    let utc = ['+', '0', '0', ':', '0', '0'];
    let zone: &[char] = if zone == ['Z'] || zone == ['z'] {
        &utc
    } else {
        zone
    };
    let mut iso = head;
    iso.extend_from_slice(zone);
    let mut t = fromisoformat(&iso)?;
    if !frac.is_empty() {
        let mut micro: i128 = 0;
        for i in 0..6 {
            let digit = frac
                .get(i)
                .map_or(Some(0), |&ch| ch.to_digit(10).or_else(|| py_decimal(ch)))?;
            micro = micro.checked_mul(10)?.checked_add(i128::from(digit))?;
        }
        t.local_micros = t.local_micros.checked_add(micro)?;
        // frac[6:].strip("0"): only ASCII '0' is stripped.
        if frac.iter().skip(6).any(|&ch| ch != '0') {
            t.local_micros = t.local_micros.checked_add(1)?;
            if !in_range(t.local_micros) {
                return None; // OverflowError
            }
        }
    }
    Some(t)
}

// ── cursors ───────────────────────────────────────────────────────────

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(raw: &[u8]) -> String {
    let mut out = String::new();
    for chunk in raw.chunks(3) {
        let b = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let n = (b(0) << 16) | (b(1) << 8) | b(2);
        let count = chunk.len().saturating_add(1);
        for i in 0..count {
            let shift = 18u32.saturating_sub(6u32.saturating_mul(u32::try_from(i).unwrap_or(0)));
            let idx = usize::try_from((n >> shift) & 63).unwrap_or(0);
            if let Some(&c) = B64URL.get(idx) {
                out.push(char::from(c));
            }
        }
    }
    out
}

/// `base64.urlsafe_b64decode(text + padding)` of a text of the alphabet;
/// None for a length of 1 mod 4 (binascii.Error).
fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    if text.len().checked_rem(4) == Some(1) {
        return None;
    }
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for c in text.bytes() {
        let v = u32::try_from(B64URL.iter().position(|&a| a == c)?).ok()?;
        acc = ((acc << 6) | v) & 0xffff;
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// `encode_cursor(cur)`: `gg2|<day>|<offset>|<time>|<generation>` in
/// urlsafe base64 without `=`.
pub fn encode_cursor(cur: &Cursor) -> String {
    let raw = format!(
        "gg2|{}|{}|{}|{}",
        cur.day, cur.offset, cur.time, cur.generation
    );
    b64url_encode(raw.as_bytes())
}

/// `^(0|[1-9]\d{0,n-1})$` over ASCII.
fn canonical_int(s: &str, max_digits: usize) -> bool {
    s == "0"
        || (!s.is_empty()
            && s.len() <= max_digits
            && !s.starts_with('0')
            && s.bytes().all(|c| c.is_ascii_digit()))
}

/// `decode_cursor(text)`: Err("malformed cursor") for anything
/// `encode_cursor` doesn't write.
pub fn decode_cursor(text: &str) -> Result<Cursor, String> {
    let bad = || "malformed cursor".to_string();
    // CURSOR_RE (its `$` also allows a final "\n", which the round trip
    // below refuses anyway).
    if text.is_empty()
        || text.len() > 96
        || !text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return Err(bad());
    }
    let raw = b64url_decode(text).ok_or_else(bad)?;
    if !raw.is_ascii() {
        return Err(bad());
    }
    let raw = String::from_utf8(raw).map_err(|_| bad())?;
    let parts: Vec<&str> = raw.split('|').collect();
    let [tag, day, off, t, gen] = parts.as_slice() else {
        return Err(bad());
    };
    let day_ok = day.len() == 10
        && day.bytes().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                c == b'-'
            } else {
                c.is_ascii_digit()
            }
        });
    let gen_ok = gen.is_empty()
        || (gen.len() == 32 && gen.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    if *tag != "gg2" || !day_ok || !canonical_int(off, 10) || !canonical_int(t, 11) || !gen_ok {
        return Err(bad());
    }
    let cur = Cursor {
        day: (*day).to_string(),
        offset: off.parse().map_err(|_| bad())?,
        time: t.parse().map_err(|_| bad())?,
        generation: (*gen).to_string(),
    };
    if encode_cursor(&cur) != text {
        return Err(bad());
    }
    let num = |a: usize, b: usize| day.get(a..b).and_then(|s| s.parse::<i64>().ok());
    let (Some(y), Some(m), Some(d)) = (num(0, 4), num(5, 7), num(8, 10)) else {
        return Err(bad());
    };
    if !valid_date(y, m, d) || utc_iso_seconds(cur.time).is_none() {
        return Err(bad());
    }
    Ok(cur)
}

// ── log_query ─────────────────────────────────────────────────────────

/// `urllib.parse.parse_qs(query, keep_blank_values=True,
/// strict_parsing=bool(query), max_num_fields=4)`: (name, values) in first
/// appearance order; Err for any ValueError.
fn parse_qs(query: &str) -> Result<Vec<(String, Vec<String>)>, ()> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let fields = query.matches('&').count().saturating_add(1);
    if fields > 4 {
        return Err(());
    }
    let unquote = |s: &str| py_unquote(&s.replace('+', " "), DecodeErrors::Replace).map_err(|_| ());
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for field in query.split('&') {
        let Some((name, value)) = field.split_once('=') else {
            return Err(()); // strict: "bad query field"
        };
        let (name, value) = (unquote(name)?, unquote(value)?);
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some((_, values)) => values.push(value),
            None => out.push((name, vec![value])),
        }
    }
    Ok(out)
}

/// One `/v1/log` query: `from` as a whole-second UTC key (rounded up), the
/// cursor, the limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogQuery {
    pub from_key: Option<String>,
    pub cursor: Option<Cursor>,
    pub limit: usize,
}

/// `log_query(query)`: Err = the 400's text (without its newline).
pub fn log_query(query: &str) -> Result<LogQuery, String> {
    let params = parse_qs(query).map_err(|()| "malformed query".to_string())?;
    let mut unknown: Vec<&str> = params
        .iter()
        .map(|(n, _)| n.as_str())
        .filter(|n| !matches!(*n, "from" | "cursor" | "limit"))
        .collect();
    unknown.sort_unstable();
    if let Some(first) = unknown.first() {
        return Err(format!("unknown parameter {}", py_repr_str(first)));
    }
    if params.iter().any(|(_, v)| v.len() != 1) {
        return Err("a parameter given twice".to_string());
    }
    let get = |name: &str| {
        params
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, v)| v.first())
            .map(String::as_str)
    };
    if get("from").is_some() && get("cursor").is_some() {
        return Err("from and cursor together".to_string());
    }
    let mut from_key = None;
    if let Some(text) = get("from") {
        let bad = || "from must be an RFC 3339 timestamp".to_string();
        let since = parse_rfc3339(text).ok_or_else(bad)?;
        let mut utc = since.utc_micros().ok_or_else(bad)?;
        if utc.rem_euclid(1_000_000) != 0 {
            utc = utc
                .div_euclid(1_000_000)
                .checked_add(1)
                .and_then(|s| s.checked_mul(1_000_000))
                .filter(|&u| in_range(u))
                .ok_or_else(bad)?;
        }
        let secs = i64::try_from(utc.div_euclid(1_000_000)).map_err(|_| bad())?;
        from_key = Some(utc_iso_seconds(secs).ok_or_else(bad)?);
    }
    let cursor = match get("cursor") {
        Some(text) => Some(decode_cursor(text)?),
        None => None,
    };
    let mut limit = LOG_LIMIT_DEFAULT;
    if let Some(text) = get("limit") {
        let bad = || format!("limit must be 1-{LOG_LIMIT_MAX}");
        let shape = !text.is_empty()
            && text.len() <= 5
            && !text.starts_with('0')
            && text.bytes().all(|c| c.is_ascii_digit());
        if !shape {
            return Err(bad());
        }
        limit = text.parse().map_err(|_| bad())?;
        if limit > LOG_LIMIT_MAX {
            return Err(bad());
        }
    }
    Ok(LogQuery {
        from_key,
        cursor,
        limit,
    })
}

// ── the server ────────────────────────────────────────────────────────

/// `_LOG_READ_LOCK`: one read at a time, held until its answer is
/// written; acquired with a timeout.
struct ReadLock {
    busy: Mutex<bool>,
    freed: Condvar,
}

struct ReadGuard<'a>(&'a ReadLock);

impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        let mut b = self.0.busy.lock().unwrap_or_else(|e| e.into_inner());
        *b = false;
        self.0.freed.notify_one();
    }
}

impl ReadLock {
    fn acquire(&self, timeout: Duration) -> Option<ReadGuard<'_>> {
        let deadline = Instant::now().checked_add(timeout);
        let mut b = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        while *b {
            let left = deadline.and_then(|d| d.checked_duration_since(Instant::now()))?;
            if left.is_zero() {
                return None;
            }
            b = match self.freed.wait_timeout(b, left) {
                Ok((g, _)) => g,
                Err(e) => e.into_inner().0,
            };
        }
        *b = true;
        Some(ReadGuard(self))
    }
}

/// The server's knobs (tests shorten the deadline).
#[derive(Debug, Clone, Copy)]
pub struct LogServerLimits {
    pub max_connections: usize,
    pub deadline: Duration,
    pub socket_timeout: Duration,
}

impl Default for LogServerLimits {
    fn default() -> LogServerLimits {
        LogServerLimits {
            max_connections: LOG_MAX_CONNECTIONS,
            deadline: LOG_REQUEST_DEADLINE,
            socket_timeout: LOG_SOCKET_TIMEOUT,
        }
    }
}

struct Inner {
    dir: OpenedDir,
    log: LogSink,
    limits: LogServerLimits,
    slots: AtomicUsize,
    read_lock: ReadLock,
}

/// The log port's server (`LogServer(addr, LogHandler)`).
pub struct LogServer {
    listener: TcpListener,
    inner: Arc<Inner>,
}

impl LogServer {
    pub fn bind(addr: SocketAddr, dir: &str, log: LogSink) -> std::io::Result<LogServer> {
        LogServer::bind_with(addr, dir, log, LogServerLimits::default())
    }

    pub fn bind_with(
        addr: SocketAddr,
        dir: &str,
        log: LogSink,
        limits: LogServerLimits,
    ) -> std::io::Result<LogServer> {
        Ok(LogServer {
            listener: TcpListener::bind(addr)?,
            inner: Arc::new(Inner {
                dir: OpenedDir::new(dir),
                log,
                limits,
                slots: AtomicUsize::new(0),
                read_lock: ReadLock {
                    busy: Mutex::new(false),
                    freed: Condvar::new(),
                },
            }),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Bind and serve on a thread named `log-port`; the bound address.
    pub fn serve(addr: SocketAddr, dir: &str, log: LogSink) -> std::io::Result<SocketAddr> {
        let server = LogServer::bind(addr, dir, log)?;
        let bound = server.local_addr()?;
        thread::Builder::new()
            .name("log-port".into())
            .spawn(move || server.serve_forever())?;
        Ok(bound)
    }

    /// `serve_forever()`: one thread per connection, at most
    /// `max_connections` at once (one more is closed at once).
    pub fn serve_forever(self) {
        for stream in self.listener.incoming() {
            let Ok(stream) = stream else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            let inner = Arc::clone(&self.inner);
            let taken = inner
                .slots
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < inner.limits.max_connections).then(|| n.saturating_add(1))
                });
            if taken.is_err() {
                let _ = stream.shutdown(Shutdown::Write);
                continue;
            }
            let worker = Arc::clone(&inner);
            let spawned = thread::Builder::new().spawn(move || {
                worker.connection(stream);
                worker.slots.fetch_sub(1, Ordering::AcqRel);
            });
            if spawned.is_err() {
                inner.slots.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

/// `send_error`'s page (`error_message_format`).
fn error_page(code: u16, message: &str, explain: &str) -> Vec<u8> {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    format!(
        "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        \
         <style type=\"text/css\">\n            :root {{\n                color-scheme: light dark;\n            \
         }}\n        </style>\n        <title>Error response</title>\n    </head>\n    <body>\n        \
         <h1>Error response</h1>\n        <p>Error code: {code}</p>\n        <p>Message: {}.</p>\n        \
         <p>Error code explanation: {code} - {}.</p>\n    </body>\n</html>\n",
        esc(message),
        esc(explain)
    )
    .into_bytes()
}

/// `BaseHTTPRequestHandler.responses[code]`.
fn responses(code: u16) -> (&'static str, &'static str) {
    match code {
        200 => ("OK", "Request fulfilled, document follows"),
        400 => ("Bad Request", "Bad request syntax or unsupported method"),
        404 => ("Not Found", "Nothing matches the given URI"),
        405 => ("Method Not Allowed", "Specified method is invalid for this resource"),
        410 => ("Gone", "URI no longer exists and has been permanently removed"),
        414 => ("URI Too Long", "URI is too long"),
        431 => (
            "Request Header Fields Too Large",
            "The server is unwilling to process the request because its header fields are too large",
        ),
        500 => ("Internal Server Error", "Server got itself in trouble"),
        503 => ("Service Unavailable", "The server cannot process the request due to a high load"),
        505 => ("HTTP Version Not Supported", "Cannot fulfill request"),
        _ => ("???", "???"),
    }
}

/// `str.encode('latin-1', 'strict')`.
fn latin1(s: &str) -> Option<Vec<u8>> {
    s.chars().map(|c| u8::try_from(u32::from(c)).ok()).collect()
}

/// One request's state (`self.command`, `self.request_version`).
struct Exchange {
    /// `request_version == 'HTTP/0.9'`: no status line, no headers.
    http09: bool,
    command: Option<String>,
}

impl Exchange {
    /// `send_response` + headers + `end_headers` + the body (none for
    /// HEAD); None when the status line isn't latin-1 (Python raises).
    fn answer(
        &self,
        code: u16,
        message: Option<&str>,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        if !self.http09 {
            let reason = message.unwrap_or(responses(code).0);
            out.extend(latin1(&format!("HTTP/1.0 {code} {reason}\r\n"))?);
            out.extend(latin1(&format!(
                "Date: {}\r\n",
                http_date(unix_now()).unwrap_or_default()
            ))?);
            for (k, v) in headers {
                out.extend(latin1(&format!("{k}: {v}\r\n"))?);
            }
            out.extend_from_slice(b"\r\n");
        }
        if self.command.as_deref() != Some("HEAD") {
            out.extend_from_slice(body);
        }
        Some(out)
    }

    /// `LogHandler._answer(code, body, ctype, headers)`.
    fn handler_answer(
        &self,
        code: u16,
        body: &[u8],
        ctype: &str,
        extra: &[(&str, String)],
    ) -> Option<Vec<u8>> {
        let mut headers = vec![
            ("Content-Type", ctype.to_string()),
            ("Content-Length", body.len().to_string()),
            ("Cache-Control", "no-store".to_string()),
        ];
        headers.extend(extra.iter().cloned());
        self.answer(code, None, &headers, body)
    }

    fn text(&self, code: u16, body: &[u8]) -> Option<Vec<u8>> {
        self.handler_answer(code, body, "text/plain; charset=utf-8", &[])
    }

    /// `send_error(code, message, explain)`.
    fn send_error(
        &self,
        code: u16,
        message: Option<&str>,
        explain: Option<&str>,
    ) -> Option<Vec<u8>> {
        let (short, long) = responses(code);
        let message = message.unwrap_or(short);
        let body = error_page(code, message, explain.unwrap_or(long));
        let headers = [
            ("Connection", "close".to_string()),
            ("Content-Type", "text/html;charset=utf-8".to_string()),
            ("Content-Length", body.len().to_string()),
        ];
        self.answer(code, Some(message), &headers, &body)
    }
}

impl Inner {
    fn connection(&self, stream: TcpStream) {
        let (stop, stopped) = mpsc::channel::<()>();
        let deadline = Instant::now().checked_add(self.limits.deadline);
        // The deadline's timer: the connection is shut down at the deadline
        // (LogHandler.setup's threading.Timer).
        if let Ok(watched) = stream.try_clone() {
            let wait = self.limits.deadline;
            let _ = thread::Builder::new().spawn(move || {
                if stopped.recv_timeout(wait) == Err(RecvTimeoutError::Timeout) {
                    let _ = watched.shutdown(Shutdown::Both);
                }
            });
        }
        let _ = stream.set_read_timeout(Some(self.limits.socket_timeout));
        let _ = stream.set_write_timeout(Some(self.limits.socket_timeout));
        if let Ok(reader) = stream.try_clone() {
            let mut reader = BufReader::new(reader);
            // The read lock, when do_GET took it: held until the answer is
            // written (Python releases `_LOG_READ_LOCK` after `_answer`).
            let mut held: Option<ReadGuard<'_>> = None;
            if let Some(bytes) = self.one_request(&mut reader, deadline, &mut held) {
                send_all(&stream, &bytes, self.limits.socket_timeout);
            }
            drop(held);
        }
        let _ = stream.shutdown(Shutdown::Write);
        drop(stop);
    }

    /// `handle_one_request()`: the answer's bytes, None = nothing is sent
    /// (an empty line, a timeout, a client gone, an exception). A GET that
    /// took the read lock leaves its guard in `held`.
    fn one_request<'a>(
        &'a self,
        r: &mut BufReader<TcpStream>,
        deadline: Option<Instant>,
        held: &mut Option<ReadGuard<'a>>,
    ) -> Option<Vec<u8>> {
        let raw = readline(r, 65537).ok()?;
        if raw.len() > 65536 {
            let ex = Exchange {
                http09: false,
                command: Some(String::new()),
            };
            return ex.send_error(414, None, None);
        }
        if raw.is_empty() {
            return None;
        }
        // parse_request()
        let line: String = raw.iter().map(|&b| char::from(b)).collect();
        let line = line.trim_end_matches(['\r', '\n']);
        let words = py_split(line);
        if words.is_empty() {
            return None;
        }
        let mut ex = Exchange {
            http09: true,
            command: None,
        };
        if words.len() >= 3 {
            let version = words.last().copied().unwrap_or_default();
            ex.http09 = false;
            let Some(number) = http_version(version) else {
                return ex.send_error(
                    400,
                    Some(&format!("Bad request version ({})", py_repr_str(version))),
                    None,
                );
            };
            if number >= (2, 0) {
                let base = version.split_once('/').map_or("", |(_, b)| b);
                return ex.send_error(505, Some(&format!("Invalid HTTP version ({base})")), None);
            }
        }
        if !(2..=3).contains(&words.len()) {
            ex.http09 = false;
            return ex.send_error(
                400,
                Some(&format!("Bad request syntax ({})", py_repr_str(line))),
                None,
            );
        }
        let (command, mut path) = (words.first()?.to_string(), words.get(1)?.to_string());
        if words.len() == 2 && command != "GET" {
            ex.http09 = false;
            return ex.send_error(
                400,
                Some(&format!(
                    "Bad HTTP/0.9 request type ({})",
                    py_repr_str(&command)
                )),
                None,
            );
        }
        ex.command = Some(command.clone());
        if path.starts_with("//") {
            path = format!("/{}", path.trim_start_matches('/'));
        }
        if !ex.http09 {
            // http.client.parse_headers: the lines are read, not used.
            let mut count: usize = 0;
            loop {
                let header = readline(r, 65537).ok()?;
                if header.len() > 65536 {
                    return ex.send_error(
                        431,
                        Some("Line too long"),
                        Some("got more than 65536 bytes when reading header line"),
                    );
                }
                if header.is_empty() || header == b"\r\n" || header == b"\n" {
                    break;
                }
                count = count.saturating_add(1);
                if count > 100 {
                    return ex.send_error(
                        431,
                        Some("Too many headers"),
                        Some("got more than 100 headers"),
                    );
                }
            }
        }
        if command != "GET" {
            return ex.handler_answer(
                405,
                b"method not allowed\n",
                "text/plain; charset=utf-8",
                &[("Allow", "GET".to_string())],
            );
        }
        self.do_get(&ex, &path, deadline, held)
    }

    /// `LogHandler.do_GET()`; the read lock's guard goes to `held` (the
    /// caller drops it once the answer is written).
    fn do_get<'a>(
        &'a self,
        ex: &Exchange,
        path: &str,
        deadline: Option<Instant>,
        held: &mut Option<ReadGuard<'a>>,
    ) -> Option<Vec<u8>> {
        // urlsplit's ValueError escapes do_GET: the connection closes.
        let parts = urlsplit(path).ok()?;
        if parts.path != LOG_PATH {
            return ex.text(404, b"not found\n");
        }
        let q = match log_query(&parts.query) {
            Ok(q) => q,
            Err(e) => return ex.text(400, format!("{e}\n").as_bytes()),
        };
        let wait = deadline
            .and_then(|d| d.checked_duration_since(Instant::now()))
            .unwrap_or(Duration::ZERO);
        let Some(guard) = self.read_lock.acquire(wait) else {
            return ex.text(503, b"busy\n");
        };
        *held = Some(guard);
        match self.dir.read(
            q.from_key.as_deref(),
            q.cursor.as_ref(),
            q.limit,
            LOG_ANSWER_MAX,
        ) {
            Ok((body, nxt, truncated)) => ex.handler_answer(
                200,
                &body,
                "application/x-ndjson",
                &[
                    ("X-Portcullis-Next", encode_cursor(&nxt)),
                    (
                        "X-Portcullis-Truncated",
                        if truncated { "true" } else { "false" }.to_string(),
                    ),
                ],
            ),
            Err(ReadError::Expired) => ex.text(410, b"cursor_expired\n"),
            Err(ReadError::Failed { type_name, .. }) => {
                (self.log)(format!(
                    "group-gate: log port: reading the opened log failed ({type_name})"
                ));
                ex.text(500, b"the opened log can't be read\n")
            }
        }
    }
}

/// `socket.sendall(data)` with the socket's timeout: the timeout bounds the
/// whole call (CPython ≥ 3.5), EINTR is retried (PEP 475); any other error
/// or the timeout ends it (the handler's `finish` swallows the OSError).
fn send_all(stream: &TcpStream, data: &[u8], timeout: Duration) {
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return;
    };
    let mut w = stream;
    let mut rest = data;
    while !rest.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || w.set_write_timeout(Some(left)).is_err() {
            return;
        }
        match w.write(rest) {
            Ok(0) => return,
            Ok(n) => rest = rest.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
    let _ = w.flush();
}

/// parse_request's version check: `HTTP/<a>.<b>`, each 1–10 ASCII digits
/// (str.isdigit lets ¹ ² ³ through, then int() refuses them: the same 400).
fn http_version(version: &str) -> Option<(u64, u64)> {
    let base = version.strip_prefix("HTTP/")?;
    let (a, b) = base.split_once('.')?;
    let num = |s: &str| -> Option<u64> {
        if s.is_empty() || s.len() > 10 || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    if b.contains('.') {
        return None;
    }
    Some((num(a)?, num(b)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trip() {
        let c = Cursor {
            day: "2026-11-18".into(),
            offset: 12,
            time: 1_763_460_000,
            generation: String::new(),
        };
        assert_eq!(decode_cursor(&encode_cursor(&c)), Ok(c));
        assert!(decode_cursor("").is_err());
        assert!(decode_cursor("***").is_err());
    }

    #[test]
    fn rfc3339() {
        let t = parse_rfc3339("2026-11-18T11:00:00.5+01:00").unwrap_or(AwareTime {
            local_micros: 0,
            offset_secs: 0,
        });
        assert_eq!(t.isoformat(), "2026-11-18T11:00:00.500000+01:00");
        assert!(parse_rfc3339("2026-11-18T10:00:00").is_none());
        assert!(parse_rfc3339("9999-12-31T24:00:00Z").is_none());
    }

    /// Fix round 1: while another answer holds the read lock, a GET whose
    /// deadline has come gets `_answer(503, b"busy\n")` (Date dropped; no
    /// Server header, R7); a served GET hands its guard out to be held
    /// until the answer is written.
    #[test]
    #[allow(clippy::unwrap_used, clippy::panic)]
    fn busy_answer_while_the_lock_is_held() {
        let server = LogServer::bind(
            "127.0.0.1:0".parse().unwrap(),
            "/nonexistent-gg-t12/opened",
            Arc::new(|_| {}),
        )
        .unwrap();
        let inner = &server.inner;
        let ex = Exchange {
            http09: false,
            command: Some("GET".into()),
        };
        let strip = |b: Vec<u8>| -> Vec<u8> {
            String::from_utf8(b)
                .unwrap()
                .split("\r\n")
                .filter(|l| !l.starts_with("Date: "))
                .collect::<Vec<_>>()
                .join("\r\n")
                .into_bytes()
        };
        let mut held = None;
        let served = inner
            .do_get(&ex, "/v1/log", Some(Instant::now()), &mut held)
            .unwrap();
        assert!(served.starts_with(b"HTTP/1.0 200 OK\r\n"));
        assert!(held.is_some(), "the guard is handed out with the answer");
        let mut other = None;
        let busy = inner
            .do_get(&ex, "/v1/log", Some(Instant::now()), &mut other)
            .unwrap();
        assert_eq!(
            strip(busy),
            b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\n\
Content-Length: 5\r\nCache-Control: no-store\r\n\r\nbusy\n"
                .to_vec()
        );
        assert!(other.is_none());
        drop(held);
        let mut again = None;
        let served = inner
            .do_get(&ex, "/v1/log", Some(Instant::now()), &mut again)
            .unwrap();
        assert!(served.starts_with(b"HTTP/1.0 200 OK\r\n"));
    }

    #[test]
    fn versions() {
        assert_eq!(http_version("HTTP/1.0"), Some((1, 0)));
        assert_eq!(http_version("HTTP/1"), None);
        assert_eq!(http_version("HTTP/1.²"), None);
    }
}
