//! http.client's reading of an answer (Python 3.15.2's — the production
//! image's — `HTTPResponse.begin()`
//! and `read(amt)`, with `email.feedparser`'s compat32 header parse), over
//! the bytes the CRL fetch read. hyper does the fetch; this port says what
//! urllib would have made of the same bytes, so an answer urllib refuses
//! never loads and one it reads differently doesn't load as hyper read it
//! (Task 9 fix round 3; PORTING.md "http.client's refusals").
//!
//! Every limit is http.client's: `_MAXLINE` (65536 bytes, the line end
//! included) on the status line, every header line (final and 100 Continue
//! heads), every chunk-size line and every trailer line; `_MAXHEADERS` (100
//! lines a head, 100 trailer lines); `_MAXINTERIMRESPONSES` (100).

use crate::pynum::{py_int, py_int_hex, PyInt};

/// http.client's `_MAXLINE`.
pub const MAX_LINE: usize = 65536;
/// `_MAXHEADERS`.
pub const MAX_HEADERS: usize = 100;
/// `_MAXINTERIMRESPONSES`.
pub const MAX_INTERIM: usize = 100;

/// One step of the port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PyStep<T> {
    /// http.client gets this far.
    Done(T),
    /// http.client raises: `Type: message`.
    Fails(String),
    /// The bytes read end before http.client would stop and the answer's
    /// end wasn't seen (or more was read than kept): undecided.
    Unknown,
}

/// The final head as http.client parsed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyHead {
    /// `status`.
    pub status: u16,
    /// `reason.strip()`.
    pub reason: String,
    /// email's (name, value) pairs in order, latin-1 decoded.
    pub headers: Vec<(String, String)>,
    /// `self.chunked`.
    pub chunked: bool,
    /// `self.length` (a value beyond u64 saturates: no answer is that long).
    pub length: Option<u64>,
    /// Where the body starts in the bytes read.
    pub body_at: usize,
}

impl PyHead {
    /// `HTTPMessage.get(name)`: the first header of that name, any case.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// `http_client_read`'s outcome: Python's `getresponse()` and, for a 2xx,
/// `read(amt)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PyRead {
    /// The final status and reason, and the body read (empty unless 2xx).
    Body {
        status: u16,
        reason: String,
        body: Vec<u8>,
    },
    /// http.client raises.
    Fails(String),
    /// Undecided (see `PyStep::Unknown`).
    Unknown,
}

/// `getresponse()` then, for a 2xx, `read(amt)` (tests).
pub fn http_client_read(raw: &[u8], complete: bool, amt: Option<usize>) -> PyRead {
    let head = match py_head(raw, complete) {
        PyStep::Done(h) => h,
        PyStep::Fails(t) => return PyRead::Fails(t),
        PyStep::Unknown => return PyRead::Unknown,
    };
    let body = if (200..300).contains(&head.status) {
        match py_body(raw, complete, &head, amt) {
            PyStep::Done(b) => b,
            PyStep::Fails(t) => return PyRead::Fails(t),
            PyStep::Unknown => return PyRead::Unknown,
        }
    } else {
        Vec::new()
    };
    PyRead::Body {
        status: head.status,
        reason: head.reason,
        body,
    }
}

enum Stop {
    Fails(String),
    Unknown,
}

impl<T> From<Stop> for PyStep<T> {
    fn from(s: Stop) -> Self {
        match s {
            Stop::Fails(t) => PyStep::Fails(t),
            Stop::Unknown => PyStep::Unknown,
        }
    }
}

/// `sock.makefile("rb")` over the bytes read: `complete` = they end where
/// the peer's stream ended.
struct Reader<'a> {
    raw: &'a [u8],
    pos: usize,
    complete: bool,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a [u8] {
        self.raw.get(self.pos..).unwrap_or_default()
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let rest = self.rest();
        let n = n.min(rest.len());
        self.pos = self.pos.saturating_add(n);
        rest.get(..n).unwrap_or_default()
    }

    /// `readline(limit)`: through the next `\n`, at most `limit` bytes,
    /// or what is left at the stream's end.
    fn readline(&mut self, limit: usize) -> Result<&'a [u8], Stop> {
        let rest = self.rest();
        let window = rest.get(..limit.min(rest.len())).unwrap_or_default();
        if let Some(i) = window.iter().position(|&b| b == b'\n') {
            return Ok(self.take(i.saturating_add(1)));
        }
        if window.len() >= limit || self.complete {
            return Ok(self.take(window.len()));
        }
        Err(Stop::Unknown)
    }

    /// `read(n)`: `n` bytes, fewer only at the stream's end.
    fn read(&mut self, n: usize) -> Result<&'a [u8], Stop> {
        if self.rest().len() >= n || self.complete {
            return Ok(self.take(n));
        }
        Err(Stop::Unknown)
    }

    /// `read()`: everything to the stream's end.
    fn read_all(&mut self) -> Result<&'a [u8], Stop> {
        if self.complete {
            return Ok(self.take(usize::MAX));
        }
        Err(Stop::Unknown)
    }
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

/// `str.isspace()` over latin-1.
fn py_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\x0b'
            | '\x0c'
            | '\r'
            | '\x1c'
            | '\x1d'
            | '\x1e'
            | '\x1f'
            | ' '
            | '\u{85}'
            | '\u{a0}'
    )
}

/// `self.length = int(length)` in `begin()`: CPython 3.15.2 (the
/// production image) calls plain `int()` (3.15.3 narrowed it; PORTING.md
/// "Python version"), a ValueError or a negative value = None (`-0` = 0);
/// a length past u64 saturates (nothing that long is ever read).
fn content_length(length: &str) -> Option<u64> {
    match py_int(length)? {
        PyInt::Small(n) if n >= 0 => Some(u64::try_from(n).unwrap_or(u64::MAX)),
        PyInt::Small(_) => None,
        // A valid int has one sign at most: '-' anywhere = negative.
        PyInt::Big if length.contains('-') => None,
        PyInt::Big => Some(u64::MAX),
    }
}

/// `_read_next_chunk_size()`'s `int(line, 16)` on the bytes (CPython
/// 3.15.2: whitespace, a sign, `0x`, underscores; 3.15.3 narrowed it):
/// None = ValueError. A bytes object has no Unicode whitespace or digits,
/// so a non-ASCII byte is a ValueError.
enum ChunkSize {
    Size(u64),
    /// -1: `_safe_read(-1)` reads to the end.
    MinusOne,
    /// Any other negative: `fp.read(n)` raises ValueError.
    Negative,
}

fn chunk_size(line: &[u8]) -> Option<ChunkSize> {
    if !line.is_ascii() {
        return None;
    }
    let v = py_int_hex(&latin1(line))?;
    Some(match v.sign() {
        num_bigint::Sign::Minus if v == num_bigint::BigInt::from(-1) => ChunkSize::MinusOne,
        num_bigint::Sign::Minus => ChunkSize::Negative,
        _ => ChunkSize::Size(u64::try_from(v.magnitude()).unwrap_or(u64::MAX)),
    })
}

/// `str.split(None, maxsplit)`.
fn py_split(s: &str, maxsplit: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s.trim_start_matches(py_space);
    let mut left = maxsplit;
    while left > 0 && !rest.is_empty() {
        let end = rest.find(py_space).unwrap_or(rest.len());
        out.push(rest.get(..end).unwrap_or_default());
        rest = rest
            .get(end..)
            .unwrap_or_default()
            .trim_start_matches(py_space);
        left = left.saturating_sub(1);
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

fn line_too_long(what: &str) -> Stop {
    Stop::Fails(format!(
        "LineTooLong: got more than {MAX_LINE} bytes when reading {what}"
    ))
}

/// `_read_status()`.
fn read_status(r: &mut Reader) -> Result<(String, u16, String), Stop> {
    let raw = r.readline(MAX_LINE.saturating_add(1))?;
    if raw.len() > MAX_LINE {
        return Err(line_too_long("status line"));
    }
    let line = latin1(raw);
    if line.is_empty() {
        return Err(Stop::Fails(
            "RemoteDisconnected: Remote end closed connection without response".to_string(),
        ));
    }
    let bad = || Stop::Fails(format!("BadStatusLine: {line}"));
    let parts = py_split(&line, 2);
    let (version, status, reason) = match parts.as_slice() {
        [v, s, r] => (*v, *s, *r),
        _ => match py_split(&line, 1).as_slice() {
            [v, s] => (*v, *s, ""),
            _ => ("", "", ""),
        },
    };
    if !version.starts_with("HTTP/") {
        return Err(bad());
    }
    let status = match py_int(status) {
        Some(PyInt::Small(n)) if (100..=999).contains(&n) => u16::try_from(n).map_err(|_| bad())?,
        _ => return Err(bad()),
    };
    Ok((version.to_string(), status, reason.to_string()))
}

/// `_read_headers(fp, None)`: the raw lines up to the blank one.
fn read_header_lines<'a>(r: &mut Reader<'a>) -> Result<Vec<&'a [u8]>, Stop> {
    let mut lines = Vec::new();
    loop {
        let line = r.readline(MAX_LINE.saturating_add(1))?;
        if line.len() > MAX_LINE {
            return Err(line_too_long("header line"));
        }
        if matches!(line, b"\r\n" | b"\n" | b"") {
            return Ok(lines);
        }
        lines.push(line);
        if lines.len() > MAX_HEADERS {
            return Err(Stop::Fails(format!(
                "HTTPException: got more than {MAX_HEADERS} headers"
            )));
        }
    }
}

/// Lines as `StringIO(newline='').readlines()` cuts them: at `\r\n`, a
/// lone `\r` or `\n`, each keeping its end (feedparser's line split, also
/// inside what http.client read as one header line). hyper refuses a bare
/// CR in a head (pinned by `tests/http_client.rs`
/// `hyper_refuses_a_bare_cr_in_a_head`), so today this split only decides
/// whether such a refusal is Shared or Rust-only.
fn universal_lines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        let end = match b {
            b'\n' => Some(i.saturating_add(1)),
            b'\r' if bytes.get(i.saturating_add(1)) == Some(&b'\n') => Some(i.saturating_add(2)),
            b'\r' => Some(i.saturating_add(1)),
            _ => None,
        };
        match end {
            Some(e) => {
                out.push(s.get(start..e).unwrap_or_default());
                start = e;
                i = e;
            }
            None => i = i.saturating_add(1),
        }
    }
    if start < s.len() {
        out.push(s.get(start..).unwrap_or_default());
    }
    out
}

/// feedparser's `headerRE`: `^(From |[\041-\071\073-\176]*:|[\t ])`.
fn header_re(line: &str) -> bool {
    if line.starts_with("From ") || line.starts_with(['\t', ' ']) {
        return true;
    }
    for c in line.chars() {
        match c {
            ':' => return true,
            '\x21'..='\x39' | '\x3b'..='\x7e' => {}
            _ => return false,
        }
    }
    false
}

/// `email.parser.Parser().parsestr(hstring)`'s headers (compat32):
/// `_parsegen`'s header loop, then `_parse_headers` and
/// `header_source_parse`. The part after a non-header line becomes the
/// message's body, which http.client never reads (and which compat32's
/// parse never raises on).
fn email_headers(hstring: &str) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    for line in universal_lines(hstring) {
        if !header_re(line) {
            break;
        }
        lines.push(line);
    }
    let mut out = Vec::new();
    let mut last: Vec<&str> = Vec::new();
    let flush = |last: &mut Vec<&str>, out: &mut Vec<(String, String)>| {
        if let Some((first, more)) = last.split_first() {
            let (name, value) = first.split_once(':').unwrap_or((first, ""));
            let mut joined = value.to_string();
            for m in more {
                joined.push_str(m);
            }
            let value = joined
                .trim_start_matches([' ', '\t', '\r', '\n'])
                .trim_end_matches(['\r', '\n']);
            out.push((name.to_string(), value.to_string()));
        }
        last.clear();
    };
    for line in lines {
        if line.starts_with([' ', '\t']) {
            // A continuation (dropped when nothing precedes it).
            if !last.is_empty() {
                last.push(line);
            }
            continue;
        }
        flush(&mut last, &mut out);
        // `From ` lines (unix-from, misplaced, or the body's first line)
        // are never headers.
        if line.starts_with("From ") {
            continue;
        }
        match line.find(':') {
            Some(0) | None => continue,
            Some(_) => last.push(line),
        }
    }
    flush(&mut last, &mut out);
    out
}

/// `HTTPResponse.begin()`.
pub fn py_head(raw: &[u8], complete: bool) -> PyStep<PyHead> {
    let mut r = Reader {
        raw,
        pos: 0,
        complete,
    };
    match begin(&mut r) {
        Ok(h) => PyStep::Done(h),
        Err(s) => s.into(),
    }
}

fn begin(r: &mut Reader) -> Result<PyHead, Stop> {
    let mut final_status = None;
    for _ in 0..MAX_INTERIM {
        let (version, status, reason) = read_status(r)?;
        if status != 100 {
            final_status = Some((version, status, reason));
            break;
        }
        read_header_lines(r)?;
    }
    let Some((version, status, reason)) = final_status else {
        return Err(Stop::Fails(format!(
            "HTTPException: got more than {MAX_INTERIM} interim responses"
        )));
    };
    let reason = reason.trim_matches(py_space).to_string();
    if !(version == "HTTP/1.0" || version == "HTTP/0.9" || version.starts_with("HTTP/1.")) {
        return Err(Stop::Fails(format!("UnknownProtocol: {version}")));
    }
    let lines = read_header_lines(r)?;
    let hstring = latin1(&lines.concat());
    let headers = email_headers(&hstring);
    let mut head = PyHead {
        status,
        reason,
        headers,
        chunked: false,
        length: None,
        body_at: r.pos,
    };
    head.chunked = head
        .get("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    // `if length and not self.chunked: self.length = int(length)`, a
    // ValueError or a negative length = None (-0 is 0).
    if let Some(length) = head.get("content-length") {
        if !length.is_empty() && !head.chunked {
            head.length = content_length(length);
        }
    }
    if status == 204 || status == 304 || (100..200).contains(&status) {
        head.length = Some(0);
    }
    Ok(head)
}

/// `read(amt)` (`amt` None: `read()`, the whole body).
pub fn py_body(raw: &[u8], complete: bool, head: &PyHead, amt: Option<usize>) -> PyStep<Vec<u8>> {
    let mut r = Reader {
        raw,
        pos: head.body_at,
        complete,
    };
    let read = if head.chunked {
        read_chunked(&mut r, amt.map(|a| u64::try_from(a).unwrap_or(u64::MAX)))
    } else {
        match (amt, head.length) {
            (Some(a), length) => {
                let n = length.map_or(a, |l| a.min(usize::try_from(l).unwrap_or(usize::MAX)));
                r.read(n).map(<[u8]>::to_vec)
            }
            (None, None) => r.read_all().map(<[u8]>::to_vec),
            (None, Some(l)) => safe_read(&mut r, l).map(<[u8]>::to_vec),
        }
    };
    match read {
        Ok(b) => PyStep::Done(b),
        Err(s) => s.into(),
    }
}

/// `_safe_read(amt)` outside chunks: short = `IncompleteRead(<n> bytes
/// read, <m> more expected)`.
fn safe_read<'a>(r: &mut Reader<'a>, amt: u64) -> Result<&'a [u8], Stop> {
    let n = usize::try_from(amt).unwrap_or(usize::MAX);
    let data = r.read(n)?;
    let got = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if got < amt {
        return Err(Stop::Fails(format!(
            "IncompleteRead: IncompleteRead({} bytes read, {} more expected)",
            data.len(),
            amt.saturating_sub(got)
        )));
    }
    Ok(data)
}

/// `_read_chunked(amt)`. A short read inside it is re-raised as
/// `IncompleteRead(<bytes of the whole chunks read> bytes read)`.
fn read_chunked(r: &mut Reader, mut amt: Option<u64>) -> Result<Vec<u8>, Stop> {
    let mut value: Vec<u8> = Vec::new();
    let incomplete = |value: &Vec<u8>| {
        Stop::Fails(format!(
            "IncompleteRead: IncompleteRead({} bytes read)",
            value.len()
        ))
    };
    // `chunk_left`: None = read the next size; Some(0) = at a chunk's end.
    let mut chunk_left: Option<u64> = None;
    loop {
        let left = match chunk_left {
            Some(c) if c != 0 => c,
            at => {
                if at.is_some() {
                    // Toss the 2 bytes after the chunk (never checked).
                    if r.read(2)?.len() < 2 {
                        return Err(incomplete(&value));
                    }
                }
                let line = r.readline(MAX_LINE.saturating_add(1))?;
                if line.len() > MAX_LINE {
                    return Err(line_too_long("chunk size"));
                }
                let line = match line.iter().position(|&b| b == b';') {
                    Some(i) => line.get(..i).unwrap_or_default(),
                    None => line,
                };
                // `int(line, 16)` (CPython 3.15.2: whitespace, a sign, 0x,
                // underscores); a ValueError = IncompleteRead(b'').
                match chunk_size(line) {
                    None => return Err(incomplete(&value)),
                    Some(ChunkSize::Size(0)) => {
                        read_trailer(r)?;
                        return Ok(value);
                    }
                    Some(ChunkSize::Size(size)) => size,
                    // `_safe_read(n)` with n < 0: `fp.read(-1)` reads to
                    // the end (then tossing the chunk's CRLF fails short);
                    // any other negative is BufferedReader's ValueError.
                    Some(ChunkSize::MinusOne) => {
                        value.extend_from_slice(r.read_all()?);
                        let _ = r.read(2)?; // at the end: short
                        return Err(incomplete(&value));
                    }
                    Some(ChunkSize::Negative) => {
                        return Err(Stop::Fails(
                            "ValueError: read length must be non-negative or -1".to_string(),
                        ));
                    }
                }
            }
        };
        match amt {
            Some(a) if a <= left => {
                let n = usize::try_from(a).unwrap_or(usize::MAX);
                let data = r.read(n)?;
                if data.len() < n {
                    return Err(incomplete(&value));
                }
                value.extend_from_slice(data);
                return Ok(value);
            }
            _ => {
                let n = usize::try_from(left).unwrap_or(usize::MAX);
                let data = r.read(n)?;
                if data.len() < n {
                    return Err(incomplete(&value));
                }
                value.extend_from_slice(data);
                amt = amt.map(|a| a.saturating_sub(left));
                chunk_left = Some(0);
            }
        }
    }
}

/// `_read_and_discard_trailer()`.
fn read_trailer(r: &mut Reader) -> Result<(), Stop> {
    let mut count = 0usize;
    loop {
        let line = r.readline(MAX_LINE.saturating_add(1))?;
        if line.len() > MAX_LINE {
            return Err(line_too_long("trailer line"));
        }
        if matches!(line, b"" | b"\r\n" | b"\n") {
            return Ok(());
        }
        count = count.saturating_add(1);
        if count > MAX_HEADERS {
            return Err(Stop::Fails(format!(
                "HTTPException: got more than {MAX_HEADERS} trailers"
            )));
        }
    }
}
