//! The shadow's HTTP/1 observer: splits a copy of the bytes the tee
//! forwards into requests and answers for the comparison. It never
//! decides what is forwarded (the tee copies every byte as it arrives);
//! anything it can't frame stops the observation of that connection, never
//! the forwarding.
//!
//! Every copy of request or answer bytes it makes (targets, header values,
//! bodies) is zeroed when dropped, also when a buffer grows ([`zextend`]).

use zeroize::Zeroizing;

/// A parse step's outcome.
#[derive(Debug)]
pub enum Parse<T> {
    /// Not all there yet.
    Need,
    Done(T),
    /// Not a message the observer can frame.
    Broken,
}

/// The largest head the observer reads (Go's 1 MiB + 4096 read limit, and
/// some room).
pub const MAX_HEAD: usize = (1 << 20) + 8192;
/// The largest body the observer keeps (enroll's bodies are far smaller;
/// the largest request it takes is 64 KiB).
pub const MAX_BODY: usize = 4 << 20;
/// The longest chunk-size line.
const MAX_CHUNK_LINE: usize = 4096;

/// Header lines: name, value (values carry bearers, cookies, codes).
pub type Headers = Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>;

/// Appends `data` to `v`; a buffer that has to grow is copied into a new
/// one and the old one is zeroed (a plain `extend` frees it as it is).
pub fn zextend(v: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    let need = v.len().saturating_add(data.len());
    if need > v.capacity() {
        let mut n = Zeroizing::new(Vec::with_capacity(need.max(v.capacity().saturating_mul(2))));
        n.extend_from_slice(v);
        *v = n;
    }
    v.extend_from_slice(data);
}

/// How a message's body ends, as its head says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Until {
    /// The message ends at this offset of the buffer (head + body).
    At(usize),
    /// Chunked; its body starts at this offset.
    Chunked(usize),
    /// The connection's end.
    Close,
}

/// A message's head, before its body: where the message ends.
#[derive(Debug)]
pub struct Peek {
    pub method: Vec<u8>,
    pub target: Zeroizing<Vec<u8>>,
    pub until: Until,
    pub interim: bool,
}

/// One request as the client sent it.
#[derive(Debug)]
#[cfg(test)]
pub struct Req {
    /// The request's bytes (head and framed body).
    pub len: usize,
    pub method: Vec<u8>,
    pub target: Zeroizing<Vec<u8>>,
    pub headers: Headers,
}

/// One answer as the server wrote it.
#[derive(Debug)]
pub struct Resp {
    /// Its bytes (head and framed body).
    pub len: usize,
    pub status: u16,
    pub headers: Headers,
    /// The body without its framing (chunks joined).
    pub body: Zeroizing<Vec<u8>>,
    /// A 1xx other than 101: an interim answer, the final one follows.
    pub interim: bool,
    /// Its body ran to the connection's end.
    pub close_delimited: bool,
}

/// The value of header `name` (case-insensitive), if any line has it.
pub fn header<'a>(h: &'a Headers, name: &[u8]) -> Option<&'a [u8]> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
}

fn trim(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|&c| c != b' ' && c != b'\t')
        .unwrap_or(b.len());
    let b = b.get(start..).unwrap_or_default();
    let end = b
        .iter()
        .rposition(|&c| c != b' ' && c != b'\t')
        .map_or(0, |i| i.saturating_add(1));
    b.get(..end).unwrap_or_default()
}

fn strip_eol(line: &[u8]) -> &[u8] {
    let l = line.strip_suffix(b"\n").unwrap_or(line);
    l.strip_suffix(b"\r").unwrap_or(l)
}

/// The most header lines a fully parsed head may have (Go's server limit,
/// gocompat `DEFAULT_MAX_HEADER_VALUE_COUNT`): a longer head is not framed
/// (its forwarding is unaffected).
pub const MAX_HEADER_LINES: usize = 500;

/// What a head says about its framing, gathered without a copy.
#[derive(Default)]
struct Facts {
    /// The Content-Length (Err: malformed or conflicting lines).
    cl: Option<usize>,
    cl_bad: bool,
    /// Whether the last Transfer-Encoding token is `chunked` (None: no
    /// Transfer-Encoding line).
    chunked: Option<bool>,
}

impl Facts {
    fn content_length(&self) -> Result<Option<usize>, ()> {
        if self.cl_bad {
            Err(())
        } else {
            Ok(self.cl)
        }
    }

    fn see(&mut self, name: &[u8], value: &[u8]) {
        if name.eq_ignore_ascii_case(b"Content-Length") {
            for part in value.split(|&b| b == b',') {
                let p = trim(part);
                let n = (!p.is_empty() && p.len() <= 15 && p.iter().all(u8::is_ascii_digit))
                    .then(|| {
                        std::str::from_utf8(p)
                            .ok()
                            .and_then(|s| s.parse::<usize>().ok())
                    })
                    .flatten();
                match n {
                    Some(n) if self.cl.is_none_or(|o| o == n) => self.cl = Some(n),
                    _ => self.cl_bad = true,
                }
            }
        } else if name.eq_ignore_ascii_case(b"Transfer-Encoding") {
            for part in value.split(|&b| b == b',') {
                self.chunked = Some(trim(part).eq_ignore_ascii_case(b"chunked"));
            }
        }
    }
}

/// A head scanned once, without copying: its start line, its end (after
/// the empty line), the framing facts. `each` sees every header line
/// (name, trimmed value) and can refuse the head (false).
struct Scan<'a> {
    end: usize,
    first: &'a [u8],
    facts: Facts,
}

fn scan<'a>(buf: &'a [u8], mut each: impl FnMut(&[u8], &[u8]) -> bool) -> Parse<Scan<'a>> {
    let mut at = 0usize;
    let mut first: Option<&[u8]> = None;
    let mut facts = Facts::default();
    for line in buf.split_inclusive(|&b| b == b'\n') {
        if !line.ends_with(b"\n") {
            break;
        }
        let Some(next) = at.checked_add(line.len()) else {
            return Parse::Broken;
        };
        at = next;
        if at > MAX_HEAD {
            return Parse::Broken;
        }
        let bare = strip_eol(line);
        let Some(f) = first else {
            // No empty line before the start line (Go's server skips them
            // only after a POST; the observer does that itself).
            if bare.is_empty() {
                return Parse::Broken;
            }
            first = Some(bare);
            continue;
        };
        if bare.is_empty() {
            return Parse::Done(Scan {
                end: at,
                first: f,
                facts,
            });
        }
        let Some(colon) = bare.iter().position(|&b| b == b':') else {
            return Parse::Broken;
        };
        let name = bare.get(..colon).unwrap_or_default();
        if name.is_empty()
            || name
                .iter()
                .any(|&b| b <= b' ' || b >= 0x7f || b"\"(),/:;<=>?@[\\]{}".contains(&b))
        {
            return Parse::Broken;
        }
        let value = trim(bare.get(colon.saturating_add(1)..).unwrap_or_default());
        facts.see(name, value);
        if !each(name, value) {
            return Parse::Broken;
        }
    }
    if buf.len() > MAX_HEAD {
        return Parse::Broken;
    }
    Parse::Need
}

/// A head fully parsed: [`scan`] plus a copy of its header lines, at most
/// [`MAX_HEADER_LINES`] of them (each copy is bounded by the head, which
/// is bounded by [`MAX_HEAD`]).
struct Head<'a> {
    scan: Scan<'a>,
    headers: Headers,
}

fn head(buf: &[u8]) -> Parse<Head<'_>> {
    let mut headers = Headers::new();
    let s = scan(buf, |n, v| {
        if headers.len() >= MAX_HEADER_LINES {
            return false;
        }
        headers.push((n.to_vec(), Zeroizing::new(v.to_vec())));
        true
    });
    match s {
        Parse::Done(scan) => Parse::Done(Head { scan, headers }),
        Parse::Need => Parse::Need,
        Parse::Broken => Parse::Broken,
    }
}

enum Framing {
    None,
    Length(usize),
    Chunked,
    Close,
}

/// The body framed by `f` starting at `at`: (its end, the body).
fn body(buf: &[u8], at: usize, f: &Framing, eof: bool) -> Parse<(usize, Zeroizing<Vec<u8>>)> {
    let rest = buf.get(at..).unwrap_or_default();
    match f {
        Framing::None => Parse::Done((at, Zeroizing::new(Vec::new()))),
        Framing::Length(n) => {
            if *n > MAX_BODY {
                return Parse::Broken;
            }
            match (rest.get(..*n), at.checked_add(*n)) {
                (Some(b), Some(end)) => Parse::Done((end, Zeroizing::new(b.to_vec()))),
                (None, _) if eof => Parse::Broken,
                (None, _) => Parse::Need,
                (_, None) => Parse::Broken,
            }
        }
        Framing::Close => {
            if rest.len() > MAX_BODY {
                return Parse::Broken;
            }
            if eof {
                Parse::Done((buf.len(), Zeroizing::new(rest.to_vec())))
            } else {
                Parse::Need
            }
        }
        Framing::Chunked => {
            let mut w = ChunkWalk::new(at);
            match w.advance(buf) {
                Parse::Done(end) => {
                    let mut out = Zeroizing::new(Vec::with_capacity(w.total));
                    w.join(buf, &mut out);
                    Parse::Done((end, out))
                }
                Parse::Need if eof => Parse::Broken,
                Parse::Need => Parse::Need,
                Parse::Broken => Parse::Broken,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walk {
    /// At a chunk-size line.
    Size,
    /// In a chunk's data: this many bytes left.
    Data(usize),
    /// After a chunk's data: its CRLF.
    Crlf,
    /// In the trailer lines.
    Trailer,
    Done,
}

/// A chunked body's framing, walked incrementally: each [`advance`] looks
/// only at bytes it hasn't seen (chunk data is skipped, never scanned), so
/// a body arriving in many reads costs O(its length) in all.
///
/// [`advance`]: ChunkWalk::advance
#[derive(Debug, Clone)]
pub struct ChunkWalk {
    start: usize,
    /// Where the current line or data starts.
    at: usize,
    /// How far the current line was searched for its `\n`.
    seek: usize,
    state: Walk,
    /// The body's data bytes so far.
    total: usize,
    /// The trailer bytes so far.
    trailer: usize,
}

impl ChunkWalk {
    /// A walk of a chunked body starting at `start` of the buffer.
    pub fn new(start: usize) -> ChunkWalk {
        ChunkWalk {
            start,
            at: start,
            seek: start,
            state: Walk::Size,
            total: 0,
            trailer: 0,
        }
    }

    /// The next line's end (`\n` included) from `self.at`, searching only
    /// bytes not searched before.
    fn line(&mut self, buf: &[u8], cap: usize) -> Parse<usize> {
        let from = self.seek.max(self.at);
        match buf
            .get(from..)
            .unwrap_or_default()
            .iter()
            .position(|&c| c == b'\n')
        {
            Some(i) => {
                let end = from.saturating_add(i).saturating_add(1);
                if end.saturating_sub(self.at) > cap.saturating_add(2) {
                    return Parse::Broken;
                }
                Parse::Done(end)
            }
            None => {
                self.seek = buf.len();
                if buf.len().saturating_sub(self.at) > cap {
                    Parse::Broken
                } else {
                    Parse::Need
                }
            }
        }
    }

    /// Walks on over `buf` (the same buffer, grown): Done(the body's end,
    /// trailers included).
    pub fn advance(&mut self, buf: &[u8]) -> Parse<usize> {
        loop {
            match self.state {
                Walk::Done => return Parse::Done(self.at),
                Walk::Size => {
                    let end = match self.line(buf, MAX_CHUNK_LINE) {
                        Parse::Done(e) => e,
                        Parse::Need => return Parse::Need,
                        Parse::Broken => return Parse::Broken,
                    };
                    let line = strip_eol(buf.get(self.at..end).unwrap_or_default());
                    let size = trim(line.split(|&c| c == b';').next().unwrap_or_default());
                    if size.is_empty() || size.len() > 15 || !size.iter().all(u8::is_ascii_hexdigit)
                    {
                        return Parse::Broken;
                    }
                    let Some(n) = std::str::from_utf8(size)
                        .ok()
                        .and_then(|s| usize::from_str_radix(s, 16).ok())
                    else {
                        return Parse::Broken;
                    };
                    self.at = end;
                    self.seek = end;
                    if n == 0 {
                        self.state = Walk::Trailer;
                        continue;
                    }
                    match self.total.checked_add(n).filter(|&t| t <= MAX_BODY) {
                        Some(t) => self.total = t,
                        None => return Parse::Broken,
                    }
                    self.state = Walk::Data(n);
                }
                Walk::Data(n) => {
                    let Some(end) = self.at.checked_add(n) else {
                        return Parse::Broken;
                    };
                    if buf.len() < end {
                        return Parse::Need;
                    }
                    self.at = end;
                    self.state = Walk::Crlf;
                }
                Walk::Crlf => match buf.get(self.at..self.at.saturating_add(2)) {
                    Some(b"\r\n") => {
                        self.at = self.at.saturating_add(2);
                        self.seek = self.at;
                        self.state = Walk::Size;
                    }
                    Some(_) => return Parse::Broken,
                    None if buf.len() > self.at && buf.get(self.at) != Some(&b'\r') => {
                        return Parse::Broken
                    }
                    None => return Parse::Need,
                },
                Walk::Trailer => {
                    let end = match self.line(buf, MAX_HEAD.saturating_sub(self.trailer)) {
                        Parse::Done(e) => e,
                        Parse::Need => return Parse::Need,
                        Parse::Broken => return Parse::Broken,
                    };
                    let line = strip_eol(buf.get(self.at..end).unwrap_or_default());
                    self.trailer = self.trailer.saturating_add(end.saturating_sub(self.at));
                    self.at = end;
                    self.seek = end;
                    if line.is_empty() {
                        self.state = Walk::Done;
                    }
                }
            }
        }
    }

    /// The joined chunk data of a body [`advance`] found whole (one more
    /// pass over its framing; the data is copied, never scanned).
    ///
    /// [`advance`]: ChunkWalk::advance
    fn join(&self, buf: &[u8], out: &mut Zeroizing<Vec<u8>>) {
        let mut at = self.start;
        loop {
            let rest = buf.get(at..).unwrap_or_default();
            let Some(nl) = rest.iter().position(|&c| c == b'\n') else {
                return;
            };
            let line = strip_eol(rest.get(..nl.saturating_add(1)).unwrap_or_default());
            let size = trim(line.split(|&c| c == b';').next().unwrap_or_default());
            let Some(n) = std::str::from_utf8(size)
                .ok()
                .and_then(|s| usize::from_str_radix(s, 16).ok())
            else {
                return;
            };
            at = at.saturating_add(nl).saturating_add(1);
            if n == 0 {
                return;
            }
            let end = at.saturating_add(n);
            zextend(out, buf.get(at..end).unwrap_or_default());
            at = end.saturating_add(2);
        }
    }
}

/// The first request's head in `buf`, once all of it is there (its body
/// may not be): its method, target and where it ends. Scanned without
/// copying anything but the method and target.
pub fn request_head(buf: &[u8]) -> Parse<Peek> {
    let s = match scan(buf, |_, _| true) {
        Parse::Done(s) => s,
        Parse::Need => return Parse::Need,
        Parse::Broken => return Parse::Broken,
    };
    let Some((method, target, proto)) = start_line(s.first) else {
        return Parse::Broken;
    };
    let until = match request_framing(&s.facts, proto) {
        Some(Framing::None) => Until::At(s.end),
        Some(Framing::Length(n)) => match s.end.checked_add(n) {
            Some(e) => Until::At(e),
            None => return Parse::Broken,
        },
        Some(Framing::Chunked) => Until::Chunked(s.end),
        Some(Framing::Close) | None => return Parse::Broken,
    };
    Parse::Done(Peek {
        method: method.to_vec(),
        target: Zeroizing::new(target.to_vec()),
        until,
        interim: false,
    })
}

fn start_line(first: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut parts = first.splitn(3, |&b| b == b' ');
    let (Some(method), Some(target), Some(proto)) = (parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if method.is_empty() || target.is_empty() || (proto != b"HTTP/1.1" && proto != b"HTTP/1.0") {
        return None;
    }
    Some((method, target, proto))
}

fn request_framing(f: &Facts, proto: &[u8]) -> Option<Framing> {
    match (f.chunked, f.content_length()) {
        (Some(true), _) if proto == b"HTTP/1.1" => Some(Framing::Chunked),
        (Some(_), _) => None,
        (None, Err(())) => None,
        (None, Ok(Some(n))) => Some(Framing::Length(n)),
        (None, Ok(None)) => Some(Framing::None),
    }
}

/// The first request in `buf` (tests: the tee frames requests with
/// [`request_head`] and never copies their header lines).
#[cfg(test)]
pub fn request(buf: &[u8]) -> Parse<Req> {
    let h = match head(buf) {
        Parse::Done(h) => h,
        Parse::Need => return Parse::Need,
        Parse::Broken => return Parse::Broken,
    };
    let Some((method, target, proto)) = start_line(h.scan.first) else {
        return Parse::Broken;
    };
    let Some(framing) = request_framing(&h.scan.facts, proto) else {
        return Parse::Broken;
    };
    match body(buf, h.scan.end, &framing, false) {
        Parse::Done((end, _)) => Parse::Done(Req {
            len: end,
            method: method.to_vec(),
            target: Zeroizing::new(target.to_vec()),
            headers: h.headers,
        }),
        Parse::Need => Parse::Need,
        Parse::Broken => Parse::Broken,
    }
}

/// The first answer's status line and framing (to a request with method
/// `method`).
fn response_start(first: &[u8], f: &Facts, method: &[u8]) -> Option<(u16, bool, Framing)> {
    let mut parts = first.splitn(3, |&b| b == b' ');
    let (Some(proto), Some(code)) = (parts.next(), parts.next()) else {
        return None;
    };
    if (proto != b"HTTP/1.1" && proto != b"HTTP/1.0")
        || code.len() != 3
        || !code.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let status = std::str::from_utf8(code).ok()?.parse::<u16>().ok()?;
    if status == 101 {
        return None;
    }
    let interim = (100..200).contains(&status);
    let framing = if interim || method == b"HEAD" || status == 204 || status == 304 {
        Framing::None
    } else {
        match (f.chunked, f.content_length()) {
            (Some(true), _) => Framing::Chunked,
            (Some(false), _) => Framing::Close,
            (None, Err(())) => return None,
            (None, Ok(Some(n))) => Framing::Length(n),
            (None, Ok(None)) => Framing::Close,
        }
    };
    Some((status, interim, framing))
}

/// The first answer's head in `buf`, once all of it is there: where the
/// answer ends (scanned without a copy).
pub fn response_head(buf: &[u8], method: &[u8]) -> Parse<Peek> {
    let s = match scan(buf, |_, _| true) {
        Parse::Done(s) => s,
        Parse::Need => return Parse::Need,
        Parse::Broken => return Parse::Broken,
    };
    let Some((_, interim, framing)) = response_start(s.first, &s.facts, method) else {
        return Parse::Broken;
    };
    let until = match framing {
        Framing::None => Until::At(s.end),
        Framing::Length(n) => match s.end.checked_add(n) {
            Some(e) => Until::At(e),
            None => return Parse::Broken,
        },
        Framing::Chunked => Until::Chunked(s.end),
        Framing::Close => Until::Close,
    };
    Parse::Done(Peek {
        method: Vec::new(),
        target: Zeroizing::new(Vec::new()),
        until,
        interim,
    })
}

/// The first answer in `buf` to a request with method `method`; `eof`: the
/// connection ended after `buf`. Its header lines are copied (at most
/// [`MAX_HEADER_LINES`]).
pub fn response(buf: &[u8], method: &[u8], eof: bool) -> Parse<Resp> {
    let h = match head(buf) {
        Parse::Done(h) => h,
        Parse::Need if eof => return Parse::Broken,
        Parse::Need => return Parse::Need,
        Parse::Broken => return Parse::Broken,
    };
    let Some((status, interim, framing)) = response_start(h.scan.first, &h.scan.facts, method)
    else {
        return Parse::Broken;
    };
    let close_delimited = matches!(framing, Framing::Close);
    match body(buf, h.scan.end, &framing, eof) {
        Parse::Done((end, body)) => Parse::Done(Resp {
            len: end,
            status,
            headers: h.headers,
            body,
            interim,
            close_delimited,
        }),
        Parse::Need => Parse::Need,
        Parse::Broken => Parse::Broken,
    }
}

/// Whether `buf` from `from` holds the end of a head (an empty line:
/// `\n\r\n` or `\n\n`); `from` moves on so each byte is looked at about
/// once over all calls (one pass, O(new bytes) a call).
pub fn ends_line(buf: &[u8], from: &mut usize) -> bool {
    let start = (*from).min(buf.len());
    let mut i = start;
    while let Some(&c) = buf.get(i) {
        if c == b'\n' {
            match (buf.get(i.saturating_add(1)), buf.get(i.saturating_add(2))) {
                (Some(b'\n'), _) | (Some(b'\r'), Some(b'\n')) => {
                    *from = i.saturating_add(1);
                    return true;
                }
                // Not decidable yet: look again from this `\n`.
                (None, _) | (Some(b'\r'), None) => {
                    *from = i;
                    return false;
                }
                _ => {}
            }
        }
        i = i.saturating_add(1);
    }
    *from = buf.len();
    false
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use std::time::{Duration, Instant};

    fn done<T: std::fmt::Debug>(p: Parse<T>) -> T {
        match p {
            Parse::Done(t) => t,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn requests_frame() {
        let r = done(request(
            b"POST /x HTTP/1.1\r\nContent-Length: 2\r\n\r\nabGET",
        ));
        assert_eq!(r.len, 41);
        // An empty line before the start line is not framed (Go answers it
        // with a 400 unless a POST came before; the tee skips those).
        assert!(matches!(
            request(b"\r\nPOST /x HTTP/1.1\r\nContent-Length: 2\r\n\r\nab"),
            Parse::Broken
        ));
        assert!(matches!(
            request(b"POST /x HTTP/1.1\r\nContent-Length: 3\r\n\r\nab"),
            Parse::Need
        ));
        let r = done(request(
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\nT: 1\r\n\r\n",
        ));
        assert_eq!(r.method, b"POST");
        assert_eq!(r.headers.len(), 1);
        assert!(matches!(
            request(b"GET /x HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"),
            Parse::Broken
        ));
        assert!(matches!(
            request(b"GET /x HTTP/1.1\r\nContent-Length: 1, 2\r\n\r\n"),
            Parse::Broken
        ));
        assert!(matches!(request(b"GET /x HTTP/2\r\n\r\n"), Parse::Broken));
        let p = done(request_head(
            b"POST /x HTTP/1.1\r\nContent-Length: 600000\r\n\r\nab",
        ));
        assert_eq!(p.until, Until::At(44 + 600_000));
        assert_eq!(p.target.as_slice(), b"/x");
    }

    /// ~200K tiny header lines inside the 1 MiB head: framed by the scan
    /// without a copy; a full parse refuses them past Go's 500.
    #[test]
    fn many_header_lines_are_never_copied() {
        let mut b = b"GET /x HTTP/1.1\r\n".to_vec();
        while b.len() < (1 << 20) - 16 {
            b.extend_from_slice(b"a:\r\n");
        }
        b.extend_from_slice(b"\r\n");
        let lines = (b.len() - 19) / 4;
        assert!(lines > 200_000);
        let p = done(request_head(&b));
        assert_eq!(p.until, Until::At(b.len()));
        assert!(matches!(request(&b), Parse::Broken));
        let mut a = b"HTTP/1.1 200 OK\r\n".to_vec();
        for _ in 0..MAX_HEADER_LINES {
            a.extend_from_slice(b"a: b\r\n");
        }
        let mut over = a.clone();
        a.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        assert!(matches!(response(&a, b"GET", false), Parse::Broken));
        over.truncate(over.len() - 6);
        over.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        assert_eq!(done(response(&over, b"GET", false)).headers.len(), 500);
        assert!(matches!(
            response_head(&a, b"GET"),
            Parse::Done(Peek {
                until: Until::At(_),
                ..
            })
        ));
    }

    #[test]
    fn empty_lines_are_found_once() {
        let mut from = 0;
        assert!(!ends_line(b"GET / HTTP/1.1\r\nA: b\r", &mut from));
        assert_eq!(from, 21);
        assert!(!ends_line(b"GET / HTTP/1.1\r\nA: b\r\n", &mut from));
        assert_eq!(from, 21);
        assert!(!ends_line(b"GET / HTTP/1.1\r\nA: b\r\n\r", &mut from));
        assert_eq!(from, 21);
        assert!(ends_line(b"GET / HTTP/1.1\r\nA: b\r\n\r\n", &mut from));
        assert_eq!(from, 22);
        let mut from = 0;
        assert!(ends_line(b"x\n\ny", &mut from));
        assert_eq!(from, 2);
        assert!(!ends_line(b"x\n\ny", &mut from));
        let mut z = Zeroizing::new(Vec::with_capacity(1));
        zextend(&mut z, b"abc");
        zextend(&mut z, b"de");
        assert_eq!(z.as_slice(), b"abcde");
    }

    /// A head arriving one byte a read: every call looks at the new byte
    /// only (1 MiB in well under a second, where a rescan per byte would
    /// take minutes).
    #[test]
    fn slow_head_is_scanned_once() {
        let mut b = b"GET /x HTTP/1.1\r\n".to_vec();
        while b.len() < (1 << 20) {
            b.extend_from_slice(b"a: b\r\n");
        }
        b.extend_from_slice(b"\r\n");
        let t = Instant::now();
        let mut from = 0;
        let mut hits = 0;
        for n in 1..=b.len() {
            if ends_line(&b[..n], &mut from) {
                hits += 1;
                assert_eq!(n, b.len());
            }
        }
        assert_eq!(hits, 1);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    }

    /// A chunked body walked over many reads: O(new bytes) each, data never
    /// scanned (it may hold empty lines).
    #[test]
    fn chunks_walk_incrementally() {
        let mut b = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let start = b.len();
        for _ in 0..20_000 {
            b.extend_from_slice(b"4\r\n\n\r\n\n\r\n");
        }
        b.extend_from_slice(b"0\r\nT: 1\r\n\r\n");
        let t = Instant::now();
        let mut w = ChunkWalk::new(start);
        let mut end = None;
        for n in start..=b.len() {
            match w.advance(&b[..n]) {
                Parse::Done(e) => {
                    end = Some((n, e));
                    break;
                }
                Parse::Need => {}
                Parse::Broken => panic!("broken at {n}"),
            }
        }
        assert_eq!(end, Some((b.len(), b.len())));
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        let a = done(response(&b, b"GET", false));
        assert_eq!(a.body.len(), 80_000);
        assert_eq!(a.len, b.len());
        let mut w = ChunkWalk::new(0);
        assert!(matches!(w.advance(b"2\r\nabX\r\n"), Parse::Broken));
        let mut w = ChunkWalk::new(0);
        assert!(matches!(w.advance(b"zz\r\n"), Parse::Broken));
    }

    #[test]
    fn answers_frame() {
        let a = done(response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
            b"GET",
            false,
        ));
        assert_eq!(a.body.as_slice(), b"abc");
        let a = done(response(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1",
            b"POST",
            false,
        ));
        assert!(a.interim);
        assert_eq!(a.len, 25);
        assert!(matches!(
            response(b"HTTP/1.0 200 OK\r\n\r\nall", b"GET", false),
            Parse::Need
        ));
        let a = done(response(b"HTTP/1.0 200 OK\r\n\r\nall", b"GET", true));
        assert!(a.close_delimited);
        assert_eq!(a.body.as_slice(), b"all");
        let a = done(response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n",
            b"HEAD",
            false,
        ));
        assert!(a.body.is_empty());
    }
}
