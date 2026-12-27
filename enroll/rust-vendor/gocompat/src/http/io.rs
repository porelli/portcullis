//! io — Go's `io.Reader` contract (a read returns a count AND maybe an
//! error, `io.EOF` included) and the readers the server and the form
//! parser put around a request body: `io.LimitReader` (io/io.go:461),
//! `http.MaxBytesReader` (net/http/request.go:1209) and `io.ReadAll`
//! (io/io.go:709).
//!
//! The server's body reader (Task 6b) implements [`GoReader`]; a handler
//! wraps it in [`MaxBytesReader`] and, after reading, asks
//! [`MaxBytesReader::limit_hit`]: Go's `requestTooLarge` then makes the
//! server close the connection after the reply.

use std::fmt;

/// A Go read error: `io.EOF` or another error's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    Eof,
    Other(String),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Eof => f.write_str("EOF"),
            ReadError::Other(s) => f.write_str(s),
        }
    }
}

/// Go `http.MaxBytesError.Error` (request.go:1221).
pub const MAX_BYTES_ERROR: &str = "http: request body too large";

/// Go `io.Reader`: `read` fills a prefix of `p` and returns its length,
/// with an error when the reader is done (`Eof`) or failed. A read may
/// return bytes and an error together.
pub trait GoReader {
    fn read(&mut self, p: &mut [u8]) -> (usize, Option<ReadError>);
}

impl<T: GoReader + ?Sized> GoReader for &mut T {
    fn read(&mut self, p: &mut [u8]) -> (usize, Option<ReadError>) {
        (**self).read(p)
    }
}

/// A byte slice as a reader (Go `bytes.Reader` / `strings.Reader`): the
/// bytes, then `Eof`.
#[derive(Debug, Clone)]
pub struct SliceReader<'a> {
    data: &'a [u8],
}

impl<'a> SliceReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        SliceReader { data }
    }
}

impl GoReader for SliceReader<'_> {
    fn read(&mut self, p: &mut [u8]) -> (usize, Option<ReadError>) {
        if self.data.is_empty() {
            return (0, Some(ReadError::Eof));
        }
        let n = p.len().min(self.data.len());
        let (head, tail) = self.data.split_at(n);
        if let Some(dst) = p.get_mut(..n) {
            dst.copy_from_slice(head);
        }
        self.data = tail;
        (n, None)
    }
}

/// Go `io.LimitedReader` (io/io.go:467).
#[derive(Debug)]
pub struct LimitReader<R> {
    r: R,
    n: u64,
}

impl<R: GoReader> LimitReader<R> {
    /// Go `io.LimitReader(r, n)` (a negative Go limit is 0 here).
    pub fn new(r: R, n: u64) -> Self {
        LimitReader { r, n }
    }
}

impl<R: GoReader> GoReader for LimitReader<R> {
    fn read(&mut self, p: &mut [u8]) -> (usize, Option<ReadError>) {
        if self.n == 0 {
            return (0, Some(ReadError::Eof));
        }
        let max = usize::try_from(self.n).unwrap_or(usize::MAX);
        let p = if p.len() > max {
            p.get_mut(..max).unwrap_or_default()
        } else {
            p
        };
        let (n, err) = self.r.read(p);
        self.n = self.n.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
        (n, err)
    }
}

/// Go `http.maxBytesReader` (request.go:1226).
#[derive(Debug)]
pub struct MaxBytesReader<R> {
    r: R,
    /// max bytes initially, for MaxBytesError
    i: u64,
    /// max bytes remaining
    n: u64,
    /// sticky error
    err: Option<ReadError>,
    /// Go's `requestTooLarge()` was called.
    hit: bool,
}

impl<R: GoReader> MaxBytesReader<R> {
    /// Go `http.MaxBytesReader(w, r, n)` (a negative Go limit is 0 here).
    pub fn new(r: R, n: u64) -> Self {
        MaxBytesReader {
            r,
            i: n,
            n,
            err: None,
            hit: false,
        }
    }

    /// Whether the limit was hit (Go's `requestTooLarge`, which makes the
    /// server close the connection after the reply).
    pub fn limit_hit(&self) -> bool {
        self.hit
    }

    /// The limit it was made with (Go `MaxBytesError.Limit`).
    pub fn limit(&self) -> u64 {
        self.i
    }
}

impl<R: GoReader> GoReader for MaxBytesReader<R> {
    fn read(&mut self, p: &mut [u8]) -> (usize, Option<ReadError>) {
        if let Some(e) = &self.err {
            return (0, Some(e.clone()));
        }
        if p.is_empty() {
            return (0, None);
        }
        // If they asked for a 32KB byte read but only 5 bytes are
        // remaining, no need to read 32KB. 6 bytes will answer the
        // question of the whether we hit the limit or go past it.
        // 0 < len(p) < 2^63
        let want = usize::try_from(self.n.saturating_add(1)).unwrap_or(usize::MAX);
        let p = if p.len() > want {
            p.get_mut(..want).unwrap_or_default()
        } else {
            p
        };
        let (n, err) = self.r.read(p);
        let n64 = u64::try_from(n).unwrap_or(u64::MAX);
        if n64 <= self.n {
            self.n = self.n.saturating_sub(n64);
            self.err = err.clone();
            return (n, err);
        }
        let n = usize::try_from(self.n).unwrap_or(usize::MAX);
        self.n = 0;
        // The server code and client code both use maxBytesReader. This
        // "requestTooLarge" check is only used by the server code.
        self.hit = true;
        let e = ReadError::Other(MAX_BYTES_ERROR.to_string());
        self.err = Some(e.clone());
        (n, Some(e))
    }
}

/// Go `io.ReadAll` (io/io.go:709): everything until `Eof` (not an error)
/// or the first other error, returned with the bytes read so far.
pub fn read_all<R: GoReader + ?Sized>(r: &mut R) -> (Vec<u8>, Option<ReadError>) {
    let mut b: Vec<u8> = Vec::with_capacity(512);
    let mut chunk = vec![0u8; 512];
    loop {
        // Go reads into b[len(b):cap(b)]; its size only shapes the reads.
        let room = b.capacity().saturating_sub(b.len()).max(1);
        if chunk.len() < room {
            chunk.resize(room, 0);
        }
        let buf = chunk.get_mut(..room).unwrap_or_default();
        let (n, err) = r.read(buf);
        b.extend_from_slice(buf.get(..n).unwrap_or_default());
        match err {
            Some(ReadError::Eof) => return (b, None),
            Some(e) => return (b, Some(e)),
            None => {}
        }
        if b.len() == b.capacity() {
            b.reserve(1);
        }
    }
}
