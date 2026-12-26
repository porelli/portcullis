//! read.go: the log port's reads (contract §20.10) and the generation
//! file. Blocking file I/O: callers run it on tokio's blocking pool.
//!
//! - [`read`] = `Read(path, cur, from, limit, maxBytes)`: from the cursor
//!   (exclusive; expired when its generation isn't the log's or its offset
//!   isn't a line start) or the first line at or after `from` (a binary
//!   search on the lines' time prefixes, [`seek_time`]), only complete
//!   lines [`super::parse_line`] accepts, as they are on disk, at most
//!   `limit` lines and `max_bytes` bytes. Lines longer than 64 KiB (with
//!   the newline) are skipped; a last line without a newline is torn and
//!   never served.
//! - The generation file `<log>.gen`: `{"token":"<32 hex>","ino":<inode>}`
//!   ([`write_gen`], [`read_gen`]); a reader never pairs a file with the
//!   token of another inode.
//!
//! Go's `bufio.Reader` of 64 KiB over an `io.SectionReader` is
//! [`LineReader`] (the same line bound and torn-line rule). Pinned by
//! `tests/vectors/oracle/read_pages.json.gz`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gocompat::gotime::{self, Time};
use gocompat::json::{Any, DecodeOpts, Decoder, Value};

use super::cursor::{valid_gen, Cursor};
use super::log::{chown_group, FILE_MODE};
use super::wire::parse_line;

/// `maxLine`: a line is at most 13 fields of 512 bytes JSON-escaped, plus
/// its keys; longer is not a line the gate wrote: skipped.
pub const MAX_LINE: usize = 64 << 10;
/// `searchWindow`: the binary search stops at this range, then scans.
pub const SEARCH_WINDOW: i64 = 64 << 10;

/// `O_NOFOLLOW | O_NONBLOCK` of the target (Go's `syscall` constants).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const NOFOLLOW_NONBLOCK: i32 = 0o400_000 | 0o4000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const NOFOLLOW_NONBLOCK: i32 = 0o100_000 | 0o4000;
#[cfg(target_os = "macos")]
const NOFOLLOW_NONBLOCK: i32 = 0x0100 | 0x0004;
#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos"
)))]
compile_error!(
    "accesslog::read knows O_NOFOLLOW / O_NONBLOCK of linux amd64 / arm64 and macOS only"
);

/// `ErrCursorExpired` (410), `ErrGenUnknown` (503), anything else (500).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    CursorExpired,
    GenUnknown,
    Io(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::CursorExpired => f.write_str("cursor_expired"),
            ReadError::GenUnknown => f.write_str("access log generation unknown"),
            ReadError::Io(e) => write!(f, "access log: {e}"),
        }
    }
}

/// One log port answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    pub body: Vec<u8>,
    pub next: Cursor,
    /// A cut stopped it while another line was there.
    pub truncated: bool,
}

/// `GenPath`.
pub fn gen_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".gen");
    PathBuf::from(p)
}

fn open_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW_NONBLOCK)
        .open(path)
}

/// `writeGen`: a new random generation for the log at `path`
/// (atomically, 0640, the group as the log's; `group < 0` leaves it).
pub fn write_gen(path: &Path, group: i64) -> io::Result<()> {
    write_gen_with(path, group, &chown_group)
}

pub(crate) fn write_gen_with(
    path: &Path,
    group: i64,
    chown: &(dyn Fn(&Path, i64) -> io::Result<()> + Send + Sync),
) -> io::Result<()> {
    let ino = std::fs::symlink_metadata(path)?.ino();
    let mut tok = [0u8; 16];
    getrandom::fill(&mut tok).map_err(|_| io::Error::other("random source failed"))?;
    let token = hex_lower(&tok);
    let doc = format!("{{\"token\":\"{token}\",\"ino\":{ino}}}");
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let (tmp_path, mut tmp) = create_temp(dir, ".gen-", ".tmp")?;
    let res = (|| {
        tmp.write_all(doc.as_bytes())?;
        tmp.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))?;
        if group >= 0 {
            chown(&tmp_path, group)?;
        }
        drop(tmp);
        std::fs::rename(&tmp_path, gen_path(path))
    })();
    // Go's deferred os.Remove(tmp): a no-op once renamed.
    let _ = std::fs::remove_file(&tmp_path);
    res
}

/// Lowercase hex.
pub(crate) fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `os.CreateTemp(dir, prefix + "*" + suffix)`: a new file, 0600,
/// exclusive, with a random name.
pub(crate) fn create_temp(dir: &Path, prefix: &str, suffix: &str) -> io::Result<(PathBuf, File)> {
    for _ in 0..10_000 {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).map_err(|_| io::Error::other("random source failed"))?;
        let p = dir.join(format!("{prefix}{}{suffix}", hex_lower(&r)));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
        {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("createtemp: too many collisions"))
}

/// `ReadGen`: the token of the log at `path`; an error when the
/// generation file is missing, malformed or names another file.
pub fn read_gen(path: &Path) -> Result<String, ReadError> {
    let ino = std::fs::symlink_metadata(path)
        .map_err(|e| ReadError::Io(e.to_string()))?
        .ino();
    read_gen_for(path, ino)
}

fn read_gen_for(path: &Path, ino: u64) -> Result<String, ReadError> {
    let Ok(f) = open_nofollow(&gen_path(path)) else {
        return Err(ReadError::GenUnknown);
    };
    // io.LimitReader(f, 4096) under json.NewDecoder(...).Decode(&g):
    // stdlib mode, unknown keys allowed, the first value only.
    let mut b = Vec::with_capacity(4096);
    if f.take(4096).read_to_end(&mut b).is_err() {
        return Err(ReadError::GenUnknown);
    }
    gocompat::go_struct! {
        decode:
        /// read.go's `genFile` (`Ino` a Go uint64: a JSON integer in range).
        #[derive(Default)]
        struct GenFile: "accesslog.genFile", "genFile" {
            token: String => "token",
            ino: Any => "ino",
        }
    }
    let mut g = GenFile::default();
    let mut d = Decoder::new(&b, DecodeOpts::default());
    if d.decode(&mut g).is_err() || !valid_gen(g.token.as_bytes()) {
        return Err(ReadError::GenUnknown);
    }
    let got = match &g.ino.0 {
        Value::Number(n) => {
            let s = n.as_str();
            if s.bytes().all(|c| c.is_ascii_digit()) {
                s.parse::<u64>().ok()
            } else {
                None
            }
        }
        // A JSON null leaves Go's uint64 at 0.
        Value::Null => Some(0),
        _ => None,
    };
    if got != Some(ino) {
        return Err(ReadError::GenUnknown);
    }
    Ok(g.token)
}

#[cfg(not(feature = "test-hooks"))]
fn gen_wait() -> Duration {
    Duration::from_secs(1)
}

#[cfg(feature = "test-hooks")]
static GEN_WAIT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1000);

#[cfg(feature = "test-hooks")]
fn gen_wait() -> Duration {
    Duration::from_millis(GEN_WAIT_MS.load(std::sync::atomic::Ordering::SeqCst))
}

/// Test hooks: read.go's `genWait` (a Go test `var`).
#[cfg(feature = "test-hooks")]
pub fn set_gen_wait_for_tests(d: Duration) {
    GEN_WAIT_MS.store(
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
        std::sync::atomic::Ordering::SeqCst,
    );
}

/// Go's `io.ReaderAt`.
pub trait ReadAt {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize>;
}

impl ReadAt for File {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        loop {
            match FileExt::read_at(self, buf, off) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => return r,
            }
        }
    }
}

impl ReadAt for [u8] {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        let off = usize::try_from(off).unwrap_or(usize::MAX);
        let src = self.get(off..).unwrap_or_default();
        let n = src.len().min(buf.len());
        if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
            d.copy_from_slice(s);
        }
        Ok(n)
    }
}

/// What [`LineReader::read_line`] ended on.
#[derive(Debug)]
pub enum LineEnd {
    /// The section's end without a newline (a torn line, never served).
    Eof,
    Io(io::Error),
}

/// `bufio.NewReaderSize(io.NewSectionReader(r, off, n), maxLine)` with
/// read.go's `readLine`.
pub struct LineReader<'a, R: ReadAt + ?Sized> {
    r: &'a R,
    pos: u64,
    end: u64,
    buf: Vec<u8>,
    start: usize,
    len: usize,
}

impl<'a, R: ReadAt + ?Sized> LineReader<'a, R> {
    pub fn new(r: &'a R, off: i64, n: i64) -> Self {
        let pos = u64::try_from(off.max(0)).unwrap_or(0);
        LineReader {
            r,
            pos,
            end: pos.saturating_add(u64::try_from(n.max(0)).unwrap_or(0)),
            buf: vec![0; MAX_LINE],
            start: 0,
            len: 0,
        }
    }

    /// `readLine`: one `\n`-terminated line (without it) and the bytes it
    /// used; a line longer than the buffer is consumed and returned as
    /// None.
    pub fn read_line(&mut self) -> Result<(Option<Vec<u8>>, i64), LineEnd> {
        let mut long = false;
        let mut used: i64 = 0;
        loop {
            let window = self
                .buf
                .get(self.start..self.start.saturating_add(self.len))
                .unwrap_or_default();
            if let Some(i) = window.iter().position(|&c| c == b'\n') {
                let line = window.get(..i).unwrap_or_default().to_vec();
                let n = i.saturating_add(1);
                self.start = self.start.saturating_add(n);
                self.len = self.len.saturating_sub(n);
                used = used.saturating_add(i64::try_from(n).unwrap_or(i64::MAX));
                return Ok((if long { None } else { Some(line) }, used));
            }
            if self.len >= self.buf.len() {
                // bufio.ErrBufferFull: the line is longer than the buffer.
                long = true;
                used = used.saturating_add(i64::try_from(self.len).unwrap_or(i64::MAX));
                self.start = 0;
                self.len = 0;
                continue;
            }
            // fill: slide to the front, one read into the room.
            self.buf
                .copy_within(self.start..self.start.saturating_add(self.len), 0);
            self.start = 0;
            let room = self
                .end
                .saturating_sub(self.pos)
                .min(u64::try_from(self.buf.len().saturating_sub(self.len)).unwrap_or(0));
            let room = usize::try_from(room).unwrap_or(0);
            if room == 0 {
                return Err(LineEnd::Eof);
            }
            let dst = self
                .buf
                .get_mut(self.len..self.len.saturating_add(room))
                .unwrap_or_default();
            match self.r.read_at(dst, self.pos) {
                Ok(0) => return Err(LineEnd::Eof),
                Ok(n) => {
                    self.len = self.len.saturating_add(n);
                    self.pos = self.pos.saturating_add(u64::try_from(n).unwrap_or(0));
                }
                Err(e) => return Err(LineEnd::Io(e)),
            }
        }
    }
}

fn one_byte_at<R: ReadAt + ?Sized>(f: &R, off: i64) -> Option<u8> {
    let off = u64::try_from(off).ok()?;
    let mut one = [0u8; 1];
    match f.read_at(&mut one, off) {
        Ok(1) => Some(one[0]),
        _ => None,
    }
}

/// `holds`: off is inside the file and right after a newline (or 0).
fn holds<R: ReadAt + ?Sized>(f: &R, off: i64, size: i64) -> bool {
    if off == 0 {
        return true;
    }
    if off > size {
        return false;
    }
    one_byte_at(f, off.saturating_sub(1)) == Some(b'\n')
}

/// `timePrefix`: a line's time from its `{"time":"<RFC 3339 UTC>"` prefix.
fn time_prefix(line: &[u8]) -> Option<&[u8]> {
    const HEAD: &[u8] = b"{\"time\":\"";
    const N: usize = HEAD.len() + "2006-01-02T15:04:05Z".len();
    if line.len() < N.saturating_add(1)
        || !line.starts_with(HEAD)
        || line.get(N) != Some(&b'"')
        || line.get(N.saturating_sub(1)) != Some(&b'Z')
    {
        return None;
    }
    line.get(HEAD.len()..N)
}

/// `lineAfter`: the first line starting after off-1 that has a time
/// prefix, looking at most searchWindow bytes on: (its start, its time).
fn line_after<R: ReadAt + ?Sized>(f: &R, off: i64, size: i64) -> Option<(i64, Vec<u8>)> {
    let n = size
        .saturating_sub(off)
        .min(SEARCH_WINDOW.saturating_mul(2).saturating_add(64 << 10));
    let mut r = LineReader::new(f, off, n);
    let mut pos = off;
    if off > 0 && one_byte_at(f, off.saturating_sub(1)) != Some(b'\n') {
        // The line under off-1 is cut: skip to the next newline.
        let (_, used) = r.read_line().ok()?;
        pos = pos.saturating_add(used);
    }
    while pos.saturating_sub(off) <= SEARCH_WINDOW {
        let (raw, used) = r.read_line().ok()?;
        if let Some(ts) = raw.as_deref().and_then(time_prefix) {
            return Some((pos, ts.to_vec()));
        }
        pos = pos.saturating_add(used);
    }
    None
}

/// `seekTime`: the offset of the first line whose time is at or after t
/// (a binary search down to searchWindow, then a scan), else the end of
/// the complete lines.
pub fn seek_time<R: ReadAt + ?Sized>(f: &R, size: i64, t: Time) -> Result<i64, ReadError> {
    let key = gotime::format_rfc3339(t);
    let key = key.as_bytes();
    let (mut lo, mut hi) = (0i64, size);
    while hi.saturating_sub(lo) > SEARCH_WINDOW {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        match line_after(f, mid, size) {
            Some((p, ts)) if p < hi => {
                if ts.as_slice() >= key {
                    hi = p;
                } else {
                    lo = p;
                }
            }
            _ => hi = mid,
        }
    }
    let mut r = LineReader::new(f, lo, size.saturating_sub(lo));
    let mut pos = lo;
    loop {
        match r.read_line() {
            Err(LineEnd::Eof) => return Ok(pos),
            Err(LineEnd::Io(e)) => return Err(ReadError::Io(e.to_string())),
            Ok((raw, used)) => {
                if raw
                    .as_deref()
                    .and_then(time_prefix)
                    .is_some_and(|ts| ts >= key)
                {
                    return Ok(pos);
                }
                pos = pos.saturating_add(used);
            }
        }
    }
}

/// `Read`: see the module documentation. `from` = [`Time::ZERO`] is the
/// start. A missing log is an empty page (generation ""); a log that isn't
/// a regular file (a symlink included: never followed) is an error;
/// [`ReadError::GenUnknown`] when the generation file doesn't name the log
/// within genWait (1 s).
pub fn read(
    path: &Path,
    cur: Option<&Cursor>,
    from: Time,
    limit: usize,
    max_bytes: usize,
) -> Result<Page, ReadError> {
    let io_err = |e: io::Error| ReadError::Io(e.to_string());
    let deadline = Instant::now().checked_add(gen_wait());
    let (f, gen) = loop {
        let f = match open_nofollow(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if cur.is_some_and(|c| !c.gen.is_empty()) {
                    return Err(ReadError::CursorExpired);
                }
                let mut pg = Page::default();
                if let Some(c) = cur {
                    pg.next = c.clone();
                } else if !from.is_zero() {
                    pg.next.time = from.unix;
                }
                return Ok(pg);
            }
            Err(e) => return Err(io_err(e)),
            Ok(f) => f,
        };
        let st = f.metadata().map_err(io_err)?;
        if !st.file_type().is_file() {
            return Err(ReadError::Io("not a regular file".to_string()));
        }
        if let Ok(gen) = read_gen_for(path, st.ino()) {
            break (f, gen);
        }
        drop(f);
        if deadline.is_none_or(|d| Instant::now() > d) {
            return Err(ReadError::GenUnknown);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let size = i64::try_from(f.metadata().map_err(io_err)?.len()).unwrap_or(i64::MAX);
    let (start, t) = match cur {
        Some(c) => {
            if c.gen != gen || !holds(&f, c.off, size) {
                return Err(ReadError::CursorExpired);
            }
            (c.off, c.time)
        }
        None if !from.is_zero() => {
            let from = from.round_up_to_second();
            (seek_time(&f, size, from)?, from.unix)
        }
        None => (0, 0),
    };
    let mut pg = Page {
        body: Vec::new(),
        next: Cursor {
            gen: gen.clone(),
            off: start,
            time: t,
        },
        truncated: false,
    };
    let mut n = 0usize;
    let mut pos = start;
    let mut r = LineReader::new(&f, start, size.saturating_sub(start));
    loop {
        let (raw, used) = match r.read_line() {
            Err(LineEnd::Eof) => break,
            Err(LineEnd::Io(e)) => return Err(io_err(e)),
            Ok(x) => x,
        };
        pos = pos.saturating_add(used);
        let Some(raw) = raw else {
            pg.next.off = pos;
            continue;
        };
        let Ok(ln) = parse_line(&raw) else {
            pg.next.off = pos;
            continue;
        };
        if n >= limit || pg.body.len().saturating_add(raw.len()).saturating_add(1) > max_bytes {
            pg.truncated = true;
            break;
        }
        pg.body.extend_from_slice(&raw);
        pg.body.push(b'\n');
        n = n.saturating_add(1);
        pg.next = Cursor {
            gen: gen.clone(),
            off: pos,
            time: ln.time.unix,
        };
    }
    Ok(pg)
}
