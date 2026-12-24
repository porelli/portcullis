//! The tee: one client connection proxied to the same port of the Go
//! enroll, byte for byte.
//!
//! Every byte the client sends is written to Go as it arrives, and every
//! byte Go writes is written to the client as it arrives: Go's status,
//! header lines in their order, body, chunk framing, interim 100s,
//! keep-alive and close are Go's own, and so are its timing rules
//! (`ReadHeaderTimeout`). A copy of both streams goes to the observer
//! ([`super::http1`]), which pairs each request with Go's answer and hands
//! the pair to the comparison BEFORE the answer's last bytes go to the
//! client: whatever the client does next is compared after it. Anything the
//! observer can't frame only ends the comparison on that connection.
//!
//! When Go's side ends (Go closed, or stopped reading), the client's write
//! side is shut after Go's last byte, and the client's bytes are read and
//! dropped until the client's own end or [`LINGER`] (Go's
//! closeWriteAndWait): an early answer (a 413 in the middle of a body)
//! reaches the client instead of a reset.
//!
//! # Memory
//!
//! The observer never awaits and never holds more than it may:
//!
//! - a request is observed up to [`REQ_CAP`] bytes (Go's own head limit +
//!   enroll's largest request body), an answer up to [`RESP_CAP`]; a
//!   message over its cap ends the observation of its connection (counted
//!   "over the size caps"), and what was buffered is zeroed and released;
//! - request heads are framed by a scan that copies nothing but the method
//!   and target; an answer's header lines are copied (at most Go's 500,
//!   [`http1::MAX_HEADER_LINES`]) and charged to the budget with the answer;
//! - every byte the observers, the queued pairs and the comparison hold is
//!   leased from one [`Budget`] (default [`DEFAULT_BUDGET`]); a lease the
//!   budget refuses drops that observation (counted), never the bytes'
//!   forwarding;
//! - the queue holds at most `QUEUE` pairs (`try_send`: a full queue drops
//!   the pair, counted).
//!
//! Outside the budget: each connection's fixed state (two [`CHUNK`]
//! buffers and its bookkeeping, about 10 KiB: some 30 MiB at the 3 × 1024
//! connection cap), and the copies one answer parse makes before its lease
//! is taken (bounded by the answer buffer it parses, itself leased).
//!
//! Every per-read cost is proportional to the new bytes: the head's end is
//! found by one pass ([`http1::ends_line`]), a chunked answer is walked
//! incrementally ([`http1::ChunkWalk`]), consumed bytes leave the buffer by
//! an offset ([`ZBuf::drop_front`]), and each message is parsed once.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Notify};
use zeroize::Zeroizing;

use super::compare::Answer;
use super::http1::{self, Parse, Until};
use super::Sink;

/// Connecting to Go.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an unreachable Go's client gets to send its request head.
const HEAD_WAIT: Duration = Duration::from_secs(10);
/// The answer when Go can't be reached.
pub const UNREACHABLE: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 21\r\nConnection: close\r\n\r\nupstream unreachable\n";

/// The largest request head observed: Go's read limit for a head
/// (`DefaultMaxHeaderBytes` + 4096, gocompat `INITIAL_READ_LIMIT`); a
/// longer one gets Go's 431.
pub const REQ_HEAD_CAP: usize = (1 << 20) + 4096;
/// The largest request body observed: enroll's largest strict body limit,
/// PUT /internal/ssh-roles' 512 KiB (`SSH_MAX_ROLE_BODY`; the other action
/// bodies are 64 KiB, an invite's 4096 bytes). Larger bodies (only the
/// token form's generic 10 MiB `ParseForm` limit allows one; Keycloak's
/// are about 1 KiB) are not compared.
pub const REQ_BODY_CAP: usize = 512 << 10;
/// The largest request observed (head + body).
pub const REQ_CAP: usize = REQ_HEAD_CAP + REQ_BODY_CAP;
/// The largest answer observed (head + framed body): Go's largest answer
/// is GET /internal/certificates' list, about 250 bytes a certificate, so
/// 1 MiB is some 4000 certificates; pages and JSON answers are a few KiB.
pub const RESP_CAP: usize = 1 << 20;
/// The bytes all observation may hold at once (pending requests and
/// answers, queued pairs, the comparison's copies): 8 MiB, 1/16 of
/// enroll's `mem_limit: 128m`, room for five maximal requests at once and
/// hundreds of real ones.
pub const DEFAULT_BUDGET: usize = 8 << 20;
/// What a pending request's bookkeeping is counted as, besides its bytes
/// (a pipelining client can't queue unaccounted ones).
const SLOT_OVERHEAD: usize = 256;
/// The forwarding buffer per direction (Go's bufio size): 3 listeners ×
/// 1024 connections × 2 × 4 KiB = 24 MiB at the connection cap.
const CHUNK: usize = 4096;
/// The shortest time between two "not compared" summary lines.
const NOTE_EVERY: Duration = Duration::from_secs(10);

/// Why an observation was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// A request or answer over its cap.
    Oversize,
    /// The memory budget was full.
    Budget,
    /// Not framed: a chunked request, an answer without a request, an
    /// answer the observer can't frame.
    Unframed,
    /// The comparison queue was full.
    QueueFull,
    /// Rust's own loopback listener can't be reached (it stopped).
    RustDown,
    /// The comparison itself failed (a panic in Rust's code; caught).
    Failed,
    /// Go reset a connection (not a drop of a comparison: the client got
    /// Go's bytes and a close, the reset is counted here).
    UpstreamReset,
}

impl Why {
    fn text(self) -> &'static str {
        match self {
            Why::Oversize => "a request or answer over the size caps",
            Why::Budget => "the memory budget is full",
            Why::Unframed => "a message the observer can't frame",
            Why::QueueFull => "the comparison queue is full",
            Why::RustDown => "Rust's own listener can't be reached",
            Why::Failed => "the comparison failed",
            Why::UpstreamReset => "Go reset a connection (the client got its bytes and a close)",
        }
    }
}

/// The "not compared" counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    pub oversize: u64,
    pub over_budget: u64,
    pub unframed: u64,
    pub queue_full: u64,
    pub rust_down: u64,
    pub failed: u64,
    pub upstream_reset: u64,
}

/// The observation's memory budget and counters (module doc).
pub struct Budget {
    cap: usize,
    held: AtomicUsize,
    peak: AtomicUsize,
    oversize: AtomicU64,
    over_budget: AtomicU64,
    unframed: AtomicU64,
    queue_full: AtomicU64,
    rust_down: AtomicU64,
    failed: AtomicU64,
    upstream_reset: AtomicU64,
    last_note: Mutex<Option<Instant>>,
}

impl Budget {
    pub fn new(cap: usize) -> Arc<Budget> {
        Arc::new(Budget {
            cap,
            held: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            oversize: AtomicU64::new(0),
            over_budget: AtomicU64::new(0),
            unframed: AtomicU64::new(0),
            queue_full: AtomicU64::new(0),
            rust_down: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            upstream_reset: AtomicU64::new(0),
            last_note: Mutex::new(None),
        })
    }

    /// The bytes held now.
    pub fn held(&self) -> usize {
        self.held.load(Ordering::SeqCst)
    }

    /// The most bytes ever held at once.
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    pub fn counts(&self) -> Counts {
        Counts {
            oversize: self.oversize.load(Ordering::SeqCst),
            over_budget: self.over_budget.load(Ordering::SeqCst),
            unframed: self.unframed.load(Ordering::SeqCst),
            queue_full: self.queue_full.load(Ordering::SeqCst),
            rust_down: self.rust_down.load(Ordering::SeqCst),
            failed: self.failed.load(Ordering::SeqCst),
            upstream_reset: self.upstream_reset.load(Ordering::SeqCst),
        }
    }

    fn reserve(&self, n: usize) -> bool {
        let mut cur = self.held.load(Ordering::SeqCst);
        loop {
            let Some(next) = cur.checked_add(n).filter(|&x| x <= self.cap) else {
                return false;
            };
            match self
                .held
                .compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => {
                    self.peak.fetch_max(next, Ordering::SeqCst);
                    return true;
                }
                Err(now) => cur = now,
            }
        }
    }

    fn release(&self, n: usize) {
        let _ = self
            .held
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |h| {
                Some(h.saturating_sub(n))
            });
    }

    /// Counts a dropped observation; a summary line (counts only, never
    /// request data) at most every [`NOTE_EVERY`].
    pub fn note(&self, why: Why, sink: &Sink) {
        let c = match why {
            Why::Oversize => &self.oversize,
            Why::Budget => &self.over_budget,
            Why::Unframed => &self.unframed,
            Why::QueueFull => &self.queue_full,
            Why::RustDown => &self.rust_down,
            Why::Failed => &self.failed,
            Why::UpstreamReset => &self.upstream_reset,
        };
        c.fetch_add(1, Ordering::SeqCst);
        let now = Instant::now();
        {
            let mut last = self.last_note.lock().unwrap_or_else(|e| e.into_inner());
            if last.is_some_and(|t| now.saturating_duration_since(t) < NOTE_EVERY) {
                return;
            }
            *last = Some(now);
        }
        let n = self.counts();
        sink(&format!(
            "shadow: not compared: {} (since start: {} over the size caps, {} over the memory budget, {} not framed, {} queue full, {} Rust unreachable, {} failed, {} upstream resets; {} of {} bytes held)",
            why.text(),
            n.oversize,
            n.over_budget,
            n.unframed,
            n.queue_full,
            n.rust_down,
            n.failed,
            n.upstream_reset,
            self.held(),
            self.cap
        ));
    }
}

/// Bytes leased from a [`Budget`], given back when dropped.
pub struct Lease {
    budget: Arc<Budget>,
    n: usize,
}

impl Lease {
    pub fn none(b: &Arc<Budget>) -> Lease {
        Lease {
            budget: b.clone(),
            n: 0,
        }
    }

    pub fn take(b: &Arc<Budget>, n: usize) -> Option<Lease> {
        b.reserve(n).then(|| Lease {
            budget: b.clone(),
            n,
        })
    }

    /// Grows or shrinks the lease to `n` (growing can be refused).
    fn resize(&mut self, n: usize) -> bool {
        if n <= self.n {
            self.budget.release(self.n.saturating_sub(n));
            self.n = n;
            true
        } else if self.budget.reserve(n.saturating_sub(self.n)) {
            self.n = n;
            true
        } else {
            false
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.budget.release(self.n);
    }
}

/// Bytes with their lease (zeroed and given back when dropped).
pub struct Held {
    buf: Zeroizing<Vec<u8>>,
    _lease: Lease,
}

impl Held {
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }
}

/// A capped, leased, zeroizing buffer: growing copies into a new
/// allocation and zeroes the old one. Consumed bytes are dropped from the
/// front by moving a start offset; the live bytes are moved down (and the
/// vacated tail zeroed) only once the consumed part is at least half the
/// buffer, so the copies cost O(bytes consumed) in all.
pub struct ZBuf {
    buf: Zeroizing<Vec<u8>>,
    /// Where the live bytes start.
    off: usize,
    lease: Lease,
    limit: usize,
}

impl ZBuf {
    pub fn new(b: &Arc<Budget>, limit: usize) -> ZBuf {
        ZBuf {
            buf: Zeroizing::new(Vec::new()),
            off: 0,
            lease: Lease::none(b),
            limit,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        self.buf.get(self.off..).unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.buf.len().saturating_sub(self.off)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Moves the live bytes to the front and zeroes what they leave.
    fn compact(&mut self) {
        if self.off == 0 {
            return;
        }
        let live = self.len();
        self.buf.copy_within(self.off.., 0);
        if let Some(tail) = self.buf.get_mut(live..) {
            tail.fill(0);
        }
        self.buf.truncate(live);
        self.off = 0;
    }

    pub fn extend(&mut self, data: &[u8]) -> Result<(), Why> {
        let need = self.len().checked_add(data.len()).ok_or(Why::Oversize)?;
        if need > self.limit {
            return Err(Why::Oversize);
        }
        if self.buf.len().saturating_add(data.len()) > self.buf.capacity() {
            self.compact();
        }
        if need > self.buf.capacity() {
            let cap = need
                .max(self.buf.capacity().saturating_mul(2))
                .min(self.limit);
            if !self.lease.resize(cap) {
                return Err(Why::Budget);
            }
            let mut n = Zeroizing::new(Vec::with_capacity(cap));
            n.extend_from_slice(&self.buf);
            self.buf = n;
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Drops the first `n` live bytes (all of them: the buffer is zeroed
    /// and given back).
    pub fn drop_front(&mut self, n: usize) {
        self.off = self.off.saturating_add(n).min(self.buf.len());
        if self.is_empty() {
            self.clear();
        } else if self.off >= self.buf.len() / 2 {
            self.compact();
        }
    }

    /// Live bytes `from..to` as their own leased copy (None: the budget is
    /// full), then everything before `to` dropped.
    fn split_front(&mut self, from: usize, to: usize) -> Option<Held> {
        // All of it: the buffer itself moves (no second copy at once).
        if from == 0 && to >= self.len() {
            return Some(self.take_all());
        }
        let part = self.as_slice().get(from..to).unwrap_or_default();
        let held = Lease::take(&self.lease.budget, part.len()).map(|l| Held {
            buf: Zeroizing::new(part.to_vec()),
            _lease: l,
        });
        self.drop_front(to);
        held
    }

    /// Everything, as one leased value (the buffer is left empty).
    fn take_all(&mut self) -> Held {
        self.compact();
        let buf = std::mem::replace(&mut self.buf, Zeroizing::new(Vec::new()));
        let empty = Lease::none(&self.lease.budget);
        let lease = std::mem::replace(&mut self.lease, empty);
        Held { buf, _lease: lease }
    }

    /// Zeroes and gives back everything.
    pub fn clear(&mut self) {
        self.buf = Zeroizing::new(Vec::new());
        self.off = 0;
        let _ = self.lease.resize(0);
    }
}

/// A line due at most every [`NOTE_EVERY`] (a flood can't fill the log).
pub struct Every {
    last: Mutex<Option<Instant>>,
    n: AtomicU64,
}

impl Every {
    pub const fn new() -> Every {
        Every {
            last: Mutex::new(None),
            n: AtomicU64::new(0),
        }
    }

    /// Counts one; Some(how many since the last line, this one included)
    /// when a line is due.
    pub fn due(&self) -> Option<u64> {
        self.n.fetch_add(1, Ordering::SeqCst);
        let now = Instant::now();
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| now.saturating_duration_since(t) < NOTE_EVERY) {
            return None;
        }
        *last = Some(now);
        Some(self.n.swap(0, Ordering::SeqCst))
    }
}

impl Default for Every {
    fn default() -> Every {
        Every::new()
    }
}

/// Finds where an answer ends as its bytes arrive, each byte looked at
/// about once: the head's end ([`http1::ends_line`]), then its framing
/// (a length, a chunked walk, the connection's end). Only a whole answer
/// is parsed (once).
#[derive(Default)]
pub struct Framer {
    scan: usize,
    until: Option<Until>,
    walk: Option<http1::ChunkWalk>,
}

impl Framer {
    /// Whether `buf` holds a whole answer (or one the full parse refuses);
    /// Err: over [`RESP_CAP`] by its head.
    pub fn ready(&mut self, buf: &[u8], method: &[u8], eof: bool) -> Result<bool, Why> {
        loop {
            match self.until {
                None => {
                    if !eof && !http1::ends_line(buf, &mut self.scan) {
                        return Ok(false);
                    }
                    match http1::response_head(buf, method) {
                        Parse::Done(p) => {
                            match p.until {
                                Until::At(e) if e > RESP_CAP => return Err(Why::Oversize),
                                Until::Chunked(start) => {
                                    self.walk = Some(http1::ChunkWalk::new(start));
                                }
                                _ => {}
                            }
                            self.until = Some(p.until);
                        }
                        Parse::Need if !eof => return Ok(false),
                        Parse::Need | Parse::Broken => return Ok(true),
                    }
                }
                Some(Until::At(e)) => return Ok(eof || buf.len() >= e),
                Some(Until::Chunked(_)) => {
                    if eof {
                        return Ok(true);
                    }
                    return Ok(!matches!(
                        self.walk.as_mut().map(|w| w.advance(buf)),
                        Some(Parse::Need)
                    ));
                }
                Some(Until::Close) => return Ok(eof),
            }
        }
    }

    /// After an answer: the next one starts at the buffer's front.
    pub fn reset(&mut self) {
        *self = Framer::default();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fill {
    Arriving,
    Done,
    Taken,
    Abandoned,
}

/// One request as observed (its body may still be arriving).
pub struct Slot {
    st: Mutex<SlotState>,
    ready: Notify,
}

struct SlotState {
    raw: Option<Held>,
    method: Vec<u8>,
    target: Zeroizing<Vec<u8>>,
    fill: Fill,
    _lease: Lease,
}

/// What the comparison gets of a complete request.
pub struct Request {
    pub raw: Held,
    pub method: Vec<u8>,
    pub target: Zeroizing<Vec<u8>>,
}

/// Why a request isn't there for the comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    /// Dropped by the observer (already counted).
    Abandoned,
    /// Not complete within the wait.
    Timeout,
}

impl Slot {
    fn new(method: Vec<u8>, target: Zeroizing<Vec<u8>>, b: &Arc<Budget>) -> Option<Arc<Slot>> {
        let n = SLOT_OVERHEAD
            .saturating_add(method.len())
            .saturating_add(target.len());
        let lease = Lease::take(b, n)?;
        Some(Arc::new(Slot {
            st: Mutex::new(SlotState {
                raw: None,
                method,
                target,
                fill: Fill::Arriving,
                _lease: lease,
            }),
            ready: Notify::new(),
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SlotState> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn method(&self) -> Vec<u8> {
        self.lock().method.clone()
    }

    fn abandoned(&self) -> bool {
        self.lock().fill == Fill::Abandoned
    }

    fn finish(&self, raw: Held) {
        {
            let mut st = self.lock();
            if st.fill == Fill::Arriving {
                st.raw = Some(raw);
                st.fill = Fill::Done;
            }
        }
        self.ready.notify_waiters();
    }

    /// Dropped by the observer: its bytes are given back at once.
    fn abandon(&self) {
        {
            let mut st = self.lock();
            if st.fill != Fill::Taken {
                st.raw = None;
                st.fill = Fill::Abandoned;
            }
        }
        self.ready.notify_waiters();
    }

    /// The whole request, once all of it arrived (taken: one comparison).
    pub async fn complete(&self, wait: Duration) -> Result<Request, Missing> {
        let deadline = tokio::time::Instant::now()
            .checked_add(wait)
            .ok_or(Missing::Timeout)?;
        loop {
            let notified = self.ready.notified();
            {
                let mut st = self.lock();
                match st.fill {
                    Fill::Done => {
                        st.fill = Fill::Taken;
                        let Some(raw) = st.raw.take() else {
                            return Err(Missing::Abandoned);
                        };
                        return Ok(Request {
                            raw,
                            method: st.method.clone(),
                            target: st.target.clone(),
                        });
                    }
                    Fill::Taken | Fill::Abandoned => return Err(Missing::Abandoned),
                    Fill::Arriving => {}
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(Missing::Timeout);
            }
        }
    }
}

/// A request and Go's answer (None: Go closed without one).
pub struct Item {
    pub listener: &'static str,
    pub port: u16,
    pub req: Arc<Slot>,
    pub go: Option<Answer>,
    /// The answer's bytes.
    pub lease: Option<Lease>,
    /// When Go's answer was complete (or Go closed without one): the
    /// replay lag is measured from here.
    pub go_done: Instant,
}

/// One listener's tee settings.
pub struct Tee {
    pub listener: &'static str,
    pub port: u16,
    /// Go's `host:port` for this listener.
    pub upstream: String,
    pub items: mpsc::Sender<Item>,
    pub sink: Sink,
    pub budget: Arc<Budget>,
    /// Whether Go may be at an address of this host (tests only: in
    /// production that would be the shadow itself, a loop).
    pub local_ok: bool,
    /// The upstream's addresses as last looked up, and when.
    resolved: Mutex<Option<(Vec<SocketAddr>, Instant)>>,
    unreachable: Every,
}

/// How long a looked-up upstream address is used before it is looked up
/// again (a connect failure looks it up again at once).
const RESOLVE_TTL: Duration = Duration::from_secs(5);

/// Whether `ip` is this host's own (loopback, unspecified, or an address
/// a socket can bind here).
pub fn is_local(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified() || std::net::UdpSocket::bind((ip, 0)).is_ok()
}

impl Tee {
    pub fn new(
        listener: &'static str,
        port: u16,
        upstream: String,
        items: mpsc::Sender<Item>,
        sink: Sink,
        budget: Arc<Budget>,
        local_ok: bool,
    ) -> Tee {
        Tee {
            listener,
            port,
            upstream,
            items,
            sink,
            budget,
            local_ok,
            resolved: Mutex::new(None),
            unreachable: Every::new(),
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Option<(Vec<SocketAddr>, Instant)>> {
        self.resolved.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Go's addresses: the cached ones while fresh (true: from the cache),
    /// else looked up (this host's own addresses left out).
    async fn addrs(&self, fresh: bool) -> (Vec<SocketAddr>, bool) {
        if !fresh {
            if let Some((a, t)) = self.cache().as_ref() {
                if t.elapsed() < RESOLVE_TTL {
                    return (a.clone(), true);
                }
            }
        }
        let found: Vec<SocketAddr> = match tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::lookup_host(self.upstream.as_str()),
        )
        .await
        {
            Ok(Ok(it)) => it.filter(|a| self.local_ok || !is_local(a.ip())).collect(),
            _ => Vec::new(),
        };
        *self.cache() = (!found.is_empty()).then(|| (found.clone(), Instant::now()));
        (found, false)
    }

    /// A connection to Go; a cached address that fails is looked up again.
    async fn connect(&self) -> Option<TcpStream> {
        let mut fresh = false;
        loop {
            let (addrs, cached) = self.addrs(fresh).await;
            for a in &addrs {
                if let Ok(Ok(s)) =
                    tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(a)).await
                {
                    return Some(s);
                }
            }
            if !cached {
                return None;
            }
            fresh = true;
        }
    }
}

/// One connection's observation, shared by both directions.
struct Conn {
    killed: AtomicBool,
    pairing: Mutex<VecDeque<Arc<Slot>>>,
}

impl Conn {
    fn pairing(&self) -> std::sync::MutexGuard<'_, VecDeque<Arc<Slot>>> {
        self.pairing.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn killed(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }

    /// Ends the observation of this connection (counted once): every
    /// request still waiting for its answer is dropped.
    fn kill(&self, why: Why, tee: &Tee) {
        if self.killed.swap(true, Ordering::SeqCst) {
            return;
        }
        tee.budget.note(why, &tee.sink);
        let slots: Vec<Arc<Slot>> = self.pairing().drain(..).collect();
        for s in slots {
            s.abandon();
        }
    }
}

/// The request side's observer.
struct ReqObs {
    buf: ZBuf,
    /// The request being read: its slot, where it ends, whether a POST.
    current: Option<(Arc<Slot>, usize, bool)>,
    scan: usize,
    /// The last request was a POST: Go's server then discards up to four
    /// leading CR / LF bytes (after peeking four bytes) before the next
    /// one (server.go `numLeadingCRorLF`), and so does the observer.
    after_post: bool,
    dead: bool,
}

impl ReqObs {
    fn new(b: &Arc<Budget>) -> ReqObs {
        ReqObs {
            buf: ZBuf::new(b, REQ_CAP),
            current: None,
            scan: 0,
            after_post: false,
            dead: false,
        }
    }

    /// Takes in `b` (bytes the client sent). Each byte is scanned about
    /// once; a head is parsed once its end is in; a request's bytes are
    /// copied once, into its slot.
    fn feed(&mut self, b: &[u8], conn: &Conn, tee: &Tee) {
        if self.dead {
            return;
        }
        if conn.killed() {
            return self.stop();
        }
        if let Err(w) = self.buf.extend(b) {
            return self.kill(w, conn, tee);
        }
        loop {
            if self.current.is_none() {
                if self.after_post {
                    let live = self.buf.as_slice();
                    if live.len() < 4 {
                        return;
                    }
                    let n = live
                        .iter()
                        .take(4)
                        .take_while(|&&c| c == b'\r' || c == b'\n')
                        .count();
                    self.buf.drop_front(n);
                    self.after_post = false;
                    self.scan = 0;
                }
                let live = self.buf.as_slice();
                // An empty line where the start line belongs: Go answers it
                // (400) at once; so does Rust's server, with these bytes.
                if live.first() == Some(&b'\n') || live.starts_with(b"\r\n") {
                    return self.broken(conn, tee);
                }
                if !http1::ends_line(live, &mut self.scan) {
                    return;
                }
                match http1::request_head(live) {
                    Parse::Need => return,
                    Parse::Broken => return self.broken(conn, tee),
                    Parse::Done(p) => {
                        let end = match p.until {
                            Until::At(e) => e,
                            Until::Chunked(_) => return self.kill(Why::Unframed, conn, tee),
                            Until::Close => return self.broken(conn, tee),
                        };
                        if end > REQ_CAP {
                            return self.kill(Why::Oversize, conn, tee);
                        }
                        let post = p.method == b"POST";
                        let Some(slot) = Slot::new(p.method, p.target, &tee.budget) else {
                            return self.kill(Why::Budget, conn, tee);
                        };
                        conn.pairing().push_back(slot.clone());
                        self.current = Some((slot, end, post));
                    }
                }
            }
            let Some((slot, end, post)) = self.current.take() else {
                return;
            };
            if self.buf.len() < end {
                self.current = Some((slot, end, post));
                return;
            }
            match self.buf.split_front(0, end) {
                Some(raw) => slot.finish(raw),
                None => {
                    tee.budget.note(Why::Budget, &tee.sink);
                    slot.abandon();
                }
            }
            self.scan = 0;
            self.after_post = post;
            if self.buf.is_empty() {
                return;
            }
        }
    }

    /// A request the observer can't frame: Rust gets its bytes as they
    /// are (its own server answers them), and the observation ends.
    fn broken(&mut self, conn: &Conn, tee: &Tee) {
        let s = match self.current.take() {
            Some((s, _, _)) => s,
            None => match Slot::new(Vec::new(), Zeroizing::new(Vec::new()), &tee.budget) {
                Some(s) => {
                    conn.pairing().push_back(s.clone());
                    s
                }
                None => return self.kill(Why::Budget, conn, tee),
            },
        };
        s.finish(self.buf.take_all());
        self.stop();
    }

    fn kill(&mut self, why: Why, conn: &Conn, tee: &Tee) {
        conn.kill(why, tee);
        self.stop();
    }

    fn stop(&mut self) {
        self.buf.clear();
        if let Some((s, _, _)) = self.current.take() {
            s.abandon();
        }
        self.dead = true;
    }
}

/// What a queued answer is counted as per header line, besides its bytes
/// (the two copies' allocations).
const HEADER_OVERHEAD: usize = 64;

/// The answer side's observer.
struct RespObs {
    buf: ZBuf,
    framer: Framer,
    dead: bool,
}

impl RespObs {
    fn new(b: &Arc<Budget>) -> RespObs {
        RespObs {
            buf: ZBuf::new(b, RESP_CAP),
            framer: Framer::default(),
            dead: false,
        }
    }

    fn feed(&mut self, b: &[u8], eof: bool, conn: &Conn, tee: &Tee) {
        if self.dead {
            return;
        }
        if conn.killed() {
            return self.stop();
        }
        if let Err(w) = self.buf.extend(b) {
            return self.kill(w, conn, tee);
        }
        loop {
            let front = conn.pairing().front().cloned();
            let Some(slot) = front else {
                if !self.buf.is_empty() {
                    return self.kill(Why::Unframed, conn, tee);
                }
                return;
            };
            if self.buf.is_empty() {
                if eof {
                    // Go closed without answering this request.
                    conn.pairing().pop_front();
                    if !slot.abandoned() {
                        self.send(tee, slot, None, None);
                    }
                    self.stop();
                }
                return;
            }
            let method = slot.method();
            match self.framer.ready(self.buf.as_slice(), &method, eof) {
                Ok(true) => {}
                Ok(false) => return,
                Err(w) => return self.kill(w, conn, tee),
            }
            match http1::response(self.buf.as_slice(), &method, eof) {
                Parse::Done(r) => {
                    self.buf.drop_front(r.len);
                    self.framer.reset();
                    if r.interim {
                        continue;
                    }
                    conn.pairing().pop_front();
                    if slot.abandoned() {
                        continue;
                    }
                    let n = r
                        .len
                        .saturating_add(r.headers.len().saturating_mul(HEADER_OVERHEAD));
                    match Lease::take(&tee.budget, n) {
                        Some(l) => self.send(tee, slot, Some(Answer::from_resp(r)), Some(l)),
                        None => {
                            tee.budget.note(Why::Budget, &tee.sink);
                            slot.abandon();
                        }
                    }
                }
                Parse::Need if !eof => return,
                Parse::Need | Parse::Broken => return self.kill(Why::Unframed, conn, tee),
            }
        }
    }

    fn send(&self, tee: &Tee, req: Arc<Slot>, go: Option<Answer>, lease: Option<Lease>) {
        let item = Item {
            listener: tee.listener,
            port: tee.port,
            req: req.clone(),
            go,
            lease,
            go_done: Instant::now(),
        };
        match tee.items.try_send(item) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                tee.budget.note(Why::QueueFull, &tee.sink);
                req.abandon();
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                req.abandon();
                if !WORKER_GONE.swap(true, Ordering::SeqCst) {
                    (tee.sink)("shadow: the comparison stopped (its queue is closed); still forwarding, nothing is compared from now on");
                }
            }
        }
    }

    fn kill(&mut self, why: Why, conn: &Conn, tee: &Tee) {
        conn.kill(why, tee);
        self.stop();
    }

    fn stop(&mut self) {
        self.buf.clear();
        self.dead = true;
    }
}

/// The comparison's queue was found closed (logged once).
static WORKER_GONE: AtomicBool = AtomicBool::new(false);

/// How long the client's connection stays open after Go closed its own
/// (Go's `rstAvoidanceDelay`, closeWriteAndWait): the client's bytes are
/// read and dropped meanwhile, so an answer Go wrote before closing (a 413
/// in the middle of a body) reaches the client instead of a reset.
pub const LINGER: Duration = Duration::from_millis(500);

/// Serves one client connection (module doc).
pub async fn serve(client: TcpStream, tee: Arc<Tee>) {
    let _ = client.set_nodelay(true);
    let Some(upstream) = tee.connect().await else {
        return unreachable(client, &tee).await;
    };
    let _ = upstream.set_nodelay(true);
    let (cr, cw) = client.into_split();
    let (ur, uw) = upstream.into_split();
    let conn = Arc::new(Conn {
        killed: AtomicBool::new(false),
        pairing: Mutex::new(VecDeque::new()),
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let (gone_tx, gone_rx) = watch::channel(false);
    let up = requests(
        cr,
        uw,
        conn.clone(),
        tee.clone(),
        stop_tx.clone(),
        stop_rx.clone(),
        gone_rx,
    );
    let down = answers(ur, cw, conn, tee, stop_tx, stop_rx, gone_tx);
    tokio::join!(up, down);
}

/// Whether the bytes seen so far (the last two in `tail`, then `chunk`)
/// end a head; `tail` is updated.
fn head_ended(tail: &mut [u8; 2], chunk: &[u8]) -> bool {
    let mut win = [0u8; CHUNK + 2];
    let (a, b) = win.split_at_mut(2);
    a.copy_from_slice(tail);
    let n = chunk.len().min(CHUNK);
    let Some(dst) = b.get_mut(..n) else {
        return false;
    };
    dst.copy_from_slice(chunk.get(..n).unwrap_or_default());
    let w = win.get(..n.saturating_add(2)).unwrap_or_default();
    let mut from = 0;
    let hit = http1::ends_line(w, &mut from);
    let len = w.len();
    if let (Some(&p), Some(&q)) = (w.get(len.saturating_sub(2)), w.get(len.saturating_sub(1))) {
        *tail = [p, q];
    }
    win.fill(0);
    hit
}

async fn unreachable(mut client: TcpStream, tee: &Tee) {
    if let Some(n) = tee.unreachable.due() {
        (tee.sink)(&format!(
            "shadow: upstream unreachable (listener={} port={}; {n} connection(s) since the last line)",
            tee.listener, tee.port
        ));
    }
    // Wait for the request's head (nothing of it kept), then answer 502
    // and close.
    let mut chunk = Zeroizing::new([0u8; CHUNK]);
    let mut tail = [0u8; 2];
    let mut seen = 0usize;
    let read_head = async {
        loop {
            match client.read(&mut chunk[..]).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    seen = seen.saturating_add(n);
                    if head_ended(&mut tail, chunk.get(..n).unwrap_or_default())
                        || seen > REQ_HEAD_CAP
                    {
                        return true;
                    }
                }
            }
        }
    };
    if let Ok(true) = tokio::time::timeout(HEAD_WAIT, read_head).await {
        let _ = client.write_all(UNREACHABLE).await;
        let _ = client.shutdown().await;
    }
}

/// The client → Go direction. Once Go can't take more bytes (its side
/// closed or reset), or Go's answers ended, the client's bytes are read
/// and dropped; after Go's end the connection closes on the client's own
/// end or after [`LINGER`].
async fn requests(
    mut cr: OwnedReadHalf,
    mut uw: OwnedWriteHalf,
    conn: Arc<Conn>,
    tee: Arc<Tee>,
    stop_tx: watch::Sender<bool>,
    mut stop: watch::Receiver<bool>,
    mut gone: watch::Receiver<bool>,
) {
    let mut obs = ReqObs::new(&tee.budget);
    let mut chunk = Zeroizing::new(vec![0u8; CHUNK]);
    let mut draining = false;
    let mut gone_seen = false;
    let mut linger: Option<tokio::time::Instant> = None;
    loop {
        let until = linger.unwrap_or_else(tokio::time::Instant::now);
        let n = tokio::select! {
            r = cr.read(&mut chunk[..]) => r,
            _ = stop.changed() => break,
            r = gone.changed(), if !gone_seen => {
                gone_seen = true;
                if r.is_err() {
                    // The answers side ended without Go's end (a hard
                    // stop follows).
                    continue;
                }
                draining = true;
                obs.stop();
                match tokio::time::Instant::now().checked_add(LINGER) {
                    Some(t) => linger = Some(t),
                    None => break,
                }
                continue;
            }
            _ = tokio::time::sleep_until(until), if linger.is_some() => break,
        };
        match n {
            Ok(0) => {
                // The client is done sending: so is Go's side of it.
                if !draining {
                    let _ = uw.shutdown().await;
                }
                break;
            }
            Ok(n) => {
                if draining {
                    continue;
                }
                let b = chunk.get(..n).unwrap_or_default();
                obs.feed(b, &conn, &tee);
                if uw.write_all(b).await.is_err() {
                    // Go stopped reading: its answer may still be on its
                    // way; the answers side ends the connection.
                    draining = true;
                    obs.stop();
                }
            }
            Err(_) => {
                let _ = stop_tx.send(true);
                break;
            }
        }
    }
    obs.stop();
}

/// The Go → client direction. Go's end: the client's write side is shut
/// (after every answer byte), and the requests side lingers.
async fn answers(
    mut ur: OwnedReadHalf,
    mut cw: OwnedWriteHalf,
    conn: Arc<Conn>,
    tee: Arc<Tee>,
    stop_tx: watch::Sender<bool>,
    mut stop: watch::Receiver<bool>,
    gone_tx: watch::Sender<bool>,
) {
    let mut obs = RespObs::new(&tee.budget);
    let mut chunk = Zeroizing::new(vec![0u8; CHUNK]);
    loop {
        let n = tokio::select! {
            r = ur.read(&mut chunk[..]) => r,
            _ = stop.changed() => break,
        };
        match n {
            Ok(0) | Err(_) => {
                if n.is_err() {
                    // A reset from Go: passed on as a close (counted).
                    tee.budget.note(Why::UpstreamReset, &tee.sink);
                }
                obs.feed(&[], true, &conn, &tee);
                let _ = cw.shutdown().await;
                let _ = gone_tx.send(true);
                break;
            }
            Ok(n) => {
                let b = chunk.get(..n).unwrap_or_default();
                // Observed (and queued) before the client gets the bytes.
                obs.feed(b, false, &conn, &tee);
                if cw.write_all(b).await.is_err() {
                    let _ = stop_tx.send(true);
                    break;
                }
            }
        }
    }
    obs.stop();
    // Requests left waiting for an answer: dropped with the connection.
    let left: Vec<Arc<Slot>> = conn.pairing().drain(..).collect();
    for s in left {
        s.abandon();
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]
    use super::*;

    #[test]
    fn caps_follow_enroll_limits() {
        assert_eq!(
            u64::try_from(REQ_HEAD_CAP).unwrap(),
            gocompat::http::limits::INITIAL_READ_LIMIT
        );
        let body = u64::try_from(REQ_BODY_CAP).unwrap();
        assert_eq!(body, crate::ssh::SSH_MAX_ROLE_BODY);
        assert!(body >= crate::certapi::MAX_ACTION_BODY);
    }

    const _: () = assert!(RESP_CAP < DEFAULT_BUDGET && REQ_CAP < DEFAULT_BUDGET);

    #[test]
    fn leases_stay_within_the_budget() {
        let b = Budget::new(100);
        let mut z = ZBuf::new(&b, 80);
        z.extend(&[1; 50]).unwrap();
        assert!(b.held() >= 50 && b.held() <= 80);
        assert_eq!(z.extend(&[1; 40]), Err(Why::Oversize));
        let other = Lease::take(&b, 30);
        assert!(other.is_none() || b.held() <= 100);
        let h = z.split_front(0, 10).unwrap();
        assert_eq!(h.bytes(), &[1; 10]);
        assert!(b.held() <= 100);
        drop(h);
        drop(other);
        z.clear();
        assert_eq!(b.held(), 0);
        assert!(b.peak() <= 100);
    }

    #[test]
    fn head_end_spans_reads() {
        let mut t = [0u8; 2];
        assert!(!head_ended(&mut t, b"GET / HTTP/1.1\r\n"));
        assert!(head_ended(&mut t, b"\r\n"));
        let mut t = [0u8; 2];
        assert!(!head_ended(&mut t, b"GET / HTTP/1.1\r"));
        assert!(head_ended(&mut t, b"\n\r\n"));
    }

    fn rig() -> (Tee, mpsc::Receiver<Item>, Conn) {
        let (tx, rx) = mpsc::channel(QUEUE_FOR_TESTS);
        let t = Tee::new(
            "public",
            8443,
            "127.0.0.1:1".to_string(),
            tx,
            Arc::new(|_: &str| {}),
            Budget::new(DEFAULT_BUDGET),
            true,
        );
        let c = Conn {
            killed: AtomicBool::new(false),
            pairing: Mutex::new(VecDeque::new()),
        };
        (t, rx, c)
    }

    const QUEUE_FOR_TESTS: usize = 16;

    /// 1 MiB of CR LF where a request belongs (also after a POST, whose
    /// four are skipped as Go does): handed to Rust as it is at the first
    /// read, never rescanned.
    #[test]
    fn leading_empty_lines_cost_one_look() {
        let crlf = b"\r\n".repeat(512 << 10);
        for prefix in [&b""[..], b"POST /x HTTP/1.1\r\nContent-Length: 0\r\n\r\n"] {
            let (t, _rx, c) = rig();
            let mut o = ReqObs::new(&t.budget);
            let start = Instant::now();
            o.feed(prefix, &c, &t);
            for part in crlf.chunks(CHUNK) {
                o.feed(part, &c, &t);
            }
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "{:?}",
                start.elapsed()
            );
            assert!(o.dead);
            let slots: Vec<Arc<Slot>> = c.pairing().drain(..).collect();
            assert_eq!(slots.len(), 1 + usize::from(!prefix.is_empty()));
        }
        // After a POST: up to four CR / LF bytes are skipped, then the
        // next request is framed as usual.
        let (t, _rx, c) = rig();
        let mut o = ReqObs::new(&t.budget);
        o.feed(
            b"POST /x HTTP/1.1\r\nContent-Length: 1\r\n\r\na\r\n\r\nGET /y HTTP/1.1\r\n\r\n",
            &c,
            &t,
        );
        assert!(!o.dead);
        assert_eq!(c.pairing().len(), 2);
    }

    /// A 1 MiB head arriving one byte a read: each read costs O(1) (a
    /// rescan per read would be ~5·10^11 byte looks).
    #[test]
    fn slow_head_costs_new_bytes_only() {
        let mut head = b"GET /x HTTP/1.1\r\n".to_vec();
        while head.len() < (1 << 20) {
            head.extend_from_slice(b"a: b\r\n");
        }
        head.extend_from_slice(b"\r\n");
        let (t, _rx, c) = rig();
        let mut o = ReqObs::new(&t.budget);
        let start = Instant::now();
        for (i, b) in head.iter().enumerate() {
            o.feed(std::slice::from_ref(b), &c, &t);
            if i + 1 < head.len() {
                assert!(c.pairing().is_empty());
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(c.pairing().len(), 1);
        assert!(!o.dead);
        assert!(t.budget.peak() <= REQ_CAP + SLOT_OVERHEAD + 64);
    }

    /// Pipelined requests in one read, each copied once into its slot.
    #[test]
    fn pipelined_requests_get_their_own_bytes() {
        let (t, _rx, c) = rig();
        let mut o = ReqObs::new(&t.budget);
        let a = b"GET /a HTTP/1.1\r\n\r\n";
        let b = b"POST /b HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi";
        let mut both = a.to_vec();
        both.extend_from_slice(b);
        o.feed(&both, &c, &t);
        let slots: Vec<Arc<Slot>> = c.pairing().drain(..).collect();
        assert_eq!(slots.len(), 2);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ra = rt
            .block_on(slots[0].complete(Duration::from_secs(1)))
            .ok()
            .unwrap();
        let rb = rt
            .block_on(slots[1].complete(Duration::from_secs(1)))
            .ok()
            .unwrap();
        assert_eq!(ra.raw.bytes(), a);
        assert_eq!(rb.raw.bytes(), b);
        assert!(o.buf.is_empty());
    }

    /// Answers framed as they arrive: a chunked one whose data holds empty
    /// lines, in 1-byte reads, costs O(its length).
    #[test]
    fn answers_frame_incrementally() {
        let mut ans = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..20_000 {
            ans.extend_from_slice(b"4\r\n\n\r\n\n\r\n");
        }
        ans.extend_from_slice(b"0\r\n\r\n");
        let (t, mut rx, c) = rig();
        let slot = Slot::new(b"GET".to_vec(), Zeroizing::new(b"/".to_vec()), &t.budget).unwrap();
        c.pairing().push_back(slot);
        let mut o = RespObs::new(&t.budget);
        let start = Instant::now();
        for b in &ans {
            o.feed(std::slice::from_ref(b), false, &c, &t);
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
        let item = rx.try_recv().ok().unwrap();
        assert_eq!(item.go.unwrap().body.len(), 80_000);
        assert!(o.buf.is_empty());
    }
}
