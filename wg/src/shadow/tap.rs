//! Shadow branch only (never merged): `wg shadow-tap`, the edge half of the
//! passive shadow (spec "Shadow run", Q3). It reads the in-memory packet
//! tap (pcap on stdin, [`super::pcap`]), reassembles each edge
//! connection's first [`PAYLOAD_CAP`] bytes and the PROXY header wg sent
//! to Traefik, computes Rust's admission from its own read of vpn.json at
//! that time ([`crate::edge::admit`], unchanged) and compares it with
//! what Go did: **forwarded** (a Traefik connection whose PROXY header
//! names the same client within [`FORWARD_WINDOW_NS`]) or **closed**.
//!
//! Inconclusive, counted apart: a vpn.json change within 2 s of the
//! connection ([`DOC_SETTLE_NS`]), a cap state the tap can't see (it ran
//! less than [`WARMUP_NS`] or saw a connection it didn't see open within
//! the last hour), a header past the cap, conflicting retransmits, a
//! header arriving right at Go's header timeout, the capture's end.
//!
//! Every diff is one `SHADOW-DIFF` line: the edge port, the outcome pair,
//! the side; never an address, a header byte or payload. Go's PROXY
//! header to Traefik is also held to the one Rust's edge writes (version,
//! command, address family, destination: `proxy_header`, hashed values).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use gocompat::netip::Addr;
use gocompat::proxyproto_read::{self, ReadError};

use super::pcap::{self, Next, Segment, FIN, PAYLOAD_CAP, RST, SYN};
use crate::config::Config;
use crate::edge::admit::{gateway_ingress, header_client};
use crate::edge::{
    admit, per_provider_user_cap, Admission, Ingress, Reason, DEFAULT_HEADER_TIMEOUT,
    DEFAULT_MAX_PER_CLIENT, DEFAULT_MAX_PER_PROVIDER, DEFAULT_MAX_PER_USER,
};
use crate::vpndoc::{self, Doc, Reserved, BUILTIN_ID, EDGE_PORT_FIRST, EDGE_PORT_LAST};

/// Go forwards an admitted connection right after its header: a Traefik
/// connection naming the client this long after it counts.
pub const FORWARD_WINDOW_NS: i64 = 2_000_000_000;
/// A document change this close to a connection makes it inconclusive.
pub const DOC_SETTLE_NS: i64 = 2_000_000_000;
/// The cap state is unknown this long after the tap starts and after any
/// connection it didn't see open (Go's idle timeout, 1 h).
pub const WARMUP_NS: i64 = 3_600_000_000_000;
/// A header this close to Go's header timeout is inconclusive.
pub const TIMEOUT_BAND_NS: i64 = 1_000_000_000;
/// Flows tracked at once.
pub const MAX_FLOWS: usize = 4096;
/// Cases waiting for Go's outcome at once.
pub const MAX_PENDING: usize = 4096;
/// Documents kept in the history.
pub const MAX_DOCS: usize = 256;
/// Extra wait before a live tick (not a record) decides "closed".
const TICK_SLACK_NS: i64 = 3_000_000_000;

/// What the tap needs of wg's configuration.
#[derive(Debug, Clone)]
pub struct TapConfig {
    pub traefik: SocketAddrV4,
    pub header_timeout_ns: i64,
    pub warmup_ns: i64,
    pub max_per_provider: i64,
    pub max_per_user: i64,
    pub max_per_client: i64,
}

fn cap_or(v: i64, def: i64) -> i64 {
    if v <= 0 {
        def
    } else {
        v
    }
}

impl TapConfig {
    pub fn from_config(cfg: &Config) -> TapConfig {
        TapConfig {
            traefik: cfg.traefik,
            header_timeout_ns: i64::try_from(DEFAULT_HEADER_TIMEOUT.as_nanos()).unwrap_or(i64::MAX),
            warmup_ns: WARMUP_NS,
            max_per_provider: cap_or(cfg.max_per_provider, DEFAULT_MAX_PER_PROVIDER),
            max_per_user: cap_or(cfg.max_per_user, DEFAULT_MAX_PER_USER),
            max_per_client: cap_or(cfg.max_per_client, DEFAULT_MAX_PER_CLIENT),
        }
    }
}

// ------------------------------------------------------------ documents

/// One read of vpn.json: the change happened somewhere in `[lo, hi]`.
#[derive(Debug, Clone)]
struct DocEntry {
    lo_ns: i64,
    hi_ns: i64,
    doc: Option<Arc<Doc>>,
    /// The file's size when read (the budget's measure of the document).
    bytes: u64,
}

/// The documents the tap read, oldest first: at most [`MAX_DOCS`]
/// entries and [`MAX_DOC_BYTES`] of documents (the latest always stays),
/// and the live driver prunes what no open case can need
/// ([`Tap::prune_docs`]). A case older than the history is
/// `inconclusive.doc_history`.
#[derive(Debug, Clone, Default)]
pub struct Docs {
    entries: VecDeque<DocEntry>,
}

/// Bytes of documents the history holds at most (vpn.json may be up to
/// 64 MiB; the latest is kept whatever its size).
pub const MAX_DOC_BYTES: u64 = 32 << 20;

impl Docs {
    pub fn new() -> Docs {
        Docs::default()
    }

    /// A document (or none: missing / refused) that changed within
    /// `[lo_ns, hi_ns]`.
    pub fn push(&mut self, lo_ns: i64, hi_ns: i64, doc: Option<Arc<Doc>>) {
        self.push_sized(lo_ns, hi_ns, doc, 0);
    }

    /// [`Docs::push`] of a document read from a file of `bytes` bytes.
    pub fn push_sized(&mut self, lo_ns: i64, hi_ns: i64, doc: Option<Arc<Doc>>, bytes: u64) {
        if self.entries.len() >= MAX_DOCS {
            self.entries.pop_front();
        }
        self.entries.push_back(DocEntry {
            lo_ns: lo_ns.min(hi_ns),
            hi_ns,
            doc,
            bytes,
        });
        while self.entries.len() > 1 && self.bytes() > MAX_DOC_BYTES {
            self.entries.pop_front();
        }
    }

    /// Entries in the history.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Bytes of documents held.
    pub fn bytes(&self) -> u64 {
        self.entries
            .iter()
            .fold(0u64, |a, e| a.saturating_add(e.bytes))
    }

    /// Drops every entry that ended before `horizon_ns`, except the latest
    /// one in force at it (what a case at the horizon reads).
    pub fn prune(&mut self, horizon_ns: i64) {
        let Some(k) = self.entries.iter().rposition(|e| e.lo_ns <= horizon_ns) else {
            return;
        };
        let mut i = 0usize;
        self.entries.retain(|e| {
            let keep = i >= k || e.hi_ns >= horizon_ns;
            i = i.saturating_add(1);
            keep
        });
    }

    /// The document at `ts`: `None` when the history doesn't reach back.
    fn at(&self, ts: i64) -> Option<Option<Arc<Doc>>> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.lo_ns <= ts)
            .map(|e| e.doc.clone())
    }

    /// A change overlapping `[a - settle, b + settle]`.
    fn changed_near(&self, a: i64, b: i64) -> bool {
        let lo = a.saturating_sub(DOC_SETTLE_NS);
        let hi = b.saturating_add(DOC_SETTLE_NS);
        self.entries.iter().any(|e| e.lo_ns <= hi && e.hi_ns >= lo)
    }
}

// ------------------------------------------------------------ streams

/// The first [`PAYLOAD_CAP`] bytes of one direction of a connection.
#[derive(Debug, Clone)]
struct Stream {
    isn: u32,
    buf: Vec<u8>,
    filled: Vec<bool>,
    conflict: bool,
    /// The FIN's offset once seen.
    fin_off: Option<u64>,
}

impl Stream {
    fn new(isn: u32) -> Stream {
        Stream {
            isn,
            buf: vec![0; PAYLOAD_CAP],
            filled: vec![false; PAYLOAD_CAP],
            conflict: false,
            fin_off: None,
        }
    }

    /// Places a segment; returns the highest offset stored + 1.
    fn insert(&mut self, seq: u32, flags: u8, payload: &[u8]) -> usize {
        // Data of a SYN starts at isn + 1 as well.
        let first = seq.wrapping_add(u32::from(flags & SYN != 0));
        let rel = first.wrapping_sub(self.isn.wrapping_add(1));
        let (start, skip) = if rel >= 0x8000_0000 {
            (
                0usize,
                usize::try_from(0u32.wrapping_sub(rel)).unwrap_or(usize::MAX),
            )
        } else {
            (usize::try_from(rel).unwrap_or(usize::MAX), 0usize)
        };
        let data = payload.get(skip..).unwrap_or(&[]);
        if flags & FIN != 0 {
            let end = u64::try_from(start)
                .unwrap_or(u64::MAX)
                .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            self.fin_off = Some(end);
        }
        let mut high = 0usize;
        for (i, b) in data.iter().enumerate() {
            let pos = start.saturating_add(i);
            let (Some(slot), Some(f)) = (self.buf.get_mut(pos), self.filled.get_mut(pos)) else {
                break;
            };
            if *f {
                if *slot != *b {
                    self.conflict = true;
                }
            } else {
                *slot = *b;
                *f = true;
            }
            high = pos.saturating_add(1);
        }
        high
    }

    /// The contiguous bytes from the start.
    fn prefix(&self) -> &[u8] {
        let n = self.filled.iter().take_while(|f| **f).count();
        self.buf.get(..n).unwrap_or(&[])
    }

    /// Every byte up to the FIN is here.
    fn complete(&self) -> bool {
        match self.fin_off {
            Some(off) => u64::try_from(self.prefix().len()).unwrap_or(0) >= off,
            None => false,
        }
    }
}

enum Parsed {
    NeedMore,
    Header(gocompat::proxyproto_read::Header),
    Refused,
}

/// go-proxyproto's `Read` (the edge's reader, unchanged) over the bytes
/// so far: an EOF is "more bytes needed".
fn parse_header(b: &[u8]) -> Parsed {
    // go-proxyproto turns an EOF before the signature into "no PROXY
    // signature": a stream that is still a prefix of one waits.
    const SIGV2: [u8; 12] = *b"\r\n\r\n\x00\r\nQUIT\n";
    let v1_open = b.starts_with(b"PROXY") && !b.windows(2).any(|w| w == b"\r\n") && b.len() < 108;
    if SIGV2.starts_with(b) || b"PROXY".starts_with(b) || v1_open {
        return Parsed::NeedMore;
    }
    let mut r: &[u8] = b;
    let mut fut = std::pin::pin!(proxyproto_read::read(&mut r));
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Pending => Parsed::NeedMore,
        Poll::Ready(Ok(h)) => Parsed::Header(h),
        Poll::Ready(Err(ReadError::Other(t))) if t.ends_with("EOF") => Parsed::NeedMore,
        Poll::Ready(Err(_)) => Parsed::Refused,
    }
}

/// The header stage's outcome on the bytes so far.
enum HeaderStep {
    Wait,
    Done(Result<SocketAddrV4, Reason>),
    Inconclusive(&'static str),
}

fn header_step(s: &Stream, final_: bool) -> HeaderStep {
    if s.conflict {
        return HeaderStep::Inconclusive("conflict");
    }
    let p = s.prefix();
    match parse_header(p) {
        Parsed::Header(h) => HeaderStep::Done(header_client(&h)),
        Parsed::Refused => HeaderStep::Done(Err(Reason::NoHeader)),
        Parsed::NeedMore if p.len() >= PAYLOAD_CAP => HeaderStep::Inconclusive("header_beyond_cap"),
        Parsed::NeedMore if final_ && s.complete() => HeaderStep::Done(Err(Reason::NoHeader)),
        Parsed::NeedMore if final_ => HeaderStep::Inconclusive("gap"),
        Parsed::NeedMore => HeaderStep::Wait,
    }
}

// ------------------------------------------------------------ cases

/// Rust's admission for one connection.
#[derive(Debug, Clone)]
enum Rust {
    Admit {
        provider: String,
        user: String,
        client: Ipv4Addr,
    },
    Reject(Reason),
}

#[derive(Debug, Clone)]
struct Case {
    port: Option<u16>,
    syn_ns: i64,
    header_ns: i64,
    client: Option<SocketAddrV4>,
    rust: Rust,
    inconclusive: Option<&'static str>,
    caps_known: bool,
    builtin: bool,
}

/// An admitted session's cap keys (released when it ends).
#[derive(Debug, Clone)]
struct SessionKey {
    provider: String,
    user: String,
    client: Ipv4Addr,
}

#[derive(Debug)]
struct Inbound {
    port: u16,
    gateway: Ipv4Addr,
    provider: Option<String>,
    syn_ns: i64,
    last_ns: i64,
    stream: Stream,
    stage1: Result<(), Reason>,
    stage1_inconclusive: Option<&'static str>,
    header_done: bool,
}

#[derive(Debug)]
struct Outbound {
    last_ns: i64,
    stream: Stream,
    header_done: bool,
    session: Option<SessionKey>,
}

type FlowKey = (SocketAddrV4, SocketAddrV4);

/// The tap's state.
pub struct Tap {
    cfg: TapConfig,
    start_ns: Option<i64>,
    last_ns: i64,
    inbound: HashMap<FlowKey, Inbound>,
    outbound: HashMap<FlowKey, Outbound>,
    pending: Vec<Case>,
    caps_unknown_until: i64,
    live_per_provider: HashMap<String, i64>,
    per_user: HashMap<String, i64>,
    per_client: HashMap<(String, Ipv4Addr), i64>,
    per_prov_user: HashMap<(String, String), i64>,
    counts: BTreeMap<String, u64>,
    max_stored: usize,
    last_proxy_line: Option<String>,
}

fn bump(m: &mut BTreeMap<String, u64>, k: &str) {
    let e = m.entry(k.to_string()).or_insert(0);
    *e = e.saturating_add(1);
}

fn inc<K: std::hash::Hash + Eq>(m: &mut HashMap<K, i64>, k: K, d: i64) {
    let e = m.entry(k).or_insert(0);
    *e = e.saturating_add(d).max(0);
}

fn get<K: std::hash::Hash + Eq>(m: &HashMap<K, i64>, k: &K) -> i64 {
    m.get(k).copied().unwrap_or(0)
}

fn system_time(ns: i64) -> SystemTime {
    let d = Duration::from_nanos(ns.unsigned_abs());
    if ns >= 0 {
        SystemTime::UNIX_EPOCH.checked_add(d)
    } else {
        SystemTime::UNIX_EPOCH.checked_sub(d)
    }
    .unwrap_or(SystemTime::UNIX_EPOCH)
}

fn edge_port(p: u16) -> bool {
    let p = i64::from(p);
    (EDGE_PORT_FIRST..=EDGE_PORT_LAST).contains(&p)
}

/// The client a header to Traefik names (its TCP source, unmapped to
/// IPv4), whatever the header's version or shape.
fn forwarded_client(h: &proxyproto_read::Header) -> Option<SocketAddrV4> {
    let (src, _) = h.tcp_addrs()?;
    let ip = match src.ip() {
        std::net::IpAddr::V4(a) => a,
        std::net::IpAddr::V6(a) => a.to_ipv4_mapped()?,
    };
    Some(SocketAddrV4::new(ip, src.port()))
}

/// The compared fields of a PROXY header: fixed names, values that are
/// only ever hashed (the client's address is not among them).
fn proxy_shape(h: &proxyproto_read::Header) -> [(&'static str, String); 4] {
    let command = if h.command.is_proxy() {
        "proxy"
    } else if h.command.is_local() {
        "local"
    } else {
        "other"
    };
    [
        ("version", h.version.to_string()),
        ("command", command.to_string()),
        ("family", format!("{:#04x}", h.transport.byte())),
        (
            "destination",
            h.dst.map_or_else(|| "none".to_string(), |d| d.to_string()),
        ),
    ]
}

/// The `SHADOW-DIFF` line of an edge case.
fn edge_diff_line(port: Option<u16>, go: &str, rust: &str, side: &str, builtin: bool) -> String {
    let port = port.map_or_else(|| "null".to_string(), |p| p.to_string());
    let kind = if builtin { "edge_builtin" } else { "edge" };
    format!(
        "SHADOW-DIFF {{\"kind\":\"{kind}\",\"port\":{port},\"go\":\"{go}\",\"rust\":\"{rust}\",\"side\":\"{side}\",\"names\":[\"outcome\"],\"sha256\":{{}}}}"
    )
}

impl Tap {
    pub fn new(cfg: TapConfig) -> Tap {
        Tap {
            cfg,
            start_ns: None,
            last_ns: 0,
            inbound: HashMap::new(),
            outbound: HashMap::new(),
            pending: Vec::new(),
            caps_unknown_until: i64::MIN,
            live_per_provider: HashMap::new(),
            per_user: HashMap::new(),
            per_client: HashMap::new(),
            per_prov_user: HashMap::new(),
            counts: BTreeMap::new(),
            max_stored: 0,
            last_proxy_line: None,
        }
    }

    /// The counts by class.
    pub fn counts(&self) -> &BTreeMap<String, u64> {
        &self.counts
    }

    /// The most bytes of one stream the tap ever stored (≤ PAYLOAD_CAP).
    pub fn max_stream_bytes(&self) -> usize {
        self.max_stored
    }

    /// Counts one record the decoder dropped (or a stream event).
    pub fn count(&mut self, class: &str) {
        bump(&mut self.counts, class);
    }

    fn caps_known(&self, ts: i64) -> bool {
        let warm = self
            .start_ns
            .is_some_and(|s| ts >= s.saturating_add(self.cfg.warmup_ns));
        warm && ts >= self.caps_unknown_until
    }

    fn mark_untracked(&mut self, ts: i64) {
        self.caps_unknown_until = self.caps_unknown_until.max(ts.saturating_add(WARMUP_NS));
        bump(&mut self.counts, "untracked_packets");
    }

    /// One decoded segment at `ts`.
    pub fn segment(&mut self, ts: i64, s: &Segment<'_>, docs: &Docs, out: &mut dyn Write) {
        if self.start_ns.is_none() {
            self.start_ns = Some(ts);
        }
        self.last_ns = self.last_ns.max(ts);
        self.expire(ts, docs, out, 0);
        if s.dst == self.cfg.traefik {
            self.outbound_segment(ts, s, docs, out);
        } else if edge_port(s.dst.port()) {
            self.inbound_segment(ts, s, docs, out);
        } else {
            bump(&mut self.counts, "dropped.other");
        }
    }

    fn inbound_segment(&mut self, ts: i64, s: &Segment<'_>, docs: &Docs, out: &mut dyn Write) {
        let key = (s.src, s.dst);
        let syn_only = s.flags & SYN != 0 && s.flags & pcap::ACK == 0;
        if syn_only {
            if self
                .inbound
                .get(&key)
                .is_some_and(|f| f.stream.isn == s.seq)
            {
                return; // a retransmitted SYN
            }
            if let Some(old) = self.inbound.remove(&key) {
                self.end_inbound(old);
            }
            if self.inbound.len() >= MAX_FLOWS {
                bump(&mut self.counts, "inconclusive.flows_full");
                self.mark_untracked(ts);
                return;
            }
            let port = s.dst.port();
            let (provider, stage1, inc_why) = match docs.at(ts) {
                None => (None, Err(Reason::NoDoc), Some("doc_history")),
                Some(None) => (None, Err(Reason::NoDoc), None),
                Some(Some(d)) => {
                    let p = d
                        .providers
                        .iter()
                        .find(|p| p.id != BUILTIN_ID && p.edge_port == i64::from(port))
                        .map(|p| p.id.clone());
                    let id = p.clone().unwrap_or_default();
                    let busy = p.as_ref().is_some_and(|id| {
                        self.caps_known(ts)
                            && get(&self.live_per_provider, id) >= self.cfg.max_per_provider
                    });
                    let st = if busy {
                        Err(Reason::Busy)
                    } else {
                        gateway_ingress(&d, &id, Some(port), Some(*s.src.ip()))
                    };
                    (p, st, None)
                }
            };
            if let Some(p) = &provider {
                inc(&mut self.live_per_provider, p.clone(), 1);
            }
            let mut f = Inbound {
                port,
                gateway: *s.src.ip(),
                provider,
                syn_ns: ts,
                last_ns: ts,
                stream: Stream::new(s.seq),
                stage1,
                stage1_inconclusive: inc_why,
                header_done: false,
            };
            let high = f.stream.insert(s.seq, s.flags, s.payload);
            self.max_stored = self.max_stored.max(high);
            self.inbound.insert(key, f);
            self.advance_inbound(key, ts, false, docs, out);
            return;
        }
        let Some(f) = self.inbound.get_mut(&key) else {
            self.mark_untracked(ts);
            return;
        };
        f.last_ns = ts;
        let high = f.stream.insert(s.seq, s.flags, s.payload);
        self.max_stored = self.max_stored.max(high);
        let ends = s.flags & (FIN | RST) != 0;
        self.advance_inbound(key, ts, ends, docs, out);
        if s.flags & RST != 0 || self.inbound.get(&key).is_some_and(|f| f.stream.complete()) {
            if let Some(f) = self.inbound.remove(&key) {
                self.end_inbound(f);
            }
        }
    }

    fn end_inbound(&mut self, f: Inbound) {
        if let Some(p) = f.provider {
            inc(&mut self.live_per_provider, p, -1);
        }
    }

    /// Runs the header stage of an inbound flow once more bytes are in.
    fn advance_inbound(
        &mut self,
        key: FlowKey,
        ts: i64,
        final_: bool,
        docs: &Docs,
        out: &mut dyn Write,
    ) {
        let Some(f) = self.inbound.get(&key) else {
            return;
        };
        if f.header_done {
            return;
        }
        let step = header_step(&f.stream, final_);
        let (client_res, why) = match step {
            HeaderStep::Wait => return,
            HeaderStep::Inconclusive(w) => (Err(Reason::NoHeader), Some(w)),
            HeaderStep::Done(r) => (r, None),
        };
        let (port, gateway, syn_ns, stage1, s1_why) =
            (f.port, f.gateway, f.syn_ns, f.stage1, f.stage1_inconclusive);
        let provider = f.provider.clone();
        if let Some(f) = self.inbound.get_mut(&key) {
            f.header_done = true;
        }
        let mut inconclusive = s1_why.or(why);
        let waited = ts.saturating_sub(syn_ns);
        let client = client_res.ok();
        let rust = if let Err(r) = stage1 {
            Rust::Reject(r)
        } else if waited.abs_diff(self.cfg.header_timeout_ns)
            < u64::try_from(TIMEOUT_BAND_NS).unwrap_or(0)
        {
            inconclusive = inconclusive.or(Some("header_timeout"));
            Rust::Reject(Reason::SlowHeader)
        } else if waited > self.cfg.header_timeout_ns {
            Rust::Reject(Reason::SlowHeader)
        } else {
            match client_res {
                Err(r) => Rust::Reject(r),
                Ok(c) => {
                    let id = provider.clone().unwrap_or_default();
                    match docs.at(ts) {
                        None => {
                            inconclusive = inconclusive.or(Some("doc_history"));
                            Rust::Reject(Reason::NoDoc)
                        }
                        Some(d) => self.admission(
                            d.as_deref(),
                            &id,
                            c,
                            Some(Ingress { gateway, port }),
                            ts,
                        ),
                    }
                }
            }
        };
        let case = Case {
            port: Some(port),
            syn_ns,
            header_ns: ts,
            client,
            rust,
            inconclusive,
            caps_known: self.caps_known(ts),
            builtin: false,
        };
        // A case with no client can't be forwarded: Go closed it.
        if client.is_none() {
            self.finalize(case, false, docs, out);
        } else {
            self.push_pending(case, docs, out);
        }
    }

    /// Rust's admission plus its caps as far as the tap sees them.
    fn admission(
        &self,
        d: Option<&Doc>,
        provider: &str,
        c: SocketAddrV4,
        ingress: Option<Ingress>,
        ts: i64,
    ) -> Rust {
        match admit(d, provider, c, ingress, system_time(ts)) {
            Admission::Reject(r) => Rust::Reject(r),
            Admission::Admit(facts) => {
                let ip = *c.ip();
                if self.caps_known(ts) {
                    let pu = per_provider_user_cap(self.cfg.max_per_user, self.cfg.max_per_client);
                    let busy = get(&self.per_client, &(provider.to_string(), ip))
                        >= self.cfg.max_per_client
                        || get(&self.per_user, &facts.user().to_string()) >= self.cfg.max_per_user
                        || get(
                            &self.per_prov_user,
                            &(provider.to_string(), facts.user().to_string()),
                        ) >= pu;
                    if busy {
                        return Rust::Reject(Reason::Busy);
                    }
                }
                Rust::Admit {
                    provider: provider.to_string(),
                    user: facts.user().to_string(),
                    client: ip,
                }
            }
        }
    }

    fn push_pending(&mut self, case: Case, docs: &Docs, out: &mut dyn Write) {
        if self.pending.len() >= MAX_PENDING {
            let mut c = case;
            c.inconclusive = Some("pending_full");
            self.finalize(c, false, docs, out);
            return;
        }
        self.pending.push(case);
    }

    fn outbound_segment(&mut self, ts: i64, s: &Segment<'_>, docs: &Docs, out: &mut dyn Write) {
        let key = (s.src, s.dst);
        let syn_only = s.flags & SYN != 0 && s.flags & pcap::ACK == 0;
        if syn_only {
            if self
                .outbound
                .get(&key)
                .is_some_and(|f| f.stream.isn == s.seq)
            {
                return;
            }
            if let Some(old) = self.outbound.remove(&key) {
                self.end_session(old.session);
            }
            if self.outbound.len() >= MAX_FLOWS {
                bump(&mut self.counts, "inconclusive.flows_full");
                self.mark_untracked(ts);
                return;
            }
            self.outbound.insert(
                key,
                Outbound {
                    last_ns: ts,
                    stream: Stream::new(s.seq),
                    header_done: false,
                    session: None,
                },
            );
        } else if !self.outbound.contains_key(&key) {
            self.mark_untracked(ts);
            return;
        }
        let ends = s.flags & (FIN | RST) != 0;
        let mut found: Option<Result<SocketAddrV4, ()>> = None;
        let mut sent: Option<proxyproto_read::Header> = None;
        if let Some(f) = self.outbound.get_mut(&key) {
            f.last_ns = ts;
            let high = f.stream.insert(s.seq, s.flags, s.payload);
            self.max_stored = self.max_stored.max(high);
            if !f.header_done {
                match header_step(&f.stream, ends) {
                    HeaderStep::Wait => {}
                    HeaderStep::Done(_) => {
                        f.header_done = true;
                        // Any header naming the client is Go's forward
                        // (its shape is compared apart).
                        found = Some(Err(()));
                        if let Parsed::Header(h) = parse_header(f.stream.prefix()) {
                            if let Some(c) = forwarded_client(&h) {
                                found = Some(Ok(c));
                            }
                            sent = Some(h);
                        }
                    }
                    HeaderStep::Inconclusive(_) => {
                        f.header_done = true;
                        found = Some(Err(()));
                    }
                }
            }
        }
        if let Some(h) = &sent {
            self.compare_proxy_shape(h, out);
        }
        match found {
            Some(Ok(c)) => {
                let session = self.forwarded(ts, c, docs, out);
                if let Some(f) = self.outbound.get_mut(&key) {
                    f.session = session;
                }
            }
            Some(Err(())) => bump(&mut self.counts, "inconclusive.traefik_header"),
            None => {}
        }
        if s.flags & RST != 0
            || (ends
                && self
                    .outbound
                    .get(&key)
                    .is_some_and(|f| f.stream.fin_off.is_some()))
        {
            if let Some(f) = self.outbound.remove(&key) {
                self.end_session(f.session);
            }
        }
    }

    /// Go's PROXY header to Traefik against the one Rust's edge writes
    /// ([`gocompat::proxyproto::header_v2_from_addrs`], the client and
    /// Traefik): version, command, address family and destination. A
    /// difference is one `proxy_header` line (names and hashes only; a
    /// repeat of the last line isn't printed again), both counted.
    fn compare_proxy_shape(&mut self, sent: &proxyproto_read::Header, out: &mut dyn Write) {
        let client =
            forwarded_client(sent).unwrap_or_else(|| SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        let ours = gocompat::proxyproto::header_v2_from_addrs(
            std::net::SocketAddr::V4(client),
            std::net::SocketAddr::V4(self.cfg.traefik),
        );
        let Parsed::Header(expected) = parse_header(&ours) else {
            bump(&mut self.counts, "proxy_header.unparsed_own");
            return;
        };
        let (go, rust) = (proxy_shape(sent), proxy_shape(&expected));
        let diffs: Vec<super::Differing> = go
            .iter()
            .zip(rust.iter())
            .filter(|(g, r)| g.1 != r.1)
            .map(|(g, r)| super::Differing::of(g.0, Some(&g.1), Some(&r.1)))
            .collect();
        if diffs.is_empty() {
            bump(&mut self.counts, "proxy_header.agrees");
            return;
        }
        bump(&mut self.counts, "proxy_header.differs");
        let line = super::diff_line("proxy_header", None, "sent", "expected", &diffs);
        if self.last_proxy_line.as_deref() != Some(line.as_str()) {
            let _ = writeln!(out, "{line}");
            self.last_proxy_line = Some(line);
        }
    }

    fn open_session(&mut self, k: &SessionKey) {
        inc(&mut self.per_user, k.user.clone(), 1);
        inc(&mut self.per_client, (k.provider.clone(), k.client), 1);
        inc(
            &mut self.per_prov_user,
            (k.provider.clone(), k.user.clone()),
            1,
        );
    }

    fn end_session(&mut self, k: Option<SessionKey>) {
        let Some(k) = k else {
            return;
        };
        inc(&mut self.per_user, k.user.clone(), -1);
        inc(&mut self.per_client, (k.provider.clone(), k.client), -1);
        inc(&mut self.per_prov_user, (k.provider, k.user), -1);
    }

    /// Go forwarded a connection naming `client` to Traefik at `ts`.
    fn forwarded(
        &mut self,
        ts: i64,
        client: SocketAddrV4,
        docs: &Docs,
        out: &mut dyn Write,
    ) -> Option<SessionKey> {
        let idx = self.pending.iter().position(|c| {
            c.client == Some(client)
                && c.header_ns <= ts
                && ts
                    <= c.header_ns
                        .saturating_add(FORWARD_WINDOW_NS)
                        .saturating_add(TICK_SLACK_NS)
        });
        if let Some(i) = idx {
            let case = self.pending.remove(i);
            let session = match &case.rust {
                Rust::Admit {
                    provider,
                    user,
                    client,
                } => Some(SessionKey {
                    provider: provider.clone(),
                    user: user.clone(),
                    client: *client,
                }),
                Rust::Reject(_) => None,
            };
            self.finalize(case, true, docs, out);
            if let Some(k) = &session {
                self.open_session(k);
            }
            return session;
        }
        // The built-in provider's connections arrive in-process: only
        // their forward is visible.
        let doc = docs.at(ts);
        let builtin = doc.as_ref().and_then(|d| d.as_ref()).is_some_and(|d| {
            d.provider_of(&Addr::from4(client.ip().octets()))
                .is_some_and(|p| p.id == BUILTIN_ID)
        });
        if !builtin {
            bump(&mut self.counts, "inconclusive.unmatched_forward");
            return None;
        }
        let rust = match &doc {
            None => Rust::Reject(Reason::NoDoc),
            Some(d) => self.admission(d.as_deref(), BUILTIN_ID, client, None, ts),
        };
        let session = match &rust {
            Rust::Admit {
                provider,
                user,
                client,
            } => Some(SessionKey {
                provider: provider.clone(),
                user: user.clone(),
                client: *client,
            }),
            Rust::Reject(_) => None,
        };
        let case = Case {
            port: None,
            syn_ns: ts,
            header_ns: ts,
            client: Some(client),
            rust,
            inconclusive: None,
            caps_known: self.caps_known(ts),
            builtin: true,
        };
        self.finalize(case, true, docs, out);
        if let Some(k) = &session {
            self.open_session(k);
        }
        session
    }

    /// Classifies one case with Go's outcome.
    fn finalize(&mut self, c: Case, go_forwarded: bool, docs: &Docs, out: &mut dyn Write) {
        let pre = if c.builtin { "builtin." } else { "" };
        if let Some(w) = c.inconclusive {
            bump(&mut self.counts, &format!("{pre}inconclusive.{w}"));
            return;
        }
        if docs.changed_near(c.syn_ns, c.header_ns) {
            bump(&mut self.counts, &format!("{pre}inconclusive.doc_change"));
            return;
        }
        let go = if go_forwarded { "forwarded" } else { "closed" };
        match (&c.rust, go_forwarded) {
            (Rust::Admit { .. }, true) => bump(&mut self.counts, &format!("{pre}agree_forwarded")),
            (Rust::Reject(r), false) => bump(
                &mut self.counts,
                &format!("{pre}agree_closed.{}", r.as_str()),
            ),
            (Rust::Admit { .. }, false) => {
                if !c.caps_known {
                    bump(&mut self.counts, &format!("{pre}inconclusive.caps_unknown"));
                    return;
                }
                bump(&mut self.counts, &format!("{pre}allow_side"));
                let _ = writeln!(
                    out,
                    "{}",
                    edge_diff_line(c.port, go, "admit", "allow", c.builtin)
                );
            }
            (Rust::Reject(r), true) => {
                bump(&mut self.counts, &format!("{pre}deny_side.{}", r.as_str()));
                let _ = writeln!(
                    out,
                    "{}",
                    edge_diff_line(c.port, go, r.as_str(), "deny", c.builtin)
                );
            }
        }
    }

    /// Decides what time `now` settles: pending cases past the window are
    /// closed; header stages past Go's timeout are slow_header.
    fn expire(&mut self, now: i64, docs: &Docs, out: &mut dyn Write, slack: i64) {
        let limit = FORWARD_WINDOW_NS.saturating_add(slack);
        let mut keep = Vec::with_capacity(self.pending.len());
        let mut done = Vec::new();
        for c in std::mem::take(&mut self.pending) {
            if now > c.header_ns.saturating_add(limit) {
                done.push(c);
            } else {
                keep.push(c);
            }
        }
        self.pending = keep;
        for c in done {
            self.finalize(c, false, docs, out);
        }
        // Header stages Go has timed out by now.
        let deadline = self
            .cfg
            .header_timeout_ns
            .saturating_add(TIMEOUT_BAND_NS)
            .saturating_add(slack);
        let stale: Vec<FlowKey> = self
            .inbound
            .iter()
            .filter(|(_, f)| !f.header_done && now > f.syn_ns.saturating_add(deadline))
            .map(|(k, _)| *k)
            .collect();
        for k in stale {
            let Some(f) = self.inbound.get_mut(&k) else {
                continue;
            };
            f.header_done = true;
            let rust = match f.stage1 {
                Err(r) => Rust::Reject(r),
                Ok(()) => Rust::Reject(Reason::SlowHeader),
            };
            let case = Case {
                port: Some(f.port),
                syn_ns: f.syn_ns,
                header_ns: f.syn_ns.saturating_add(self.cfg.header_timeout_ns),
                client: None,
                rust,
                inconclusive: f.stage1_inconclusive,
                caps_known: true,
                builtin: false,
            };
            self.finalize(case, false, docs, out);
        }
        // Flows idle past Go's idle timeout are gone.
        let idle: Vec<FlowKey> = self
            .inbound
            .iter()
            .filter(|(_, f)| now > f.last_ns.saturating_add(WARMUP_NS))
            .map(|(k, _)| *k)
            .collect();
        for k in idle {
            if let Some(f) = self.inbound.remove(&k) {
                self.end_inbound(f);
            }
        }
        let idle: Vec<FlowKey> = self
            .outbound
            .iter()
            .filter(|(_, f)| now > f.last_ns.saturating_add(WARMUP_NS))
            .map(|(k, _)| *k)
            .collect();
        for k in idle {
            if let Some(f) = self.outbound.remove(&k) {
                self.end_session(f.session);
            }
        }
    }

    /// Prunes `docs` to what the cases still open at `now` can need: the
    /// oldest connection still waiting (its header or Go's outcome), less
    /// Go's header timeout, the forward window, the live slack, the
    /// document settle time and the timeout band.
    pub fn prune_docs(&self, docs: &mut Docs, now: i64) {
        let oldest = self
            .pending
            .iter()
            .map(|c| c.syn_ns)
            .chain(
                self.inbound
                    .values()
                    .filter(|f| !f.header_done)
                    .map(|f| f.syn_ns),
            )
            .fold(now, i64::min);
        let reach = self
            .cfg
            .header_timeout_ns
            .saturating_add(FORWARD_WINDOW_NS)
            .saturating_add(TICK_SLACK_NS)
            .saturating_add(DOC_SETTLE_NS)
            .saturating_add(TIMEOUT_BAND_NS);
        docs.prune(oldest.saturating_sub(reach));
    }

    /// A live tick at the local clock (no record arrived).
    pub fn tick(&mut self, now: i64, docs: &Docs, out: &mut dyn Write) {
        if self.start_ns.is_some() {
            self.expire(now, docs, out, TICK_SLACK_NS);
        }
    }

    /// The capture ended at its last record: what the window covers is
    /// closed, the rest inconclusive.
    pub fn finish(&mut self, docs: &Docs, out: &mut dyn Write) {
        let last = self.last_ns;
        self.expire(last, docs, out, 0);
        for c in std::mem::take(&mut self.pending) {
            let mut c = c;
            c.inconclusive = Some("eof");
            self.finalize(c, false, docs, out);
        }
        let open = self.inbound.values().filter(|f| !f.header_done).count();
        for _ in 0..open {
            bump(&mut self.counts, "inconclusive.eof");
        }
    }

    /// The `shadow: tap {…}` summary line.
    pub fn summary_line(&self) -> String {
        let mut s = String::from("shadow: tap {");
        for (i, (k, v)) in self.counts.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{k}\":{v}"));
        }
        s.push('}');
        s
    }
}

/// Feeds one pcap stream through `tap`; `poll` runs between records
/// (the live driver's document poll; a replay passes a no-op). Returns
/// the stream error that ended it, if any.
pub fn replay(
    tap: &mut Tap,
    input: impl Read,
    docs: &Docs,
    out: &mut dyn Write,
) -> Option<pcap::StreamError> {
    let mut r = match pcap::Reader::new(input) {
        Ok(r) => r,
        Err(e) => {
            tap.count(&format!("stream.{}", e.as_str()));
            return Some(e);
        }
    };
    let lt = r.linktype;
    let mut res = None;
    loop {
        match r.next_record() {
            Next::End => break,
            Next::OverSnaplen => tap.count("over_snaplen"),
            Next::Failed(e) => {
                tap.count(&format!("stream.{}", e.as_str()));
                res = Some(e);
                break;
            }
            Next::Record(rec) => feed_record(tap, lt, &rec, docs, out),
        }
    }
    tap.finish(docs, out);
    res
}

fn feed_record(tap: &mut Tap, linktype: u32, rec: &pcap::Record, docs: &Docs, out: &mut dyn Write) {
    // Every record moves the capture's clock (a dropped one too).
    if tap.start_ns.is_none() {
        tap.start_ns = Some(rec.ts_ns);
    }
    tap.last_ns = tap.last_ns.max(rec.ts_ns);
    tap.expire(rec.ts_ns, docs, out, 0);
    match pcap::decode(linktype, &rec.data) {
        Ok(seg) => tap.segment(rec.ts_ns, &seg, docs, out),
        Err(pcap::Drop::Malformed) => tap.count("malformed"),
        Err(d) => tap.count(&format!("dropped.{}", d.as_str())),
    }
}

// ------------------------------------------------------------ live driver

fn stamp_ns(path: &std::path::Path) -> Option<crate::watch::Stamp> {
    crate::watch::Stamp::of(path).ok()
}

fn now_ns() -> i64 {
    crate::edge::admit::unix_ns(crate::clock::now())
}

/// Reads vpn.json read-only (a refusal is no document).
fn load_doc(cfg: &Config, reserved: &Reserved) -> Option<Arc<Doc>> {
    vpndoc::load(
        std::path::Path::new(&cfg.vpn_file),
        crate::clock::now(),
        reserved,
    )
    .ok()
    .map(Arc::new)
}

enum Msg {
    Linktype(u32),
    Record(pcap::Record),
    Over,
    End(Option<pcap::StreamError>),
}

/// `wg shadow-tap`: the pcap on `input` until it ends. Exit 0 at its end,
/// 1 when the stream broke.
pub fn run(cfg: &Config, input: Box<dyn Read + Send>, out: &mut dyn Write) -> i32 {
    let reserved = Reserved::new(&cfg.core_subnets);
    let path = std::path::PathBuf::from(&cfg.vpn_file);
    let mut docs = Docs::new();
    let mut last_stamp = stamp_ns(&path);
    let first = last_stamp.map_or(now_ns(), |s| s.mtime);
    let size = |s: Option<crate::watch::Stamp>| s.map_or(0, |s| u64::try_from(s.size).unwrap_or(0));
    docs.push_sized(first, first, load_doc(cfg, &reserved), size(last_stamp));
    let mut tap = Tap::new(TapConfig::from_config(cfg));
    let _ = writeln!(
        out,
        "shadow: tap started (pcap on stdin, snaplen {})",
        pcap::SNAPLEN
    );
    let (tx, rx) = std::sync::mpsc::sync_channel::<Msg>(1024);
    let reader = std::thread::spawn(move || {
        let mut r = match pcap::Reader::new(input) {
            Ok(r) => r,
            Err(e) => {
                let _ = tx.send(Msg::End(Some(e)));
                return;
            }
        };
        if tx.send(Msg::Linktype(r.linktype)).is_err() {
            return;
        }
        loop {
            let m = match r.next_record() {
                Next::End => Msg::End(None),
                Next::Failed(e) => Msg::End(Some(e)),
                Next::OverSnaplen => Msg::Over,
                Next::Record(rec) => Msg::Record(rec),
            };
            let end = matches!(m, Msg::End(_));
            if tx.send(m).is_err() || end {
                return;
            }
        }
    });
    let mut linktype = pcap::LINKTYPE_ETHERNET;
    let mut last_poll = now_ns();
    let mut last_summary = last_poll;
    let code = loop {
        let msg = rx.recv_timeout(Duration::from_millis(500));
        let now = now_ns();
        if now.saturating_sub(last_poll) >= 500_000_000 {
            let s = stamp_ns(&path);
            if s != last_stamp {
                let lo = s.map_or(last_poll, |s| s.mtime.min(now)).min(last_poll);
                docs.push_sized(lo, now, load_doc(cfg, &reserved), size(s));
                last_stamp = s;
            }
            last_poll = now;
            tap.tick(now, &docs, out);
            tap.prune_docs(&mut docs, now);
        }
        if now.saturating_sub(last_summary) >= 60_000_000_000 {
            let _ = writeln!(out, "{}", tap.summary_line());
            last_summary = now;
        }
        match msg {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break 1,
            Ok(Msg::Linktype(l)) => linktype = l,
            Ok(Msg::Over) => tap.count("over_snaplen"),
            Ok(Msg::Record(rec)) => feed_record(&mut tap, linktype, &rec, &docs, out),
            Ok(Msg::End(None)) => break 0,
            Ok(Msg::End(Some(e))) => {
                tap.count(&format!("stream.{}", e.as_str()));
                break 1;
            }
        }
    };
    let _ = reader.join();
    tap.finish(&docs, out);
    let _ = writeln!(out, "{}", tap.summary_line());
    code
}
