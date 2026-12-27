//! Go `AgentGatherer` (metrics.go): `Gather`, `scrape` and the merge.
//!
//! - Targets: the applied document's ready peers, only while the live
//!   document IS the applied one (Go compares pointers: [`AgentLink::docs`]
//!   gives `Arc`s, compared with `Arc::ptr_eq`). No target: no family at
//!   all; the TLS files unreadable: no family at all.
//! - Each target is scraped concurrently, all within one deadline: the
//!   timeout from the gather's start (Go's `Client.Timeout` over dial,
//!   handshake, head and body, every scrape started at once). A scrape
//!   still waiting at the deadline (for its dial, a scrape place or the
//!   parse) fails: `wg_link_agent_scrape_ok` 0 (final review 2 A-I2: a
//!   gather never outlasts the timeout, whatever the hanging workers).
//! - The merge: `wg_link_agent_scrape_ok{server}` first (target order),
//!   then the agents' `portcullis_agent_*` families by name; a series with
//!   a `server` label other than the agent's id is dropped, the others get
//!   `server=<id>` (labels sorted by name); a family whose type differs
//!   from the one an earlier agent gave is skipped.
//! - Memory (final review B-I1 and final review 2 A-I1, deny-side class
//!   `agent-scrape-memory`): one gather at a time (a concurrent `/metrics`
//!   waits for the one in flight and gets its families), each charged to
//!   the governor as `Role::Link` before it uses the memory:
//!   [`AGENT_HANDSHAKE_CHARGE`] before the dial (refused: no dial), then,
//!   once the handshake is done, a scrape place (at most
//!   [`MAX_AGENT_SCRAPES`] at once) and [`MAX_AGENT_BODY`] more (refused:
//!   no body read), [`AGENT_PARSE_BOUND`] more before the parse (one parse
//!   at a time); after the parse the charge shrinks to the parsed
//!   families' size ([`families_bytes`]). The merge's and the hand-off's
//!   memory (the merged copy in `Gatherers`, the encoded text, its gzip
//!   copy) is charged before the merge, then every charge is set to the
//!   merged families' size plus the hand-off and travels with them in
//!   [`Gathered::hold`] until `/metrics` has encoded its body. A joined
//!   `/metrics` takes the shared families when it is the last holder, else
//!   its copy is charged first. Any refused charge fails the agents'
//!   scrapes it covers (`wg_link_agent_scrape_ok` 0). The scrape's charges
//!   ride in the parse's blocking task, so they come back when it ends on
//!   every path (an error, a timeout that dropped the scrape, a panic in
//!   the parser).

use std::collections::BTreeMap;
use std::future::Future;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::ClientConfig;
use tokio::sync::{watch, Semaphore};
use tokio::time::Instant;

use crate::governor::{Charge, Governor, Role};

use super::tls::{self, Conn, TlsStream};
use super::{
    AGENT_METRIC_PREFIX, AGENT_TIMEOUT, CONTROL_PORT, MAX_AGENT_BODY, MAX_AGENT_FAMILIES,
    MAX_AGENT_LABELS, MAX_AGENT_LABEL_PAIRS, MAX_AGENT_METRICS, NODE_DOMAIN,
};
use crate::goport::expfmt;
use crate::goport::http1::{read_agent_body, BufReader, Source};
use crate::goport::prom::{
    Bucket, Family, Gathered, Gatherer, Hold, LabelPair, Metric, MetricType, Quantile, Value,
};
use crate::linkdoc::{Doc, STATE_READY};

/// A dial's result.
pub type DialFuture = Pin<Box<dyn Future<Output = Result<Box<dyn Conn>, String>> + Send>>;

/// What the gatherer needs of the link role (Go `*Link`).
pub trait AgentLink: Send + Sync {
    /// (live, applied): Go's `docsLocked` under the link's lock.
    fn docs(&self) -> (Option<Arc<Doc>>, Option<Arc<Doc>>);
    /// A TCP connection through the tunnel (Go `l.stack.DialTCP`).
    fn dial(&self, to: SocketAddrV4) -> DialFuture;
}

/// Go `AgentGatherer`.
pub struct AgentGatherer {
    pub link: Arc<dyn AgentLink>,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub ca_file: PathBuf,
    /// Zero: [`AGENT_TIMEOUT`].
    pub timeout: Duration,
    /// The single flight, the scrape and parse limits and the governor.
    pub gate: ScrapeGate,
}

/// The parse's measured peak growth on the largest agent body, the caps
/// stopping it (`tests/agent_alloc.rs` holds every case under it: its
/// `BOUND` is this constant; the largest measured, ~230k TYPE-only
/// families, 32.3 MiB).
pub const AGENT_PARSE_BOUND: usize = 48 << 20;

/// A scrape's TLS state from the dial to its end, charged before the dial
/// (its TCP socket is the link netstack's own charge): rustls' 64 KiB
/// handshake-message cap and 16 KiB received-plaintext limit, the 18 KiB
/// record buffer of [`TlsStream`] and the response reader's buffer,
/// rounded up.
pub const AGENT_HANDSHAKE_CHARGE: usize = 128 << 10;

/// A scrape's whole charge at its peak: the TLS state, the body and its
/// parse.
pub const AGENT_SCRAPE_CHARGE: usize = AGENT_HANDSHAKE_CHARGE + MAX_AGENT_BODY + AGENT_PARSE_BOUND;

/// Scrapes reading a body at once (a scrape takes a place once its
/// handshake is done; dials and handshakes run for every target at once,
/// as Go's).
pub const MAX_AGENT_SCRAPES: usize = 2;

/// Parses at once: two whole scrape charges (2 × 52.1 MiB) never fit the
/// link's floor and the pool (70.4 MiB) together, two bodies and one parse
/// (56.25 MiB) do.
const MAX_AGENT_PARSES: usize = 1;

type Flight = watch::Receiver<Option<Arc<Out>>>;

/// [`AgentGatherer`]'s limits: one gather in flight, the scrape and parse
/// places, the governor (None: ungoverned, tests only; the link role
/// passes its governor).
pub struct ScrapeGate {
    governor: Option<Arc<Governor>>,
    scrapes: Arc<Semaphore>,
    parses: Arc<Semaphore>,
    flight: Mutex<Option<Flight>>,
    #[cfg(feature = "test-hooks")]
    parse_panic: Arc<std::sync::atomic::AtomicBool>,
}

impl ScrapeGate {
    /// The gate charging `governor` (None: ungoverned).
    pub fn new(governor: Option<Arc<Governor>>) -> ScrapeGate {
        ScrapeGate {
            governor,
            scrapes: Arc::new(Semaphore::new(MAX_AGENT_SCRAPES)),
            parses: Arc::new(Semaphore::new(MAX_AGENT_PARSES)),
            flight: Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            parse_panic: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Ungoverned (tests).
    pub fn ungoverned() -> ScrapeGate {
        ScrapeGate::new(None)
    }

    fn flight(&self) -> std::sync::MutexGuard<'_, Option<Flight>> {
        self.flight.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `n` bytes charged to the link (Some(None) ungoverned), or None:
    /// refused.
    fn charge(&self, n: usize) -> Option<Option<Charge>> {
        match &self.governor {
            Some(g) => g.charge(Role::Link, None, n, false).map(Some),
            None => Some(None),
        }
    }
}

/// Clears the gate's flight when the gather that started it ends (also
/// when it is dropped half-way: its waiters then start their own).
struct FlightEnd<'a>(&'a ScrapeGate);

impl Drop for FlightEnd<'_> {
    fn drop(&mut self) {
        *self.0.flight() = None;
    }
}

#[cfg(feature = "test-hooks")]
impl ScrapeGate {
    /// Test hook: every parse within this gate panics (the refund check).
    pub fn set_parse_panic(&self, on: bool) {
        self.parse_panic
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(feature = "test-hooks")]
fn parse_hook(on: &std::sync::atomic::AtomicBool) {
    if on.load(std::sync::atomic::Ordering::SeqCst) {
        #[allow(clippy::panic)]
        {
            panic!("agent parse test hook");
        }
    }
}

/// A heap allocation of `n` bytes as the allocator holds it (glibc's
/// chunk: 8 bytes of header, 16-byte steps, 32 at least; musl's mallocng
/// keeps less): what [`families_bytes`] counts per allocation, so many
/// short strings aren't under-counted (final review 2 A-M1).
fn heap(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    (n.saturating_add(23) & !15).max(32)
}

/// `n` items of `T` in one allocation.
fn heap_of<T>(n: usize) -> usize {
    heap(n.saturating_mul(size_of::<T>()))
}

/// A BTreeMap entry's share of its node, roughly.
const ENTRY: usize = 64;

/// One family's heap bytes (its own struct not included).
fn family_heap(f: &Family) -> usize {
    let mut n = 0usize;
    let mut add = |x: usize| n = n.saturating_add(x);
    add(heap(f.name.capacity()));
    add(f.help.as_ref().map_or(0, |h| heap(h.capacity())));
    add(heap_of::<Metric>(f.metric.capacity()));
    for m in &f.metric {
        add(heap_of::<LabelPair>(m.label.capacity()));
        for l in &m.label {
            add(heap(l.name.capacity()));
            add(heap(l.value.capacity()));
        }
        match &m.value {
            Value::Summary { quantile, .. } => add(heap_of::<Quantile>(quantile.capacity())),
            Value::Histogram { bucket, .. } => add(heap_of::<Bucket>(bucket.capacity())),
            _ => {}
        }
    }
    n
}

/// The bytes the parsed families hold (an estimate from their capacities
/// and sizes, each allocation as [`heap`] counts it; what the scrape's
/// charge shrinks to after the parse).
pub fn families_bytes(fams: &BTreeMap<String, Family>) -> usize {
    fams.iter().fold(0usize, |n, (k, f)| {
        n.saturating_add(ENTRY)
            .saturating_add(heap(k.capacity()))
            .saturating_add(size_of::<Family>())
            .saturating_add(family_heap(f))
    })
}

/// [`families_bytes`] of a merged list (what a gather hands on).
pub fn merged_bytes(fams: &[Family]) -> usize {
    fams.iter().fold(heap_of::<Family>(fams.len()), |n, f| {
        n.saturating_add(family_heap(f))
    })
}

/// The request bytes for `GET /v1/metrics`: Go 1.27.4's Transport's
/// (`Request.write`'s order and text, the scrape's Accept header) as a
/// Transport with `DisableCompression` writes them: no
/// `Accept-Encoding: gzip` line (fix round 1: the scrape asks for no
/// compression; the agent's promhttp handler then answers uncompressed).
pub fn request_bytes(host: &str) -> Vec<u8> {
    format!(
        "GET /v1/metrics HTTP/1.1\r\nHost: {host}:{CONTROL_PORT}\r\nUser-Agent: Go-http-client/1.1\r\nAccept: text/plain; version=0.0.4; charset=utf-8\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// One agent's parsed families, the charge that covers them and the
/// body's length (the encoded text's estimate).
struct Scraped {
    fams: BTreeMap<String, Family>,
    charge: Option<Charge>,
    body_len: usize,
}

/// The governor refused a scrape's charge.
pub const SCRAPE_MEMORY: &str = "the memory governor refused the scrape";

async fn scrape_inner(
    cfg: Arc<ClientConfig>,
    link: &dyn AgentLink,
    gate: &ScrapeGate,
    id: &str,
    addr: Ipv4Addr,
) -> Result<Scraped, String> {
    // The TLS state's bytes before the dial: refused, no dial.
    let mut charge = gate.charge(AGENT_HANDSHAKE_CHARGE).ok_or(SCRAPE_MEMORY)?;
    let name = format!("{id}.{NODE_DOMAIN}");
    let conn = link.dial(SocketAddrV4::new(addr, CONTROL_PORT)).await?;
    let mut tls = TlsStream::connect(conn, cfg, &name).await?;
    // A body place once the handshake is done (a hanging dial or
    // handshake holds none), then the body's bytes: refused, nothing is
    // read.
    let _place = gate
        .scrapes
        .acquire()
        .await
        .map_err(|_| "the scrape places are closed".to_string())?;
    if let Some(c) = charge.as_mut() {
        if !c.grow(MAX_AGENT_BODY) {
            return Err(SCRAPE_MEMORY.to_string());
        }
    }
    tls.write_all(&request_bytes(&name)).await?;
    let body = read_agent_body(&mut BufReader::new(tls), MAX_AGENT_BODY).await?;
    let body_len = body.len();
    // One parse at a time, its bound charged before it starts.
    let parse = gate
        .parses
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "the parse places are closed".to_string())?;
    if let Some(c) = charge.as_mut() {
        if !c.grow(AGENT_PARSE_BOUND) {
            return Err(SCRAPE_MEMORY.to_string());
        }
    }
    #[cfg(feature = "test-hooks")]
    let hook = gate.parse_panic.clone();
    // The parse is CPU only (linear, bounded by the body and the caps):
    // off the runtime's threads, so it never stalls the other scrapes. A
    // timeout drops this future and the parse's result with it; the
    // blocking parse itself runs on to its bounded end, holding the body,
    // its charge and the parse place until then (a panic drops them as
    // it unwinds).
    tokio::task::spawn_blocking(move || {
        let held = (parse, body);
        #[cfg(feature = "test-hooks")]
        parse_hook(&hook);
        let fams = parse_agent(&held.1)?;
        drop(held);
        if let Some(c) = charge.as_mut() {
            let keep = families_bytes(&fams);
            c.shrink(c.bytes().saturating_sub(keep));
        }
        Ok(Scraped {
            fams,
            charge,
            body_len,
        })
    })
    .await
    .map_err(|_| "the parse task failed".to_string())?
}

/// The parse limits of an agent's body: Go's family and series caps
/// (Go checks them after the parse; checking during it only refuses
/// sooner), [`MAX_AGENT_LABELS`] and [`MAX_AGENT_LABEL_PAIRS`] (deny-side
/// classes: Go has neither).
pub const AGENT_LIMITS: expfmt::Limits = expfmt::Limits {
    families: MAX_AGENT_FAMILIES,
    series: MAX_AGENT_METRICS,
    labels: MAX_AGENT_LABELS,
    pairs: MAX_AGENT_LABEL_PAIRS,
};

/// An agent's body parsed within [`AGENT_LIMITS`].
pub fn parse_agent(body: &[u8]) -> Result<BTreeMap<String, Family>, String> {
    expfmt::parse_text_limited(body, AGENT_LIMITS)
}

/// The scrape after its request on any source: the response read
/// ([`read_agent_body`]) and parsed ([`parse_agent`]) in place (the fuzz
/// harness; [`scrape`] parses on a blocking thread).
pub async fn read_agent<S: Source>(
    br: &mut BufReader<S>,
) -> Result<BTreeMap<String, Family>, String> {
    let body = read_agent_body(br, MAX_AGENT_BODY).await?;
    parse_agent(&body)
}

/// `timeout` from now (an overflow: now, so nothing waits).
fn deadline_in(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
}

/// Go `scrape`: one agent's families, or why not (ungoverned, no gate).
pub async fn scrape(
    cfg: Arc<ClientConfig>,
    link: &dyn AgentLink,
    id: &str,
    addr: Ipv4Addr,
    timeout: Duration,
) -> Result<BTreeMap<String, Family>, String> {
    let gate = ScrapeGate::ungoverned();
    scrape_gated(cfg, link, &gate, id, addr, deadline_in(timeout))
        .await
        .map(|s| s.fams)
}

/// [`scrape`] within `gate`, ending by `deadline` (the gather's).
async fn scrape_gated(
    cfg: Arc<ClientConfig>,
    link: &dyn AgentLink,
    gate: &ScrapeGate,
    id: &str,
    addr: Ipv4Addr,
    deadline: Instant,
) -> Result<Scraped, String> {
    match tokio::time::timeout_at(deadline, scrape_inner(cfg, link, gate, id, addr)).await {
        Ok(r) => r,
        Err(_) => Err("timeout".to_string()),
    }
}

fn forged_server(m: &Metric, id: &str) -> bool {
    m.label
        .iter()
        .any(|lp| lp.name == "server" && lp.value != id)
}

fn relabel(m: &mut Metric, id: &str) {
    m.label.retain(|lp| lp.name != "server");
    // One more slot, not a doubling: what `merge_headroom` charges.
    m.label.reserve_exact(1);
    m.label.push(LabelPair {
        name: "server".to_string(),
        value: id.to_string(),
    });
    m.label.sort_by(|a, b| a.name.cmp(&b.name));
}

/// One gather's result, shared by the `/metrics` calls that joined it.
struct Out {
    families: Vec<Family>,
    /// The charges covering `families` and their hand-off.
    hold: Hold,
    /// The hand-off's estimate ([`handoff_bytes`]): a joined call's copy
    /// is charged its families and this.
    handoff: usize,
}

impl Out {
    fn empty() -> Out {
        Out {
            families: Vec::new(),
            hold: Hold::default(),
            handoff: 0,
        }
    }
}

/// The charges of a gather's families, kept in its [`Hold`] (given back
/// when it is dropped).
struct HeldCharges {
    _charges: Vec<Charge>,
}

fn hold_of(charges: Vec<Charge>) -> Hold {
    if charges.is_empty() {
        return Hold::default();
    }
    Hold::new(Arc::new(HeldCharges { _charges: charges }))
}

/// What the merge allocates beyond the parsed families, at most: each
/// series' `server` pair (one slot, its two strings), one relabel's
/// reallocation at a time, the family lists' appends (old and new lists
/// side by side, a doubling), the merged map's entries and the
/// `scrape_ok` family.
fn merge_headroom(scrapes: &[(String, Option<BTreeMap<String, Family>>)]) -> usize {
    let mut n = heap_of::<LabelPair>(MAX_AGENT_LABELS.saturating_add(1));
    let mut add = |x: usize| n = n.saturating_add(x);
    let mut series_all = 0usize;
    for (id, fams) in scrapes {
        add(size_of::<Metric>()
            .saturating_add(heap_of::<LabelPair>(1))
            .saturating_add(heap("server".len()))
            .saturating_add(heap(id.len()))
            .saturating_mul(2));
        let Some(fams) = fams else { continue };
        for f in fams.values() {
            let series = f.metric.len();
            series_all = series_all.saturating_add(series);
            add(ENTRY);
            add(series.saturating_mul(
                size_of::<LabelPair>()
                    .saturating_add(heap("server".len()))
                    .saturating_add(heap(id.len())),
            ));
        }
    }
    add(series_all
        .saturating_mul(size_of::<Metric>())
        .saturating_mul(3));
    add(256);
    n
}

/// What the merged families cost on their way out, at most: `Gatherers`'
/// merged copy (its new lists doubling, the old ones until each is moved,
/// a consistency hash per series, the names and helps it clones) and the
/// encoding (the text at most 4 × the bodies plus every series' `server`
/// label, in a doubling buffer, and its gzip copy with the compressor's
/// state).
fn handoff_bytes<'a>(fams: impl Iterator<Item = &'a Family>, bodies: usize, ids: usize) -> usize {
    let mut series = 0usize;
    let mut names = 0usize;
    for f in fams {
        series = series.saturating_add(f.metric.len());
        names = names
            .saturating_add(ENTRY)
            .saturating_add(size_of::<Family>())
            .saturating_add(heap(f.name.len()).saturating_mul(3))
            .saturating_add(f.help.as_ref().map_or(0, |h| heap(h.len())))
            .saturating_add(f.name.len().saturating_mul(2))
            .saturating_add(64);
    }
    let gatherers = series
        .saturating_mul(size_of::<Metric>().saturating_mul(3).saturating_add(ENTRY))
        .saturating_add(names);
    let text = bodies
        .saturating_add(series.saturating_mul(ids.saturating_add(32)))
        .saturating_mul(4)
        .saturating_add(names);
    // The sink (doubling), its write sizes, the gzip output (doubling).
    let encode = text
        .saturating_mul(4)
        .saturating_add(text / 256)
        .saturating_add(512 << 10);
    gatherers.saturating_add(encode)
}

/// Every agent of `fams` (a gather's merged families) failed: its
/// `scrape_ok` family alone, every value 0.
fn all_failed(fams: &[Family]) -> Vec<Family> {
    let Some(ok) = fams.first() else {
        return Vec::new();
    };
    let mut ok = ok.clone();
    for m in &mut ok.metric {
        m.value = Value::Gauge { value: Some(0.0) };
    }
    vec![ok]
}

impl AgentGatherer {
    /// A gatherer within `gate` (its timeout zero: [`AGENT_TIMEOUT`]).
    pub fn new(
        link: Arc<dyn AgentLink>,
        cert_file: PathBuf,
        key_file: PathBuf,
        ca_file: PathBuf,
        timeout: Duration,
        gate: ScrapeGate,
    ) -> AgentGatherer {
        AgentGatherer {
            link,
            cert_file,
            key_file,
            ca_file,
            timeout,
            gate,
        }
    }

    /// Go `Gather` (the families; Go's error is always nil), with the
    /// charges that cover them in `hold`. One gather at a time: a call
    /// while one is in flight waits for it and gets its families (B-I1
    /// single flight; the in-flight gather started before this call, as
    /// Go's would have).
    pub async fn gather_families(&self) -> Gathered {
        loop {
            // Join the flight in the air, or start one (the lock is held
            // only for this choice).
            let joined: Result<Flight, watch::Sender<Option<Arc<Out>>>> = {
                let mut f = self.gate.flight();
                match &*f {
                    Some(rx) => Ok(rx.clone()),
                    None => {
                        let (tx, rx) = watch::channel(None);
                        *f = Some(rx);
                        Err(tx)
                    }
                }
            };
            let mut rx = match joined {
                Ok(rx) => rx,
                Err(tx) => {
                    let end = FlightEnd(&self.gate);
                    let out = Arc::new(self.gather_once().await);
                    let _ = tx.send(Some(out.clone()));
                    drop(end);
                    drop(tx);
                    return self.take(out);
                }
            };
            let got = match rx.wait_for(Option::is_some).await {
                Ok(v) => (*v).clone(),
                Err(_) => None,
            };
            drop(rx);
            if let Some(out) = got {
                return self.take(out);
            }
            // The gather it waited for was dropped half-way: start one.
        }
    }

    /// A gather's result for one caller: the shared families themselves
    /// when it is the last holder, else a copy charged first (refused:
    /// every agent's `scrape_ok` 0, no copy made).
    fn take(&self, out: Arc<Out>) -> Gathered {
        let shared = match Arc::try_unwrap(out) {
            Ok(o) => {
                return Gathered {
                    families: o.families,
                    errors: Vec::new(),
                    hold: o.hold,
                }
            }
            Err(shared) => shared,
        };
        let need = merged_bytes(&shared.families).saturating_add(shared.handoff);
        match self.gate.charge(need) {
            Some(c) => Gathered {
                families: shared.families.clone(),
                errors: Vec::new(),
                hold: hold_of(c.into_iter().collect()),
            },
            None => Gathered {
                families: all_failed(&shared.families),
                errors: Vec::new(),
                hold: Hold::default(),
            },
        }
    }

    async fn gather_once(&self) -> Out {
        let (live, cur) = self.link.docs();
        // Every ready peer is a target, as Go's. linkdoc::parse accepts only
        // an unzoned IPv4 worker address, so `None` (no such address) can't
        // happen; if it did, the peer's scrape fails (scrape_ok 0), as Go's
        // dial of an unusable address would.
        let mut targets: Vec<(String, Option<Ipv4Addr>)> = Vec::new();
        if let (Some(live), Some(cur)) = (&live, &cur) {
            if Arc::ptr_eq(live, cur) {
                for p in &cur.peers {
                    if p.state != STATE_READY {
                        continue;
                    }
                    let v4 = p.addr().and_then(|a| match (a.ip, &a.zone) {
                        (IpAddr::V4(v4), None) => Some(v4),
                        _ => None,
                    });
                    targets.push((p.id.clone(), v4));
                }
            }
        }
        if targets.is_empty() {
            return Out::empty();
        }
        let Ok(cfg) = tls::load(&self.cert_file, &self.key_file, &self.ca_file) else {
            return Out::empty();
        };
        let timeout = if self.timeout.is_zero() {
            AGENT_TIMEOUT
        } else {
            self.timeout
        };
        // One deadline for the whole gather (A-I2).
        let deadline = deadline_in(timeout);
        let link = &*self.link;
        let gate = &self.gate;
        let scrapes = targets.iter().map(|(id, addr)| {
            let cfg = cfg.clone();
            async move {
                match addr {
                    Some(a) => scrape_gated(cfg, link, gate, id, *a, deadline).await,
                    None => Err("no IPv4 link address".to_string()),
                }
            }
        });
        let results = join_all(scrapes.collect()).await;
        let mut charges = Vec::new();
        let mut bodies = 0usize;
        let mut ids = 0usize;
        let scraped: Vec<(String, Option<BTreeMap<String, Family>>)> = targets
            .into_iter()
            .zip(results)
            .map(|((id, _), r)| {
                ids = ids.max(id.len());
                let fams = r.ok().map(|s| {
                    charges.extend(s.charge);
                    bodies = bodies.saturating_add(s.body_len);
                    s.fams
                });
                (id, fams)
            })
            .collect();
        self.merge_charged(scraped, charges, bodies, ids)
    }

    /// [`merge`] with every byte charged until the families are encoded
    /// (A-I1): the merge's headroom and a first hand-off estimate before
    /// it, then the charges set to the merged families' size and their
    /// hand-off. A refused charge: every agent's `scrape_ok` 0.
    fn merge_charged(
        &self,
        scraped: Vec<(String, Option<BTreeMap<String, Family>>)>,
        mut charges: Vec<Charge>,
        bodies: usize,
        ids: usize,
    ) -> Out {
        let failed = |scraped: Vec<(String, Option<BTreeMap<String, Family>>)>| {
            merge(scraped.into_iter().map(|(id, _)| (id, None)).collect())
        };
        // The hand-off of the families as parsed (the merge drops series
        // and adds the `server` pairs, which `handoff_bytes` counts per
        // series) and the `scrape_ok` family's.
        let parsed = scraped
            .iter()
            .filter_map(|(_, f)| f.as_ref())
            .flat_map(|f| f.values());
        let first_handoff = handoff_bytes(parsed, bodies, ids).saturating_add(
            scraped
                .len()
                .saturating_mul(size_of::<Metric>().saturating_mul(3).saturating_add(ENTRY))
                .saturating_add(1024),
        );
        let extra = merge_headroom(&scraped).saturating_add(first_handoff);
        let Some(mut extra) = self.gate.charge(extra) else {
            drop(charges);
            return Out {
                families: failed(scraped),
                hold: Hold::default(),
                handoff: 0,
            };
        };
        let ids_all: Vec<String> = scraped.iter().map(|(id, _)| id.clone()).collect();
        let families = merge(scraped);
        let handoff = handoff_bytes(families.iter(), bodies, ids);
        let need = merged_bytes(&families).saturating_add(handoff);
        let held = charges
            .iter()
            .chain(extra.iter())
            .map(Charge::bytes)
            .fold(0, usize::saturating_add);
        if let Some(e) = extra.as_mut() {
            if need > held {
                // The estimate fell short: grown, or every agent fails.
                if !e.grow(need.saturating_sub(held)) {
                    drop(families);
                    drop(charges);
                    return Out {
                        families: merge(ids_all.into_iter().map(|id| (id, None)).collect()),
                        hold: Hold::default(),
                        handoff: 0,
                    };
                }
            } else {
                let mut over = held.saturating_sub(need);
                for c in charges.iter_mut().chain(std::iter::once(e)) {
                    let s = over.min(c.bytes());
                    c.shrink(s);
                    over = over.saturating_sub(s);
                }
            }
        }
        charges.extend(extra);
        Out {
            families,
            hold: hold_of(charges),
            handoff,
        }
    }
}

/// Go `Gather`'s merge of the scrapes, in target order: `(id, families)`,
/// None for a failed scrape.
pub fn merge(scrapes: Vec<(String, Option<BTreeMap<String, Family>>)>) -> Vec<Family> {
    let mut ok = Family {
        name: "wg_link_agent_scrape_ok".to_string(),
        help: Some("1 when the server's agent metrics were read.".to_string()),
        typ: MetricType::Gauge,
        metric: Vec::new(),
    };
    let mut merged: BTreeMap<String, Family> = BTreeMap::new();
    for (id, fams) in scrapes {
        ok.metric.push(Metric {
            label: vec![LabelPair {
                name: "server".to_string(),
                value: id.clone(),
            }],
            value: Value::Gauge {
                value: Some(if fams.is_some() { 1.0 } else { 0.0 }),
            },
            timestamp_ms: None,
        });
        for (name, mut f) in fams.unwrap_or_default() {
            if !name.starts_with(AGENT_METRIC_PREFIX) {
                continue;
            }
            f.metric.retain(|m| !forged_server(m, &id));
            for m in &mut f.metric {
                relabel(m, &id);
            }
            if f.metric.is_empty() {
                continue;
            }
            if let Some(have) = merged.get_mut(&name) {
                if have.typ != f.typ {
                    continue;
                }
                have.metric.append(&mut f.metric);
                continue;
            }
            merged.insert(name, f);
        }
    }
    let mut out = vec![ok];
    out.extend(merged.into_values());
    out
}

/// All the futures, concurrently, their results in order.
async fn join_all<F: Future>(fs: Vec<F>) -> Vec<F::Output> {
    let mut fs: Vec<Pin<Box<F>>> = fs.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = fs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (f, o) in fs.iter_mut().zip(out.iter_mut()) {
            if o.is_some() {
                continue;
            }
            match f.as_mut().poll(cx) {
                std::task::Poll::Ready(v) => *o = Some(v),
                std::task::Poll::Pending => pending = true,
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    out.into_iter().flatten().collect()
}

impl Gatherer for AgentGatherer {
    /// Runs [`AgentGatherer::gather_families`] to its end: on the current
    /// multi-thread runtime (`block_in_place`), or a runtime of its own
    /// outside one. On a current-thread runtime it can't block: no family
    /// (fail closed).
    fn gather(&self) -> Gathered {
        use tokio::runtime::{Builder, Handle, RuntimeFlavor};
        match Handle::try_current() {
            Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| h.block_on(self.gather_families()))
            }
            Ok(_) => Gathered::default(),
            Err(_) => match Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt.block_on(self.gather_families()),
                Err(_) => Gathered::default(),
            },
        }
    }
}
