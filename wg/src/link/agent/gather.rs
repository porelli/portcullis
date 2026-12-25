//! Go `AgentGatherer` (metrics.go): `Gather`, `scrape` and the merge.
//!
//! - Targets: the applied document's ready peers, only while the live
//!   document IS the applied one (Go compares pointers: [`AgentLink::docs`]
//!   gives `Arc`s, compared with `Arc::ptr_eq`). No target: no family at
//!   all; the TLS files unreadable: no family at all.
//! - Each target is scraped concurrently, each within the timeout (Go's
//!   `Client.Timeout`: dial, handshake, head and body).
//! - The merge: `wg_link_agent_scrape_ok{server}` first (target order),
//!   then the agents' `portcullis_agent_*` families by name; a series with
//!   a `server` label other than the agent's id is dropped, the others get
//!   `server=<id>` (labels sorted by name); a family whose type differs
//!   from the one an earlier agent gave is skipped.
//! - Memory (final review B-I1, deny-side class `agent-scrape-memory`):
//!   one gather at a time (a concurrent `/metrics` waits for the one in
//!   flight and gets its families), at most [`MAX_AGENT_SCRAPES`] scrapes
//!   at once, each charged to the governor as `Role::Link` before it uses
//!   the memory: [`MAX_AGENT_BODY`] before the dial (refused: no dial, no
//!   body read), [`AGENT_PARSE_BOUND`] more before the parse (one parse at
//!   a time); after the parse the charge shrinks to the parsed families'
//!   size and is held until the merge. A refused charge fails that agent's
//!   scrape (`wg_link_agent_scrape_ok` 0). The charges ride in the parse's
//!   blocking task, so they come back when it ends on every path (an
//!   error, a timeout that dropped the scrape, a panic in the parser).

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::ClientConfig;
use tokio::sync::{watch, Semaphore};

use crate::governor::{Charge, Governor, Role};

use super::tls::{self, Conn, TlsStream};
use super::{
    AGENT_METRIC_PREFIX, AGENT_TIMEOUT, CONTROL_PORT, MAX_AGENT_BODY, MAX_AGENT_FAMILIES,
    MAX_AGENT_LABELS, MAX_AGENT_METRICS, NODE_DOMAIN,
};
use crate::goport::expfmt;
use crate::goport::http1::{read_agent_body, BufReader, Source};
use crate::goport::prom::{Family, Gathered, Gatherer, LabelPair, Metric, MetricType, Value};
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

/// A scrape's whole charge at its peak: the body and its parse.
pub const AGENT_SCRAPE_CHARGE: usize = MAX_AGENT_BODY + AGENT_PARSE_BOUND;

/// Agent scrapes at once (a gather with more targets waits for a place;
/// each scrape's timeout starts when it has one).
pub const MAX_AGENT_SCRAPES: usize = 2;

/// Parses at once: two whole scrape charges (2 × 52 MiB) never fit the
/// link's floor and the pool (70.4 MiB) together, two bodies and one parse
/// (56 MiB) do.
const MAX_AGENT_PARSES: usize = 1;

type Flight = watch::Receiver<Option<Arc<Vec<Family>>>>;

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

/// The bytes the parsed families hold (an estimate from their capacities
/// and sizes; what the scrape's charge shrinks to until the merge).
pub fn families_bytes(fams: &BTreeMap<String, Family>) -> usize {
    use std::mem::size_of;
    /// A BTreeMap entry's share of its node, roughly.
    const ENTRY: usize = 64;
    let mut n = 0usize;
    let mut add = |x: usize| n = n.saturating_add(x);
    for (k, f) in fams {
        add(ENTRY);
        add(k.capacity());
        add(size_of::<Family>());
        add(f.name.capacity());
        add(f.help.as_ref().map_or(0, String::capacity));
        add(f.metric.capacity().saturating_mul(size_of::<Metric>()));
        for m in &f.metric {
            add(m.label.capacity().saturating_mul(size_of::<LabelPair>()));
            for l in &m.label {
                add(l.name.capacity());
                add(l.value.capacity());
            }
            match &m.value {
                Value::Summary { quantile, .. } => add(quantile
                    .capacity()
                    .saturating_mul(size_of::<crate::goport::prom::Quantile>())),
                Value::Histogram { bucket, .. } => add(bucket
                    .capacity()
                    .saturating_mul(size_of::<crate::goport::prom::Bucket>())),
                _ => {}
            }
        }
    }
    n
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

/// One agent's parsed families and the charge that covers them.
type Scraped = (BTreeMap<String, Family>, Option<Charge>);

/// The governor refused a scrape's charge.
pub const SCRAPE_MEMORY: &str = "the memory governor refused the scrape";

async fn scrape_inner(
    cfg: Arc<ClientConfig>,
    link: &dyn AgentLink,
    gate: &ScrapeGate,
    id: &str,
    addr: Ipv4Addr,
) -> Result<Scraped, String> {
    // The body's bytes before the dial: refused, nothing is read.
    let mut charge = gate.charge(MAX_AGENT_BODY).ok_or(SCRAPE_MEMORY)?;
    let name = format!("{id}.{NODE_DOMAIN}");
    let conn = link.dial(SocketAddrV4::new(addr, CONTROL_PORT)).await?;
    let mut tls = TlsStream::connect(conn, cfg, &name).await?;
    tls.write_all(&request_bytes(&name)).await?;
    let body = read_agent_body(&mut BufReader::new(tls), MAX_AGENT_BODY).await?;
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
        Ok((fams, charge))
    })
    .await
    .map_err(|_| "the parse task failed".to_string())?
}

/// The parse limits of an agent's body: Go's family and series caps
/// (Go checks them after the parse; checking during it only refuses
/// sooner) and [`MAX_AGENT_LABELS`] (a deny-side class: Go has none).
pub const AGENT_LIMITS: expfmt::Limits = expfmt::Limits {
    families: MAX_AGENT_FAMILIES,
    series: MAX_AGENT_METRICS,
    labels: MAX_AGENT_LABELS,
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

/// Go `scrape`: one agent's families, or why not (ungoverned, no gate).
pub async fn scrape(
    cfg: Arc<ClientConfig>,
    link: &dyn AgentLink,
    id: &str,
    addr: Ipv4Addr,
    timeout: Duration,
) -> Result<BTreeMap<String, Family>, String> {
    let gate = ScrapeGate::ungoverned();
    scrape_gated(cfg, link, &gate, id, addr, timeout)
        .await
        .map(|(f, _)| f)
}

/// [`scrape`] within `gate`: a scrape place first (its timeout starts
/// once it has one), then the charges.
async fn scrape_gated(
    cfg: Arc<ClientConfig>,
    link: &dyn AgentLink,
    gate: &ScrapeGate,
    id: &str,
    addr: Ipv4Addr,
    timeout: Duration,
) -> Result<Scraped, String> {
    let _place = gate
        .scrapes
        .acquire()
        .await
        .map_err(|_| "the scrape places are closed".to_string())?;
    match tokio::time::timeout(timeout, scrape_inner(cfg, link, gate, id, addr)).await {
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
    m.label.push(LabelPair {
        name: "server".to_string(),
        value: id.to_string(),
    });
    m.label.sort_by(|a, b| a.name.cmp(&b.name));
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

    /// Go `Gather` (the families; Go's error is always nil). One gather at
    /// a time: a call while one is in flight waits for it and gets its
    /// families (B-I1 single flight; the in-flight gather started before
    /// this call, as Go's would have).
    pub async fn gather_families(&self) -> Vec<Family> {
        loop {
            // Join the flight in the air, or start one (the lock is held
            // only for this choice).
            let joined: Result<Flight, watch::Sender<Option<Arc<Vec<Family>>>>> = {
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
                    return Arc::try_unwrap(out).unwrap_or_else(|a| (*a).clone());
                }
            };
            let got = match rx.wait_for(Option::is_some).await {
                Ok(v) => v.as_ref().map(|a| (**a).clone()),
                Err(_) => None,
            };
            if let Some(f) = got {
                return f;
            }
            // The gather it waited for was dropped half-way: start one.
        }
    }

    async fn gather_once(&self) -> Vec<Family> {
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
            return Vec::new();
        }
        let Ok(cfg) = tls::load(&self.cert_file, &self.key_file, &self.ca_file) else {
            return Vec::new();
        };
        let timeout = if self.timeout.is_zero() {
            AGENT_TIMEOUT
        } else {
            self.timeout
        };
        let link = &*self.link;
        let gate = &self.gate;
        let scrapes = targets.iter().map(|(id, addr)| {
            let cfg = cfg.clone();
            async move {
                match addr {
                    Some(a) => scrape_gated(cfg, link, gate, id, *a, timeout).await,
                    None => Err("no IPv4 link address".to_string()),
                }
            }
        });
        let results = join_all(scrapes.collect()).await;
        // The charges stay until the merge has the families.
        let mut charges = Vec::new();
        let out = merge(
            targets
                .into_iter()
                .zip(results)
                .map(|((id, _), r)| {
                    let fams = r.ok().map(|(f, c)| {
                        charges.push(c);
                        f
                    });
                    (id, fams)
                })
                .collect(),
        );
        drop(charges);
        out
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
        let families = match Handle::try_current() {
            Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| h.block_on(self.gather_families()))
            }
            Ok(_) => Vec::new(),
            Err(_) => match Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt.block_on(self.gather_families()),
                Err(_) => Vec::new(),
            },
        };
        Gathered {
            families,
            errors: Vec::new(),
        }
    }
}
