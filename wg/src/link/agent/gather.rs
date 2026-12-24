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

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;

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

async fn scrape_inner(
    cfg: Arc<ClientConfig>,
    link: &dyn AgentLink,
    id: &str,
    addr: Ipv4Addr,
) -> Result<BTreeMap<String, Family>, String> {
    let name = format!("{id}.{NODE_DOMAIN}");
    let conn = link.dial(SocketAddrV4::new(addr, CONTROL_PORT)).await?;
    let mut tls = TlsStream::connect(conn, cfg, &name).await?;
    tls.write_all(&request_bytes(&name)).await?;
    let body = read_agent_body(&mut BufReader::new(tls), MAX_AGENT_BODY).await?;
    // The parse is CPU only (linear, bounded by the body and the caps):
    // off the runtime's threads, so it never stalls the other scrapes. A
    // timeout drops this future and the parse's result with it; the
    // blocking parse itself runs on to its bounded end.
    tokio::task::spawn_blocking(move || parse_agent(&body))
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

/// Go `scrape`: one agent's families, or why not.
pub async fn scrape(
    cfg: Arc<ClientConfig>,
    link: &dyn AgentLink,
    id: &str,
    addr: Ipv4Addr,
    timeout: Duration,
) -> Result<BTreeMap<String, Family>, String> {
    match tokio::time::timeout(timeout, scrape_inner(cfg, link, id, addr)).await {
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
    /// Go `Gather` (the families; Go's error is always nil).
    pub async fn gather_families(&self) -> Vec<Family> {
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
        let scrapes = targets.iter().map(|(id, addr)| {
            let cfg = cfg.clone();
            async move {
                match addr {
                    Some(a) => scrape(cfg, link, id, *a, timeout).await,
                    None => Err("no IPv4 link address".to_string()),
                }
            }
        });
        let results = join_all(scrapes.collect()).await;
        merge(
            targets
                .into_iter()
                .zip(results)
                .map(|((id, _), r)| (id, r.ok()))
                .collect(),
        )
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
