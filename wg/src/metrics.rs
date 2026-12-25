//! main.go's metrics: wg's families (main.go:593-602, edge.New's and
//! link.New's vectors, link's peer descriptors) and `serveMetrics`
//! (main.go:752): 30 tries 2 s apart to resolve `WG_METRICS` to this
//! container's own address, then `GET /metrics` with promhttp's
//! `HandlerFor(reg, ContinueOnError)` on Go's mux and a server with
//! `ReadHeaderTimeout` 5 s ([`crate::goport::prom`]).
//!
//! D24: one new family, `wg_panics_total{task}` (absent until a panic).
//! The `/metrics` handler runs under `catch_unwind`: a panic answers 500
//! `internal error\n`, logs `wg: ERROR: request handler panicked
//! (/metrics)` (never the message) and counts `task="metrics"` (Go's
//! server would close the connection).

use std::future::Future;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use gocompat::http::mux::{Mux, Routed};
use gocompat::http::server::{self, Body, Config, Handler, HandlerFuture, Reply, Request};
use gocompat::http::Header;
use gocompat::log;
use gocompat::net::{listen_error_text, split_host_port};
use gocompat::netip::Addr;
use gocompat::strconv::atoi;
use tokio::net::{TcpListener, TcpSocket};

use crate::config::{self, Config as WgConfig};
use crate::goport::prom::{
    self, Collector, CounterVec, Desc, Gatherer, Gatherers, Gauge, GaugeVec, Registry,
};

/// Go's tries before `wg: metrics off: …`.
pub const METRICS_TRIES: u32 = 30;
/// Go's wait after each failed try.
pub const METRICS_RETRY: Duration = Duration::from_secs(2);

/// wg's registry and the families main.go and the edge register in it.
pub struct Metrics {
    pub registry: Arc<Registry>,
    pub edge_rejected: Arc<CounterVec>,
    pub edge_accepted: Arc<CounterVec>,
    pub edge_closed: Arc<CounterVec>,
    pub provider_stale: Arc<GaugeVec>,
    pub role_up: Arc<GaugeVec>,
    pub people_peers: Arc<Gauge>,
    pub mode_restricted: Arc<Gauge>,
    /// D24: `wg_panics_total{task}`.
    pub panics: Arc<CounterVec>,
    /// `wg_netstack_refused_total{reason}` (`per_source`: the people
    /// netstack's per-source cap, PORTING `people-per-source-cap`).
    pub netstack_refused: Arc<CounterVec>,
}

impl Default for Metrics {
    fn default() -> Self {
        Metrics::new()
    }
}

impl std::fmt::Debug for Metrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Metrics").finish_non_exhaustive()
    }
}

impl Metrics {
    /// main.go:593-599: `reg.MustRegister(e.Collectors()...)` (rejected,
    /// accepted, closed), then the four gauges; then D24's counter.
    pub fn new() -> Metrics {
        let edge = EdgeCounters::new();
        let m = Metrics {
            registry: Arc::new(Registry::new()),
            edge_rejected: edge.rejected,
            edge_accepted: edge.accepted,
            edge_closed: edge.closed,
            provider_stale: Arc::new(GaugeVec::new(
                "wg_provider_stale",
                "1 while a wired provider's device map is stale.",
                &["provider"],
            )),
            role_up: Arc::new(GaugeVec::new(
                "wg_role_up",
                "1 while the role is up.",
                &["role"],
            )),
            people_peers: Arc::new(Gauge::new("wg_people_peers", "Configured built-in peers.")),
            mode_restricted: Arc::new(Gauge::new(
                "wg_mode_restricted",
                "1 when the VPN mode isn't apps.",
            )),
            panics: Arc::new(CounterVec::new(
                "wg_panics_total",
                "Panics wg recovered from, by task.",
                &["task"],
            )),
            netstack_refused: Arc::new(CounterVec::new(
                "wg_netstack_refused_total",
                "Connections the netstack refused with an RST, by reason.",
                &["reason"],
            )),
        };
        let own: [Arc<dyn Collector>; 9] = [
            m.edge_rejected.clone(),
            m.edge_accepted.clone(),
            m.edge_closed.clone(),
            m.provider_stale.clone(),
            m.role_up.clone(),
            m.people_peers.clone(),
            m.mode_restricted.clone(),
            m.panics.clone(),
            m.netstack_refused.clone(),
        ];
        for c in own {
            // Distinct names and helps: Go's MustRegister never panics here
            // (pinned by the tests).
            let _ = m.registry.register(c);
        }
        m
    }

    /// The registered edge vectors, for `Edge::with_counters` (main.go's
    /// `reg.MustRegister(e.Collectors()...)`: the edge's own vectors are
    /// the registry's).
    pub fn edge_counters(&self) -> EdgeCounters {
        EdgeCounters {
            rejected: self.edge_rejected.clone(),
            accepted: self.edge_accepted.clone(),
            closed: self.edge_closed.clone(),
        }
    }

    /// main.go:600: `if cfg.Mode != "apps" { restricted.Set(1) }`.
    pub fn set_mode(&self, mode: &str) {
        if mode != "apps" {
            self.mode_restricted.set(1.0);
        }
    }

    /// One build's `staleG.Reset()` then `staleG.WithLabelValues(id).Set(v)`
    /// for every provider (main.go:701-711): `(id, stale)`.
    pub fn set_provider_stale(&self, providers: &[(String, bool)]) {
        self.provider_stale.reset();
        for (id, stale) in providers {
            self.provider_stale
                .set(&[id.as_str()], if *stale { 1.0 } else { 0.0 });
        }
    }

    /// D24: one recovered panic of `task`.
    pub fn panicked(&self, task: &str) {
        self.panics.inc(&[task]);
    }

    /// `reg.Register(c)` (Go's `MustRegister` refusals as errors).
    pub fn register(&self, c: Arc<dyn Collector>) -> Result<(), String> {
        self.registry.register(c)
    }

    /// link_role.go:178 `reg.MustRegister(r.l.Collectors()...)`: link's
    /// two vectors, then its peer collector.
    pub fn register_link(&self, lm: &LinkMetrics, peers: Arc<dyn Collector>) -> Result<(), String> {
        self.register(lm.rejected.clone())?;
        self.register(lm.closed.clone())?;
        self.register(peers)
    }

    /// What `/metrics` serves: the registry, or main.go's
    /// `prometheus.Gatherers{reg, lr.gatherer}` with the link role's agent
    /// gatherer.
    pub fn gatherer(&self, agent: Option<Arc<dyn Gatherer>>) -> Arc<dyn Gatherer> {
        match agent {
            None => self.registry.clone(),
            Some(a) => Arc::new(Gatherers(vec![self.registry.clone(), a])),
        }
    }
}

/// edge.New's three vectors: Go's names, helps and labels (declared here
/// only; `Metrics` registers these, the edge counts on them).
#[derive(Debug, Clone)]
pub struct EdgeCounters {
    pub rejected: Arc<CounterVec>,
    pub accepted: Arc<CounterVec>,
    pub closed: Arc<CounterVec>,
}

impl Default for EdgeCounters {
    fn default() -> Self {
        EdgeCounters::new()
    }
}

impl EdgeCounters {
    pub fn new() -> EdgeCounters {
        EdgeCounters {
            rejected: Arc::new(CounterVec::new(
                "wg_edge_rejected_total",
                "Connections the edge closed, by provider and reason.",
                &["provider", "reason"],
            )),
            accepted: Arc::new(CounterVec::new(
                "wg_edge_accepted_total",
                "Connections the edge forwarded to Traefik, by provider.",
                &["provider"],
            )),
            closed: Arc::new(CounterVec::new(
                "wg_edge_closed_total",
                "Admitted connections the edge closed on a re-check, by provider and reason.",
                &["provider", "reason"],
            )),
        }
    }

    /// Go's `Collectors()`: rejected, accepted, closed.
    pub fn collectors(&self) -> Vec<Arc<dyn Collector>> {
        vec![
            self.rejected.clone(),
            self.accepted.clone(),
            self.closed.clone(),
        ]
    }
}

/// link.New's vectors and internal/link/metrics.go's descriptors (the
/// peer collector itself is the link role's, Task 15). A clone shares the
/// counters (a restarted link role keeps the registered ones).
#[derive(Debug, Clone)]
pub struct LinkMetrics {
    pub rejected: Arc<CounterVec>,
    pub closed: Arc<CounterVec>,
    pub handshake: Arc<Desc>,
    pub rx: Arc<Desc>,
    pub tx: Arc<Desc>,
    pub open: Arc<Desc>,
    pub ready: Arc<Desc>,
}

impl Default for LinkMetrics {
    fn default() -> Self {
        LinkMetrics::new()
    }
}

impl LinkMetrics {
    pub fn new() -> LinkMetrics {
        LinkMetrics {
            rejected: Arc::new(CounterVec::new(
                "wg_link_connect_rejected_total",
                "CONNECT requests link refused, by path and reason.",
                &["path", "reason"],
            )),
            closed: Arc::new(CounterVec::new(
                "wg_link_streams_closed_total",
                "Open streams link closed because their peer or token left link.json.",
                &["path"],
            )),
            handshake: Desc::new(
                "wg_link_peer_handshake_age_seconds",
                "Seconds since the server's last WireGuard handshake (+Inf: none yet).",
                &["server"],
            ),
            rx: Desc::new(
                "wg_link_peer_rx_bytes_total",
                "Bytes received from the server.",
                &["server"],
            ),
            tx: Desc::new(
                "wg_link_peer_tx_bytes_total",
                "Bytes sent to the server.",
                &["server"],
            ),
            open: Desc::new("wg_link_open_streams", "Open CONNECT streams.", &[]),
            ready: Desc::new(
                "wg_link_peer_ready",
                "1 when the server is ready in link.json (enrolled), 0 while it is enrolling.",
                &["server"],
            ),
        }
    }

    /// peerCollector.Describe's order: handshake, rx, tx, open, ready.
    pub fn peer_descs(&self) -> Vec<Arc<Desc>> {
        vec![
            self.handshake.clone(),
            self.rx.clone(),
            self.tx.clone(),
            self.open.clone(),
            self.ready.clone(),
        ]
    }
}

/// An async host lookup (Go `lookupIPs`).
pub type LookupFn = Box<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = Result<Vec<Addr>, String>> + Send>> + Send + Sync,
>;

/// `serveMetrics`' seams: the schedule, the lookup and the membership test.
pub struct ServeHooks {
    pub tries: u32,
    pub every: Duration,
    pub lookup: LookupFn,
    pub is_local: Box<dyn Fn(&Addr) -> bool + Send + Sync>,
}

impl ServeHooks {
    /// Go's: 30 tries, 2 s apart, `lookupIPs`, `localAddrs`.
    pub fn production() -> ServeHooks {
        ServeHooks {
            tries: METRICS_TRIES,
            every: METRICS_RETRY,
            lookup: Box::new(|h: String| Box::pin(async move { config::lookup_ipv4(&h).await })),
            is_local: Box::new(config::is_local_addr),
        }
    }
}

/// `serveMetrics(ctx, cfg, reg)`: returns when metrics are off (the
/// line is logged) or the server stopped.
pub async fn serve(cfg: &WgConfig, metrics: Arc<Metrics>, gatherer: Arc<dyn Gatherer>) {
    let never = config::metrics_never(cfg);
    serve_with(
        &cfg.metrics,
        &never,
        ServeHooks::production(),
        metrics,
        gatherer,
    )
    .await;
}

/// One `metricsAddr` try: the lookup runs only once the host:port parsed
/// (Go's lookup is inside metricsAddr, after `SplitHostPort` / `Atoi`).
async fn resolve(
    hostport: &str,
    never: &[Addr],
    hooks: &ServeHooks,
) -> Result<SocketAddrV4, String> {
    let looked = match split_host_port(hostport) {
        Ok((h, port)) if atoi(port.as_bytes()).is_ok() => Some((hooks.lookup)(h).await),
        _ => None,
    };
    let lookup = |_: &str| -> Result<Vec<Addr>, String> {
        looked
            .clone()
            .unwrap_or_else(|| Err("lookup: not reached".to_string()))
    };
    config::metrics_addr(hostport, &lookup, &*hooks.is_local, never)
}

/// [`serve`] with its seams.
pub async fn serve_with(
    hostport: &str,
    never: &[Addr],
    hooks: ServeHooks,
    metrics: Arc<Metrics>,
    gatherer: Arc<dyn Gatherer>,
) {
    let mut last = Err(String::new());
    for _ in 0..hooks.tries {
        last = resolve(hostport, never, &hooks).await;
        if last.is_ok() {
            break;
        }
        tokio::time::sleep(hooks.every).await;
    }
    let addr = match last {
        Ok(a) => a,
        Err(e) => {
            log::printf(&format!("wg: metrics off: {e}"));
            return;
        }
    };
    let ln = match listen(addr) {
        Ok(l) => l,
        Err(e) => {
            log::printf(&format!("wg: metrics: {e}"));
            return;
        }
    };
    let e = serve_listener(ln, metrics, gatherer).await;
    log::printf(&format!("wg: metrics: {e}"));
}

/// Go `net.Listen("tcp", addr)` (SO_REUSEADDR, the kernel's backlog cap)
/// with Go's error text. Go 1.27 asks for MPTCP first on Linux; this is a
/// plain TCP listener (a recorded transport note). Also the status port's.
pub(crate) fn listen(addr: SocketAddrV4) -> Result<TcpListener, String> {
    let text = addr.to_string();
    let errno = |e: &io::Error| e.raw_os_error().unwrap_or(0);
    let s = TcpSocket::new_v4().map_err(|e| listen_error_text(&text, "socket", errno(&e)))?;
    s.set_reuseaddr(true)
        .map_err(|e| listen_error_text(&text, "setsockopt", errno(&e)))?;
    s.bind(SocketAddr::V4(addr))
        .map_err(|e| listen_error_text(&text, "bind", errno(&e)))?;
    s.listen(65535)
        .map_err(|e| listen_error_text(&text, "listen", errno(&e)))
}

#[derive(Debug, Clone, Copy)]
enum Route {
    Metrics,
}

struct MetricsHandler {
    mux: Mux<Route>,
    metrics: Arc<Metrics>,
    gatherer: Arc<dyn Gatherer>,
}

impl MetricsHandler {
    /// promhttp's handler under `catch_unwind` (D24).
    fn metrics_reply(&self, header: &Header, raw_query: &[u8]) -> Reply {
        let g = self.gatherer.clone();
        match catch_unwind(AssertUnwindSafe(|| prom::handler(&*g, header, raw_query))) {
            Ok(r) => r,
            Err(_) => {
                log::printf("wg: ERROR: request handler panicked (/metrics)");
                self.metrics.panicked("metrics");
                gocompat::http::error(Header::new(), b"internal error", 500).into()
            }
        }
    }
}

impl Handler for MetricsHandler {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, _body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            match self.mux.route(
                &req.method,
                &req.request_uri,
                &req.url,
                &req.host,
                req.proto_at_least(1, 1),
            ) {
                Routed::Answer(a) => a.into(),
                Routed::Match(m) => match m.route {
                    Route::Metrics => self.metrics_reply(&req.header, &req.url.raw_query),
                },
            }
        })
    }
}

/// `http.Server{Handler: mux, ReadHeaderTimeout: 5 s}.Serve(ln)` with
/// `mux.Handle("GET /metrics", …)`: returns Serve's error.
pub async fn serve_listener(
    ln: TcpListener,
    metrics: Arc<Metrics>,
    gatherer: Arc<dyn Gatherer>,
) -> io::Error {
    let mut mux = Mux::new();
    if let Err(e) = mux.handle("GET /metrics", Route::Metrics) {
        return io::Error::other(e);
    }
    let h = Arc::new(MetricsHandler {
        mux,
        metrics,
        gatherer,
    });
    server::serve(
        ln,
        h,
        Config {
            read_header_timeout: Some(Duration::from_secs(5)),
            ..Config::default()
        },
    )
    .await
}
