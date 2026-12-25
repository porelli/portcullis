//! link_role.go: the link role's start (`startLink`), its key
//! (`loadLinkKey`), its status (`linkRole.status`) and the CONNECT
//! listeners' retry loop (`listen`).
//!
//! The role is its own tunnel stack on 10.214.0.1 (port `WG_LINK_PORT`,
//! MTU 1380) with its netstack (D12: `NetConfig::link`), the link.json
//! watcher (every 2 s), the two CONNECT listeners on wg's portcullis-link /
//! portcullis-link-data addresses (host sockets, never in the netstack)
//! and the agent metrics gatherer.
//!
//! Rust differences:
//!
//! - The watcher's callback stores the live document and queues the
//!   reload on one ordered channel, which one task applies in order (Go
//!   calls `Reload` from the watcher's goroutine): every document is
//!   applied, never only the latest, so a revoking document can't be
//!   skipped.
//! - D3: with both listeners failing, the status names the first by name
//!   (`control` before `data`); Go's map order picks either.
//! - Shutdown ([`LinkRole::close`]): the tasks are aborted (the accept
//!   loops end; connections still reading a request head end at their
//!   10 s header timeout, where Go's `srv.Close` closes them at once),
//!   then `close_all`, then the stack is closed.

use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::goport::prom::{Collector, ConstMetric, Desc, Gathered, Gatherer};
use crate::governor::Governor;
use crate::link::agent::gather::ScrapeGate;
use crate::link::agent::{AgentGatherer, AGENT_TIMEOUT};
use crate::link::{Link, MTU};
use crate::linkdoc::{self, Doc};
use crate::metrics::LinkMetrics;
use crate::metrics::Metrics;
use crate::netstack::NetConfig;
use crate::status::{self, Role};
use crate::supervise;
use crate::tunnel::{Stack, StackConfig};

/// How long a failed listen waits before the next try (Go: 2 s).
pub const LISTEN_RETRY: Duration = Duration::from_secs(2);
/// The watcher's poll (Go: 2 s).
pub const WATCH_EVERY: Duration = Duration::from_secs(2);

/// The role's settings (main.go's `config` link fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkConfig {
    pub key: PathBuf,
    pub file: PathBuf,
    pub port: u16,
    pub control: SocketAddrV4,
    pub data: SocketAddrV4,
    pub tls_key: PathBuf,
    pub tls_cert: PathBuf,
    pub ca_file: PathBuf,
}

impl LinkConfig {
    /// The link settings of `cfg` (None while `WG_LINK=off`).
    pub fn of(cfg: &Config) -> Option<LinkConfig> {
        if !cfg.link {
            return None;
        }
        Some(LinkConfig {
            key: PathBuf::from(&cfg.link_key),
            file: PathBuf::from(&cfg.link_file),
            port: cfg.link_port,
            control: cfg.link_control?,
            data: cfg.link_data?,
            tls_key: PathBuf::from(&cfg.link_tls_key),
            tls_cert: PathBuf::from(&cfg.link_tls_cert),
            ca_file: PathBuf::from(&cfg.link_ca_file),
        })
    }
}

/// Go `loadLinkKey`: the role's WireGuard key; an empty file is an error
/// here (`WG_LINK=on` without `./portcullis link init`).
pub fn load_link_key(path: &std::path::Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let b = Zeroizing::new(
        std::fs::read(path).map_err(|_| "link: the key file is unreadable".to_string())?,
    );
    let s = gocompat::strings::trim_space(&b);
    if s.is_empty() {
        return Err("link: no key (run ./portcullis link init)".to_string());
    }
    std::str::from_utf8(s)
        .ok()
        .and_then(|s| crate::vpndoc::parse_key(s).ok())
        .map(Zeroizing::new)
        .ok_or_else(|| "link: the key file holds no WireGuard key".to_string())
}

#[derive(Default)]
struct RoleState {
    start_err: String,
    doc_err: String,
    /// listener name → its error (the status names the smallest, D3).
    ln_err: BTreeMap<&'static str, String>,
}

/// What the registry holds of the role, kept across a restart (D24): the
/// link's counters, its peer collector and the agent gatherer, both
/// forwarding to the running role's.
struct Registration {
    metrics: LinkMetrics,
    peers: Arc<SwapCollector>,
    agent: Arc<SwapGatherer>,
}

/// The running link's peer collector (none: nothing collected).
struct SwapCollector {
    descs: Vec<Arc<Desc>>,
    cur: Mutex<Option<Arc<dyn Collector>>>,
}

impl Collector for SwapCollector {
    fn describe(&self) -> Vec<Arc<Desc>> {
        self.descs.clone()
    }

    fn collect(&self, out: &mut Vec<ConstMetric>) {
        let cur = self
            .cur
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(c) = cur {
            c.collect(out);
        }
    }
}

/// The running role's agent gatherer (none: no family).
struct SwapGatherer {
    cur: Mutex<Option<Arc<AgentGatherer>>>,
}

impl Gatherer for SwapGatherer {
    fn gather(&self) -> Gathered {
        let cur = self
            .cur
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match cur {
            Some(g) => g.gather(),
            None => Gathered {
                families: Vec::new(),
                errors: Vec::new(),
            },
        }
    }
}

struct RoleInner {
    link: Option<Link>,
    stack: Option<Arc<Stack>>,
    gatherer: Option<Arc<AgentGatherer>>,
    /// The settings, registry and key a restart starts from (D24): set on
    /// a running role and on a restart that failed (retried), None after
    /// the first start's error (Go's: no retry).
    cfg: Option<LinkConfig>,
    metrics: Option<Arc<Metrics>>,
    reg: Option<Arc<Registration>>,
    /// The key read at the first start: a restart never reads link.key
    /// again (the key the role ran with, as the people role's).
    key: Option<Zeroizing<[u8; 32]>>,
    /// Task M: the process-wide governor a restart charges with too.
    gov: Option<Arc<Governor>>,
    public_key: String,
    port: i64,
    st: Mutex<RoleState>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl RoleInner {
    fn lock(&self) -> MutexGuard<'_, RoleState> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_ln_err(&self, which: &'static str, msg: Option<String>) {
        let mut st = self.lock();
        match msg {
            None => {
                st.ln_err.remove(which);
            }
            Some(m) => {
                st.ln_err.insert(which, m);
            }
        }
    }
}

/// Go `*linkRole`: the running link role (dropping it stops its tasks).
pub struct LinkRole {
    inner: Arc<RoleInner>,
}

impl std::fmt::Debug for LinkRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkRole")
            .field("public_key", &self.inner.public_key)
            .field("port", &self.inner.port)
            .finish_non_exhaustive()
    }
}

/// Go `startLink`: None while the role is off. Must run inside a tokio
/// runtime. Ungoverned: tests only (fix round 1, minor 4: production
/// starts the role with [`start_governed`]).
#[cfg(any(test, feature = "test-hooks"))]
pub fn start(cfg: &Config, metrics: &Arc<Metrics>) -> Option<LinkRole> {
    let lc = LinkConfig::of(cfg)?;
    Some(start_opt(&lc, metrics, None))
}

/// Go `startLink` charging the role's streams and netstack sockets with
/// `gov` (Task M; serve's one governor).
pub fn start_governed(
    cfg: &Config,
    metrics: &Arc<Metrics>,
    gov: Arc<Governor>,
) -> Option<LinkRole> {
    let lc = LinkConfig::of(cfg)?;
    Some(start_opt(&lc, metrics, Some(gov)))
}

/// What a failed restart keeps to try again (D24).
struct Retry {
    cfg: LinkConfig,
    metrics: Arc<Metrics>,
    key: Zeroizing<[u8; 32]>,
    gov: Option<Arc<Governor>>,
}

fn failed(msg: String, reg: Option<Arc<Registration>>, retry: Option<Retry>) -> LinkRole {
    if let Some(r) = &reg {
        *r.peers.cur.lock().unwrap_or_else(PoisonError::into_inner) = None;
        *r.agent.cur.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
    let (cfg, metrics, key, gov) = match retry {
        Some(r) => (Some(r.cfg), Some(r.metrics), Some(r.key), r.gov),
        None => (None, None, None, None),
    };
    LinkRole {
        inner: Arc::new(RoleInner {
            link: None,
            stack: None,
            gatherer: None,
            cfg,
            metrics,
            reg,
            key,
            gov,
            public_key: String::new(),
            port: 0,
            st: Mutex::new(RoleState {
                start_err: msg,
                ..RoleState::default()
            }),
            tasks: Mutex::new(Vec::new()),
        }),
    }
}

/// The role on the link settings, ungoverned: tests only (fix round 1,
/// minor 4).
#[cfg(any(test, feature = "test-hooks"))]
pub fn start_with(cfg: &LinkConfig, metrics: &Arc<Metrics>) -> LinkRole {
    start_opt(cfg, metrics, None)
}

/// The role on the link settings, charging with `gov`.
pub fn start_with_governor(
    cfg: &LinkConfig,
    metrics: &Arc<Metrics>,
    gov: Arc<Governor>,
) -> LinkRole {
    start_opt(cfg, metrics, Some(gov))
}

fn start_opt(cfg: &LinkConfig, metrics: &Arc<Metrics>, gov: Option<Arc<Governor>>) -> LinkRole {
    let key = match load_link_key(&cfg.key) {
        Ok(k) => k,
        Err(e) => {
            gocompat::log::printf(&format!("wg: {e}"));
            return failed(e, None, None);
        }
    };
    match start_registered(cfg, metrics, None, key, gov) {
        Ok(r) => r,
        Err(e) => {
            gocompat::log::printf(&format!("wg: link: {e}"));
            failed(e, None, None)
        }
    }
}

/// The role on `key`, on the registration of a role that ran before
/// (None: the first start registers the link's metrics). Err: the stack's
/// error (not logged here).
fn start_registered(
    cfg: &LinkConfig,
    metrics: &Arc<Metrics>,
    reg: Option<Arc<Registration>>,
    key: Zeroizing<[u8; 32]>,
    gov: Option<Arc<Governor>>,
) -> Result<LinkRole, String> {
    let stack = Stack::new(StackConfig {
        private_key: key.clone(),
        listen_port: cfg.port,
        address: std::net::Ipv4Addr::new(10, 214, 0, 1),
        mtu: MTU,
    })
    .and_then(|s| {
        let l = crate::link::Limits::default();
        let lease = gov.as_ref().map(|g| g.lease(crate::governor::Role::Link));
        s.attach_netstack_opt(
            NetConfig::link(l.max_control_streams, l.max_data_streams),
            lease,
        )
        .map_err(|e| format!("link: {e}"))?;
        Ok(s)
    });
    let stack = Arc::new(stack?);
    let live: Arc<Mutex<Option<Arc<Doc>>>> = Arc::new(Mutex::new(None));
    let source = {
        let live = live.clone();
        Arc::new(move || live.lock().unwrap_or_else(PoisonError::into_inner).clone())
    };
    let reg = match reg {
        Some(r) => r,
        None => {
            let lm = LinkMetrics::new();
            let r = Arc::new(Registration {
                peers: Arc::new(SwapCollector {
                    descs: lm.peer_descs(),
                    cur: Mutex::new(None),
                }),
                agent: Arc::new(SwapGatherer {
                    cur: Mutex::new(None),
                }),
                metrics: lm,
            });
            if let Err(e) = metrics.register_link(&r.metrics, r.peers.clone()) {
                gocompat::log::printf(&format!("wg: link: metrics: {e}"));
            }
            r
        }
    };
    let link = Link::with_metrics(stack.clone(), source, reg.metrics.clone());
    link.count_panics_in(metrics.clone());
    if let Some(g) = &gov {
        link.set_governor(g.clone());
    }
    let gatherer = Arc::new(AgentGatherer {
        link: Arc::new(link.clone()),
        cert_file: cfg.tls_cert.clone(),
        key_file: cfg.tls_key.clone(),
        ca_file: cfg.ca_file.clone(),
        timeout: AGENT_TIMEOUT,
        gate: ScrapeGate::new(gov.clone()),
    });
    *reg.peers.cur.lock().unwrap_or_else(PoisonError::into_inner) = Some(link.peer_collector());
    *reg.agent.cur.lock().unwrap_or_else(PoisonError::into_inner) = Some(gatherer.clone());
    let inner = Arc::new(RoleInner {
        link: Some(link.clone()),
        stack: Some(stack.clone()),
        gatherer: Some(gatherer),
        cfg: Some(cfg.clone()),
        metrics: Some(metrics.clone()),
        reg: Some(reg),
        key: Some(key),
        gov,
        public_key: stack.public_key(),
        port: i64::from(cfg.port),
        st: Mutex::new(RoleState {
            doc_err: "link.json: not read yet".to_string(),
            ..RoleState::default()
        }),
        tasks: Mutex::new(Vec::new()),
    });
    // The watcher stores the live document and queues its reload; one
    // task applies the reloads in order.
    // D24: each task restarts after a panic (`link_reload`,
    // `link_watcher`, `link_control_listen`, `link_data_listen`); a
    // restarted watcher reads the document again.
    let (tx, rx) = mpsc::unbounded_channel::<Option<Arc<Doc>>>();
    let rx = Arc::new(tokio::sync::Mutex::new(rx));
    let m = Some(metrics.clone());
    let reloader = {
        let link = link.clone();
        supervise::spawn("link_reload", m.clone(), move || {
            let (link, rx) = (link.clone(), rx.clone());
            async move {
                let mut rx = rx.lock().await;
                while let Some(d) = rx.recv().await {
                    link.reload(d);
                }
            }
        })
    };
    let watcher = {
        let file = cfg.file.clone();
        let role = inner.clone();
        supervise::spawn("link_watcher", m.clone(), move || {
            let w = linkdoc::Watcher {
                path: file.clone(),
                every: WATCH_EVERY,
            };
            let (role, live, tx) = (role.clone(), live.clone(), tx.clone());
            async move {
                w.run(|r| {
                    let d = match r {
                        Ok(d) => Some(Arc::new(d)),
                        Err(e) => {
                            gocompat::log::printf(&format!("wg: {e}: the link role has no peers"));
                            role.lock().doc_err = e;
                            None
                        }
                    };
                    if d.is_some() {
                        role.lock().doc_err.clear();
                    }
                    *live.lock().unwrap_or_else(PoisonError::into_inner) = d.clone();
                    let _ = tx.send(d);
                })
                .await;
            }
        })
    };
    let control = {
        let (role, addr) = (inner.clone(), cfg.control);
        supervise::spawn("link_control_listen", m.clone(), move || {
            listen(role.clone(), "control", addr)
        })
    };
    let data = {
        let (role, addr) = (inner.clone(), cfg.data);
        supervise::spawn("link_data_listen", m, move || {
            listen(role.clone(), "data", addr)
        })
    };
    inner
        .tasks
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend([reloader, watcher, control, data]);
    Ok(LinkRole { inner })
}

/// Go `linkRole.listen`: listen on `addr`, serve until accepting fails,
/// retry every 2 s; a failed listen is the status' error until a listen
/// works.
async fn listen(role: Arc<RoleInner>, which: &'static str, addr: SocketAddrV4) {
    let Some(link) = role.link.clone() else {
        return;
    };
    loop {
        match TcpListener::bind(addr).await {
            Ok(ln) => {
                role.set_ln_err(which, None);
                let e = match which {
                    "control" => link.serve_control(ln).await,
                    _ => link.serve_data(ln).await,
                };
                gocompat::log::printf(&format!("wg: link {which}: {e}"));
            }
            Err(_) => role.set_ln_err(
                which,
                Some(format!("link: listening on the {which} address failed")),
            ),
        }
        tokio::time::sleep(LISTEN_RETRY).await;
    }
}

impl LinkRole {
    /// Go `linkRole.status`: the start error, else the document's, else
    /// the link's, else a listener's; then the applied peers (none after a
    /// start error).
    pub fn status(&self) -> status::Link {
        let st = self.inner.lock();
        let mut out = status::Link {
            role: Role::default(),
            public_key: self.inner.public_key.clone(),
            port: self.inner.port,
            peers: Vec::new(),
        };
        let fail = |e: &str| Role {
            ok: false,
            error: e.to_string(),
        };
        if !st.start_err.is_empty() {
            out.role = fail(&st.start_err);
            return out;
        }
        let Some(link) = &self.inner.link else {
            return out;
        };
        out.role = if !st.doc_err.is_empty() {
            fail(&st.doc_err)
        } else {
            match link.status() {
                (false, msg) => fail(&msg),
                (true, _) => match st.ln_err.values().next() {
                    Some(m) => fail(m),
                    None => Role {
                        ok: true,
                        error: String::new(),
                    },
                },
            }
        };
        drop(st);
        out.peers = link.peers();
        out
    }

    /// The link (None after a start error).
    pub fn link(&self) -> Option<&Link> {
        self.inner.link.as_ref()
    }

    /// The agent metrics gatherer (main.go's `prometheus.Gatherers{reg,
    /// lr.gatherer}`; None after a start error).
    /// It forwards to the running role's (across a [`LinkRole::restart`]).
    pub fn gatherer(&self) -> Option<Arc<dyn crate::goport::prom::Gatherer>> {
        self.inner.gatherer.as_ref()?;
        self.inner
            .reg
            .as_ref()
            .map(|r| -> Arc<dyn Gatherer> { r.agent.clone() })
    }

    /// Waits until the role's stack or netstack panicked (D24): that
    /// task's name. Never, after a start error.
    pub async fn failed(&self) -> &'static str {
        match &self.inner.stack {
            Some(s) => s.failed().await,
            None => std::future::pending().await,
        }
    }

    /// The stack (None after a start error; the tests' hooks).
    pub fn stack(&self) -> Option<&Arc<Stack>> {
        self.inner.stack.as_ref()
    }

    /// A new role with the same settings and key, counting on the same
    /// registered metrics (D24: after its stack or netstack panicked;
    /// close this one first, its UDP port is the new one's). A restart
    /// that fails is a failed role ([`LinkRole::start_error`]) that can be
    /// restarted again; nothing is logged here (the supervisor logs).
    /// None after the first start's error (Go's: no retry).
    pub fn restart(&self) -> Option<LinkRole> {
        let i = &self.inner;
        let (cfg, metrics, key) = (i.cfg.as_ref()?, i.metrics.as_ref()?, i.key.as_ref()?);
        Some(
            match start_registered(cfg, metrics, i.reg.clone(), key.clone(), i.gov.clone()) {
                Ok(r) => r,
                Err(e) => failed(
                    e,
                    i.reg.clone(),
                    Some(Retry {
                        cfg: cfg.clone(),
                        metrics: metrics.clone(),
                        key: key.clone(),
                        gov: i.gov.clone(),
                    }),
                ),
            },
        )
    }

    /// The start's error (None: the role runs).
    pub fn start_error(&self) -> Option<String> {
        let st = self.inner.lock();
        (!st.start_err.is_empty()).then(|| st.start_err.clone())
    }

    /// The role's end (Go: the context's cancel): the tasks stop, every
    /// stream ends, the stack closes.
    pub async fn close(&self) {
        let tasks = std::mem::take(
            &mut *self
                .inner
                .tasks
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }
        if let Some(l) = &self.inner.link {
            l.close_all();
        }
        if let Some(s) = &self.inner.stack {
            s.close().await;
        }
    }
}

impl Drop for LinkRole {
    fn drop(&mut self) {
        for t in self
            .inner
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            t.abort();
        }
        // The spliced streams run in their connections' own tasks: end
        // them too, so none outlives the role (Go: the context's cancel).
        if let Some(l) = &self.inner.link {
            l.close_all();
        }
    }
}
