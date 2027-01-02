//! main.go `serve` and its `build` closure: the wiring of the roles and
//! `status.json`.
//!
//! [`start_state`] does what Go's `serve` does before its goroutines: the
//! reserved ranges, the edge and its registry, the edge listeners, the
//! people role (key, stack, role) and the link role. [`serve_with`] starts
//! the tasks (the vpn.json watcher, the edge's recheck, the people tick,
//! resolver addresses and serve, the metrics server, the status port and
//! the status writer) and ends them when `Listeners::shutdown` resolves
//! (Go's context: SIGTERM / SIGINT, cli.rs). [`State::build`] is Go's
//! `build`, the listener retry inside it included.
//!
//! Rust differences (D24, supervise.rs):
//!
//! - Every task runs under [`supervise::spawn`]: a panic logs `wg: ERROR:
//!   task panicked (<task>)`, counts `wg_panics_total{task}` and restarts
//!   the task one second later. Go's process would die.
//! - The people and link roles' stacks trip a wire when a tunnel loop or
//!   the netstack panics: the role is closed and built again from its key
//!   and settings (`people_netstack`, `link_netstack`, …); its status
//!   shows the rebuild's error while one fails, retried every second.
//! - A people sub-server's panic (the :80 accept loop, 53/tcp, 53/udp) is
//!   counted with its own name and restarts the people serve with every
//!   listener; a connection's panic is counted (`people_http_conn`,
//!   `people_edge`, `edge_conn`) and the rest goes on.
//! - D3: the edge listeners' error is the smallest provider id's
//!   (edge_listeners.rs).

use std::future::Future;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use gocompat::http::server::Ctx;
use gocompat::log;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::edge::{self, Clock, Edge};
use crate::edge_listeners::EdgeListeners;
use crate::governor::{Governor, Role as GovRole};
use crate::link_role::{self, LinkRole};
use crate::metrics::{self, Metrics};
use crate::netstack::NetConfig;
use crate::people::{self, Role as PeopleRole};
use crate::resolver::{Forwarder, Rewriter, ServerAddrs};
use crate::status::{self, Role};
use crate::supervise::{self, RESTART_DELAY};
use crate::tunnel::{Stack, StackConfig};
use crate::vpndoc::{self, Doc, Reserved};

/// The people stack's MTU (Go: 1280).
pub const PEOPLE_MTU: u16 = 1280;
/// The vpn.json watcher's poll (Go: 2 s).
pub const WATCH_EVERY: Duration = Duration::from_secs(2);
/// The edge's recheck (Go `e.Run(ctx, 2*time.Second)`).
pub const RECHECK_EVERY: Duration = Duration::from_secs(2);
/// The people role's tick (Go `role.Run(ctx, time.Second)`).
pub const TICK_EVERY: Duration = Duration::from_secs(1);

/// The run's seams: Go's `clockNow`, `status.Interval`, the watcher's
/// poll and the vpn.json parser's clock (Go's `vpndoc.clock`: `time.Now`,
/// diffharness.go's file clock; the replay of tests/diff_fixed.rs gives
/// it the recorded clock).
#[derive(Clone)]
pub struct Hooks {
    pub now: Clock,
    pub status_every: Duration,
    pub watch_every: Duration,
    pub watch_now: Clock,
}

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hooks")
            .field("status_every", &self.status_every)
            .field("watch_every", &self.watch_every)
            .finish_non_exhaustive()
    }
}

impl Hooks {
    /// Go's: `clockNow`, 10 s, 2 s, `vpndoc.clock`.
    pub fn production() -> Hooks {
        Hooks {
            now: Arc::new(crate::clock::now),
            status_every: status::INTERVAL,
            watch_every: WATCH_EVERY,
            watch_now: Arc::new(watch_now),
        }
    }
}

/// What [`serve_with`] runs on.
pub struct Listeners {
    /// Resolves when the run ends (Go's context).
    pub shutdown: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// The metrics listener, bound already (tests); None: `WG_METRICS`
    /// resolved and bound as Go's `serveMetrics` does.
    pub metrics: Option<TcpListener>,
}

impl std::fmt::Debug for Listeners {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listeners")
            .field("metrics", &self.metrics)
            .finish_non_exhaustive()
    }
}

/// The people role's parts (rebuilt after a panic).
#[derive(Default)]
struct People {
    key: Option<Zeroizing<[u8; 32]>>,
    stack: Option<Arc<Stack>>,
    role: Option<Arc<PeopleRole>>,
    /// Go `peopleErr`: a start failure (or the serve's error).
    err: String,
}

struct Inner {
    cfg: Config,
    hooks: Hooks,
    reserved: Reserved,
    metrics: Arc<Metrics>,
    /// Task M: the process-wide memory governor every role charges.
    governor: Arc<Governor>,
    edge: Arc<Edge>,
    listeners: EdgeListeners,
    /// Go's `doc` / `docErr` (the edge's source reads it too).
    ///
    /// Lock order: `people` before `doc`. A new document is stored and
    /// handed to the people role under `people` ([`State::on_doc`]), and
    /// a rebuilt role reads the document and is installed under it
    /// (`people_unit`), so a rebuilt role never misses a newer document.
    doc: Arc<Mutex<(Option<Arc<Doc>>, String)>>,
    people_on: bool,
    people: Mutex<People>,
    /// test-hooks: run by `people_unit` between reading the document for
    /// a rebuilt role and installing it.
    #[cfg(feature = "test-hooks")]
    rebuild_hook: Mutex<Option<RebuildHook>>,
    link: Mutex<Option<Arc<LinkRole>>>,
    ctx: Ctx,
}

/// test-hooks: see [`State::set_rebuild_hook`].
#[cfg(feature = "test-hooks")]
pub type RebuildHook = Arc<dyn Fn() + Send + Sync>;

/// Go `serve`'s state: what `build` reads.
#[derive(Clone)]
pub struct State(Arc<Inner>);

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State").finish_non_exhaustive()
    }
}

/// The vpn.json watcher's clock: Go's `vpndoc.clock`, `time.Now` in
/// production and the file clock under `-tags diffharness`
/// (diffharness.go's `vpndoc.SetClock(diffClock)`).
#[cfg(not(feature = "diffharness"))]
fn watch_now() -> SystemTime {
    SystemTime::now()
}

/// The vpn.json watcher's clock under `diffharness`: the file clock.
#[cfg(feature = "diffharness")]
fn watch_now() -> SystemTime {
    crate::clock::now()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn fail(e: &str) -> Role {
    Role {
        ok: false,
        error: e.to_string(),
    }
}

fn b2f(b: bool) -> f64 {
    if b {
        1.0
    } else {
        0.0
    }
}

/// The people server's address: the subnet's first host (Go
/// `cfg.Subnet.Addr().Next()`).
fn self_addr(cfg: &Config) -> Ipv4Addr {
    cfg.subnet
        .addr()
        .next()
        .and_then(|a| a.as4())
        .map(Ipv4Addr::from)
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

/// The people netstack's socket cap (the edge's per-provider cap + 64).
fn people_net(cfg: &Config) -> NetConfig {
    let per = usize::try_from(cfg.max_per_provider)
        .ok()
        .filter(|&n| n > 0)
        .or_else(|| usize::try_from(edge::DEFAULT_MAX_PER_PROVIDER).ok())
        .unwrap_or(0);
    NetConfig::people(per)
}

/// Go `tunnel.New` + `people.NewRole` for `key` (the netstack attached).
fn people_stack(
    cfg: &Config,
    key: &Zeroizing<[u8; 32]>,
    now: Clock,
    gov: &Arc<Governor>,
    metrics: &Metrics,
) -> Result<(Arc<Stack>, Arc<PeopleRole>), String> {
    let s = Stack::new(StackConfig {
        private_key: key.clone(),
        listen_port: cfg.port,
        address: self_addr(cfg),
        mtu: PEOPLE_MTU,
    })?;
    // Task M: every people netstack socket charged with the governor.
    s.attach_netstack_governed(people_net(cfg), gov.lease(GovRole::People))
        .map_err(|e| format!("tunnel: up: {e}"))?;
    // The per-source cap's refusals (people-per-source-cap).
    s.count_netstack_refusals_in(metrics.netstack_refused.clone());
    let s = Arc::new(s);
    let role = Arc::new(PeopleRole::new(s.clone(), cfg.subnet.clone(), now));
    Ok((s, role))
}

/// Go `serve` up to its goroutines: every role built, nothing served yet
/// (the link role's own tasks aside). Must run inside a tokio runtime.
pub fn start_state(cfg: Config, hooks: Hooks) -> Result<State, String> {
    tokio::runtime::Handle::try_current().map_err(|_| "serve: no runtime".to_string())?;
    let reserved = Reserved::new(&cfg.core_subnets);
    let metrics = Arc::new(Metrics::new());
    // Task M: one process-wide memory governor for every role (and every
    // rebuild of one), its families on /metrics.
    let gov = Governor::new();
    if let Err(e) = metrics.register(gov.collector()) {
        gocompat::log::printf(&format!("wg: governor: metrics: {e}"));
    }
    let doc: Arc<Mutex<(Option<Arc<Doc>>, String)>> =
        Arc::new(Mutex::new((None, "vpn.json: not read yet".to_string())));
    let source: edge::DocSource = {
        let doc = doc.clone();
        Arc::new(move || lock(&doc).0.clone())
    };
    let e = Edge::new_governed(
        cfg.traefik,
        cfg.edge_addr,
        source,
        hooks.now.clone(),
        edge::Limits::from_config(&cfg),
        gov.clone(),
    )
    .with_counters(metrics.edge_counters());
    let e = Arc::new(e);
    e.count_panics_in(metrics.clone());
    metrics.set_mode(&cfg.mode);
    let listeners = EdgeListeners::new(e.clone(), cfg.vpn_addr);

    let mut p = People::default();
    let mut people_on = false;
    if cfg.people {
        match people::load_key(Path::new(&cfg.people_key)) {
            Err(e) => {
                people_on = true;
                p.err = e;
            }
            Ok(Some(key)) => {
                people_on = true;
                match people_stack(&cfg, &key, hooks.now.clone(), &gov, &metrics) {
                    Ok((s, r)) => {
                        p.stack = Some(s);
                        p.role = Some(r);
                    }
                    Err(e) => p.err = e,
                }
                p.key = Some(key);
            }
            Ok(None) => {}
        }
    }
    let link = link_role::start_governed(&cfg, &metrics, gov.clone()).map(Arc::new);
    Ok(State(Arc::new(Inner {
        cfg,
        hooks,
        reserved,
        metrics,
        governor: gov,
        edge: e,
        listeners,
        doc,
        people_on,
        people: Mutex::new(p),
        #[cfg(feature = "test-hooks")]
        rebuild_hook: Mutex::new(None),
        link: Mutex::new(link),
        ctx: Ctx::new(),
    })))
}

impl State {
    /// The registry (`/metrics`, the tests).
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.0.metrics
    }

    /// The edge.
    pub fn edge(&self) -> &Arc<Edge> {
        &self.0.edge
    }

    /// The process-wide memory governor (Task M).
    pub fn governor(&self) -> &Arc<Governor> {
        &self.0.governor
    }

    /// The people stack now (None while the role is off or failed).
    pub fn people_stack(&self) -> Option<Arc<Stack>> {
        lock(&self.0.people).stack.clone()
    }

    /// The link role now.
    pub fn link_role(&self) -> Option<Arc<LinkRole>> {
        lock(&self.0.link).clone()
    }

    /// The current document.
    pub fn doc(&self) -> Option<Arc<Doc>> {
        lock(&self.0.doc).0.clone()
    }

    /// Go's `onDoc`: a new document or its error. Stored and handed to the
    /// people role under the `people` lock (see `Inner::doc`).
    ///
    /// The edge listeners follow it under the `doc` lock, as `build`'s
    /// retry does, so a retry never syncs an older document over a newer
    /// one (lock order: `people`, `doc`, the listeners' own).
    fn on_doc(&self, r: Result<Doc, String>) {
        let i = &self.0;
        let (d, err) = match r {
            Err(e) => {
                log::printf(&format!("wg: {e}: every VPN connection is refused"));
                (None, Some(e))
            }
            Ok(d) => (Some(Arc::new(d)), None),
        };
        {
            let p = lock(&i.people);
            let mut doc = lock(&i.doc);
            *doc = (d.clone(), err.clone().unwrap_or_default());
            if let Some(role) = &p.role {
                role.set_doc(d.clone(), err);
            }
            drop(p);
            i.listeners.sync(d.as_deref());
            drop(doc);
        }
        i.edge.revalidate();
    }

    /// test-hooks: [`State::on_doc`] (the vpn.json watcher's delivery).
    #[cfg(feature = "test-hooks")]
    pub fn inject_doc(&self, r: Result<Doc, String>) {
        self.on_doc(r);
    }

    /// test-hooks: `f` runs in each people rebuild between reading the
    /// document and installing the role (the people lock held).
    #[cfg(feature = "test-hooks")]
    pub fn set_rebuild_hook(&self, f: Option<RebuildHook>) {
        *lock(&self.0.rebuild_hook) = f;
    }

    /// test-hooks: the reserved ranges (for a test's `vpndoc::parse_at`).
    #[cfg(feature = "test-hooks")]
    pub fn reserved(&self) -> &Reserved {
        &self.0.reserved
    }

    /// Go's `build`: the status document now (and the gauges it sets).
    pub fn build(&self) -> status::Doc {
        let i = &self.0;
        let d = {
            // Under the doc lock (see on_doc): the retry syncs the
            // current document, never one a newer document replaced.
            let doc = lock(&i.doc);
            let d = doc.0.clone();
            if d.is_some() && !i.listeners.err().is_empty() {
                i.listeners.sync(d.as_deref()); // retry a failed bind
            }
            d
        };
        let now = (i.hooks.now)();
        let mut st = status::Doc {
            mode: i.cfg.mode.clone(),
            ..status::Doc::default()
        };
        st.edge = match &d {
            None => fail(&lock(&i.doc).1),
            Some(d) if !d.valid(now) => {
                fail("vpn.json: past valid_until (the Hub hasn't republished it)")
            }
            Some(_) => {
                let lerr = i.listeners.err();
                if lerr.is_empty() {
                    Role {
                        ok: true,
                        error: String::new(),
                    }
                } else {
                    fail(&lerr)
                }
            }
        };
        let stale: Vec<(String, bool)> = d
            .as_ref()
            .map(|d| {
                d.providers
                    .iter()
                    .map(|p| (p.id.clone(), !p.fresh(now)))
                    .collect()
            })
            .unwrap_or_default();
        i.metrics.set_provider_stale(&stale);
        i.metrics.role_up.set(&["edge"], b2f(st.edge.ok));
        if i.people_on {
            let pp = lock(&i.people);
            let mut p = status::People {
                role: Role::default(),
                public_key: pp
                    .stack
                    .as_ref()
                    .map(|s| s.public_key())
                    .unwrap_or_default(),
                port: i64::from(i.cfg.port),
                subnet: i.cfg.subnet.to_string(),
                mtu: i64::from(PEOPLE_MTU),
                peers: Vec::new(),
            };
            if !pp.err.is_empty() {
                p.role = fail(&pp.err);
            } else if let Some(role) = &pp.role {
                let (ok, msg) = role.status();
                p.role = Role { ok, error: msg };
                p.peers = role.peers();
            }
            drop(pp);
            i.metrics.role_up.set(&["people"], b2f(p.role.ok));
            i.metrics
                .people_peers
                .set(f64::from(u32::try_from(p.peers.len()).unwrap_or(u32::MAX)));
            st.people = Some(p);
        }
        if let Some(lr) = self.link_role() {
            let l = lr.status();
            i.metrics.role_up.set(&["link"], b2f(l.role.ok));
            st.link = Some(l);
        }
        st
    }
}

/// Tasks aborted with their holder.
struct Tasks(Vec<JoinHandle<()>>);

impl Tasks {
    async fn stop(&mut self) {
        let tasks = std::mem::take(&mut self.0);
        for t in &tasks {
            t.abort();
        }
        for t in tasks {
            let _ = t.await;
        }
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

/// D24: the label of a people stack's inner task.
fn people_label(task: &'static str) -> &'static str {
    match task {
        "netstack" => "people_netstack",
        "tunnel_recv" => "people_tunnel_recv",
        "tunnel_send" => "people_tunnel_send",
        "tunnel_timers" => "people_tunnel_timers",
        _ => "people_stack",
    }
}

/// D24: the label of a link stack's inner task.
fn link_label(task: &'static str) -> &'static str {
    match task {
        "netstack" => "link_netstack",
        "tunnel_recv" => "link_tunnel_recv",
        "tunnel_send" => "link_tunnel_send",
        "tunnel_timers" => "link_tunnel_timers",
        _ => "link_stack",
    }
}

/// Go's people goroutines (`role.Run`, `role.Serve`) for the role now;
/// when its stack trips (D24) the role is closed and built again from its
/// key, with the current document.
async fn people_unit(st: State, fw: Arc<Forwarder>) {
    let i = st.0.clone();
    let m = Some(i.metrics.clone());
    let mut last_err: Option<String> = None;
    loop {
        let (stack, role) = {
            let p = lock(&i.people);
            (p.stack.clone(), p.role.clone())
        };
        if let (Some(stack), Some(role)) = (stack, role) {
            let ctx = i.ctx.child();
            let mut tasks = Tasks(Vec::new());
            {
                let role = role.clone();
                tasks
                    .0
                    .push(supervise::spawn("people_tick", m.clone(), move || {
                        let role = role.clone();
                        async move { role.run(TICK_EVERY).await }
                    }));
            }
            {
                let (i, ctx, fw) = (i.clone(), ctx.clone(), fw.clone());
                tasks
                    .0
                    .push(supervise::spawn("people_serve", m.clone(), move || {
                        let (i, ctx, fw, role) = (i.clone(), ctx.clone(), fw.clone(), role.clone());
                        async move {
                            let r = role
                                .serve_with(ctx, i.edge.clone(), fw, Some(i.metrics.clone()))
                                .await;
                            if let Err(e) = r {
                                log::printf(&format!("wg: {e}"));
                                lock(&i.people).err = e;
                            }
                        }
                    }));
            }
            let task = stack.failed().await;
            supervise::note(people_label(task), m.as_deref());
            ctx.cancel();
            tasks.stop().await;
            {
                let mut p = lock(&i.people);
                p.stack = None;
                p.role = None;
            }
            stack.close().await;
        }
        tokio::time::sleep(RESTART_DELAY).await;
        let Some(key) = lock(&i.people).key.clone() else {
            return;
        };
        match people_stack(&i.cfg, &key, i.hooks.now.clone(), &i.governor, &i.metrics) {
            Ok((s, r)) => {
                // Under the people lock (see `Inner::doc`): a document
                // that on_doc stores meanwhile waits for this lock and then
                // reaches the installed role.
                let mut p = lock(&i.people);
                let (d, err) = lock(&i.doc).clone();
                let err = if d.is_none() { Some(err) } else { None };
                r.set_doc(d, err);
                #[cfg(feature = "test-hooks")]
                {
                    let hook = lock(&i.rebuild_hook).clone();
                    if let Some(h) = hook {
                        h();
                    }
                }
                p.stack = Some(s);
                p.role = Some(r);
                p.err.clear();
            }
            Err(e) => {
                // Retried every second: logged on the first failure and
                // whenever the error's text changes.
                if last_err.as_deref() != Some(e.as_str()) {
                    log::printf(&format!("wg: {e}"));
                }
                last_err = Some(e.clone());
                lock(&i.people).err = e;
                continue;
            }
        }
        last_err = None;
    }
}

/// The link role's supervisor (D24): when its stack trips, the role is
/// closed and started again on the same registered metrics.
///
/// A restart that fails (its UDP port taken meanwhile, …) is installed as
/// the failed role (the status shows its error) and tried again every
/// [`RESTART_DELAY`] from the key kept in memory; its error is logged on
/// the first failure and whenever its text changes. A first start's error
/// is Go's: never retried.
async fn link_unit(st: State) {
    let m = Some(st.0.metrics.clone());
    let mut last_err: Option<String> = None;
    loop {
        let Some(lr) = st.link_role() else {
            return;
        };
        if lr.stack().is_some() {
            let task = lr.failed().await;
            supervise::note(link_label(task), m.as_deref());
            lr.close().await;
        }
        tokio::time::sleep(RESTART_DELAY).await;
        let Some(new) = lr.restart() else {
            return;
        };
        match new.start_error() {
            Some(e) => {
                if last_err.as_deref() != Some(e.as_str()) {
                    log::printf(&format!("wg: link: {e}"));
                }
                last_err = Some(e);
            }
            None => last_err = None,
        }
        *lock(&st.0.link) = Some(Arc::new(new));
    }
}

/// Go's people forwarder: the rewriter reads the current document's
/// built-in domains and the server addresses now.
fn forwarder(st: &State, srv: Arc<ServerAddrs>) -> Arc<Forwarder> {
    let i = st.0.clone();
    let self_ip = self_addr(&i.cfg);
    let cfg_domain = i.cfg.domain.clone();
    let upstreams = i.cfg.upstreams.clone();
    let rewriter = Arc::new(move || {
        let mut domains = vec![cfg_domain.clone()];
        if let Some(b) = lock(&i.doc).0.as_ref().and_then(|d| d.builtin.as_ref()) {
            domains.extend(b.domains.iter().cloned());
        }
        Rewriter {
            domains,
            server: srv.get(),
            self_addr: self_ip,
        }
    });
    Arc::new(Forwarder {
        upstreams,
        rewriter,
        timeout: Duration::ZERO,
    })
}

/// Go `serve`'s goroutines and `status.Run`: serves until
/// `l.shutdown` resolves, then ends every task and closes the roles
/// (the UDP ports are free when the handle completes).
pub fn serve_with(state: State, l: Listeners) -> JoinHandle<()> {
    tokio::spawn(run(state, l))
}

async fn run(st: State, l: Listeners) {
    let i = st.0.clone();
    let m = Some(i.metrics.clone());
    let mut tasks = Tasks(Vec::new());
    // The status writer's first build comes before the watcher's first
    // document, as in Go (status.Run's first write runs on serve's own
    // goroutine; every edge start of the fixed export has the first
    // build without the document: no `wg_provider_stale` family yet).
    // Two tasks on a multi-threaded runtime would race: under load the
    // watcher, spawned first, could deliver before that build.
    let (first_built, first_build) = tokio::sync::watch::channel(false);
    let first_built = Arc::new(first_built);
    {
        let st = st.clone();
        tasks
            .0
            .push(supervise::spawn("vpn_watcher", m.clone(), move || {
                let st = st.clone();
                let mut first = first_build.clone();
                async move {
                    // Set once and kept: a restarted watcher goes on at
                    // once (an error: the writer is gone, go on too).
                    let _ = first.wait_for(|b| *b).await;
                    let w = vpndoc::Watcher {
                        path: PathBuf::from(&st.0.cfg.vpn_file),
                        every: st.0.hooks.watch_every,
                    };
                    // Go's vpndoc.Load reads time.Now, not clockNow;
                    // diffharness.go points it at the file clock too
                    // (vpndoc.SetClock), and so does Rust's diffharness.
                    let now = st.0.hooks.watch_now.clone();
                    w.run(move || now(), &st.0.reserved, |r| st.on_doc(r)).await;
                }
            }));
    }
    {
        let e = i.edge.clone();
        tasks
            .0
            .push(supervise::spawn("edge_recheck", m.clone(), move || {
                let e = e.clone();
                async move { e.run(RECHECK_EVERY).await }
            }));
    }
    if lock(&i.people).role.is_some() {
        let srv = Arc::new(ServerAddrs::new(&i.cfg.domain, i.cfg.upstreams.clone()));
        {
            let srv = srv.clone();
            tasks
                .0
                .push(supervise::spawn("server_addrs", m.clone(), move || {
                    let srv = srv.clone();
                    async move { srv.run(|e| log::printf(&format!("wg: {e}"))).await }
                }));
        }
        let fw = forwarder(&st, srv);
        let st = st.clone();
        tasks
            .0
            .push(supervise::spawn("people_unit", m.clone(), move || {
                people_unit(st.clone(), fw.clone())
            }));
    }
    if st.link_role().is_some() {
        let st = st.clone();
        tasks
            .0
            .push(supervise::spawn("link_unit", m.clone(), move || {
                link_unit(st.clone())
            }));
    }
    let gatherer = i
        .metrics
        .gatherer(st.link_role().and_then(|lr| lr.gatherer()));
    if l.metrics.is_some() || !i.cfg.metrics.is_empty() {
        let ln = Arc::new(Mutex::new(l.metrics));
        let i = i.clone();
        tasks
            .0
            .push(supervise::spawn("metrics_server", m.clone(), move || {
                let (ln, i, g) = (ln.clone(), i.clone(), gatherer.clone());
                async move {
                    let taken = lock(&ln).take();
                    match taken {
                        Some(ln) => {
                            let e = metrics::serve_listener(ln, i.metrics.clone(), g).await;
                            log::printf(&format!("wg: metrics: {e}"));
                        }
                        None => metrics::serve(&i.cfg, i.metrics.clone(), g).await,
                    }
                }
            }));
    }
    if let Some(addr) = i.cfg.status_listen {
        let i = i.clone();
        tasks
            .0
            .push(supervise::spawn("status_port", m.clone(), move || {
                let i = i.clone();
                async move {
                    crate::statusport::serve_with(
                        addr,
                        PathBuf::from(&i.cfg.status_file),
                        Some(i.metrics.clone()),
                    )
                    .await;
                }
            }));
    }
    let file = PathBuf::from(&i.cfg.status_file);
    let dir = match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if let Err(e) = status::check_dir(&dir) {
        log::printf(&format!("wg: {e}"));
    }
    {
        let st = st.clone();
        tasks
            .0
            .push(supervise::spawn("status_writer", m.clone(), move || {
                let (st, file) = (st.clone(), file.clone());
                let first_built = first_built.clone();
                async move {
                    let now = st.0.hooks.now.clone();
                    status::run(
                        file,
                        st.0.hooks.status_every,
                        || {
                            let d = st.build();
                            first_built.send_replace(true);
                            d
                        },
                        move || now(),
                        |e| log::printf(&format!("wg: writing the status file failed: {e}")),
                        std::future::pending(),
                    )
                    .await;
                }
            }));
    }
    l.shutdown.await;
    i.ctx.cancel();
    tasks.stop().await;
    i.listeners.close().await;
    let lr = lock(&i.link).clone();
    if let Some(lr) = lr {
        lr.close().await;
    }
    let stack = lock(&i.people).stack.clone();
    if let Some(s) = stack {
        s.close().await;
    }
}
