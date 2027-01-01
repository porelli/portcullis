//! main.go `serve`, `newServer`, `newHandler` and gate.go: start-up in
//! Go's pinned order, the request pipeline (stages 1–11, one function
//! each), the access-log lines of every MCP request, and the shutdown.
//!
//! Every MCP request gets one access-log line (§15.8): the bridge's or
//! the aggregate's event for a forwarded request, else the handler's. A
//! `tools/call` is forwarded only with its log slot reserved first (G28).
//! The reservation lives in the request's [`Slot`], the one place that
//! fills it: an event swaps it out, the handler's fallback line goes
//! into it, and a handler that panics (E1) fills it `deny:internal`; a
//! request dropped unfinished fills it `deny:client_gone`.

use std::collections::HashMap;
use std::ffi::OsString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use gocompat::gotime::Time;
use gocompat::http::server::{
    self as http_server, read_all, Body, Config as HttpConfig, Handler, HandlerFuture, Limit,
    Reply, Request, ServerOptions,
};
use gocompat::http::{self, Answer, Header};
use gocompat::strconv::{quote, quote_bytes};

use crate::accesslog::{self, Line, Log, Reservation};
use crate::age;
use crate::aggregate::{self, Aggregate};
use crate::authz::keyset::{self, KeySet};
use crate::authz::{self, Admitted, Decision};
use crate::bridge::identity::{HubMinter, SnapshotSource};
use crate::bridge::{self, Bridge, Event, REQUEST_ID_HEADER};
use crate::canon;
use crate::config::{self, Resource, Snapshot, Store};
use crate::confirm;
use crate::drain::Drain;
use crate::hubapi;
use crate::limits::{self, Charge, InFlight, InFlightRefusal, Limits};
use crate::logport;
use crate::mcpsdk::sdk;
use crate::mcpsdk::streamable_client::RoundTrip;
use crate::meta;
use crate::portcullis;
use crate::secret::Secret;
use crate::supervise;

/// main.go's defaults (an unset or empty variable takes them).
pub const DEFAULT_LISTEN: &str = ":8080";
pub const DEFAULT_HUB_DATA: &str = "/hub-data";
pub const DEFAULT_DATA: &str = "/data";
pub const DEFAULT_AGE_KEY: &str = "/run/portcullis/mcp-gate/age.key";
pub const DEFAULT_HUB_SECRET: &str = "/run/portcullis/mcp-gate/hub-secret";
pub const DEFAULT_JWKS: &str =
    "http://keycloak:8080/realms/portcullis/protocol/openid-connect/certs";
pub const DEFAULT_HUB_URL: &str = "http://hub:8890";
/// `minHubSecretChars`.
pub const MIN_HUB_SECRET_CHARS: usize = 32;
/// `RefusingPrefix`: /healthz's second line while the Hub's files are
/// refused; scripts/lib/status.sh greps it.
pub const REFUSING_PREFIX: &str = "refusing every AI request (503): ";
/// `bodyReadTimeout`.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// SIGTERM / SIGINT: the in-flight requests get this long (Go's
/// `Shutdown` context).
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
/// Task 17W (deny side, Rust only; Go has no WriteTimeout, main.go:217,
/// and waits for ever): a downstream write that makes no progress (no
/// write step completing at the socket) for this long is a write
/// timeout. The answer is dropped, the connection closed, every lease
/// given back, the call's upstream work ended on Go's cancel path with
/// nothing new sent upstream (`Drain::cut`), and the access log gets
/// `deny:write_timeout`. 60 s, not 30 (fix 1, main's I-1 ruling): Linux
/// reports a TCP socket writable again only after about 930 KiB of its
/// send buffer drained (default buffers, measured), so a reader slower
/// than that per stall is cut although it reads; at 30 s that floor was
/// about 31 KiB/s (above the ruling's 8 KiB/s bound), at 60 s it is
/// about 15.5 KiB/s (PORTING.md class 14).
pub const WRITE_STALL: Duration = Duration::from_secs(60);
/// The decision of [`WRITE_STALL`].
pub const DENY_WRITE_TIMEOUT: &str = crate::accesslog::wire::WRITE_TIMEOUT_DECISION;
/// E6: the main listener's connection cap (Go: none).
pub const MAX_CONNS: usize = 8192;
/// The route E1's line names for the main listener.
pub const ROUTE: &str = "mcp-gate";

/// The documented environment, in main.go's order (M18: nothing else is
/// read; `MCPGODEBUG` / `GODEBUG` never, R4).
pub const ENV_VARS: [&str; 8] = [
    "MCP_GATE_LISTEN",
    "MCP_GATE_HUB_DATA",
    "MCP_GATE_DATA",
    "MCP_GATE_AGE_KEY_FILE",
    "MCP_GATE_HUB_SECRET_FILE",
    "MCP_GATE_JWKS_URL",
    "MCP_GATE_HUB_URL",
    "MCP_GATE_LOG_LISTEN",
];

/// The gate's settings from the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub listen: String,
    pub hub_data: PathBuf,
    pub data: PathBuf,
    pub age_key_file: PathBuf,
    pub hub_secret_file: PathBuf,
    pub jwks_url: String,
    pub hub_url: String,
    /// "" = the log port is off.
    pub log_listen: String,
}

/// A start-up refusal: main.go's `log.Fatalf("mcp-gate: %v", err)` text
/// (without the prefix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartError(pub String);

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<String> for StartError {
    fn from(s: String) -> StartError {
        StartError(s)
    }
}

impl Config {
    /// main.go's `env(k, def)` for every documented variable. R3: a value
    /// that isn't UTF-8 is refused, naming the variable, never the value.
    pub fn from_env(env: &dyn Fn(&str) -> Option<OsString>) -> Result<Config, StartError> {
        let mut vals: Vec<String> = Vec::with_capacity(ENV_VARS.len());
        for k in ENV_VARS {
            let v = match env(k) {
                None => String::new(),
                Some(v) => v
                    .into_string()
                    .map_err(|_| StartError(format!("{k} is not valid UTF-8 (refused)")))?,
            };
            vals.push(v);
        }
        let get = |i: usize, def: &str| -> String {
            match vals.get(i) {
                Some(v) if !v.is_empty() => v.clone(),
                _ => def.to_string(),
            }
        };
        Ok(Config {
            listen: get(0, DEFAULT_LISTEN),
            hub_data: PathBuf::from(get(1, DEFAULT_HUB_DATA)),
            data: PathBuf::from(get(2, DEFAULT_DATA)),
            age_key_file: PathBuf::from(get(3, DEFAULT_AGE_KEY)),
            hub_secret_file: PathBuf::from(get(4, DEFAULT_HUB_SECRET)),
            jwks_url: get(5, DEFAULT_JWKS),
            hub_url: get(6, DEFAULT_HUB_URL),
            log_listen: get(7, ""),
        })
    }

    /// The access log's path.
    pub fn log_path(&self) -> PathBuf {
        self.data.join("access.jsonl")
    }
}

/// main.go `loadIdentity`.
pub fn load_identity(path: &Path) -> Result<age::Identity, StartError> {
    let b = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| StartError(format!("age identity: {}", path_err("open", path, &e))))?,
    );
    age::parse_identities(&b)
        .map_err(|e| StartError(format!("age identity {}: {e}", path.display())))
}

/// main.go `loadHubSecret`: the file's text, spaces trimmed, at least 32
/// characters (bytes, as Go's `len`).
pub fn load_hub_secret(path: &Path) -> Result<Secret, StartError> {
    let b = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| StartError(format!("hub secret: {}", path_err("open", path, &e))))?,
    );
    let t = gocompat::strings::trim_space(&b);
    if t.len() < MIN_HUB_SECRET_CHARS {
        return Err(StartError(format!(
            "hub secret {}: shorter than {MIN_HUB_SECRET_CHARS} characters",
            path.display()
        )));
    }
    // Go's string(b) keeps invalid bytes; the Hub's secret is ASCII.
    let s = String::from_utf8_lossy(t).into_owned();
    Ok(Secret::new(Zeroizing::new(s)))
}

/// Go's `*PathError` text: `<op> <path>: <errno text>`.
fn path_err(op: &str, path: &Path, e: &std::io::Error) -> String {
    let t = match e.raw_os_error() {
        Some(n) => gocompat::syscall::errno_text(n),
        None => e.to_string(),
    };
    format!("{op} {}: {t}", path.display())
}

// ------------------------------------------------------------- activity

/// The request-id source (E2: a failed RNG answers 503).
pub type RngFn = Arc<dyn Fn() -> Result<String, gocompat::rand_text::RngError> + Send + Sync>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

/// `activity.secrets`: the hub secret, every decrypted credential and
/// caller secret, cached per snapshot.
pub struct Secrets {
    snap: SnapshotSource,
    hub_secret: Secret,
    cache: Mutex<Option<Cached>>,
}

/// The snapshot the cached list was built from, and the list.
type Cached = (Arc<Snapshot>, Arc<Vec<Secret>>);

impl Secrets {
    pub fn new(snap: SnapshotSource, hub_secret: Secret) -> Secrets {
        Secrets {
            snap,
            hub_secret,
            cache: Mutex::new(None),
        }
    }

    fn build(&self, sn: Option<&Arc<Snapshot>>) -> Arc<Vec<Secret>> {
        let mut out = vec![self.hub_secret.clone()];
        if let Some(sn) = sn {
            out.extend(sn.creds.values().map(|c| c.secret.clone()));
            out.extend(sn.secrets.values().cloned());
        }
        Arc::new(out)
    }

    /// The list (a poisoned cache is bypassed: computed afresh).
    pub fn get(&self) -> Arc<Vec<Secret>> {
        let sn = (self.snap)();
        let Ok(mut c) = self.cache.lock() else {
            return self.build(sn.as_ref());
        };
        if let (Some((csn, list)), Some(sn)) = (c.as_ref(), sn.as_ref()) {
            if Arc::ptr_eq(csn, sn) {
                return Arc::clone(list);
            }
        }
        let list = self.build(sn.as_ref());
        *c = sn.map(|sn| (sn, Arc::clone(&list)));
        list
    }

    fn poisoned(&self) -> bool {
        self.cache.is_poisoned()
    }
}

/// What the handler knows of a request for its line (`reqInfo`).
#[derive(Clone)]
pub struct ReqInfo {
    start: tokio::time::Instant,
    user: String,
    client: String,
    /// The snapshot's shared resource (Go's reqInfo keeps the Decision's
    /// `*config.Resource`): a refcount, never a copy of its roster.
    resource: Option<Arc<Resource>>,
    method: String,
    tool: String,
    /// `digestFor(method, args)`, computed once when the call is parsed
    /// (Task 22 round 5: the raw arguments aren't kept, nor copied with
    /// every `ReqInfo`, nor canonicalised again for every line; the same
    /// value Go computes per line from the same two inputs).
    args_sha256: String,
    upstream_status: i64,
}

impl ReqInfo {
    fn new() -> ReqInfo {
        ReqInfo {
            start: tokio::time::Instant::now(),
            user: String::new(),
            client: String::new(),
            resource: None,
            method: String::new(),
            tool: String::new(),
            args_sha256: String::new(),
            upstream_status: 0,
        }
    }
}

/// `methodR` (`^[a-z]+(/[A-Za-z_]+){0,3}$`) and the 64-byte cap.
fn method_ok(m: &str) -> bool {
    if m.len() > 64 {
        return false;
    }
    let mut parts = m.split('/');
    let first_ok = parts
        .next()
        .is_some_and(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_lowercase()));
    let mut n = 0usize;
    for p in parts {
        n = n.saturating_add(1);
        if p.is_empty() || !p.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_') {
            return false;
        }
    }
    first_ok && n <= 3
}

/// `logMethod`.
pub fn log_method(m: &str) -> String {
    if m.is_empty() || method_ok(m) {
        m.to_string()
    } else {
        "[invalid]".to_string()
    }
}

/// `logTool`.
pub fn log_tool(method: &str, tool: &str) -> String {
    if method != "tools/call" {
        return String::new();
    }
    if bridge::policy::valid_tool_name(tool) {
        tool.to_string()
    } else {
        "[invalid]".to_string()
    }
}

/// `digestFor`.
pub fn digest_for(method: &str, args: Option<&[u8]>) -> String {
    if method != "tools/call" {
        return String::new();
    }
    canon::arguments(args.unwrap_or_default())
        .map(|a| confirm::args_digest(&a))
        .unwrap_or_default()
}

/// `confirmIDR`: 26 base32 characters, plain or in dashed groups of four.
pub fn confirm_id_ok(id: &str) -> bool {
    let b32 = |c: u8| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c);
    let b = id.as_bytes();
    if b.len() == 26 {
        return b.iter().copied().all(b32);
    }
    if b.len() != 32 {
        return false;
    }
    b.iter().enumerate().all(|(i, &c)| {
        if i < 30 && i % 5 == 4 {
            c == b'-'
        } else {
            b32(c)
        }
    })
}

/// `fallbackDecision`.
pub fn fallback_decision(status: u16) -> &'static str {
    portcullis::fallback_decision(status)
}

fn now_time() -> Time {
    Time::from_system_time(SystemTime::now())
}

/// `activity.line(ri, decision)`.
fn line(ri: &ReqInfo, decision: &str) -> Line {
    let mut l = Line {
        time: now_time(),
        user: ri.user.clone(),
        client: ri.client.clone(),
        via: "direct".to_string(),
        decision: decision.to_string(),
        duration_ms: i64::try_from(ri.start.elapsed().as_millis()).unwrap_or(i64::MAX),
        upstream_status: ri.upstream_status,
        ..Line::default()
    };
    if let Some(res) = &ri.resource {
        l.resource = res.url.clone();
        if res.kind == config::KIND_COMPANION {
            l.instance = res.instance.clone();
            l.companion = res.companion.clone();
        }
    }
    l.method = log_method(&ri.method);
    l.tool = log_tool(&l.method, &ri.tool);
    // `digestFor(logMethod(method), args)`: logMethod keeps "tools/call",
    // so this is the digest of the parse.
    if l.method == "tools/call" {
        l.args_sha256 = ri.args_sha256.clone();
    }
    l
}

/// One request's log state: the reserved slot of its tools/call, whether
/// an event wrote its line, and what its fallback line says.
#[derive(Default)]
pub struct Slot {
    st: Mutex<SlotSt>,
}

#[derive(Default)]
struct SlotSt {
    res: Option<Reservation>,
    done: bool,
    id: Option<String>,
    ri: Option<ReqInfo>,
    /// Task 17W: its answer's write stalled ([`Activity::timeout`]).
    timed_out: bool,
    /// Task 17W fix 1 (I-2): the request's own line is written (a
    /// reserved request's tools/call line; any line otherwise).
    own: bool,
    /// A slot was reserved for it ([`Slot::put`]).
    reserved: bool,
    /// Its `deny:write_timeout` line is written.
    denied: bool,
    /// Its handlers still running ([`Activity::hold`]): until they end
    /// the request's own line may still come.
    holds: usize,
    /// [`Activity::end`] ran.
    ended: bool,
    /// Task 17W fix 2 (N-1): the bridge's line for the cut request
    /// (`deny:write_timeout` with what it knows: forwarded or not), which
    /// [`Activity::settle`] writes instead of the request-info line.
    cut_line: Option<Line>,
    /// Task 21G (main's ruling; the controller's: any of them): an own
    /// line of the request, queued, was `allow`, so its extra
    /// `deny:write_timeout` says `after: allow`. Never cleared.
    own_allow: bool,
    /// Task 21G fix (m-2): own lines still waiting for room in the log
    /// ([`Activity::write_own`]); the timeout's line waits for them.
    writing: usize,
}

impl Slot {
    fn st(&self) -> MutexGuard<'_, SlotSt> {
        lock(&self.st)
    }

    fn set_info(&self, ri: &ReqInfo) {
        self.st().ri = Some(ri.clone());
    }

    fn put(&self, res: Reservation) {
        let mut st = self.st();
        st.res = Some(res);
        st.reserved = true;
    }

    /// The reserved slot gets `l` (the request's own line); false when
    /// there is none.
    fn write(&self, l: Line) -> bool {
        let mut st = self.st();
        match st.res.take() {
            Some(r) => {
                st.own = true;
                // A reservation's line is always queued.
                st.own_allow |= l.decision == accesslog::wire::AFTER_ALLOW;
                r.write(l);
                true
            }
            None => false,
        }
    }
}

/// Tests only (Task 21G): [`Activity::begin_open_for_tests`]'s request.
#[cfg(feature = "test-hooks")]
pub struct TestRequest {
    act: Arc<Activity>,
    slot: Arc<Slot>,
    pub id: String,
}

#[cfg(feature = "test-hooks")]
impl TestRequest {
    /// The request's pipeline ended ([`Activity::end`]; no fallback line).
    pub fn end(self) {
        let _ = self.act.end(&self.slot);
    }
}

/// Task 17W fix 1 (I-2): one running handler of a registered request
/// ([`Activity::hold`]), kept with its messages until it ends.
pub struct Hold {
    act: Arc<Activity>,
    slot: Arc<Slot>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.act.release(&self.slot);
    }
}

/// `activity`: writes the access-log lines and keeps the forwarded
/// requests whose line an event writes.
pub struct Activity {
    pub log: Arc<Log>,
    secrets: Arc<Secrets>,
    /// Test hook (`act.healthy = …`); None = the log's.
    healthy: Mutex<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
    pending: Mutex<HashMap<String, Arc<Slot>>>,
    rng: RngFn,
}

impl Activity {
    pub fn new(log: Arc<Log>, secrets: Arc<Secrets>, rng: Option<RngFn>) -> Activity {
        Activity {
            log,
            secrets,
            healthy: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            rng: rng.unwrap_or_else(|| Arc::new(crate::mcpsdk::server::rand_text)),
        }
    }

    /// Test hooks: `e.g.act.healthy = func() bool { … }`.
    pub fn set_healthy(&self, f: Option<Arc<dyn Fn() -> bool + Send + Sync>>) {
        *lock(&self.healthy) = f;
    }

    /// Test hooks: poisons the pending map (a thread panics holding it).
    #[cfg(feature = "test-hooks")]
    pub fn poison_for_tests(self: &Arc<Self>) {
        let me = Arc::clone(self);
        let _ = std::thread::spawn(move || {
            let _g = me.pending.lock();
            #[allow(clippy::panic)]
            {
                panic!("test hook: poison the pending map");
            }
        })
        .join();
    }

    /// E1: a shared mutex is poisoned (a panic held it): every MCP
    /// request but the metadata documents and /healthz answers 503.
    pub fn poisoned(&self) -> bool {
        self.pending.is_poisoned() || self.secrets.poisoned()
    }

    fn healthy(&self) -> bool {
        let h = lock(&self.healthy).clone();
        match h {
            Some(f) => f(),
            None => self.log.healthy(),
        }
    }

    /// `write(l, false)`: queued now, else (no free slot) `Log::write`'s
    /// 50 ms wait on its own task, so a synchronous caller never blocks.
    pub fn write(&self, l: Line) {
        if self.log.try_write(&l) {
            return;
        }
        let log = Arc::clone(&self.log);
        tokio::spawn(async move {
            // Counted by the log; Healthy() turns false when it matters.
            let _ = log.write(l).await;
        });
    }

    /// `refused`: always low priority.
    fn refused(&self, ri: &ReqInfo, decision: &str) {
        let _ = self.log.write_low(line(ri, decision));
    }

    /// `reserve` (G28): None = unloggable, refuse the call.
    fn reserve(&self) -> Option<Reservation> {
        if !self.healthy() {
            return None;
        }
        self.log.reserve().ok()
    }

    /// `event`: the bridge's and the aggregate's `OnEvent`.
    pub fn event(&self, ev: Event) {
        let slot = if ev.request_id.is_empty() {
            None
        } else {
            lock(&self.pending).get(&ev.request_id).cloned()
        };
        let l = event_line(&ev);
        let Some(slot) = slot else {
            self.write(l);
            return;
        };
        let mut st = slot.st();
        // Task 17W fix 2 (N-1): a cut request's own event is its timeout's
        // line: written once, by `settle` (in its reserved slot when no
        // line of its own came first), never as another line.
        if !ev.link && ev.decision == DENY_WRITE_TIMEOUT {
            st.done = true;
            if !st.denied {
                st.cut_line = Some(l);
                if st.timed_out && (st.own || st.holds == 0) {
                    self.settle(&mut st);
                }
            }
            return;
        }
        st.done = true;
        // The call's own line goes into its reserved slot.
        let res = if ev.method == "tools/call" {
            st.res.take()
        } else {
            None
        };
        // Fix 2 (N-2): a link's own event (a refused sampling, roots or
        // elicitation request of the companion's) is its own line, never
        // the request's.
        let own = !ev.link && (!st.reserved || ev.method == "tools/call");
        let allow = l.decision == accesslog::wire::AFTER_ALLOW;
        match res {
            Some(r) => {
                // A reservation's line is always queued.
                st.own_allow |= own && allow;
                r.write(l);
            }
            None if own => self.write_own(&mut st, &slot, l),
            None => self.write(l),
        }
        if own {
            st.own = true;
            // Task 17W fix 1 (I-2): a timed-out request's own line came
            // (Go's line, as Go writes it): its `deny:write_timeout`
            // follows it.
            self.settle(&mut st);
        }
    }
}

/// [`Activity::event`]'s line.
fn event_line(ev: &Event) -> Line {
    let via = if ev.via.is_empty() {
        "direct".to_string()
    } else {
        ev.via.clone()
    };
    let m = log_method(&ev.method);
    let mut l = Line {
        time: now_time(),
        user: ev.user.clone(),
        client: ev.client.clone(),
        resource: ev.resource.clone(),
        instance: ev.instance.clone(),
        companion: ev.companion.clone(),
        via,
        tool: log_tool(&m, &ev.tool),
        args_sha256: if m == "tools/call" {
            ev.args_sha256()
        } else {
            String::new()
        },
        decision: ev.decision.clone(),
        upstream_status: ev.upstream_status,
        duration_ms: ev.duration_ms(),
        method: m,
        ..Line::default()
    };
    // §15.8: the consumed confirmation's id, on its tools/call only.
    if l.method == "tools/call" && confirm_id_ok(&ev.confirmation) {
        l.confirmation_id = ev.confirmation.clone();
    }
    l
}

impl Activity {
    /// `begin`: registers the request under a new id (E2: None when the
    /// RNG failed; E1: None when the map is poisoned). Task 17W fix 1
    /// (M-4): a slot without its request's info is never registered
    /// (fail closed: refused as `deny:internal`), so every line a
    /// registered request gets ([`Activity::timeout`]'s included) names
    /// its person, resource and method.
    fn begin(&self, slot: &Arc<Slot>) -> Option<String> {
        let has_info = slot.st().ri.is_some();
        if !has_info {
            return None;
        }
        let id = (self.rng)().ok()?;
        slot.st().id = Some(id.clone());
        let Ok(mut p) = self.pending.lock() else {
            slot.st().id = None;
            return None;
        };
        p.insert(id.clone(), Arc::clone(slot));
        Some(id)
    }

    /// Tests only (M-4): [`Activity::begin`] of a fresh slot, with its
    /// request's info (`with_info`) or without: the id it got.
    #[cfg(feature = "test-hooks")]
    pub fn begin_for_tests(&self, with_info: bool) -> Option<String> {
        let slot = Arc::new(Slot::default());
        if with_info {
            slot.set_info(&ReqInfo::new());
        }
        let id = self.begin(&slot)?;
        let _ = self.end(&slot);
        Some(id)
    }

    /// Tests only (Task 21G): a request registered without a reserved
    /// slot (as an aggregate list is), method `method`, still running:
    /// its id, and [`TestRequest::end`] to end it.
    #[cfg(feature = "test-hooks")]
    pub fn begin_open_for_tests(self: &Arc<Self>, method: &str) -> Option<TestRequest> {
        let slot = Arc::new(Slot::default());
        let mut ri = ReqInfo::new();
        ri.user = "alice".to_string();
        ri.method = method.to_string();
        slot.set_info(&ri);
        let id = self.begin(&slot)?;
        Some(TestRequest {
            act: Arc::clone(self),
            slot,
            id,
        })
    }

    /// Task 17W fix 1 (I-2): a handler of the request registered as `rid`
    /// started; until every hold is dropped its own line may still come,
    /// and a write timeout's `deny:write_timeout` waits for it (None =
    /// no such request).
    pub fn hold(self: &Arc<Self>, rid: &str) -> Option<Hold> {
        if rid.is_empty() {
            return None;
        }
        let slot = lock(&self.pending).get(rid).cloned()?;
        let mut st = slot.st();
        if st.ended && st.holds == 0 {
            return None;
        }
        st.holds = st.holds.saturating_add(1);
        drop(st);
        Some(Hold {
            act: Arc::clone(self),
            slot,
        })
    }

    /// A [`Hold`] ended: the last one writes a timed-out request's
    /// pending `deny:write_timeout` (no own line came: it is the
    /// request's line, in its reserved slot) and, once the request has
    /// ended, unregisters it.
    fn release(&self, slot: &Slot) {
        let mut st = slot.st();
        st.holds = st.holds.saturating_sub(1);
        if st.holds > 0 {
            return;
        }
        self.settle(&mut st);
        if st.ended {
            if let Some(id) = st.id.take() {
                lock(&self.pending).remove(&id);
            }
        }
    }

    /// Writes a timed-out request's `deny:write_timeout`, once: after its
    /// own line as a second, low-priority line (M-1: dropped, like any
    /// refusal line, when the log has no room), else as the request's
    /// line (into its reserved slot when it has one). Not timed out, or
    /// written already: nothing.
    fn settle(&self, st: &mut SlotSt) {
        settle_on(&self.log, st);
    }

    /// Task 21G fix (m-1, m-2): the request's own line `l`, written
    /// outside a reserved slot. Queued now: an `allow` counts for the
    /// extra line's `after` at once. Else the log's 50 ms wait runs on its
    /// own task with the request's `writing` count held, so its
    /// `deny:write_timeout` waits for it (never ahead of it), and an
    /// `allow` counts only once queued (a dropped one never does). Any
    /// own `allow` counts (the controller's ruling: an aggregate list's
    /// several upstream lines), never the last one only.
    fn write_own(&self, st: &mut SlotSt, slot: &Arc<Slot>, l: Line) {
        let allow = l.decision == accesslog::wire::AFTER_ALLOW;
        if self.log.try_write(&l) {
            st.own_allow |= allow;
            return;
        }
        st.writing = st.writing.saturating_add(1);
        let mut pending = PendingOwn {
            log: Arc::clone(&self.log),
            slot: Arc::clone(slot),
            allow,
            queued: false,
        };
        tokio::spawn(async move {
            // Counted by the log; Healthy() turns false when it matters.
            if pending.log.write(l).await.is_ok() {
                pending.queued();
            }
            // `pending` drops here: the count goes down and the request
            // settles.
        });
    }
}

/// Task 21G re-review 1 (m-2): one own line of a request on its way to
/// the log ([`Activity::write_own`]). Its drop takes it off the request's
/// `writing` count, records the allow only if the line was queued, and
/// settles the request, so a task cancelled or unwound before its write
/// ended can't leave the count raised (the extra line held back for ever).
struct PendingOwn {
    log: Arc<Log>,
    slot: Arc<Slot>,
    allow: bool,
    queued: bool,
}

impl PendingOwn {
    /// The line is in the log's queue.
    fn queued(&mut self) {
        self.queued = true;
    }
}

impl Drop for PendingOwn {
    fn drop(&mut self) {
        let mut st = self.slot.st();
        st.writing = st.writing.saturating_sub(1);
        st.own_allow |= self.allow && self.queued;
        if st.own || st.holds == 0 {
            settle_on(&self.log, &mut st);
        }
    }
}

/// [`Activity::settle`]: Task 21G fix (m-2): waits (writes nothing) while
/// an own line of the request is still on its way to the log
/// ([`Activity::write_own`]); that write settles it when it ends.
fn settle_on(log: &Log, st: &mut SlotSt) {
    if !st.timed_out || st.denied || st.writing > 0 {
        return;
    }
    st.denied = true;
    let Some(ri) = st.ri.as_ref() else {
        // Unreachable (begin refuses such a slot; via_hub sets it
        // first): never an empty line.
        gocompat::log::printf("mcp-gate: a write timeout without its request: no line written");
        return;
    };
    let mut l = st
        .cut_line
        .take()
        .unwrap_or_else(|| line(ri, DENY_WRITE_TIMEOUT));
    if !st.own {
        if let Some(r) = st.res.take() {
            r.write(l);
            return;
        }
    }
    // Task 21G (main's ruling): the extra line of a request one of whose
    // own lines, queued before it, was `allow` says so; every other line
    // is Go's shape.
    if st.own_allow {
        l.after = accesslog::wire::AFTER_ALLOW.to_string();
    }
    let _ = log.write_low(l);
}

impl Activity {
    /// `done()`: whether an event wrote the line, and the slot no event
    /// used.
    /// Task 17W fix 1 (I-2): a timed-out request whose handlers still run
    /// stays registered (its own line, and then its timeout, still come:
    /// [`Activity::release`]) and keeps its slot; it reports its line as
    /// written (no fallback).
    fn end(&self, slot: &Slot) -> (bool, Option<Reservation>) {
        let mut st = slot.st();
        st.ended = true;
        if st.timed_out {
            if st.holds > 0 {
                return (true, None);
            }
            self.settle(&mut st);
        }
        if let Some(id) = st.id.take() {
            lock(&self.pending).remove(&id);
        }
        (st.done, st.res.take())
    }

    /// Task 17W: the bridge's and the aggregate's write-timeout hook for
    /// the request registered as `rid` ([`Activity::timeout`]).
    pub fn write_timeout(&self, rid: &str) {
        if rid.is_empty() {
            return;
        }
        let slot = lock(&self.pending).get(rid).cloned();
        if let Some(slot) = slot {
            self.timeout(&slot);
        }
    }

    /// Task 17W, the explicit second-line API: the request's answer
    /// stalled past [`WRITE_STALL`]. Once per request, its
    /// `deny:write_timeout` line ([`Activity::settle`]); the fallback line
    /// isn't written. Fix 1 (I-2): the request's own line keeps its place
    /// (Go's line, as Go writes it):
    /// - written already (e.g. the call's `allow`): `deny:write_timeout`
    ///   now, as a second line;
    /// - not yet, a handler still running ([`Activity::hold`]): it waits
    ///   for that line (the reserved slot stays the call's) and follows
    ///   it, or, when the last handler ends without one, is the request's
    ///   one line, in its slot;
    /// - not yet, no handler running: the request's one line now.
    fn timeout(&self, slot: &Slot) {
        let mut st = slot.st();
        if st.timed_out {
            return;
        }
        st.timed_out = true;
        st.done = true;
        if st.own || st.holds == 0 {
            self.settle(&mut st);
        }
    }

    /// The request ended without its pipeline finishing: a reserved slot
    /// gets the line `decision` (E1 `deny:internal`, a dropped request
    /// `deny:client_gone`); nothing else is written. A timed-out request
    /// keeps [`Activity::end`]'s rule (its own line, then the timeout).
    fn abandon(&self, slot: &Slot, decision: &str) {
        let mut st = slot.st();
        if st.timed_out {
            drop(st);
            let _ = self.end(slot);
            return;
        }
        if let Some(id) = st.id.take() {
            lock(&self.pending).remove(&id);
        }
        if let Some(r) = st.res.take() {
            let ri = st.ri.clone().unwrap_or_else(ReqInfo::new);
            r.write(line(&ri, decision));
        }
    }
}

/// Fills the request's slot if its future is dropped unfinished.
struct SlotGuard<'a> {
    act: &'a Activity,
    slot: Arc<Slot>,
    armed: bool,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.act.abandon(&self.slot, "deny:client_gone");
        }
    }
}

// ------------------------------------------------------------- forwarders

/// `forwarder` / `aggregateServer`: serves an admitted request of a
/// companion or the aggregate.
pub trait Forward: Send + Sync + 'static {
    fn serve<'a, 'c: 'a>(
        &'a self,
        req: &'a Request,
        body: &'a mut Body<'c>,
        d: &'a Admitted,
    ) -> HandlerFuture<'a>;
}

impl Forward for Bridge {
    fn serve<'a, 'c: 'a>(
        &'a self,
        req: &'a Request,
        body: &'a mut Body<'c>,
        d: &'a Admitted,
    ) -> HandlerFuture<'a> {
        Box::pin(self.serve_resource(req, body, d))
    }
}

impl Forward for Aggregate {
    fn serve<'a, 'c: 'a>(
        &'a self,
        req: &'a Request,
        body: &'a mut Body<'c>,
        d: &'a Admitted,
    ) -> HandlerFuture<'a> {
        Box::pin(self.serve_resource(req, body, d))
    }
}

// ------------------------------------------------------------- the handler

/// The JWKS key set's clock and log (production).
pub fn keyset_for(url: &str) -> KeySet {
    KeySet::new(
        url,
        keyset::http_fetch(),
        Arc::new(tokio::time::Instant::now),
        Arc::new(gocompat::log::printf),
    )
}

/// `handlerDeps` and newHandler's arguments.
pub struct HandlerDeps {
    pub snapshot: SnapshotSource,
    pub keys: KeySet,
    pub lim: Arc<Limits>,
    /// None = no memory caps (handler-only tests).
    pub inflight: Option<InFlight>,
    pub act: Arc<Activity>,
    pub companion: Option<Arc<dyn Forward>>,
    pub agg: Option<Arc<dyn Forward>>,
    pub hub: Option<Arc<portcullis::Hub>>,
    /// `bodyReadTimeout` (Go's test var).
    pub body_read_timeout: Duration,
    /// Task 19 (C2): the gate's shutdown (None = never stopped).
    pub drain: Option<Arc<Drain>>,
}

/// `newHandler`.
pub struct GateHandler {
    d: HandlerDeps,
    /// Requests whose handler hasn't returned (the shutdown waits).
    active: AtomicUsize,
    idle: Notify,
}

struct Active<'a>(&'a GateHandler);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// An early answer of a stage.
type Stage<T> = Result<T, Reply>;

fn is_loopback(remote: &str) -> bool {
    let Ok((host, _)) = gocompat::net::split_host_port(remote) else {
        return false;
    };
    gocompat::net::parse_ip(&host).is_some_and(|ip: IpAddr| ip.is_loopback())
}

/// `fmt.Fprintf(w, {"jsonrpc":"2.0","id":null,"error":{"code":%d,"message":%q}})`.
fn json_error(status: u16, code: i64, msg: &str) -> Reply {
    let mut a = Answer {
        status,
        ..Answer::default()
    };
    a.header.set(b"Content-Type", b"application/json");
    a.body.write(
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":{code},\"message\":{}}}}}",
            quote(msg)
        )
        .as_bytes(),
    );
    a.into()
}

fn text_error(h: Header, msg: &str, status: u16) -> Reply {
    http::error(h, msg.as_bytes(), status).into()
}

/// Go's `statusWriter.status` after a forwarder returned `reply`: what it
/// wrote through the writer, else the reply's WriteHeader or first Write.
fn go_status(body: &Body<'_>, reply: &Reply) -> u16 {
    let s = body.writer_status();
    if s != 0 {
        return s;
    }
    if reply.answer.status != 0 {
        return reply.answer.status;
    }
    if !reply.answer.body.is_empty() {
        return 200;
    }
    0
}

/// What the stages hand on after the body was read.
struct Checked {
    sn: Arc<Snapshot>,
    d: Admitted,
    body: Zeroizing<Vec<u8>>,
    tool_call: bool,
}

impl GateHandler {
    pub fn new(d: HandlerDeps) -> GateHandler {
        GateHandler {
            d,
            active: AtomicUsize::new(0),
            idle: Notify::new(),
        }
    }

    pub fn deps(&self) -> &HandlerDeps {
        &self.d
    }

    /// Waits until no request is being handled, at most `max`; false on
    /// the timeout.
    pub async fn drain(&self, max: Duration) -> bool {
        let deadline = tokio::time::Instant::now().checked_add(max);
        loop {
            let n = self.idle.notified();
            if self.active.load(Ordering::SeqCst) == 0 {
                return true;
            }
            match deadline {
                Some(d) => {
                    if tokio::time::timeout_at(d, n).await.is_err() {
                        return self.active.load(Ordering::SeqCst) == 0;
                    }
                }
                None => n.await,
            }
        }
    }

    /// The pipeline under the E1 guard: a panic answers 500 and fills the
    /// reserved slot `deny:internal`.
    async fn serve_guarded(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        self.active.fetch_add(1, Ordering::SeqCst);
        let _active = Active(self);
        // C2: a GET is a standalone stream (an SSE relay of the bridge's
        // or the Hub's): SIGTERM ends it.
        if req.method.as_slice() == b"GET" {
            if let Some(d) = &self.d.drain {
                d.stream(req.ctx.clone());
            }
        }
        let slot = Arc::new(Slot::default());
        let mut g = SlotGuard {
            act: &self.d.act,
            slot: Arc::clone(&slot),
            armed: true,
        };
        let r = supervise::caught(ROUTE, self.handle(req, body, &slot)).await;
        g.armed = false;
        match r {
            Some(r) => {
                // `defer res.Release()`: whatever slot no line used goes
                // back.
                let (_, left) = self.d.act.end(&slot);
                drop(left);
                r
            }
            None => {
                self.d.act.abandon(&slot, "deny:internal");
                supervise::log_handler_panic(ROUTE);
                supervise::panic_answer()
            }
        }
    }

    fn snapshot(&self) -> Option<Arc<Snapshot>> {
        (self.d.snapshot)()
    }

    /// `newHandler`'s function: stages 1–11.
    pub async fn handle(&self, req: &Request, body: &mut Body<'_>, slot: &Arc<Slot>) -> Reply {
        if let Err(r) = stage_target(req) {
            return r;
        }
        let sn = self.snapshot();
        if let Err(r) = stage_healthz(req, sn.as_deref()) {
            return r;
        }
        if let Err(r) = stage_meta(req, sn.as_deref()) {
            return r;
        }
        let mut ri = ReqInfo::new();
        if let Err(r) = self.stage_poisoned(&ri) {
            return r;
        }
        let (sn, d) = match self.stage_check(req, sn, &mut ri).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        let max = sn
            .file
            .as_ref()
            .map(|f| f.file().limits.max_request_bytes)
            .unwrap_or(0);
        // The ticket is held to the handler's end (`defer t.Done()`).
        let ticket = match self.stage_inflight(req, &d, max, &ri).await {
            Ok(t) => t,
            Err(r) => return r,
        };
        let body_bytes = match self.stage_read_body(body, max, &ri).await {
            Ok(b) => b,
            Err(r) => return r,
        };
        if let Some(t) = &ticket {
            t.shrink(i64::try_from(body_bytes.len()).unwrap_or(i64::MAX));
        }
        if let Err(r) = self.stage_protocol(req, &body_bytes, &ri) {
            return r;
        }
        let tool_call = match self.stage_parse_call(&body_bytes, &mut ri) {
            Ok(t) => t,
            Err(r) => return r,
        };
        if let Err(r) = self.stage_reserve(tool_call, &ri, slot) {
            return r;
        }
        if let Err(r) = self.stage_limits(&d, tool_call, &ri) {
            return r;
        }
        let c = Checked {
            sn,
            d,
            body: body_bytes,
            tool_call,
        };
        let r = self.stage_dispatch(req, body, c, &mut ri, slot).await;
        drop(ticket);
        r
    }

    /// Stage 0 (E1): a poisoned shared mutex refuses every MCP request.
    fn stage_poisoned(&self, ri: &ReqInfo) -> Stage<()> {
        if self.d.act.poisoned() {
            self.d.act.refused(ri, "deny:internal");
            return Err(text_error(
                Header::new(),
                "AI support is unavailable: the gate hit an internal error",
                503,
            ));
        }
        Ok(())
    }

    /// Stage 4: the token, the resource and the population (`v.Check`).
    async fn stage_check(
        &self,
        req: &Request,
        sn: Option<Arc<Snapshot>>,
        ri: &mut ReqInfo,
    ) -> Stage<(Arc<Snapshot>, Admitted)> {
        // Go's nil snapshot: the same 503 as a refused file.
        let sn = sn.unwrap_or_else(|| {
            Arc::new(Snapshot {
                err: Some("no snapshot".to_string()),
                ..Snapshot::default()
            })
        });
        let ar = authz::from_http(req);
        match authz::check(&ar, &sn, &self.d.keys, now_time()).await {
            Decision::Allowed(d) => {
                ri.user = d.user().to_string();
                ri.client = d.client().to_string();
                ri.resource = Some(d.shared_resource());
                Ok((sn, d))
            }
            Decision::Refused(f) => {
                ri.user = f.user.clone();
                ri.client = f.client.clone();
                ri.resource = f.resource.clone();
                let mut h = Header::new();
                if let Some(w) = &f.www_authenticate {
                    h.set(b"WWW-Authenticate", w.as_bytes());
                }
                // Never the Authorization header or the token.
                gocompat::log::printf(&format!(
                    "mcp-gate: {} {}{} {} deny:{} user={} client={}",
                    String::from_utf8_lossy(&req.method),
                    authz::normalize_host(&String::from_utf8_lossy(&req.host)),
                    quote_bytes(&req.url.path),
                    f.status,
                    f.reason.as_str(),
                    quote(&f.user),
                    quote(&f.client)
                ));
                let r = text_error(h, &f.message, f.status);
                // Every refusal is low priority, signed in or not.
                self.d
                    .act
                    .refused(ri, &format!("deny:{}", f.reason.as_str()));
                Err(r)
            }
        }
    }

    /// Stage 5 (final review I3): a person's POSTs in flight and the
    /// gate-wide pool, both before the body is read. The person key is
    /// the admitted user, the line's `user` (I3 / m3).
    async fn stage_inflight(
        &self,
        req: &Request,
        d: &Admitted,
        max: i64,
        ri: &ReqInfo,
    ) -> Stage<Option<Charge>> {
        let Some(inf) = &self.d.inflight else {
            return Ok(None);
        };
        // I1 (deny-side, PORTING): Go admits POSTs only; any request with
        // a body (a Content-Length, or chunked: -1) is admitted and
        // charged here too, whatever its method, so no body is read
        // outside the pool.
        if req.method.as_slice() != b"POST" && req.content_length == 0 {
            return Ok(None);
        }
        let charge = limits::request_charge(req.content_length, max);
        match inf.admit(d.user(), charge, req.client_gone()).await {
            Ok(t) => Ok(Some(t)),
            Err(e) => {
                let mut h = Header::new();
                h.set(b"Retry-After", b"1");
                if e == InFlightRefusal::PersonBusy {
                    self.d.act.refused(ri, "rate_limited");
                    Err(text_error(
                        h,
                        "too many requests in flight; try again later",
                        429,
                    ))
                } else {
                    self.d.act.refused(ri, "deny:busy");
                    Err(text_error(h, "the gate is busy; try again later", 503))
                }
            }
        }
    }

    /// Stage 6: the body within its read deadline and the cap.
    async fn stage_read_body(
        &self,
        body: &mut Body<'_>,
        max: i64,
        ri: &ReqInfo,
    ) -> Stage<Zeroizing<Vec<u8>>> {
        body.set_read_deadline(tokio::time::Instant::now().checked_add(self.d.body_read_timeout));
        let cap = u64::try_from(max).unwrap_or(0).saturating_add(1);
        let (b, err) = {
            let mut lr = Limit::new(&mut *body, cap);
            read_all(&mut lr).await
        };
        if err.is_some() {
            if body.read_timed_out() {
                self.d.act.refused(ri, "deny:body_timeout");
                return Err(text_error(Header::new(), "request body too slow", 408));
            }
            self.d.act.refused(ri, "deny:protocol");
            return Err(text_error(Header::new(), "cannot read the request", 400));
        }
        if i64::try_from(b.len()).unwrap_or(i64::MAX) > max {
            self.d.act.refused(ri, "deny:too_large");
            return Err(text_error(Header::new(), "request too large", 413));
        }
        Ok(b)
    }

    /// Stage 7: `authz.CheckProtocol`.
    fn stage_protocol(&self, req: &Request, body: &[u8], ri: &ReqInfo) -> Stage<()> {
        if let Err(p) = authz::check_protocol(&req.header, body) {
            let mut a = Answer {
                status: p.status(),
                ..Answer::default()
            };
            a.header.set(b"Content-Type", b"application/json");
            a.body.write(&p.body());
            self.d.act.refused(ri, "deny:protocol");
            return Err(a.into());
        }
        Ok(())
    }

    /// Stage 8: `parseCall`; true for a tools/call.
    fn stage_parse_call(&self, body: &[u8], ri: &mut ReqInfo) -> Stage<bool> {
        match parse_call(body) {
            Some((m, tool, args)) => {
                ri.args_sha256 = digest_for(&m, args.as_deref());
                drop(args);
                ri.method = m;
                ri.tool = tool;
                Ok(ri.method == "tools/call")
            }
            None => {
                ri.method = "tools/call".to_string();
                ri.args_sha256 = digest_for(&ri.method, None);
                self.d.act.refused(ri, "deny:protocol");
                Err(json_error(
                    400,
                    sdk::CODE_INVALID_REQUEST,
                    "tools/call params must be one object with distinct keys",
                ))
            }
        }
    }

    /// Stage 9 (G28): a tools/call's log slot before anything else.
    fn stage_reserve(&self, tool_call: bool, ri: &ReqInfo, slot: &Arc<Slot>) -> Stage<()> {
        slot.set_info(ri);
        if !tool_call {
            return Ok(());
        }
        match self.d.act.reserve() {
            Some(r) => {
                slot.put(r);
                Ok(())
            }
            None => {
                self.d.act.refused(ri, "deny:unloggable");
                Err(text_error(
                    Header::new(),
                    "AI activity can't be logged right now",
                    503,
                ))
            }
        }
    }

    /// Stage 10: the request limits.
    fn stage_limits(&self, d: &Admitted, tool_call: bool, ri: &ReqInfo) -> Stage<()> {
        if let Err(limits::RetryAfter(wait)) =
            self.d.lim.allow(d.user(), &d.resource().url, tool_call)
        {
            let mut h = Header::new();
            h.set(b"Retry-After", limits::retry_after(wait).as_bytes());
            self.d.act.refused(ri, "rate_limited");
            return Err(text_error(h, "too many requests; try again later", 429));
        }
        Ok(())
    }

    /// Stage 11: the dispatch by resource kind.
    async fn stage_dispatch(
        &self,
        req: &Request,
        body: &mut Body<'_>,
        c: Checked,
        ri: &mut ReqInfo,
        slot: &Arc<Slot>,
    ) -> Reply {
        let kind = c.d.resource().kind.clone();
        let _ = &c.sn;
        let mut r2 = req.clone();
        r2.content_length = i64::try_from(c.body.len()).unwrap_or(i64::MAX);
        if kind == config::KIND_COMPANION {
            if let Some(f) = &self.d.companion {
                return self.via_events(&**f, &mut r2, body, c, ri, slot).await;
            }
        } else if kind == config::KIND_AGGREGATE {
            if let Some(f) = &self.d.agg {
                return self.via_events(&**f, &mut r2, body, c, ri, slot).await;
            }
        } else if kind == config::KIND_ADMIN || kind == config::KIND_PEOPLE {
            if let (Some(hub), Some(k)) = (&self.d.hub, portcullis::Kind::of(c.d.resource())) {
                return self.via_hub(hub, &mut r2, body, c, k, ri, slot).await;
            }
        }
        // A kind with nothing wired to it: refused, never answered
        // without its upstream.
        gocompat::log::printf(&format!(
            "mcp-gate: {} {}{} user={} client={} allow (no forwarding for {})",
            String::from_utf8_lossy(&req.method),
            c.d.resource().host,
            quote(c.d.path()),
            quote(c.d.user()),
            quote(c.d.client()),
            kind
        ));
        let r = text_error(
            Header::new(),
            "MCP forwarding is not available in this build",
            503,
        );
        self.d.act.refused(ri, "deny:unavailable");
        r
    }

    /// `viaEvents`: the bridge or the aggregate, its events the lines.
    async fn via_events(
        &self,
        f: &dyn Forward,
        r2: &mut Request,
        body: &mut Body<'_>,
        c: Checked,
        ri: &mut ReqInfo,
        slot: &Arc<Slot>,
    ) -> Reply {
        let Some(id) = self.d.act.begin(slot) else {
            // E2 (no random source) or E1 (the map poisoned).
            if !slot.write(line(ri, "deny:internal")) {
                self.d.act.refused(ri, "deny:internal");
            }
            return text_error(Header::new(), "no random source for an id", 503);
        };
        // Replaces anything the client sent.
        r2.header.set(REQUEST_ID_HEADER.as_bytes(), id.as_bytes());
        body.set_body(c.body);
        let reply = f.serve(r2, body, &c.d).await;
        if body.write_timed_out() {
            // Task 17W: the SDK's hook wrote it already unless the stall
            // was outside its streams (once per request either way).
            self.d.act.timeout(slot);
        }
        let status = go_status(body, &reply);
        let (wrote, left) = self.d.act.end(slot);
        match left {
            Some(res) if !wrote => {
                // No event: the handler's line goes in the reserved slot.
                res.write(line(ri, fallback_decision(status)));
            }
            Some(res) => drop(res),
            None if !wrote => {
                let dec = fallback_decision(status);
                if dec == "allow" {
                    self.d.act.write(line(ri, dec));
                } else {
                    self.d.act.refused(ri, dec);
                }
            }
            None => {}
        }
        reply
    }

    /// The Portcullis resources (G25): the Hub, one line with its status.
    #[allow(clippy::too_many_arguments)]
    async fn via_hub(
        &self,
        hub: &portcullis::Hub,
        r2: &mut Request,
        body: &mut Body<'_>,
        c: Checked,
        kind: portcullis::Kind,
        ri: &mut ReqInfo,
        slot: &Arc<Slot>,
    ) -> Reply {
        r2.header.del(REQUEST_ID_HEADER.as_bytes());
        // One form of the arguments on every resource (final review M1).
        // The parse's digest is empty exactly when its arguments have no
        // canonical form (`digestFor`: canon failed).
        if c.tool_call && ri.args_sha256.is_empty() {
            let r = json_error(
                400,
                sdk::CODE_INVALID_PARAMS,
                "arguments Portcullis can't check (they must be one JSON object without repeated keys, with numbers that keep their exact value)",
            );
            slot.write(line(ri, "deny:bad_arguments"));
            return r;
        }
        // C2: the Hub's send point. After SIGTERM the request's context is
        // cancelled first: Hub::serve's cancel path, nothing sent.
        if let Some(d) = &self.d.drain {
            let _ = d.claim(r2.ctx.clone()).send();
        }
        let out = {
            let mut w = body.writer();
            hub.serve(
                &c.d,
                portcullis::Forward {
                    request: r2,
                    body: c.body,
                },
                &mut w,
                kind,
            )
            .await
        };
        ri.upstream_status = i64::from(out.upstream_status);
        let dec = out.decision;
        if !slot.write(line(ri, dec)) {
            if dec == "allow" {
                // Task 21G fix (m-2): counts for `after` once queued.
                let mut st = slot.st();
                self.d.act.write_own(&mut st, slot, line(ri, dec));
            } else {
                self.d.act.refused(ri, dec);
            }
        }
        if body.write_timed_out() {
            // Task 17W: Go's line as it was, then the second line.
            slot.set_info(ri);
            self.d.act.timeout(slot);
        }
        Reply::default()
    }
}

impl Handler for GateHandler {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(self.serve_guarded(req, body))
    }
}

/// Stage 1: only a plain origin-form, unescaped path is routed.
fn stage_target(req: &Request) -> Stage<()> {
    match authz::target(req) {
        Ok(_) => Ok(()),
        Err(_) => Err(text_error(Header::new(), "bad request target", 400)),
    }
}

/// Stage 2: /healthz from loopback: 200 `ok`, and why every AI request
/// is refused while the Hub's files are.
fn stage_healthz(req: &Request, sn: Option<&Snapshot>) -> Stage<()> {
    if req.url.path.as_slice() != b"/healthz" || !is_loopback(&req.remote_addr) {
        return Ok(());
    }
    let mut a = Answer {
        status: 200,
        ..Answer::default()
    };
    a.body.write(b"ok\n");
    let mut writes = vec![3usize];
    if let Some(e) = sn.and_then(|s| s.err.as_ref()) {
        let l = format!("{REFUSING_PREFIX}{e}\n");
        writes.push(l.len());
        a.body.write(l.as_bytes());
    }
    Err(Reply {
        answer: a,
        writes: Some(writes),
        whole_body: false,
    })
}

/// Stage 3: the RFC 9728 metadata documents.
fn stage_meta(req: &Request, sn: Option<&Snapshot>) -> Stage<()> {
    if !req.url.path.starts_with(meta::PREFIX.as_bytes()) {
        return Ok(());
    }
    let empty = Snapshot::default();
    Err(meta::answer(req, sn.unwrap_or(&empty)).into())
}

/// `parseCall`: (method, tool, raw arguments); None for tools/call params
/// the SDK could read differently from the gate, or can't read at all.
pub fn parse_call(body: &[u8]) -> Option<(String, String, Option<Vec<u8>>)> {
    if body.is_empty() {
        return Some((String::new(), String::new(), None));
    }
    let msg = match sdk::decode(body) {
        Ok(m) if m.is_request => m,
        _ => return Some((String::new(), String::new(), None)),
    };
    if msg.method != "tools/call" {
        return Some((msg.method, String::new(), None));
    }
    match sdk::call_params(msg.params.as_deref()) {
        Ok((name, args)) => Some((msg.method, name, args)),
        Err(_) => None,
    }
}

// ------------------------------------------------------------- the gate

/// `gateOptions`: production values from [`start`]; tests set the rest.
pub struct GateOptions {
    pub snapshot: SnapshotSource,
    pub keys: KeySet,
    pub hub: Arc<hubapi::Client>,
    pub hub_secret: Secret,
    /// "" = no Portcullis resources (503).
    pub hub_url: String,
    pub log_path: PathBuf,
    pub log_group: i64,
    pub log_generation: bool,
    pub hooks: Hooks,
}

/// The test seams (Go's test overrides of `gateOptions` and the package
/// vars). `Hooks::default()` is production.
#[derive(Default, Clone)]
pub struct Hooks {
    /// The companions' round trip (None = Go's default transport).
    pub base: Option<Arc<dyn RoundTrip>>,
    /// The limiter's clock (None = real time).
    pub now: Option<limits::ClockFn>,
    pub mint_wait: Duration,
    pub mint_poll: Duration,
    /// The request ids (None = `rand.Text`).
    pub rng: Option<RngFn>,
    /// `bodyReadTimeout` (zero = 30 s).
    pub body_read_timeout: Duration,
    /// None = the InFlight defaults; Some = these caps.
    pub inflight: Option<InFlight>,
    /// The access log's group (None = [`accesslog::log::DEFAULT_GROUP`]).
    pub log_group: Option<i64>,
    /// The bridge's [`bridge::serve::Config::entered`] (tests only).
    #[cfg(feature = "test-hooks")]
    pub entered: Option<bridge::serve::EnteredHook>,
}

/// `gate`: the components the handler serves with.
pub struct Gate {
    pub handler: Arc<GateHandler>,
    pub bridge: Bridge,
    pub agg: Aggregate,
    pub hub: Option<Arc<portcullis::Hub>>,
    pub people: Option<Arc<portcullis::People>>,
    pub log: Arc<Log>,
    pub act: Arc<Activity>,
    pub lim: Arc<Limits>,
    pub confirmer: Arc<confirm::Gate>,
    /// What SIGTERM stops (C1 / C2).
    pub drain: Arc<Drain>,
}

impl Gate {
    /// `newGate`: the access log (step 5), then `portcullis.New` (step 6).
    pub async fn new(o: GateOptions) -> Result<Gate, StartError> {
        let secrets = Arc::new(Secrets::new(o.snapshot.clone(), o.hub_secret.clone()));
        let s2 = Arc::clone(&secrets);
        let log = Log::open_with(
            &o.log_path,
            accesslog::Options {
                retention: accesslog::log::DEFAULT_RETENTION,
                group: o.log_group,
                secrets: Some(Arc::new(move || s2.get())),
                generation: o.log_generation,
                ..accesslog::Options::default()
            },
        )
        .await
        .map_err(StartError)?;
        let log = Arc::new(log);
        let act = Arc::new(Activity::new(
            Arc::clone(&log),
            secrets,
            o.hooks.rng.clone(),
        ));
        let s3 = o.snapshot.clone();
        let lim = Arc::new(Limits::new(
            Some(Arc::new(move || match s3() {
                Some(sn) => match &sn.file {
                    Some(f) => f.file().limits.clone(),
                    None => limits::defaults(),
                },
                None => limits::defaults(),
            })),
            o.hooks.now.clone(),
        ));
        let minter = Arc::new(HubMinter::new(Arc::clone(&o.hub), Arc::clone(&lim)));
        let ch: Arc<dyn confirm::Hub> = o.hub.clone();
        let cl: Arc<dyn confirm::Limits> = lim.clone();
        let confirmer = Arc::new(confirm::Gate {
            hub: Some(ch),
            limits: Some(cl),
            snapshot: o.snapshot.clone(),
        });
        let cc: Arc<dyn bridge::Confirmer> = confirmer.clone();
        let inflight = o.hooks.inflight.clone().unwrap_or_default();
        let drain = Drain::new();
        let a1 = Arc::clone(&act);
        let on_event: Arc<dyn Fn(Event) + Send + Sync> = Arc::new(move |e| a1.event(e));
        // Task 17W: the timeout is marked first (its line follows the
        // call's own one, fix 1 I-2), then the cut (which ends the call).
        let (a2, d2) = (Arc::clone(&act), Arc::clone(&drain));
        let on_write_timeout: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |rid| {
            a2.write_timeout(rid);
            d2.cut(rid);
        });
        // Task 17W fix 1 (I-2): each SDK handler of a registered request
        // holds its slot, so a timed-out request's own line keeps its
        // place before `deny:write_timeout`.
        let a3 = Arc::clone(&act);
        let on_request: bridge::serve::RequestHoldFn = Arc::new(move |rid| {
            a3.hold(rid).map(|h| {
                let b: crate::mcpsdk::streamable_server::RequestHold = Box::new(h);
                b
            })
        });
        let bridge = Bridge::new(bridge::Config {
            snapshot: o.snapshot.clone(),
            minter: Some(minter),
            base: o.hooks.base.clone(),
            on_event: Some(Arc::clone(&on_event)),
            confirm: Some(cc),
            mint_wait: o.hooks.mint_wait,
            mint_poll: o.hooks.mint_poll,
            idle_timeout: Duration::ZERO,
            upstream_timeout: Duration::ZERO,
            max_result_bytes: 0,
            now: None,
            log: None,
            pool: inflight.pool(),
            no_cursor_key: false,
            drain: Some(Arc::clone(&drain)),
            on_write_timeout: Some(on_write_timeout),
            on_request: Some(on_request),
            #[cfg(feature = "test-hooks")]
            entered: o.hooks.entered.clone(),
        });
        let mut acfg = aggregate::Config::new(o.snapshot.clone(), bridge.clone());
        acfg.limits = Some(Arc::clone(&lim));
        acfg.on_event = Some(on_event);
        let mut hub = None;
        let mut people = None;
        if !o.hub_url.is_empty() {
            let ph = match portcullis::Hub::new(&o.hub_url, &o.hub_secret) {
                Ok(h) => Arc::new(h),
                Err(e) => {
                    bridge.close().await;
                    log.close().await;
                    return Err(StartError(e));
                }
            };
            let p = Arc::new(
                portcullis::People::new(ph.people(), Some(inflight.pool()))
                    .with_drain(Arc::clone(&drain)),
            );
            let pp: Arc<dyn aggregate::Portcullis> = p.clone();
            acfg.portcullis = Some(pp);
            hub = Some(ph);
            people = Some(p);
        }
        let agg = Aggregate::new(acfg);
        let body_read_timeout = if o.hooks.body_read_timeout.is_zero() {
            BODY_READ_TIMEOUT
        } else {
            o.hooks.body_read_timeout
        };
        let handler = Arc::new(GateHandler::new(HandlerDeps {
            snapshot: o.snapshot,
            keys: o.keys,
            lim: Arc::clone(&lim),
            inflight: Some(inflight),
            act: Arc::clone(&act),
            companion: Some(Arc::new(bridge.clone())),
            agg: Some(Arc::new(agg.clone())),
            hub: hub.clone(),
            body_read_timeout,
            drain: Some(Arc::clone(&drain)),
        }));
        Ok(Gate {
            handler,
            bridge,
            agg,
            hub,
            people,
            log,
            act,
            lim,
            confirmer,
            drain,
        })
    }

    /// The bridge's and the aggregate's loops (supervised, E1).
    pub fn run(&self) -> Vec<JoinHandle<()>> {
        let b = self.bridge.clone();
        let a = self.agg.clone();
        vec![
            supervise::spawn("bridge", move || {
                let b = b.clone();
                async move { b.run(Duration::from_secs(1)).await }
            }),
            supervise::spawn("aggregate", move || {
                let a = a.clone();
                async move { a.run(Duration::from_secs(1)).await }
            }),
        ]
    }

    /// `Close`: the aggregate, the Hub's people sessions, the bridge, the
    /// access log (its queue written, up to 2 s).
    pub async fn close(&self) {
        self.agg.close().await;
        if let Some(p) = &self.people {
            p.close();
        }
        if let Some(h) = &self.hub {
            h.close_idle();
        }
        self.bridge.close().await;
        self.log.close().await;
    }
}

/// `newServer`'s settings: headers within 10 s, a request within 60 s,
/// idle keep-alive 120 s, 64 KiB of headers; E6's connection cap.
pub fn server_options() -> ServerOptions {
    ServerOptions {
        config: HttpConfig {
            read_header_timeout: Some(Duration::from_secs(10)),
            idle_timeout: Some(Duration::from_secs(120)),
            max_conns: Some(MAX_CONNS),
        },
        max_header_bytes: Some(64 << 10),
        read_timeout: Some(Duration::from_secs(60)),
        write_stall: Some(WRITE_STALL),
        ..ServerOptions::default()
    }
}

/// A started gate: its components and the bound listeners.
pub struct State {
    pub cfg: Config,
    pub gate: Arc<Gate>,
    pub store: Arc<Store>,
    pub tasks: Vec<JoinHandle<()>>,
    pub main: Option<TcpListener>,
    pub log: Option<TcpListener>,
}

/// The listeners [`serve_with`] serves.
pub struct Listeners {
    pub main: TcpListener,
    pub log: Option<TcpListener>,
}

/// `serve` up to the bind, in main.go's pinned order: the identity, the
/// Hub secret, `hubapi.New`, `config.Open` (R1: then the JWKS URL), the
/// access log, `portcullis.New`, the tasks, the log port's value and
/// bind, then `listening on` printed before the main bind.
pub async fn start(cfg: Config, hooks: Hooks) -> Result<State, StartError> {
    let ident = load_identity(&cfg.age_key_file)?;
    // The gate only presents the secret; it never receives one to check.
    let hub_secret = load_hub_secret(&cfg.hub_secret_file)?;
    let hub = Arc::new(hubapi::Client::new(&cfg.hub_url, &hub_secret).map_err(StartError)?);
    let store = Arc::new(Store::open(&cfg.hub_data, Some(ident)).map_err(StartError)?);
    // R1 (M17): no TLS stack, where Go's NewVerifier takes any URL.
    if is_https(&cfg.jwks_url) {
        return Err(StartError(
            "MCP_GATE_JWKS_URL must be an http:// URL (https is not supported: the gate has no TLS)"
                .to_string(),
        ));
    }
    let s2 = Arc::clone(&store);
    let snapshot: SnapshotSource = Arc::new(move || Some(s2.current()));
    let gate = Gate::new(GateOptions {
        snapshot,
        keys: keyset_for(&cfg.jwks_url),
        hub,
        hub_secret,
        hub_url: cfg.hub_url.clone(),
        log_path: cfg.log_path(),
        log_group: hooks.log_group.unwrap_or(accesslog::log::DEFAULT_GROUP),
        log_generation: !cfg.log_listen.is_empty(),
        hooks,
    })
    .await?;
    let gate = Arc::new(gate);
    let mut tasks = gate.run();
    let s3 = Arc::clone(&store);
    tasks.push(supervise::spawn("config store", move || {
        Arc::clone(&s3).run(config::store::POLL_INTERVAL)
    }));
    let mut log = None;
    if !cfg.log_listen.is_empty() {
        match gocompat::net::split_host_port(&cfg.log_listen) {
            Ok((_, port)) if !port.is_empty() => {}
            _ => {
                return Err(StartError(
                    "MCP_GATE_LOG_LISTEN must be [host]:port".to_string(),
                ))
            }
        }
        let ln = bind(&cfg.log_listen).map_err(|e| StartError(format!("log port: {e}")))?;
        gocompat::log::printf(&format!(
            "mcp-gate: log port on {} (GET {})",
            cfg.log_listen,
            String::from_utf8_lossy(logport::LOG_PATH)
        ));
        log = Some(ln);
    }
    gocompat::log::printf(&format!("mcp-gate: listening on {}", cfg.listen));
    let main = bind(&cfg.listen).map_err(StartError)?;
    Ok(State {
        cfg,
        gate,
        store,
        tasks,
        main: Some(main),
        log,
    })
}

/// R1: a URL whose scheme (case-folded, as url.Parse lowercases it) is
/// https.
pub fn is_https(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() >= 8
        && b.get(..8)
            .is_some_and(|p| gocompat::strings::equal_fold(p, b"https://"))
}

/// Serves the state's own listeners.
pub fn serve(mut state: State) -> Result<(Arc<Gate>, JoinHandle<()>), StartError> {
    let main = state
        .main
        .take()
        .ok_or_else(|| StartError("no listener".to_string()))?;
    let log = state.log.take();
    let gate = Arc::clone(&state.gate);
    Ok((gate, serve_with(state, Listeners { main, log })))
}

/// Serves `listeners` until the main listener's Accept fails (the
/// diff harness binds its own). The log port's serve error is logged
/// (`mcp-gate: log port: %v`).
pub fn serve_with(state: State, listeners: Listeners) -> JoinHandle<()> {
    let log_file = state.cfg.log_path();
    let handler = Arc::clone(&state.gate.handler);
    if let Some(ln) = listeners.log {
        tokio::spawn(async move {
            let e = logport::serve_listener(ln, log_file).await;
            gocompat::log::printf(&format!("mcp-gate: log port: {e}"));
        });
    }
    let main = listeners.main;
    let mut opts = server_options();
    opts.shutdown = Some(state.gate.drain.shutdown_ctx());
    tokio::spawn(async move {
        let _keep = state;
        let e = http_server::serve(main, handler, opts).await;
        // main.go: ErrServerClosed is the shutdown, not an error.
        if !http_server::is_server_closed(&e) {
            gocompat::log::printf(&format!("mcp-gate: {e}"));
        }
    })
}

/// SIGTERM / SIGINT: no new request on any connection (C1), nothing new
/// upstream (C2, [`crate::drain`]), stop accepting, give the calls
/// already forwarded [`SHUTDOWN_GRACE`], then close the gate (Go's
/// deferred `g.Close()`: the live upstream sessions' DELETEs, I-A; its
/// log written).
pub async fn shutdown(gate: &Gate, server: JoinHandle<()>) {
    gate.drain.stop();
    server.abort();
    let _ = gate.handler.drain(SHUTDOWN_GRACE).await;
    gate.drain.close_begins();
    gate.close().await;
}

/// Waits for SIGTERM or SIGINT.
pub async fn signalled() {
    use tokio::signal::unix::{signal, SignalKind};
    let term = signal(SignalKind::terminate());
    let int = signal(SignalKind::interrupt());
    match (term, int) {
        (Ok(mut t), Ok(mut i)) => {
            tokio::select! {
                _ = t.recv() => {}
                _ = i.recv() => {}
            }
        }
        (Ok(mut t), Err(_)) => {
            let _ = t.recv().await;
        }
        (Err(_), Ok(mut i)) => {
            let _ = i.recv().await;
        }
        (Err(_), Err(_)) => std::future::pending::<()>().await,
    }
}

// ------------------------------------------------------------- bind

/// Go's `net.Listen("tcp", addr)` (enroll's server.rs `bind`): MPTCP
/// first, the favourite family, IPV6_V6ONLY 0, SO_REUSEADDR, somaxconn's
/// backlog. R2: a host that is not empty and not an IP literal, and a
/// named service port, are refused (Go would resolve them).
pub fn bind(addr: &str) -> Result<TcpListener, String> {
    listen::bind(addr)
}

mod listen {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::OnceLock;

    use gocompat::net::{
        listen_error_text, listen_op_error_text, parse_ip, parse_port, split_host_port,
        tcp_addr_string, Port,
    };
    use gocompat::syscall::errno_text;
    use socket2::{Domain, Protocol, Socket, Type};

    pub fn bind(addr: &str) -> Result<tokio::net::TcpListener, String> {
        let addr = if addr.is_empty() { ":http" } else { addr };
        let (host, port) = split_host_port(addr).map_err(|e| listen_op_error_text(None, &e))?;
        let port = match parse_port(&port) {
            Port::Number(n) => n,
            Port::Invalid => {
                return Err(listen_op_error_text(
                    None,
                    &format!("address {port}: invalid port"),
                ))
            }
            Port::Service if port == "http" => 80,
            Port::Service => {
                return Err(listen_op_error_text(
                    None,
                    &format!("address {addr}: named ports are not resolved (refused)"),
                ))
            }
        };
        let ip = if host.is_empty() {
            None
        } else {
            match parse_ip(&host) {
                Some(IpAddr::V6(v6)) if v6 == Ipv6Addr::UNSPECIFIED => {
                    Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                }
                Some(ip) => Some(ip),
                None => {
                    return Err(listen_op_error_text(
                        None,
                        &format!("address {addr}: host names are not resolved (refused)"),
                    ))
                }
            }
        };
        let shown = tcp_addr_string(ip, port);
        let fail = |name: &'static str, e: std::io::Error| match e.raw_os_error() {
            Some(errno) => listen_error_text(&shown, name, errno),
            None => listen_op_error_text(Some(&shown), &format!("{name}: {e}")),
        };
        let family = favorite_family(ip, caps());
        let sa = sockaddr(family, ip, port).map_err(|e| listen_op_error_text(Some(&shown), &e))?;
        let std = (|| {
            if supports_mptcp() {
                if let Ok(ln) = listen_proto(family, sa, Some(Protocol::from(IPPROTO_MPTCP))) {
                    return Ok(ln);
                }
            }
            listen_proto(family, sa, None)
        })()
        .map_err(|(name, e)| fail(name, e))?;
        tokio::net::TcpListener::from_std(std).map_err(|e| {
            listen_op_error_text(
                Some(&shown),
                &match e.raw_os_error() {
                    Some(errno) => errno_text(errno),
                    None => e.to_string(),
                },
            )
        })
    }

    /// IPPROTO_MPTCP (mptcpsock_linux.go:24).
    const IPPROTO_MPTCP: i32 = 0x106;

    /// Linux `syscall.SOMAXCONN`.
    const SOMAXCONN: i32 = 0x80;

    fn listen_proto(
        family: Domain,
        addr: SocketAddr,
        proto: Option<Protocol>,
    ) -> Result<std::net::TcpListener, (&'static str, std::io::Error)> {
        let s = Socket::new(family, Type::STREAM, proto).map_err(|e| ("socket", e))?;
        if family == Domain::IPV6 {
            let _ = s.set_only_v6(false);
        }
        s.set_reuse_address(true).map_err(|e| ("setsockopt", e))?;
        s.bind(&addr.into()).map_err(|e| ("bind", e))?;
        s.listen(backlog()).map_err(|e| ("listen", e))?;
        s.set_nonblocking(true).map_err(|e| ("setsockopt", e))?;
        Ok(s.into())
    }

    #[derive(Debug, Clone, Copy)]
    struct Caps {
        ipv4: bool,
        ipv4_mapped_ipv6: bool,
    }

    fn caps() -> Caps {
        static CAPS: OnceLock<Caps> = OnceLock::new();
        *CAPS.get_or_init(|| {
            let ipv4 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).is_ok();
            let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 0);
            let ipv4_mapped_ipv6 =
                match Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) {
                    Err(_) => false,
                    Ok(s) => {
                        let _ = s.set_only_v6(false);
                        match s.bind(&mapped.into()) {
                            Ok(()) => true,
                            Err(e) => matches!(e.raw_os_error(), Some(1) | Some(13)),
                        }
                    }
                };
            Caps {
                ipv4,
                ipv4_mapped_ipv6,
            }
        })
    }

    fn supports_mptcp() -> bool {
        static MPTCP: OnceLock<bool> = OnceLock::new();
        *MPTCP.get_or_init(|| {
            if !cfg!(target_os = "linux") {
                return false;
            }
            let family = if caps().ipv4 {
                Domain::IPV4
            } else {
                Domain::IPV6
            };
            match Socket::new(family, Type::STREAM, Some(Protocol::from(IPPROTO_MPTCP))) {
                Ok(_) => true,
                Err(e) => !matches!(e.raw_os_error(), Some(93) | Some(22)),
            }
        })
    }

    fn favorite_family(ip: Option<IpAddr>, caps: Caps) -> Domain {
        let wildcard = ip.is_none_or(|ip| ip.is_unspecified());
        if wildcard && (caps.ipv4_mapped_ipv6 || !caps.ipv4) {
            return Domain::IPV6;
        }
        match ip {
            Some(IpAddr::V6(_)) => Domain::IPV6,
            _ => Domain::IPV4,
        }
    }

    fn sockaddr(family: Domain, ip: Option<IpAddr>, port: u16) -> Result<SocketAddr, String> {
        if family == Domain::IPV6 {
            let v6 = match ip {
                None => Ipv6Addr::UNSPECIFIED,
                Some(IpAddr::V4(v4)) if v4.is_unspecified() => Ipv6Addr::UNSPECIFIED,
                Some(IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
                Some(IpAddr::V6(v6)) => v6,
            };
            return Ok(SocketAddr::new(IpAddr::V6(v6), port));
        }
        match ip {
            None => Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)),
            Some(IpAddr::V4(v4)) => Ok(SocketAddr::new(IpAddr::V4(v4), port)),
            Some(ip) => Err(format!(
                "address {}: non-IPv4 address",
                gocompat::netip::Addr { ip, zone: None }
            )),
        }
    }

    fn backlog() -> i32 {
        let Ok(text) = std::fs::read_to_string("/proc/sys/net/core/somaxconn") else {
            return SOMAXCONN;
        };
        let line = text.split('\n').next().unwrap_or("");
        let Some(field) = line.split([' ', '\r', '\t']).find(|f| !f.is_empty()) else {
            return SOMAXCONN;
        };
        let mut n: i32 = 0;
        let mut digits = 0usize;
        for b in field.bytes().take_while(u8::is_ascii_digit) {
            n = match n
                .checked_mul(10)
                .and_then(|n| n.checked_add(i32::from(b.wrapping_sub(b'0'))))
            {
                Some(n) if n < 0xFF_FFFF => n,
                _ => return SOMAXCONN,
            };
            digits = digits.saturating_add(1);
        }
        if digits == 0 || n == 0 {
            return SOMAXCONN;
        }
        n
    }
}
