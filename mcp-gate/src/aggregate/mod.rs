//! internal/aggregate: "All my apps" (integration contract §15.9):
//! `https://mcp.<d>/mcp`, served by the gate itself. One connection gives
//! a person the tools, resources and prompts of every companion they can
//! reach (aggregate: true, in its population and not past expiring, its
//! sign-in rule met by the token's methods, its clients allowing the
//! token's) plus the people resource's tools, never the delegate tools
//! (G38) and never an admin tool.
//!
//! Per (person, sign-in methods, AI client) there is one SDK server whose
//! registry holds the person's aggregate names (a table, G24: names are
//! never parsed back); changing it is what sends
//! `notifications/tools/list_changed`. Its receiving middleware
//! ([`serve`]) routes every call to its upstream ([`route`]): a companion
//! through [`Bridge::forward_routed`] (the same identity, tool policy,
//! annotations, confirmations, result bounds and access-log path as a
//! direct request, via "aggregate", on the person's pooled link: R15, the
//! aggregate never opens or closes a companion session itself), and the
//! people tools through the gate's own client to the Hub's `/mcp/people`
//! ([`Portcullis`], `portcullis::People`). Lists are fanned out to at most
//! four upstreams at once within the list timeout ([`refresh`]), cached
//! 60 s per entry and invalidated on any snapshot change. An upstream that
//! fails drops out with "<label> is unavailable right now" in the server's
//! instructions; it never fails the endpoint and is never taken as
//! allowed.
//!
//! R8: the aggregate's own list cursors (its server's gob cursors) reach
//! the client wrapped in the gate's envelope, bound to the method, the
//! person (TokenInfo.UserID), the session and the upstream id
//! "aggregate", under the bridge's one process key
//! (`Bridge::unwrap_scoped` / `wrap_scoped`: no key, E2, is the same
//! state on both); a client cursor that doesn't verify is refused before
//! anything else is done ([`serve`]).
//!
//! Stack depth: the decoders on the aggregate's paths — the companions'
//! list items decoded back from the bridge's answers ([`refresh`]), the
//! people client's results (the Hub's answers), and the tools/call params
//! read again for the people route — are held by tests/stack.rs (deep
//! lists, results and arguments on `cli::THREAD_STACK_SIZE` workers,
//! release profile, in CI).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, SystemTime};

use gocompat::gotime::Time;
use gocompat::http::server::{Body, Reply, Request as HttpRequest};
use gocompat::http::{self, Header};
use gocompat::json::Value;

use crate::authz::Admitted;
use crate::bridge::identity::{lookup_url, Clock, SnapshotSource};
use crate::bridge::{sub_ns, Bridge, Event};
use crate::canon;
use crate::config::{self, Res, Snapshot, FIXED_MAX_REQUEST_BYTES, KIND_AGGREGATE};
use crate::limits::Limits;
use crate::mcpsdk::auth::{self, TokenInfo, VerifyError};
use crate::mcpsdk::client::{ClientSession, Ctx as ClientCtx};
use crate::mcpsdk::protocol::Implementation;
use crate::mcpsdk::server::{Capabilities, Server, ServerOptions, ServerSession};
use crate::mcpsdk::streamable_client::BoxFuture;
use crate::mcpsdk::streamable_server::{GetServer, Handler, HandlerOptions};
use crate::portcullis::{People, PeopleError};
use crate::signin::{self, Methods};

pub mod names;
mod refresh;
mod route;
mod serve;

pub use names::{
    build_table, tool_name, warn_dropped, ByteTable, Item, Target, MAX_NAME_LEN, PORTCULLIS_PREFIX,
};

/// `DefaultCacheTTL` (§15.9: the list is cached 60 s per person),
/// `DefaultListTimeout` (one whole fan-out), `DefaultIdleTimeout`.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60);
pub const DEFAULT_LIST_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// `maxPages`: list pages per upstream and kind.
pub const MAX_PAGES: usize = 100;
/// `maxItems`: tools / resources / prompts per upstream.
pub const MAX_ITEMS: usize = 1000;
/// `maxSessionsPerKey`: live downstream sessions per entry.
pub const MAX_SESSIONS_PER_KEY: usize = 16;
/// `maxFanout`: parallel upstream lists per refresh (§15.9).
pub const MAX_FANOUT: usize = 4;
// `maxResponseMessage` (1024): the aggregate's errors go through
// `bridge::rpc_error`, which clips to it.
/// `maxUpstreamBytes`, `maxTotalBytes` (Go's test vars:
/// [`Config::max_upstream_bytes`] / [`Config::max_total_bytes`]).
pub const MAX_UPSTREAM_BYTES: usize = 4 << 20;
pub const MAX_TOTAL_BYTES: usize = 8 << 20;

/// `delegateTools`: only on people.<d>/mcp, never here (G38).
pub const DELEGATE_TOOLS: [&str; 7] = [
    "invite_person",
    "update_person",
    "delete_person",
    "person_sign_in",
    "revoke_person_certificate",
    "remove_passkeys",
    "remove_authenticators",
];

/// `isDelegate` (folded with Go's `strings.ToLower`).
pub fn is_delegate(name: &str) -> bool {
    let l = gocompat::strings::to_lower_str(name);
    DELEGATE_TOOLS.contains(&l.as_str())
}

/// `Portcullis`: the person's session to the Hub's `/mcp/people`
/// (`portcullis::People`).
pub trait Portcullis: Send + Sync + 'static {
    fn people<'a>(
        &'a self,
        ctx: &'a ClientCtx,
        user: &'a str,
        client: &'a str,
        resource: &'a str,
    ) -> BoxFuture<'a, Result<ClientSession, PeopleError>>;
    fn broken(&self, user: &str, cs: &ClientSession);
    /// `DropClient`: closes the person's Hub sessions of one AI client.
    fn drop_client(&self, user: &str, client: &str);
}

impl Portcullis for People {
    fn people<'a>(
        &'a self,
        ctx: &'a ClientCtx,
        user: &'a str,
        client: &'a str,
        resource: &'a str,
    ) -> BoxFuture<'a, Result<ClientSession, PeopleError>> {
        Box::pin(People::people(self, ctx, user, client, resource))
    }
    fn broken(&self, user: &str, cs: &ClientSession) {
        People::broken(self, user, cs);
    }
    fn drop_client(&self, user: &str, client: &str) {
        People::drop_client(self, user, client);
    }
}

/// `Config`.
#[derive(Clone)]
pub struct Config {
    pub snapshot: SnapshotSource,
    /// The bridge (`Forward`).
    pub bridge: Bridge,
    /// None: no Portcullis tools.
    pub portcullis: Option<Arc<dyn Portcullis>>,
    /// None: no per-upstream limits.
    pub limits: Option<Arc<Limits>>,
    pub on_event: Option<Arc<dyn Fn(Event) + Send + Sync>>,
    /// None = `time.Now`.
    pub now: Option<Clock>,
    /// 0 = 60 s / 30 s / 10 min / the file's upstream timeout (120 s).
    pub cache_ttl: Duration,
    pub list_timeout: Duration,
    pub idle_timeout: Duration,
    pub call_timeout: Duration,
    /// Go's standard logger; None = `gocompat::log::printf`.
    pub log: Option<config::Log>,
    /// Go's test vars `maxUpstreamBytes` / `maxTotalBytes`; 0 = 4 / 8 MiB.
    pub max_upstream_bytes: usize,
    pub max_total_bytes: usize,
    /// Tests only: a fault in a companion's resources/list or
    /// prompts/list (by URL and method), the causes that skip the
    /// companion for the refresh besides a null item.
    #[cfg(feature = "test-hooks")]
    pub list_fault: Option<ListFaultHook>,
}

/// Tests only: the injected fault of a companion's list.
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListFault {
    /// An item of the bridge's answer doesn't decode again.
    Decode,
    /// The list task panics.
    Panic,
}

/// Tests only: `(companion URL, method)` → the fault, if any.
#[cfg(feature = "test-hooks")]
pub type ListFaultHook = Arc<dyn Fn(&str, &str) -> Option<ListFault> + Send + Sync>;

impl Config {
    /// Everything else at its default.
    pub fn new(snapshot: SnapshotSource, bridge: Bridge) -> Config {
        Config {
            snapshot,
            bridge,
            portcullis: None,
            limits: None,
            on_event: None,
            now: None,
            cache_ttl: Duration::ZERO,
            list_timeout: Duration::ZERO,
            idle_timeout: Duration::ZERO,
            call_timeout: Duration::ZERO,
            log: None,
            max_upstream_bytes: 0,
            max_total_bytes: 0,
            #[cfg(feature = "test-hooks")]
            list_fault: None,
        }
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `ekey`: one entry per (person, sign-in methods, AI client). The methods
/// (`signin::key` of the token's) are part of it because each upstream's
/// own rule decides; so is the client, because each upstream's own
/// clients decide.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct EKey {
    pub(crate) user: String,
    pub(crate) methods: String,
    pub(crate) client: String,
}

impl EKey {
    /// `have`: the key's method set.
    pub(crate) fn have(&self) -> Methods {
        signin::from_key(&self.methods)
    }
}

/// `ident`: the request's identity (the entry's key and the aggregate
/// resource's URL from the token info).
#[derive(Debug, Clone)]
pub(crate) struct Ident {
    pub(crate) key: EKey,
    pub(crate) url: String,
}

/// The entry's tables and registry (Go's `e.mu` fields).
#[derive(Default)]
pub(crate) struct EntrySt {
    pub(crate) built: bool,
    pub(crate) stale: bool,
    pub(crate) sn: Option<Arc<Snapshot>>,
    pub(crate) built_at: Option<Time>,
    /// The earliest expiring time among its upstreams (None = none).
    pub(crate) expires_at: Option<Time>,
    /// Aggregate name → (upstream URL, upstream name).
    pub(crate) tools: BTreeMap<String, Target>,
    /// By the name's bytes, as Go's table: a byte-cut name may not be
    /// UTF-8 (listed, never routed: no client name equals it).
    pub(crate) prompts: BTreeMap<Vec<u8>, Target>,
    /// URI → (upstream URL, URI).
    pub(crate) resources: BTreeMap<String, Target>,
    /// Name → encoded definition, as registered.
    pub(crate) reg_tools: BTreeMap<String, Vec<u8>>,
    pub(crate) reg_res: BTreeMap<String, Vec<u8>>,
    pub(crate) reg_prompt: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Labels of the upstreams that failed at the last refresh.
    pub(crate) down: Vec<String>,
    pub(crate) order: Vec<Arc<ServerSession>>,
    pub(crate) last_use: Option<Time>,
}

/// `entry`: one person's (for one method set and client) SDK server,
/// registry and tables.
pub(crate) struct Entry {
    pub(crate) key: EKey,
    pub(crate) server: Server,
    handler: Handler,
    stateless: Handler,
    /// One refresh at a time.
    pub(crate) refresh_mu: tokio::sync::Mutex<()>,
    pub(crate) st: Mutex<EntrySt>,
}

#[derive(Default)]
struct St {
    entries: BTreeMap<EKey, Arc<Entry>>,
    last_sn: Option<Arc<Snapshot>>,
    reconciled: bool,
}

pub(crate) struct Inner {
    pub(crate) cfg: Config,
    pub(crate) now: Clock,
    pub(crate) log: config::Log,
    pub(crate) cache_ttl: Duration,
    pub(crate) list_timeout: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) max_upstream: usize,
    pub(crate) max_total: usize,
    st: Mutex<St>,
    stop: gocompat::http::server::Ctx,
}

/// `Aggregate`: serves the aggregate resource.
#[derive(Clone)]
pub struct Aggregate(pub(crate) Arc<Inner>);

/// `usable`.
pub(crate) fn usable(sn: Option<&Arc<Snapshot>>) -> Option<&Arc<Snapshot>> {
    sn.filter(|s| s.err.is_none() && !s.off && s.file.is_some())
}

/// `byURL`: a resource of a usable snapshot by its exact URL.
pub(crate) fn by_url<'s>(sn: Option<&'s Arc<Snapshot>>, raw: &str) -> Option<Res<'s>> {
    lookup_url(usable(sn)?, raw)
}

/// `aggregateOf`: the file's aggregate resource.
fn aggregate_of(sn: Option<&Arc<Snapshot>>) -> Option<Res<'_>> {
    usable(sn)?
        .file
        .as_ref()?
        .resources()
        .find(|r| r.kind == KIND_AGGREGATE)
}

/// `http.Error(w, text, code)`.
fn refuse(text: &str, code: u16) -> Reply {
    Reply::from(http::error(Header::new(), text.as_bytes(), code))
}

/// `noCookie`.
fn no_cookie(mut r: Reply) -> Reply {
    r.answer.header.del(b"Set-Cookie");
    r
}

/// `b.cfg.Snapshot() != b.lastSn` (pointer equality).
fn same_snapshot(a: Option<&Arc<Snapshot>>, b: Option<&Arc<Snapshot>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

impl Aggregate {
    /// `New`: Run (or Reconcile on every snapshot change) keeps it in line
    /// with the populations.
    pub fn new(cfg: Config) -> Aggregate {
        let now: Clock = cfg
            .now
            .clone()
            .unwrap_or_else(|| Arc::new(|| Time::from_system_time(SystemTime::now())));
        let log: config::Log = cfg
            .log
            .clone()
            .unwrap_or_else(|| Arc::new(gocompat::log::printf));
        let or = |d: Duration, def: Duration| if d.is_zero() { def } else { d };
        Aggregate(Arc::new(Inner {
            now,
            log,
            cache_ttl: or(cfg.cache_ttl, DEFAULT_CACHE_TTL),
            list_timeout: or(cfg.list_timeout, DEFAULT_LIST_TIMEOUT),
            idle_timeout: or(cfg.idle_timeout, DEFAULT_IDLE_TIMEOUT),
            max_upstream: if cfg.max_upstream_bytes == 0 {
                MAX_UPSTREAM_BYTES
            } else {
                cfg.max_upstream_bytes
            },
            max_total: if cfg.max_total_bytes == 0 {
                MAX_TOTAL_BYTES
            } else {
                cfg.max_total_bytes
            },
            cfg,
            st: Mutex::new(St::default()),
            stop: gocompat::http::server::Ctx::new(),
        }))
    }

    pub(crate) fn now(&self) -> Time {
        (self.0.now)()
    }

    pub(crate) fn snapshot(&self) -> Option<Arc<Snapshot>> {
        (self.0.cfg.snapshot)()
    }

    /// `emit`. Every aggregate event Go emits has `Args` nil or the call's
    /// canonical arguments (aggregate.go: `refused`, the `deny:unknown`
    /// line, admit's / the rate limit's / people's `deny:bad_arguments`
    /// pass nil), never raw bytes that fail to canonicalise. gate.go's
    /// `digestFor` hashes a nil `Args` as `canon.Arguments(nil)` = `{}`,
    /// so an aggregate event without arguments carries `{}` here (Task 22
    /// round 5, CI 52241503506: `args_sha256` of a refused tools/call).
    pub(crate) fn emit(&self, mut e: Event) {
        if e.args.is_none() {
            e.args = canon::arguments(b"").ok();
        }
        if let Some(f) = &self.0.cfg.on_event {
            f(e);
        }
    }

    pub(crate) fn log(&self, line: &str) {
        (self.0.log)(line);
    }

    /// `ServeHTTP`: one HTTP request of the aggregate that authz admitted.
    /// It re-checks the resource and the person against the current
    /// snapshot (fail closed), then hands the request to the person's own
    /// SDK server. 2026-07-28 requests are sessionless.
    pub async fn serve_resource(
        &self,
        req: &HttpRequest,
        body: &mut Body<'_>,
        d: &Admitted,
    ) -> Reply {
        no_cookie(self.serve_inner(req, body, d).await)
    }

    async fn serve_inner(&self, req: &HttpRequest, body: &mut Body<'_>, d: &Admitted) -> Reply {
        if d.user().is_empty() {
            return refuse("forbidden", 403);
        }
        let sn = self.snapshot();
        if usable(sn.as_ref()).is_none() {
            return refuse("AI support is off on this Portcullis", 503);
        }
        let (k, url, e) = {
            let Some(res) = by_url(sn.as_ref(), &d.resource().url) else {
                return refuse("not the aggregate", 503);
            };
            if res.kind != KIND_AGGREGATE {
                return refuse("not the aggregate", 503);
            }
            if !res.member(d.user(), self.now()) || !res.rule.satisfied(&d.methods()) {
                return refuse("forbidden", 403);
            }
            let k = EKey {
                user: d.user().to_string(),
                methods: signin::key(&d.methods()),
                client: d.client().to_string(),
            };
            let e = self.entry_for(&k);
            (k, res.url.clone(), e)
        };
        drop(sn);
        // `verifier`: the identity ServeHTTP put in the request's context.
        let user_id = format!("{}\0{}", k.user, url);
        let (client, methods) = (k.client.clone(), k.methods.clone());
        let user = k.user.clone();
        let verifier: auth::Verifier = Arc::new(move |_, _| {
            if user.is_empty() {
                return Err(VerifyError::Other("no identity".to_string()));
            }
            let mut extra = BTreeMap::new();
            extra.insert("client".to_string(), Value::String(client.clone()));
            extra.insert("methods".to_string(), Value::String(methods.clone()));
            Ok(Some(TokenInfo {
                user_id: user_id.clone(),
                expiration: SystemTime::now().checked_add(Duration::from_secs(3600)),
                extra,
                ..TokenInfo::default()
            }))
        });
        let info = match auth::verify(req, &verifier, SystemTime::now()) {
            Ok(i) => Arc::new(i),
            Err(r) => return Reply::from(auth::refusal_answer(&r)),
        };
        let stateless = req.header.get(b"Mcp-Protocol-Version") >= b"2026-07-28".as_slice();
        let h = if stateless { &e.stateless } else { &e.handler };
        h.serve(req, body, Some(info)).await
    }

    /// `entryFor` (updates the entry's last use).
    fn entry_for(&self, k: &EKey) -> Arc<Entry> {
        let mut st = lock(&self.0.st);
        if let Some(e) = st.entries.get(k) {
            lock(&e.st).last_use = Some(self.now());
            return Arc::clone(e);
        }
        let s = Server::new(
            Implementation {
                name: "portcullis-mcp-gate".to_string(),
                title: "All my apps on Portcullis".to_string(),
                version: "1".to_string(),
                ..Implementation::default()
            },
            ServerOptions {
                capabilities: Some(Capabilities {
                    tools: Some(true),
                    resources: Some((true, false)),
                    prompts: Some(true),
                    ..Capabilities::default()
                }),
                // G18.
                supported_protocol_versions: config::SUPPORTED_PROTOCOLS
                    .iter()
                    .map(|v| (*v).to_string())
                    .collect(),
                ..ServerOptions::default()
            },
        );
        let max_body = u64::try_from(FIXED_MAX_REQUEST_BYTES).unwrap_or(0);
        let s2 = s.clone();
        let handler = Handler::new(
            Arc::new(move |_| Some(s2.clone())),
            HandlerOptions {
                stateless: false,
                session_timeout: Some(self.0.idle_timeout),
                max_body,
                on_write_timeout: self.0.cfg.bridge.write_timeout_hook(),
                on_request: self.0.cfg.bridge.request_hook(),
                ..HandlerOptions::default()
            },
        );
        // Go's one stateless handler looks the entry up per request; so
        // does this one's getServer.
        let weak = Arc::downgrade(&self.0);
        let k2 = k.clone();
        let get: GetServer = Arc::new(move |_| {
            let a = weak.upgrade()?;
            let st = lock(&a.st);
            st.entries.get(&k2).map(|e| e.server.clone())
        });
        let stateless = Handler::new(
            get,
            HandlerOptions {
                stateless: true,
                session_timeout: None,
                max_body,
                on_write_timeout: self.0.cfg.bridge.write_timeout_hook(),
                on_request: self.0.cfg.bridge.request_hook(),
                ..HandlerOptions::default()
            },
        );
        let e = Arc::new(Entry {
            key: k.clone(),
            server: s,
            handler,
            stateless,
            refresh_mu: tokio::sync::Mutex::new(()),
            st: Mutex::new(EntrySt {
                last_use: Some(self.now()),
                ..EntrySt::default()
            }),
        });
        e.server.add_receiving_middleware(serve::middleware(
            Arc::downgrade(&self.0),
            Arc::downgrade(&e),
        ));
        st.entries.insert(k.clone(), Arc::clone(&e));
        e
    }

    /// `track`: at most [`MAX_SESSIONS_PER_KEY`] live downstream sessions
    /// per entry: a new one closes the oldest.
    pub(crate) async fn track(&self, e: &Arc<Entry>, ss: &Arc<ServerSession>) {
        let victims = {
            let mut st = lock(&e.st);
            if st.order.iter().any(|o| Arc::ptr_eq(o, ss)) {
                return;
            }
            st.order.push(Arc::clone(ss));
            let mut v = Vec::new();
            while st.order.len() > MAX_SESSIONS_PER_KEY {
                v.push(st.order.remove(0));
            }
            v
        };
        let (a, e2, ss2) = (self.clone(), Arc::downgrade(e), Arc::clone(ss));
        tokio::spawn(async move {
            ss2.wait_closed().await;
            if let Some(e) = e2.upgrade() {
                let mut st = lock(&e.st);
                st.order.retain(|o| !Arc::ptr_eq(o, &ss2));
                st.last_use = Some(a.now());
            }
        });
        for v in victims {
            v.close().await;
        }
    }

    /// `admit`: one resource for the entry's person: `Ok` with what the
    /// person reaches, or the deny reason.
    pub(crate) fn admit<'s>(
        &self,
        r: Option<Res<'s>>,
        k: &EKey,
    ) -> Result<refresh::Upstream, &'static str> {
        let Some(r) = r else {
            return Err("off");
        };
        let u = match r.kind.as_str() {
            config::KIND_COMPANION => {
                if r.identity.mode != "app_token" && r.identity.mode != "identity_headers" {
                    // Never app_oauth (not in the file anyway).
                    return Err("off");
                }
                refresh::Upstream {
                    res: r.r.clone(),
                    prefix: r.instance.clone(),
                    people: false,
                }
            }
            config::KIND_PEOPLE => {
                if self.0.cfg.portcullis.is_none() {
                    return Err("off");
                }
                refresh::Upstream {
                    res: r.r.clone(),
                    prefix: PORTCULLIS_PREFIX.to_string(),
                    people: true,
                }
            }
            // The admin resource and the aggregate itself, never.
            _ => return Err("off"),
        };
        if !r.aggregate {
            return Err("off");
        }
        if !r.allows_client(&k.client) {
            // The upstream's own clients decide, never the aggregate's.
            return Err("client");
        }
        if !r.member(&k.user, self.now()) {
            return Err("population");
        }
        if !r.rule.satisfied(&k.have()) {
            return Err("sign_in");
        }
        Ok(u)
    }

    /// `Reconcile`: applies the current snapshot to every person at once:
    /// someone no longer in the aggregate's population (or whose methods
    /// no longer meet its rule) loses their sessions; every name whose
    /// upstream the person can no longer use leaves their registry now
    /// (subscribed clients get list_changed) and their tables; everything
    /// else is refreshed at the next request. Idle entries go.
    pub async fn reconcile(&self) {
        let sn = self.snapshot();
        let now = self.now();
        let idle_ns = i64::try_from(self.0.idle_timeout.as_nanos()).unwrap_or(i64::MAX);
        let (drop, keep) = {
            let agg = aggregate_of(sn.as_ref());
            let mut st = lock(&self.0.st);
            st.last_sn = sn.clone();
            st.reconciled = true;
            let mut drop = Vec::new();
            let mut keep = Vec::new();
            let keys: Vec<EKey> = st.entries.keys().cloned().collect();
            for k in keys {
                let Some(e) = st.entries.get(&k).cloned() else {
                    continue;
                };
                let idle = {
                    let es = lock(&e.st);
                    es.order.is_empty() && es.last_use.is_none_or(|t| sub_ns(now, t) > idle_ns)
                };
                let out = agg
                    .as_ref()
                    .is_none_or(|a| !a.member(&k.user, now) || !a.rule.satisfied(&k.have()));
                if out || idle {
                    st.entries.remove(&k);
                    drop.push(e);
                } else {
                    keep.push(e);
                }
            }
            (drop, keep)
        };
        for e in drop {
            close_entry(&e).await;
            if let Some(p) = &self.0.cfg.portcullis {
                p.drop_client(&e.key.user, &e.key.client);
            }
        }
        for e in keep {
            self.prune(&e, sn.as_ref());
        }
    }

    /// `prune`: removes the names whose upstream the person may no longer
    /// use.
    fn prune(&self, e: &Arc<Entry>, sn: Option<&Arc<Snapshot>>) {
        let mut st = lock(&e.st);
        if !same_snapshot(st.sn.as_ref(), sn) {
            st.stale = true;
        }
        let ok = |t: &Target| self.admit(by_url(sn, &t.url), &e.key).is_ok();
        fn gone<K: Clone>(m: &BTreeMap<K, Target>, ok: &dyn Fn(&Target) -> bool) -> Vec<K> {
            m.iter()
                .filter(|(_, t)| !ok(t))
                .map(|(n, _)| n.clone())
                .collect()
        }
        let tools = gone(&st.tools, &ok);
        let prompts = gone(&st.prompts, &ok);
        let res = gone(&st.resources, &ok);
        for n in &tools {
            st.tools.remove(n);
            st.reg_tools.remove(n);
        }
        for n in &prompts {
            st.prompts.remove(n);
            st.reg_prompt.remove(n);
        }
        for n in &res {
            st.resources.remove(n);
            st.reg_res.remove(n);
        }
        if !tools.is_empty() {
            e.server.remove_tools(&tools);
        }
        if !prompts.is_empty() {
            e.server.remove_prompts(&prompts);
        }
        if !res.is_empty() {
            e.server.remove_resources(&res);
        }
    }

    /// `Run`: reconciles on every snapshot change (polled every `every`,
    /// Go's second) and once a minute, until [`Aggregate::close`].
    pub async fn run(&self, every: Duration) {
        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now()
                .checked_add(every)
                .unwrap_or_else(tokio::time::Instant::now),
            every,
        );
        let mut last: Option<Time> = None;
        loop {
            tokio::select! {
                () = self.0.stop.done() => return,
                _ = tick.tick() => {}
            }
            let changed = {
                let st = lock(&self.0.st);
                let cur = self.snapshot();
                !st.reconciled || !same_snapshot(cur.as_ref(), st.last_sn.as_ref())
            };
            let minute = last.is_none_or(|t| sub_ns(self.now(), t) > 60_000_000_000);
            if changed || minute {
                self.reconcile().await;
                last = Some(self.now());
            }
        }
    }

    /// `Close`: stops Run and closes every session.
    pub async fn close(&self) {
        self.0.stop.cancel();
        let es: Vec<Arc<Entry>> = {
            let mut g = lock(&self.0.st);
            std::iter::from_fn(|| g.entries.pop_first().map(|(_, e)| e)).collect()
        };
        for e in es {
            close_entry(&e).await;
        }
    }

    /// The live entries (tests).
    #[cfg(feature = "test-hooks")]
    pub fn entries(&self) -> usize {
        lock(&self.0.st).entries.len()
    }

    /// The tracked downstream sessions of every entry of `user` (tests).
    #[cfg(feature = "test-hooks")]
    pub fn live_sessions(&self, user: &str) -> usize {
        lock(&self.0.st)
            .entries
            .iter()
            .filter(|(k, _)| k.user == user)
            .map(|(_, e)| lock(&e.st).order.len())
            .sum()
    }
}

/// `closeEntry`.
async fn close_entry(e: &Arc<Entry>) {
    for ss in e.server.sessions() {
        ss.close().await;
    }
}

/// `weak.upgrade()` as an aggregate.
pub(crate) fn upgrade(w: &Weak<Inner>) -> Option<Aggregate> {
    w.upgrade().map(Aggregate)
}
