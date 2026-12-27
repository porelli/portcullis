//! bridge.go `Bridge`, `New`, `ServeResource`, `entryFor`, `linkFor`,
//! `Upstream`: an SDK server facing the person's client, built per
//! (person, resource), and the upstream links behind it. Sessions are per
//! (person, resource), so another person's session id is unknown to a
//! person's own handler (404, Review Focus 1). 2026-07-28 requests are
//! sessionless and share the pooled link.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, SystemTime};

use gocompat::gotime::Time;
use gocompat::http::client::{Client as HttpClient, ClientConfig};
use gocompat::http::server::{Body, Reply, Request};
use gocompat::http::{self, Header};
use gocompat::json::Value;

use super::gatestate::States;
use super::identity::{lookup_url, Clock, MintGate, Minter, SnapshotSource};
use super::upstream::{fingerprint, Downstream, Link, LinkDeps, LinkError, LinkEvent};
use super::{Event, DEFAULT_IDLE_TIMEOUT};
use crate::authz::Admitted;
use crate::config::{
    self, Res, Snapshot, FIXED_MAX_REQUEST_BYTES, FIXED_MAX_RESULT_BYTES, FIXED_UPSTREAM_TIMEOUT_S,
    KIND_COMPANION, SUPPORTED_PROTOCOLS,
};
use crate::limits::Pool;
use crate::mcpsdk::auth::{self, TokenInfo, VerifyError};
use crate::mcpsdk::client::{ClientSession, Ctx};
use crate::mcpsdk::cursor::envelope;
use crate::mcpsdk::protocol::Implementation;
use crate::mcpsdk::server::{Capabilities, Server, ServerOptions, ServerSession};
use crate::mcpsdk::streamable_client::RoundTrip;
use crate::mcpsdk::streamable_server::{GetServer, Handler, HandlerOptions};

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `Config`.
#[derive(Clone)]
pub struct Config {
    pub snapshot: SnapshotSource,
    pub minter: Option<Arc<dyn Minter>>,
    /// The upstream round trip; None = Go's default `http.Transport` (no
    /// proxy, 5 s dial, no compression; redirects never followed).
    pub base: Option<Arc<dyn RoundTrip>>,
    pub on_event: Option<Arc<dyn Fn(Event) + Send + Sync>>,
    pub confirm: Option<Arc<dyn super::Confirmer>>,
    /// 0 = 20 s / 250 ms / 10 min.
    pub mint_wait: Duration,
    pub mint_poll: Duration,
    pub idle_timeout: Duration,
    /// Override the file's limits (tests); 0 = the file's.
    pub upstream_timeout: Duration,
    pub max_result_bytes: u64,
    /// None = `time.Now`.
    pub now: Option<Clock>,
    /// Go's standard logger (`log.Printf`); None = `gocompat::log::printf`.
    pub log: Option<config::Log>,
    /// I3: the gate-wide memory pool. Required: the server's
    /// `InFlight::pool()`, so the bodies and the decoded results share ONE
    /// pool (a second pool would double the gate's memory bound).
    pub pool: Pool,
    /// R8 / E2 (tests): start as if the RNG had failed, with no cursor
    /// key, so every non-empty cursor both ways is refused.
    pub no_cursor_key: bool,
    /// Task 19 (C2): the gate's shutdown; every upstream request goes
    /// through its send point (None = never stopped).
    pub drain: Option<Arc<crate::drain::Drain>>,
    /// Task 17W: a downstream write of the request with this gate id (its
    /// `X-Portcullis-Gate-Request`) stalled past the listener's
    /// `write_stall` (None = nothing called).
    pub on_write_timeout: Option<WriteTimeoutFn>,
    /// Task 17W fix 1 (I-2): a POST with this gate id reached the SDK;
    /// the value is kept until its handlers end (None = nothing called).
    pub on_request: Option<RequestHoldFn>,
    /// Tests only (Task 17W fix 1, C-1): awaited with the method right
    /// after a forwarded request's in-flight entry is made, before its
    /// checks.
    #[cfg(feature = "test-hooks")]
    pub entered: Option<EnteredHook>,
}

/// Tests only: [`Config::entered`].
#[cfg(feature = "test-hooks")]
pub type EnteredHook =
    Arc<dyn Fn(&str) -> crate::mcpsdk::streamable_client::BoxFuture<'static, ()> + Send + Sync>;

/// [`Config::on_write_timeout`]: called with the request's gate id.
pub type WriteTimeoutFn = Arc<dyn Fn(&str) + Send + Sync>;

/// [`Config::on_request`]: called with the request's gate id.
pub type RequestHoldFn =
    Arc<dyn Fn(&str) -> Option<crate::mcpsdk::streamable_server::RequestHold> + Send + Sync>;

/// [`Config::on_request`] as the SDK handler's hook.
pub(crate) fn request_hook(
    f: Option<&RequestHoldFn>,
) -> Option<crate::mcpsdk::streamable_server::OnRequest> {
    let f = Arc::clone(f?);
    Some(crate::mcpsdk::streamable_server::OnRequest(Arc::new(
        move |req: &gocompat::http::server::Request| {
            let id = req.header.get(super::REQUEST_ID_HEADER.as_bytes());
            f(&String::from_utf8_lossy(id))
        },
    )))
}

/// [`Config::on_write_timeout`] as the SDK handler's hook: the request's
/// gate id from its header.
pub(crate) fn write_timeout_hook(
    f: Option<&WriteTimeoutFn>,
) -> Option<crate::mcpsdk::streamable_server::OnWriteTimeout> {
    let f = Arc::clone(f?);
    Some(crate::mcpsdk::streamable_server::OnWriteTimeout(Arc::new(
        move |req: &gocompat::http::server::Request| {
            let id = req.header.get(super::REQUEST_ID_HEADER.as_bytes());
            f(&String::from_utf8_lossy(id));
        },
    )))
}

/// Tests only: production builds every field, so the pool can't be left
/// to a default of its own.
#[cfg(feature = "test-hooks")]
impl Default for Config {
    fn default() -> Self {
        Config {
            snapshot: Arc::new(|| None),
            minter: None,
            base: None,
            on_event: None,
            confirm: None,
            mint_wait: Duration::ZERO,
            mint_poll: Duration::ZERO,
            idle_timeout: Duration::ZERO,
            upstream_timeout: Duration::ZERO,
            max_result_bytes: 0,
            now: None,
            log: None,
            pool: Pool::default(),
            no_cursor_key: false,
            drain: None,
            on_write_timeout: None,
            on_request: None,
            entered: None,
        }
    }
}

/// `key`: (person, resource URL).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Key {
    pub(crate) user: String,
    pub(crate) url: String,
}

/// `entry`: the per-(person, resource) SDK server and its session
/// handler; the stateless handler serves the same server (Go's one
/// stateless handler looks the entry up again per request; so does this
/// one's getServer).
pub(crate) struct Entry {
    pub(crate) server: Server,
    handler: Handler,
    stateless: Handler,
}

/// One downstream session's link.
pub(crate) struct SessionLink {
    /// Held so the address key stays this session's while it is mapped.
    #[allow(dead_code)]
    pub(crate) ss: Arc<ServerSession>,
    pub(crate) link: Link,
    pub(crate) key: Key,
}

#[derive(Default)]
pub(crate) struct St {
    pub(crate) entries: HashMap<Key, Arc<Entry>>,
    /// Sessionless clients + `Upstream`.
    pub(crate) pooled: HashMap<Key, Link>,
    /// One per downstream session (by the session's address).
    pub(crate) sessions: HashMap<usize, SessionLink>,
    /// For DropUser: every tracked downstream session's key.
    pub(crate) owners: HashMap<usize, (Arc<ServerSession>, Key)>,
    /// Live downstream sessions per key, oldest first.
    pub(crate) order: HashMap<Key, Vec<Arc<ServerSession>>>,
    pub(crate) last_sn: Option<Arc<Snapshot>>,
    pub(crate) reconciled: bool,
}

pub(crate) struct Inner {
    pub(crate) cfg: Config,
    pub(crate) base: Arc<dyn RoundTrip>,
    pub(crate) gate: Arc<MintGate>,
    pub(crate) now: Clock,
    pub(crate) log: config::Log,
    pub(crate) idle_timeout: Duration,
    pub(crate) st: Mutex<St>,
    /// The destructive-annotation template warnings already logged.
    pub(crate) warned: Mutex<HashSet<Vec<u8>>>,
    /// The gate's own 2026-07-28 request states.
    pub(crate) states: States,
    pub(crate) stop: gocompat::http::server::Ctx,
    /// R8: the per-process cursor key (None: the RNG failed, E2; every
    /// cursor both ways is then refused, never a weak key).
    pub(crate) cursor_key: Option<envelope::Key>,
    /// I3: the gate-wide pool the upstream results are charged to.
    pub(crate) pool: Pool,
}

/// `Bridge`: serves companion resources.
#[derive(Clone)]
pub struct Bridge(pub(crate) Arc<Inner>);

/// The address of a downstream session (Go keys its maps by pointer).
pub(crate) fn addr(ss: &Arc<ServerSession>) -> usize {
    Arc::as_ptr(ss).addr()
}

/// `Upstream`'s refusals.
#[derive(Debug)]
pub enum UpstreamError {
    /// "AI support is off on this Portcullis".
    Off,
    /// "not allowed".
    NotAllowed,
    Link(LinkError),
}

impl UpstreamError {
    /// `err.Error()`.
    pub fn text(&self) -> String {
        match self {
            UpstreamError::Off => "AI support is off on this Portcullis".to_string(),
            UpstreamError::NotAllowed => "not allowed".to_string(),
            UpstreamError::Link(e) => e.text(),
        }
    }
}

/// Go's default upstream transport.
fn default_base() -> Arc<dyn RoundTrip> {
    Arc::new(HttpClient::new(ClientConfig {
        name: "mcp-gate",
        service: "MCP",
        dial_timeout: Duration::from_secs(5),
        // Go's net.Dialer default (KeepAlive 0 = 15 s).
        keep_alive: Duration::from_secs(15),
        disable_compression: true,
        max_idle_conns: 100,
        // MaxIdleConnsPerHost 0 = DefaultMaxIdleConnsPerHost.
        max_idle_conns_per_host: 2,
        idle_conn_timeout: Duration::from_secs(90),
        response_header_timeout: None,
    }))
}

/// `limits()`, `timeout()` and `maxResult()` over a snapshot source.
#[derive(Clone)]
pub(crate) struct Limits {
    snapshot: SnapshotSource,
    upstream_timeout: Duration,
    max_result_bytes: u64,
}

impl Limits {
    fn file_limits(&self) -> (i64, i64) {
        match (self.snapshot)() {
            Some(sn) => match sn.file.as_ref() {
                Some(f) => {
                    let l = &f.file().limits;
                    (l.max_result_bytes, l.upstream_timeout_s)
                }
                None => (FIXED_MAX_RESULT_BYTES, FIXED_UPSTREAM_TIMEOUT_S),
            },
            None => (FIXED_MAX_RESULT_BYTES, FIXED_UPSTREAM_TIMEOUT_S),
        }
    }

    pub(crate) fn timeout(&self) -> Duration {
        if !self.upstream_timeout.is_zero() {
            return self.upstream_timeout;
        }
        let (_, s) = self.file_limits();
        let s = if s > 0 { s } else { FIXED_UPSTREAM_TIMEOUT_S };
        Duration::from_secs(u64::try_from(s).unwrap_or(0))
    }

    pub(crate) fn max_result(&self) -> u64 {
        if self.max_result_bytes > 0 {
            return self.max_result_bytes;
        }
        let (m, _) = self.file_limits();
        let m = if m > 0 { m } else { FIXED_MAX_RESULT_BYTES };
        u64::try_from(m).unwrap_or(0)
    }
}

/// `http.Error(w, text, code)`.
fn refuse(text: &str, code: u16) -> Reply {
    Reply::from(http::error(Header::new(), text.as_bytes(), code))
}

/// `noCookie`: nothing on an MCP route sets a cookie (§15.5). The SDK's
/// handler writes none itself; any that reached the answer's header map
/// is dropped (a streamed answer's header is the SDK handler's own, which
/// never sets one).
fn no_cookie(mut r: Reply) -> Reply {
    r.answer.header.del(b"Set-Cookie");
    r
}

impl Bridge {
    /// `New`: Run (or Reconcile on every snapshot change) keeps its
    /// sessions in line with the populations.
    pub fn new(cfg: Config) -> Bridge {
        let now: Clock = cfg
            .now
            .clone()
            .unwrap_or_else(|| Arc::new(|| Time::from_system_time(SystemTime::now())));
        let log: config::Log = cfg
            .log
            .clone()
            .unwrap_or_else(|| Arc::new(gocompat::log::printf));
        let idle_timeout = if cfg.idle_timeout.is_zero() {
            DEFAULT_IDLE_TIMEOUT
        } else {
            cfg.idle_timeout
        };
        let mut base = cfg.base.clone().unwrap_or_else(default_base);
        if let Some(d) = &cfg.drain {
            base = Arc::new(crate::drain::DrainRt {
                drain: Arc::clone(d),
                inner: base,
            });
        }
        let gate = Arc::new(
            MintGate::new(cfg.minter.clone(), cfg.mint_wait, cfg.mint_poll)
                .with_drain(cfg.drain.clone()),
        );
        let pool = cfg.pool.clone();
        let cursor_key = if cfg.no_cursor_key {
            None
        } else {
            envelope::Key::generate().ok()
        };
        Bridge(Arc::new(Inner {
            pool,
            cfg,
            base,
            gate,
            now,
            log,
            idle_timeout,
            st: Mutex::new(St::default()),
            warned: Mutex::new(HashSet::new()),
            states: States::new(),
            stop: gocompat::http::server::Ctx::new(),
            cursor_key,
        }))
    }

    pub(crate) fn now(&self) -> Time {
        (self.0.now)()
    }

    pub(crate) fn snapshot(&self) -> Option<Arc<Snapshot>> {
        (self.0.cfg.snapshot)()
    }

    /// C2: a claim for the upstream requests of a request whose context
    /// is `cancel` (None = no drain).
    pub(crate) fn claim(
        &self,
        cancel: &gocompat::http::server::Ctx,
    ) -> Option<crate::drain::Claim> {
        self.0.cfg.drain.as_ref().map(|d| d.claim(cancel.clone()))
    }

    /// [`Bridge::claim`] of the downstream request `rid`, made before its
    /// checks and armed where they pass ([`crate::drain::Claim::arm`];
    /// Task 17W fix 1, C-1): [`crate::drain::Drain::cut`] finds it.
    pub(crate) fn claim_pending(
        &self,
        cancel: &gocompat::http::server::Ctx,
        rid: &str,
    ) -> Option<crate::drain::Claim> {
        self.0
            .cfg
            .drain
            .as_ref()
            .map(|d| d.claim_pending(cancel.clone(), rid))
    }

    /// Task 17W: the SDK handlers' write-timeout hook (the bridge's and
    /// the aggregate's: [`Config::on_write_timeout`]).
    pub(crate) fn write_timeout_hook(
        &self,
    ) -> Option<crate::mcpsdk::streamable_server::OnWriteTimeout> {
        write_timeout_hook(self.0.cfg.on_write_timeout.as_ref())
    }

    /// Tests only: [`Config::entered`].
    #[cfg(feature = "test-hooks")]
    pub(crate) async fn entered(&self, method: &str) {
        let f = self.0.cfg.entered.clone();
        if let Some(f) = f {
            f(method).await;
        }
    }

    /// Task 17W fix 1: the SDK handlers' request hook
    /// ([`Config::on_request`]).
    pub(crate) fn request_hook(&self) -> Option<crate::mcpsdk::streamable_server::OnRequest> {
        request_hook(self.0.cfg.on_request.as_ref())
    }

    pub(crate) fn emit(&self, e: Event) {
        if let Some(f) = &self.0.cfg.on_event {
            f(e);
        }
    }

    pub(crate) fn log(&self, line: &str) {
        (self.0.log)(line);
    }

    pub(crate) fn limits(&self) -> Limits {
        Limits {
            snapshot: Arc::clone(&self.0.cfg.snapshot),
            upstream_timeout: self.0.cfg.upstream_timeout,
            max_result_bytes: self.0.cfg.max_result_bytes,
        }
    }

    /// The gate's own request states (tests).
    pub fn states(&self) -> &States {
        &self.0.states
    }

    /// `ServeResource`: one HTTP request of a companion resource that
    /// authz admitted. It re-checks the resource and the person against
    /// the current snapshot (fail closed), then hands the request to the
    /// person's own SDK server.
    pub async fn serve_resource(&self, req: &Request, body: &mut Body<'_>, d: &Admitted) -> Reply {
        no_cookie(self.serve_inner(req, body, d).await)
    }

    async fn serve_inner(&self, req: &Request, body: &mut Body<'_>, d: &Admitted) -> Reply {
        if d.user().is_empty() {
            return refuse("forbidden", 403);
        }
        let Some(sn) = self.snapshot() else {
            return refuse("AI support is off on this Portcullis", 503);
        };
        if sn.err.is_some() || sn.off || sn.file.is_none() {
            return refuse("AI support is off on this Portcullis", 503);
        }
        let Some(res) = lookup_url(&sn, &d.resource().url) else {
            return refuse("MCP forwarding is not available for this resource", 503);
        };
        if res.kind != KIND_COMPANION {
            return refuse("MCP forwarding is not available for this resource", 503);
        }
        if !res.member(d.user(), self.now()) {
            return refuse("forbidden", 403);
        }
        let k = Key {
            user: d.user().to_string(),
            url: res.url.clone(),
        };
        let e = self.entry_for(&k, &res);
        drop(sn);
        let (user_id, client) = (format!("{}\0{}", k.user, k.url), d.client().to_string());
        // `verifier`: the identity ServeResource put in the request's
        // context (authz has checked the token itself); the SDK binds
        // sessions to UserID and passes the token info to every request.
        let verifier: auth::Verifier = Arc::new(move |_, _| {
            if user_id.is_empty() {
                return Err(VerifyError::Other("no identity".to_string()));
            }
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("client".to_string(), Value::String(client.clone()));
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

    /// `entryFor`.
    pub(crate) fn entry_for(&self, k: &Key, res: &Res<'_>) -> Arc<Entry> {
        let mut st = lock(&self.0.st);
        if let Some(e) = st.entries.get(k) {
            return Arc::clone(e);
        }
        let s = Server::new(
            Implementation {
                name: "portcullis-mcp-gate".to_string(),
                title: format!("{} on Portcullis", res.label),
                version: "1".to_string(),
                ..Implementation::default()
            },
            ServerOptions {
                capabilities: Some(Capabilities {
                    tools: Some(false),
                    resources: Some((false, false)),
                    prompts: Some(false),
                    ..Capabilities::default()
                }),
                // G18.
                supported_protocol_versions: SUPPORTED_PROTOCOLS
                    .iter()
                    .map(|v| (*v).to_string())
                    .collect(),
                ..ServerOptions::default()
            },
        );
        s.add_receiving_middleware(super::forward::middleware(
            Arc::downgrade(&self.0),
            k.clone(),
        ));
        let s2 = s.clone();
        let max_body = u64::try_from(FIXED_MAX_REQUEST_BYTES).unwrap_or(0);
        let handler = Handler::new(
            Arc::new(move |_| Some(s2.clone())),
            HandlerOptions {
                stateless: false,
                session_timeout: Some(self.0.idle_timeout),
                max_body,
                on_write_timeout: self.write_timeout_hook(),
                on_request: self.request_hook(),
                ..HandlerOptions::default()
            },
        );
        let weak = Arc::downgrade(&self.0);
        let k2 = k.clone();
        let get: GetServer = Arc::new(move |_| {
            let b = weak.upgrade()?;
            let st = lock(&b.st);
            st.entries.get(&k2).map(|e| e.server.clone())
        });
        let stateless = Handler::new(
            get,
            HandlerOptions {
                stateless: true,
                session_timeout: None,
                max_body,
                on_write_timeout: self.write_timeout_hook(),
                on_request: self.request_hook(),
                ..HandlerOptions::default()
            },
        );
        let e = Arc::new(Entry {
            server: s,
            handler,
            stateless,
        });
        st.entries.insert(k.clone(), Arc::clone(&e));
        e
    }

    fn new_link(&self, k: &Key, res: &Res<'_>, ss: Option<&Arc<ServerSession>>) -> Link {
        let lim = self.limits();
        let lim2 = lim.clone();
        let weak = Arc::downgrade(&self.0);
        let deps = LinkDeps {
            base: Arc::clone(&self.0.base),
            snapshot: Arc::clone(&self.0.cfg.snapshot),
            gate: Arc::clone(&self.0.gate),
            now: Arc::clone(&self.0.now),
            max_result: lim.max_result(),
            timeout: lim.timeout(),
            on_event: Some(Arc::new(move |e: LinkEvent| {
                if let Some(b) = weak.upgrade() {
                    Bridge(b).emit(Event {
                        user: e.user,
                        client: e.client,
                        resource: e.resource,
                        instance: e.instance,
                        companion: e.companion,
                        via: e.via,
                        method: e.method,
                        decision: e.decision,
                        request_id: e.request_id,
                        link: true,
                        ..Event::default()
                    });
                }
            })),
            connect_limits: Some(Arc::new(move || (lim2.max_result(), lim2.timeout()))),
            pool: Some(self.0.pool.clone()),
        };
        let down = ss.map(|s| {
            let d: Arc<ServerSession> = Arc::clone(s);
            let d: Arc<dyn Downstream> = d;
            d
        });
        Link::new(deps, &k.user, res, down)
    }

    /// `linkFor`: the downstream session's own link, or the pooled one.
    pub(crate) fn link_for(&self, k: &Key, res: &Res<'_>, ss: Option<&Arc<ServerSession>>) -> Link {
        let fp = fingerprint(res);
        let mut victims = Vec::new();
        let l = {
            let mut st = lock(&self.0.st);
            match ss.filter(|s| !s.id().is_empty()) {
                Some(ss) => {
                    let a = addr(ss);
                    if let Some(sl) = st.sessions.get(&a) {
                        if !sl.link.is_closed() && sl.link.fingerprint() == fp {
                            return sl.link.clone();
                        }
                        let old = sl.link.clone();
                        tokio::spawn(async move { old.close().await });
                    }
                    let l = self.new_link(k, res, Some(ss));
                    st.sessions.insert(
                        a,
                        SessionLink {
                            ss: Arc::clone(ss),
                            link: l.clone(),
                            key: k.clone(),
                        },
                    );
                    victims = self.track_locked(&mut st, k, ss);
                    l
                }
                None => {
                    if let Some(l) = st.pooled.get(k) {
                        if !l.is_closed() && l.fingerprint() == fp {
                            return l.clone();
                        }
                        let old = l.clone();
                        tokio::spawn(async move { old.close().await });
                    }
                    let l = self.new_link(k, res, None);
                    st.pooled.insert(k.clone(), l.clone());
                    l
                }
            }
        };
        if !victims.is_empty() {
            let b = self.clone();
            tokio::spawn(async move { b.evict(victims).await });
        }
        l
    }

    /// `Upstream`: the pooled upstream session of (user, res) (the
    /// aggregate's way in). The caller re-checks the population itself;
    /// the transport refuses a non-member anyway.
    pub async fn upstream(
        &self,
        ctx: &Ctx,
        user: &str,
        res: &config::Resource,
    ) -> Result<ClientSession, UpstreamError> {
        let Some(sn) = self.snapshot() else {
            return Err(UpstreamError::Off);
        };
        if sn.err.is_some() || sn.file.is_none() {
            return Err(UpstreamError::Off);
        }
        let l = {
            let Some(cur) = lookup_url(&sn, &res.url) else {
                return Err(UpstreamError::NotAllowed);
            };
            if cur.kind != KIND_COMPANION || !cur.member(user, self.now()) {
                return Err(UpstreamError::NotAllowed);
            }
            let k = Key {
                user: user.to_string(),
                url: cur.url.clone(),
            };
            self.link_for(&k, &cur, None)
        };
        drop(sn);
        l.session(ctx).await.map_err(UpstreamError::Link)
    }
}

/// `weak.upgrade()` as a bridge.
pub(crate) fn upgrade(w: &Weak<Inner>) -> Option<Bridge> {
    w.upgrade().map(Bridge)
}
