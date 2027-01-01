//! upstream.go: a link is one upstream SDK client session for a person on
//! a companion. A downstream session on 2025-06-18 / 2025-11-25 gets its
//! own link (contract §15.5: the gate's session id maps to (person,
//! resource, upstream session)), so the companion's in-band requests
//! reach exactly that session. Sessionless 2026-07-28 clients share one
//! pooled link per (person, resource) (the pool is the bridge's, Task 17).
//!
//! Go's `link.session(ctx)` is [`Link::session`]; the link's Bridge
//! fields are [`LinkDeps`].

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use gocompat::gotime::Time;
use tokio::sync::Mutex as AsyncMutex;

use super::identity::{
    lookup_url, Clock, IdentityError, IdentityTransport, MintGate, SnapshotSource, TransportOpts,
};
use super::policy::{fold, url_elicitation_allowed, valid_tool_name};
use crate::config::{Res, Resource, Snapshot, SUPPORTED_PROTOCOLS};
use crate::limits::Pool;
use crate::mcpsdk::client::{
    self, Client, ClientError, ClientOptions, ClientSession, Ctx, ElicitationCapabilities,
    ListParams, SUPPORTED_PROTOCOL_VERSIONS,
};
use crate::mcpsdk::protocol::ToolAnnotationsFields;
use crate::mcpsdk::protocol::{ElicitParams, ElicitResult, Implementation, Tool, ToolAnnotations};
use crate::mcpsdk::server::{self, RpcError, CODE_METHOD_NOT_FOUND};
use crate::mcpsdk::streamable_client::{BoxFuture, Keep, RoundTrip, Transport};

/// `elicitWait`: the bound on an elicitation relayed downstream (M6).
pub const ELICIT_WAIT: Duration = Duration::from_secs(60);
/// `maxDestructive`: destructive-tool names remembered per link.
pub const MAX_DESTRUCTIVE: usize = 10_000;
/// `maxToolPages`.
pub const MAX_TOOL_PAGES: usize = 100;
/// `errLinkClosed`'s text.
pub const ERR_LINK_CLOSED: &str = "upstream session closed";
/// `MethodCreateMessage`.
const METHOD_CREATE_MESSAGE: &str = "sampling/createMessage";
/// `MethodListRoots`.
const METHOD_LIST_ROOTS: &str = "roots/list";
/// `MethodElicit`.
const METHOD_ELICIT: &str = "elicitation/create";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `fingerprint`: what a pooled session depends on. A change closes it.
pub fn fingerprint(res: &Resource) -> String {
    let id = &res.identity;
    format!(
        "{}\0{}\0{}\0{}\0{}\0{}\0{}",
        res.upstream,
        id.mode,
        id.header,
        id.format,
        id.basic_user,
        id.secret_ref,
        upstream_version(res)
    )
}

/// `upstreamVersion`: the newest version in the companion's protocol
/// list that the gate supports (§15.3). Go compares the strings.
pub fn upstream_version(res: &Resource) -> String {
    let mut best = "";
    for v in res.protocol.as_slice() {
        if SUPPORTED_PROTOCOLS.contains(&v.as_str())
            && SUPPORTED_PROTOCOL_VERSIONS.contains(&v.as_str())
            && v.as_str() > best
        {
            best = v;
        }
    }
    best.to_string()
}

/// A link's access-log line (Go: the `Event` it emits): the decision on a
/// companion's in-band request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkEvent {
    pub user: String,
    pub client: String,
    pub resource: String,
    pub instance: String,
    pub companion: String,
    pub via: String,
    pub method: String,
    pub decision: String,
    pub request_id: String,
}

/// What a relayed elicitation gave.
#[derive(Debug)]
pub enum Asked {
    /// The person's answer.
    Answer(ElicitResult),
    /// No answer (refused, failed, timed out, cancelled): declined.
    Failed,
    /// Task 17W fix 1 (C-1): its write to the person stalled past
    /// WRITE_STALL. Go's relay is still blocked on that write and never
    /// answers the companion: neither does the gate.
    WriteTimedOut,
}

/// Where a link relays an in-band elicitation: the downstream session
/// (Go `*mcp.ServerSession.Elicit`; a trait so tests can stand in).
pub trait Downstream: Send + Sync + 'static {
    fn elicit<'a>(
        &'a self,
        ctx: &'a server::Ctx,
        params: &'a ElicitParams,
        timeout: Duration,
    ) -> BoxFuture<'a, Asked>;
}

impl Downstream for server::ServerSession {
    fn elicit<'a>(
        &'a self,
        ctx: &'a server::Ctx,
        params: &'a ElicitParams,
        timeout: Duration,
    ) -> BoxFuture<'a, Asked> {
        Box::pin(async move {
            match server::ServerSession::elicit_relayed(self, ctx, params, timeout).await {
                Ok(r) => Asked::Answer(r),
                Err(f) if f.write_timed_out => Asked::WriteTimedOut,
                Err(_) => Asked::Failed,
            }
        })
    }
}

/// What a link takes from its Bridge.
#[derive(Clone)]
pub struct LinkDeps {
    /// The base round trip under every identity transport.
    pub base: Arc<dyn RoundTrip>,
    pub snapshot: SnapshotSource,
    pub gate: Arc<MintGate>,
    pub now: Clock,
    /// `maxResult()`.
    pub max_result: u64,
    /// `timeout()`: the upstream connect's bound.
    pub timeout: Duration,
    /// `emit` (None = no events).
    pub on_event: Option<Arc<dyn Fn(LinkEvent) + Send + Sync>>,
    /// Go reads `maxResult()` (the event size) and `timeout()` again at
    /// every connect, from the current snapshot's limits (the identity
    /// transport keeps `max_result` from the link's creation). None =
    /// `max_result` and `timeout` above (tests).
    pub connect_limits: Option<Arc<dyn Fn() -> (u64, Duration) + Send + Sync>>,
    /// I3: the gate-wide pool the responses are charged to (None = none,
    /// tests).
    pub pool: Option<Pool>,
}

/// Why [`Link::session`] has no session.
#[derive(Debug)]
pub enum LinkError {
    /// `errLinkClosed`.
    Closed,
    /// An identity refusal (Ready, or no common protocol version).
    Identity(IdentityError),
    /// The SDK's connect failed (an identity refusal inside it is
    /// [`LinkError::identity`]).
    Client(ClientError),
}

impl LinkError {
    /// `errors.As(err, &*IdentityError)`.
    pub fn identity(&self) -> Option<&IdentityError> {
        match self {
            LinkError::Identity(e) => Some(e),
            LinkError::Client(e) => e.find_cause::<IdentityError>(),
            LinkError::Closed => None,
        }
    }

    /// The client's tools-cache refusal (Task 17's business: not a link
    /// failure).
    pub fn is_tools_cache(&self) -> bool {
        matches!(self, LinkError::Client(e) if e.is_tools_cache())
    }

    /// `err.Error()`.
    pub fn text(&self) -> String {
        match self {
            LinkError::Closed => ERR_LINK_CLOSED.to_string(),
            LinkError::Identity(e) => e.message.clone(),
            LinkError::Client(e) => e.text(),
        }
    }
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

/// `inflight`: one downstream request: its context, and the AI client
/// and gate request id its side-channel lines carry (final review M8).
struct Inflight {
    id: u64,
    ctx: server::Ctx,
    client: String,
    request_id: String,
    /// Task 17W: the request's upstream claim, given at [`Link::enter`]
    /// (fix 1, C-1: never an entry without it).
    claim: Option<crate::drain::Claim>,
}

#[derive(Default)]
struct State {
    cs: Option<ClientSession>,
    closed: bool,
    /// In-flight downstream requests, newest last.
    active: Vec<Inflight>,
    last_use: Option<Time>,
}

impl Ann {
    /// `resetAnnotations` (`annLoaded = false`), plus fix round 5's epoch.
    fn reset(&mut self) {
        self.loaded = false;
        self.epoch = self.epoch.wrapping_add(1);
    }
}

#[derive(Default)]
struct Ann {
    loaded: bool,
    /// Fix round 5 (re-review 4's I1-r4): bumped by every reset (a
    /// session drop, a list_changed, `reset_annotations`); a load that
    /// started under an older epoch never marks the list loaded.
    epoch: u64,
    /// Folded name → ever annotated destructive (sticky).
    destructive: std::collections::HashSet<Vec<u8>>,
    /// The cap was hit: every call through this link is refused.
    full: bool,
}

struct LinkInner {
    deps: LinkDeps,
    user: String,
    url: String,
    fp: String,
    idt: IdentityTransport,
    endpoint: String,
    ss: Option<Arc<dyn Downstream>>,
    want: String,
    connect: AsyncMutex<()>,
    st: Mutex<State>,
    ann: Mutex<Ann>,
    too_large: Arc<AtomicBool>,
    next_inflight: AtomicU64,
}

/// `link`.
#[derive(Clone)]
pub struct Link(Arc<LinkInner>);

impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link")
            .field("user", &self.0.user)
            .field("url", &self.0.url)
            .finish_non_exhaustive()
    }
}

/// Removes its in-flight request when dropped (Go: `enter`'s func).
pub struct Entered {
    link: Weak<LinkInner>,
    id: u64,
}

impl Drop for Entered {
    fn drop(&mut self) {
        if let Some(l) = self.link.upgrade() {
            let now = (l.deps.now)();
            let mut st = lock(&l.st);
            st.active.retain(|a| a.id != self.id);
            st.last_use = Some(now);
        }
    }
}

impl Link {
    /// `newLink`: for (user, res), downstream `ss` (None = pooled).
    pub fn new(deps: LinkDeps, user: &str, res: &Res<'_>, ss: Option<Arc<dyn Downstream>>) -> Link {
        let too_large = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&too_large);
        let idt = IdentityTransport::new(TransportOpts {
            pool: deps.pool.clone(),
            base: Arc::clone(&deps.base),
            snapshot: Arc::clone(&deps.snapshot),
            resource_url: res.url.clone(),
            upstream: res.upstream.clone(),
            user: user.to_string(),
            gate: Arc::clone(&deps.gate),
            now: Arc::clone(&deps.now),
            max_bytes: deps.max_result,
            too_large: Some(Arc::new(move || flag.store(true, Ordering::SeqCst))),
        });
        let endpoint = gocompat::url::parse(res.upstream.as_bytes())
            .map(|u| String::from_utf8_lossy(&u.string()).into_owned())
            .unwrap_or_default();
        let now = (deps.now)();
        Link(Arc::new(LinkInner {
            user: user.to_string(),
            url: res.url.clone(),
            fp: fingerprint(res),
            idt,
            endpoint,
            ss,
            want: upstream_version(res),
            connect: AsyncMutex::new(()),
            st: Mutex::new(State {
                last_use: Some(now),
                ..State::default()
            }),
            ann: Mutex::new(Ann::default()),
            too_large,
            next_inflight: AtomicU64::new(1),
            deps,
        }))
    }

    /// The resource's fingerprint at creation.
    pub fn fingerprint(&self) -> &str {
        &self.0.fp
    }

    /// The protocol version spoken upstream.
    pub fn version(&self) -> &str {
        &self.0.want
    }

    /// The identity transport (Ready, the DELETE identity).
    pub fn transport(&self) -> &IdentityTransport {
        &self.0.idt
    }

    /// Go `l.tooLarge.Swap(false)`: whether a response through this link
    /// exceeded the result limit since the last take, cleared in the same
    /// atomic step (a flag set meanwhile is never lost).
    pub fn take_too_large(&self) -> bool {
        self.0.too_large.swap(false, Ordering::SeqCst)
    }

    /// When the link was last used.
    pub fn last_use(&self) -> Option<Time> {
        lock(&self.0.st).last_use
    }

    /// Reconcile's idle test, under one lock as Go's: the last use when no
    /// downstream request is in flight (None = busy).
    pub fn idle_since(&self) -> Option<Time> {
        let st = lock(&self.0.st);
        if st.active.is_empty() {
            st.last_use
        } else {
            None
        }
    }

    /// `session`: connects on first use (identity first: never
    /// anonymous).
    pub async fn session(&self, ctx: &Ctx) -> Result<ClientSession, LinkError> {
        let l = &self.0;
        let _g = l.connect.lock().await;
        let cs = {
            let now = (l.deps.now)();
            let mut st = lock(&l.st);
            if st.closed {
                return Err(LinkError::Closed);
            }
            st.last_use = Some(now);
            st.cs.clone()
        };
        // Fix round 3: a session whose channel ended is never handed out
        // (the hook drops it as it ends; this covers the moment between).
        let cs = match cs {
            Some(c) if c.deaf() => {
                self.broken(&c);
                None
            }
            c => c,
        };
        l.idt.ready(ctx).await.map_err(LinkError::Identity)?;
        if let Some(cs) = cs {
            return Ok(cs);
        }
        if l.want.is_empty() {
            return Err(LinkError::Identity(IdentityError {
                reason: "protocol",
                message: "no common protocol version with this app".to_string(),
                tool: false,
            }));
        }
        let client = self.client();
        let (max_result, timeout) = match &l.deps.connect_limits {
            Some(f) => f(),
            None => (l.deps.max_result, l.deps.timeout),
        };
        let max_event = usize::try_from(max_result.saturating_add(1 << 20)).unwrap_or(usize::MAX);
        let tr = Transport::with_round_trip(&l.endpoint, Arc::new(l.idt.clone()), max_event);
        let cctx = ctx.clone().with_timeout(timeout);
        let cs = client
            .connect(&cctx, &tr, &l.want)
            .await
            .map_err(LinkError::Client)?;
        let closed = {
            let mut st = lock(&l.st);
            if st.closed {
                true
            } else {
                st.cs = Some(cs.clone());
                false
            }
        };
        if closed {
            if let Some(h) = self.drop_session(Some(&cs), false) {
                let _ = h.await;
            }
            return Err(LinkError::Closed);
        }
        Ok(cs)
    }

    fn client(&self) -> Client {
        let weak = Arc::downgrade(&self.0);
        let (w1, w2, w3, w4) = (weak.clone(), weak.clone(), weak.clone(), weak);
        let handler: client::ElicitationHandler = Arc::new(move |_ctx, params| {
            let w = w1.clone();
            Box::pin(async move {
                let Some(l) = w.upgrade() else {
                    return Ok(decline());
                };
                Link(l)
                    .relay_elicit(params)
                    .await
                    .ok_or_else(server::RpcError::unanswered)
            })
        });
        Client::new(
            Implementation {
                name: "portcullis-mcp-gate".to_string(),
                version: "1".to_string(),
                ..Implementation::default()
            },
            ClientOptions {
                // No sampling or roots capability: a companion never
                // drives the person's model or sees their files (§15.5).
                capabilities: client::ClientCapabilities {
                    elicitation: Some(ElicitationCapabilities {
                        form: true,
                        url: true,
                    }),
                },
                elicitation_handler: Some(handler),
                on_tool_list_changed: Some(Arc::new(move || {
                    if let Some(l) = w2.upgrade() {
                        lock(&l.ann).reset();
                    }
                })),
                middleware: Some(Arc::new(move |method: &str| match w3.upgrade() {
                    Some(l) => Link(l).decline_method(method),
                    None => decline_rpc(method),
                })),
                on_channel_end: Some(Arc::new(move || {
                    if let Some(l) = w4.upgrade() {
                        Link(l).channel_ended();
                    }
                })),
            },
        )
    }

    /// `declineMiddleware`: refuses sampling and roots from the companion
    /// (the gate declares neither capability; a companion asking anyway
    /// is logged). `None` = go-sdk's own handler.
    pub fn decline_method(&self, method: &str) -> Option<RpcError> {
        let decision = match method {
            METHOD_CREATE_MESSAGE => "deny:sampling",
            METHOD_LIST_ROOTS => "deny:roots",
            _ => return None,
        };
        self.event(method, decision);
        decline_rpc(method)
    }

    /// `close`: ends the upstream session (DELETE for a stateful one).
    pub async fn close(&self) {
        if let Some(h) = self.drop_session(None, true) {
            let _ = h.await;
        }
    }

    /// Fix round 3 (main's ruling, the review's C1 / I1): a session serves
    /// tools/call only while its list_changed channel is live. Once the
    /// current session's channel ends on a healthy connection, it is
    /// dropped ([`Link::drop_session`]); the next call connects and lists
    /// again. A failed connection is left to fail its next call as Go's
    /// does (`failure()` → `broken`).
    fn channel_ended(&self) {
        let cs = lock(&self.0.st).cs.clone();
        if let Some(cs) = cs.filter(ClientSession::deaf) {
            self.broken(&cs);
        }
    }

    /// `broken`: drops a failed upstream session so the next call
    /// reconnects; the old one is closed in the background
    /// ([`Link::drop_session`], which also resets the annotations: Go's
    /// `broken` keeps them, upstream.go:141-150; main's ruling R2 resets
    /// them on every drop).
    pub fn broken(&self, cs: &ClientSession) {
        let _ = self.drop_session(Some(cs), false);
    }

    /// Fix round 4 (main's rulings R2 and "one drop function"): the ONE
    /// place a session leaves the link. Every drop, whatever caused it,
    /// resets the link's annotations (the next call lists the tools
    /// again), then takes the session from the link (`which`: that
    /// session, only while it is still the current one; `None`: the
    /// current one), marks the link closed for [`Link::close`], and
    /// closes the session (go-sdk's Close) on its own task, whose handle
    /// a caller may wait for. A `which` that is no longer current is
    /// closed all the same. Nothing else takes, replaces or closes a
    /// link's session (held by tests/bridge_drop_source.rs).
    fn drop_session(
        &self,
        which: Option<&ClientSession>,
        close_link: bool,
    ) -> Option<tokio::task::JoinHandle<()>> {
        lock(&self.0.ann).reset();
        let old = {
            let mut st = lock(&self.0.st);
            if close_link {
                st.closed = true;
            }
            match which {
                None => st.cs.take(),
                Some(cs) => match &st.cs {
                    Some(c) if c.same(cs) => st.cs.take(),
                    _ => None,
                },
            }
        };
        let cs = old.or_else(|| which.cloned())?;
        Some(tokio::spawn(async move {
            // The one reviewed close of a link's session (clippy.toml).
            #[allow(clippy::disallowed_methods)]
            let _ = cs.close().await;
        }))
    }

    pub fn is_closed(&self) -> bool {
        lock(&self.0.st).closed
    }

    /// `enter`: records an in-flight downstream request; in-band requests
    /// from the companion go to the newest one (its own response stream).
    /// `claim` = the request's upstream claim (Task 17W: a relayed
    /// request of a cut one is never answered).
    pub fn enter(
        &self,
        ctx: &server::Ctx,
        client: &str,
        request_id: &str,
        claim: Option<&crate::drain::Claim>,
    ) -> Entered {
        let id = self.0.next_inflight.fetch_add(1, Ordering::SeqCst);
        let now = (self.0.deps.now)();
        let mut st = lock(&self.0.st);
        st.active.push(Inflight {
            id,
            ctx: ctx.clone(),
            client: client.to_string(),
            request_id: request_id.to_string(),
            claim: claim.cloned(),
        });
        st.last_use = Some(now);
        Entered {
            link: Arc::downgrade(&self.0),
            id,
        }
    }

    /// `downstream`: the session and the newest in-flight request's
    /// context.
    fn downstream(
        &self,
    ) -> Option<(
        Arc<dyn Downstream>,
        server::Ctx,
        Option<crate::drain::Claim>,
    )> {
        let st = lock(&self.0.st);
        let ss = self.0.ss.as_ref()?;
        let last = st.active.last()?;
        Some((Arc::clone(ss), last.ctx.clone(), last.claim.clone()))
    }

    fn snapshot(&self) -> Option<Arc<Snapshot>> {
        (self.0.deps.snapshot)()
    }

    /// `event`.
    fn event(&self, method: &str, decision: &str) {
        let sn = self.snapshot();
        let res = sn
            .as_ref()
            .filter(|s| s.err.is_none() && s.file.is_some())
            .and_then(|s| lookup_url(s, &self.0.url));
        let mut e = LinkEvent {
            user: self.0.user.clone(),
            resource: self.0.url.clone(),
            via: "direct".to_string(),
            method: method.to_string(),
            decision: decision.to_string(),
            ..LinkEvent::default()
        };
        {
            let st = lock(&self.0.st);
            if let Some(a) = st.active.last() {
                e.client = a.client.clone();
                e.request_id = a.request_id.clone();
            }
        }
        if let Some(r) = res {
            e.instance = r.instance.clone();
            e.companion = r.companion.clone();
        }
        if let Some(f) = &self.0.deps.on_event {
            f(e);
        }
    }

    /// `screenElicit`: form mode is passed through; URL mode only to the
    /// resource's own hosts or people.<main domain> (G54). False for a
    /// refused one.
    pub fn screen_elicit(&self, p: &ElicitParams) -> bool {
        match p.inferred_mode() {
            "form" => p.url.is_empty(),
            "url" => {
                let sn = self.snapshot();
                let ok = sn.as_ref().is_some_and(|s| {
                    if s.err.is_some() {
                        return false;
                    }
                    let Some(f) = s.file.as_ref() else {
                        return false;
                    };
                    lookup_url(s, &self.0.url).is_some_and(|res| {
                        url_elicitation_allowed(res.hosts.as_slice(), &f.file().main_domain, &p.url)
                    })
                });
                if !ok {
                    self.event(METHOD_ELICIT, "deny:url_elicitation");
                }
                ok
            }
            _ => {
                self.event(METHOD_ELICIT, "deny:elicitation");
                false
            }
        }
    }

    /// `elicit`: an in-band elicitation/create from a 2025-x companion
    /// (a cut request's [`Link::relay_elicit`] declines here).
    pub async fn elicit(&self, params: ElicitParams) -> ElicitResult {
        self.relay_elicit(params).await.unwrap_or_else(decline)
    }

    /// [`Link::elicit`] as the client's handler runs it. None (Task 17W):
    /// never answered. Its own write to the person stalled past
    /// WRITE_STALL ([`Asked::WriteTimedOut`], fix 1 C-1: whatever the
    /// claim), or the downstream request it went to was cut (another of
    /// its writes stalled): Go's relay is still blocked on that write and
    /// never answers.
    pub(crate) async fn relay_elicit(&self, params: ElicitParams) -> Option<ElicitResult> {
        if !self.screen_elicit(&params) {
            return Some(decline());
        }
        // Nobody to ask: a sessionless client or no call in flight.
        let Some((ss, dctx, claim)) = self.downstream() else {
            return Some(decline());
        };
        match ss.elicit(&dctx, &params, ELICIT_WAIT).await {
            Asked::Answer(r) => Some(r),
            Asked::WriteTimedOut => None,
            Asked::Failed if claim.as_ref().is_some_and(crate::drain::Claim::is_cut) => None,
            Asked::Failed => Some(decline()),
        }
    }

    // ---- annotations (G23): the gate's own cached tools/list per link

    /// `recordTools`.
    pub fn record_tools(&self, tools: &[Option<Tool>]) {
        let mut a = lock(&self.0.ann);
        for t in tools.iter().flatten() {
            let destructive = t
                .annotations
                .as_ref()
                .is_some_and(|x| x.0.destructive_hint == Some(true));
            if !valid_tool_name(&t.name) || !destructive {
                continue;
            }
            let n = fold(&t.name);
            if a.destructive.contains(&n) {
                continue;
            }
            if a.destructive.len() >= MAX_DESTRUCTIVE {
                a.full = true; // can't remember it: fail closed
                continue;
            }
            a.destructive.insert(n);
        }
    }

    /// `annotation`: what the gate knows about the tool's
    /// destructiveness, fetched first when the link has no list yet. A
    /// fetch failure fails the call (closed); a tool missing from the
    /// list has no annotation. `cs` is the link's session (bridge.go
    /// passes `l.session()`'s, never nil).
    pub async fn annotation(
        &self,
        ctx: &Ctx,
        cs: &ClientSession,
        tool: &str,
    ) -> Result<Option<ToolAnnotations>, AnnotationError> {
        let (loaded, epoch) = {
            let a = lock(&self.0.ann);
            (a.loaded, a.epoch)
        };
        if !loaded {
            let mut cursor = String::new();
            let mut i = 0usize;
            loop {
                if i == MAX_TOOL_PAGES {
                    return Err(AnnotationError::TooManyPages);
                }
                i = i.saturating_add(1);
                // I3: a page is charged only while it is read here: it
                // never becomes the answer (its lease drops with `page`).
                // Task 17W fix 3 (m-1): the gate's own request, not the
                // call's: it never marks a cut call forwarded.
                let page = ctx.clone().with_keep(Keep::default()).without_call_status();
                let r = cs
                    .list_tools(
                        &page,
                        &ListParams {
                            cursor: cursor.clone(),
                            ..ListParams::default()
                        },
                    )
                    .await
                    .map_err(AnnotationError::Client)?;
                self.record_tools(r.tools.as_slice());
                if r.next_cursor.is_empty() {
                    break;
                }
                cursor = r.next_cursor.clone();
            }
            // Fix round 5 (I1-r4): a reset while these pages were read (a
            // drop of this session, a list_changed) leaves the list
            // unloaded, so the next call lists again on its own session.
            // The pages are still recorded above: the destructive set is
            // additive and sticky (fail closed), and this call judges by
            // them as Go's does (skipping them could forward a call Go
            // asks for). Fix round 6 (m14): and only while `cs` is still
            // the link's current session. Checked before the epoch:
            // drop_session resets (the epoch) before it takes the session,
            // so a drop racing these two checks is seen by one of them.
            let current = lock(&self.0.st).cs.as_ref().is_some_and(|c| c.same(cs));
            let mut a = lock(&self.0.ann);
            if current && a.epoch == epoch {
                a.loaded = true;
            }
        }
        let a = lock(&self.0.ann);
        if a.full {
            return Err(AnnotationError::Identity(IdentityError {
                reason: "too_many_tools",
                message: "this app lists more tools than Portcullis can check".to_string(),
                tool: true,
            }));
        }
        if a.destructive.contains(&fold(tool)) {
            return Ok(Some(ToolAnnotations(ToolAnnotationsFields {
                destructive_hint: Some(true),
                ..ToolAnnotationsFields::default()
            })));
        }
        Ok(None)
    }

    /// `resetAnnotations`.
    pub fn reset_annotations(&self) {
        lock(&self.0.ann).reset();
    }

    /// The destructive names remembered (tests).
    pub fn destructive_len(&self) -> usize {
        lock(&self.0.ann).destructive.len()
    }

    /// Go's test `annLoaded: true`.
    #[cfg(feature = "test-hooks")]
    pub fn set_annotations_loaded(&self) {
        lock(&self.0.ann).loaded = true;
    }
}

/// Why [`Link::annotation`] has no answer.
#[derive(Debug)]
pub enum AnnotationError {
    /// "too many tool pages".
    TooManyPages,
    /// The link's annotation cap was hit (`too_many_tools`).
    Identity(IdentityError),
    /// ListTools failed (a tools-cache refusal stays distinguishable:
    /// [`ClientError::is_tools_cache`]).
    Client(ClientError),
}

impl AnnotationError {
    /// The client's tools-cache refusal (Task 17's `deny:tools_cache`).
    pub fn is_tools_cache(&self) -> bool {
        matches!(self, AnnotationError::Client(e) if e.is_tools_cache())
    }

    pub fn text(&self) -> String {
        match self {
            AnnotationError::TooManyPages => "too many tool pages".to_string(),
            AnnotationError::Identity(e) => e.message.clone(),
            AnnotationError::Client(e) => e.text(),
        }
    }
}

/// The decline middleware's answer (a link already gone still declines).
fn decline_rpc(method: &str) -> Option<RpcError> {
    matches!(method, METHOD_CREATE_MESSAGE | METHOD_LIST_ROOTS)
        .then(|| RpcError::wire(CODE_METHOD_NOT_FOUND, "declined by Portcullis"))
}

/// `decline`.
fn decline() -> ElicitResult {
    ElicitResult {
        action: "decline".to_string(),
        ..ElicitResult::default()
    }
}
