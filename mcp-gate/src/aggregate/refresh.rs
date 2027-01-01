//! aggregate.go `fresh`, `ensure`, `refresh`, `list`, `listPeople`,
//! `sync*`: the person's lists, fanned out to at most four upstreams at
//! once within the list timeout, cached per entry, and the SDK registry
//! changed only where something changed (so `list_changed` means a
//! change).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use gocompat::json::{self, GoDecode, GoEncode, GoMap};
use gocompat::strconv;

use super::{
    build_table, lock, same_snapshot, usable, warn_dropped, Aggregate, EKey, Entry, Ident, Item,
    Target, MAX_FANOUT, MAX_ITEMS, MAX_PAGES,
};
use crate::bridge::{rpc_error, sub_ns, Event, Via};
use crate::canon::CanonArgs;
use crate::config::{self, Resource, Snapshot};
use crate::mcpsdk::client::{ClientError, Ctx as ClientCtx, ListParams};
use crate::mcpsdk::protocol::{self, Prompt, Resource as PResource, Tool};
use crate::mcpsdk::server::{
    self, Decoded, PromptHandler, Request, ResourceHandler, RpcError, ServerResult, ToolHandler,
    CODE_INTERNAL,
};
use crate::mcpsdk::streamable_client::Keep;
use crate::portcullis::PeopleError;

/// `upstream`: one resource the person reaches through the aggregate.
#[derive(Clone, Debug)]
pub(crate) struct Upstream {
    /// The snapshot's own resource, shared (never a copy of its roster).
    pub(crate) res: Arc<Resource>,
    pub(crate) prefix: String,
    pub(crate) people: bool,
}

impl Upstream {
    pub(crate) fn label(&self) -> &str {
        &self.res.label
    }
}

/// `listing`: what one upstream offers. Go's nil slices: the tools and a
/// companion's resources / prompts are nil when empty (appended to nil);
/// the people resource's resources / prompts are the Hub's own slices.
#[derive(Default)]
pub(crate) struct Listing {
    tools: Vec<Tool>,
    resources: Vec<PResource>,
    res_nil: bool,
    prompts: Vec<Prompt>,
    prompts_nil: bool,
}

/// Why one upstream's listing failed (Go's `listing.err`).
pub(crate) enum ListErr {
    /// `context.Canceled` (never logged).
    Canceled,
    /// `context.DeadlineExceeded`.
    Deadline,
    /// `errTooBig`.
    TooBig,
    /// `errRateLimited`.
    RateLimited,
    /// "not a tools list".
    NotList,
    /// A `null` list item: Go dereferences it (a panic); here the
    /// upstream drops out (item to rule).
    NilItem,
    /// A list task that ended without an answer.
    Internal,
    /// The bridge's error.
    Forward(RpcError),
    /// `Portcullis.People`'s error.
    People(PeopleError),
    /// The people client's error.
    Client(ClientError),
    /// I3: one of the people list's responses found no room in the pool.
    Budget,
}

impl ListErr {
    /// Go's `%v` of the error (E10: upstream text quoted and clipped).
    fn log_text(&self) -> String {
        match self {
            ListErr::Canceled => "context canceled".to_string(),
            ListErr::Deadline => "context deadline exceeded".to_string(),
            ListErr::TooBig => "lists too much".to_string(),
            ListErr::RateLimited => "rate limited".to_string(),
            ListErr::NotList => "not a tools list".to_string(),
            ListErr::NilItem => "a list item is null".to_string(),
            ListErr::Internal => "internal error".to_string(),
            ListErr::Forward(e) => protocol::quote_clipped(&e.message),
            ListErr::People(e) => e.log.clone(),
            ListErr::Client(e) => e.log_text(),
            ListErr::Budget => crate::bridge::identity::ERR_RESULT_BUDGET.to_string(),
        }
    }
}

/// `encodedSize` of a Go slice of the items (`json.Marshal`, HTML
/// escaping): `null` when nil.
fn slice_size<T: GoEncode>(items: &[T], nil: bool) -> usize {
    if nil {
        return 4;
    }
    let mut n: usize = 2;
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            n = n.saturating_add(1);
        }
        n = n.saturating_add(json::marshal(it).len());
    }
    n
}

/// A copy of a decoded value (Go's struct copy): its encoding decoded
/// again.
fn copy_of<T: GoEncode + GoDecode + Default>(v: &T) -> Option<T> {
    let b = json::marshal_no_html(v);
    let mut out = T::default();
    protocol::sdk_unmarshal(&b, &mut out).ok().map(|()| out)
}

/// One list item of the bridge's answer, decoded back.
fn decode_item<T: GoDecode + Default>(b: &[u8]) -> Result<Option<T>, ListErr> {
    let mut out: Option<T> = None;
    protocol::sdk_unmarshal(b, &mut out).map_err(|_| ListErr::Internal)?;
    Ok(out)
}

/// `sizer`: one upstream's listing bounded as it is read, page by page:
/// its own encoded size and the refresh's running total.
pub(crate) struct Sizer {
    own: usize,
    total: Arc<AtomicI64>,
    max_own: usize,
    max_total: usize,
}

impl Sizer {
    fn add(&mut self, n: usize) -> bool {
        self.own = self.own.saturating_add(n);
        let n64 = i64::try_from(n).unwrap_or(i64::MAX);
        let t = self
            .total
            .fetch_add(n64, Ordering::SeqCst)
            .saturating_add(n64);
        self.own <= self.max_own && t <= i64::try_from(self.max_total).unwrap_or(i64::MAX)
    }
}

/// `capItems`.
fn cap_items<T>(mut v: Vec<T>) -> Vec<T> {
    v.truncate(MAX_ITEMS);
    v
}

/// `ListToolsParams{Cursor}` as go-sdk encodes it (`cursor,omitempty`).
fn list_params(cursor: &str) -> Vec<u8> {
    if cursor.is_empty() {
        return b"{}".to_vec();
    }
    let mut b = b"{\"cursor\":".to_vec();
    b.extend_from_slice(&json::marshal_no_html(&cursor.to_string()));
    b.push(b'}');
    b
}

fn not_routed_tool() -> ToolHandler {
    Arc::new(|_, _| Box::pin(async { Err(rpc_error(CODE_INTERNAL, "not routed")) }))
}

fn not_routed_prompt() -> PromptHandler {
    Arc::new(|_, _| Box::pin(async { Err(rpc_error(CODE_INTERNAL, "not routed")) }))
}

fn not_routed_resource() -> ResourceHandler {
    Arc::new(|_, _| Box::pin(async { Err(rpc_error(CODE_INTERNAL, "not routed")) }))
}

/// `objectSchema`: the SDK requires an input schema of type "object".
fn object_schema(t: &Tool) -> bool {
    match &t.input_schema.0 {
        json::Value::Object(m) => {
            matches!(m.get("type"), Some(json::Value::String(s)) if s == "object")
        }
        _ => false,
    }
}

fn nanos(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// The end of a refresh, run on drop: its list tasks' context cancelled
/// and the refresh's charges released (review m3: also when the refresh's
/// future is dropped before its end; Go's refresh always runs to its end).
struct RefreshEnd {
    lc: gocompat::http::server::Ctx,
    keep: Keep,
}

impl Drop for RefreshEnd {
    fn drop(&mut self) {
        self.lc.cancel();
        self.keep.release();
    }
}

impl Aggregate {
    /// `fresh`.
    fn fresh(&self, e: &Entry, sn: Option<&Arc<Snapshot>>, for_call: bool) -> bool {
        let st = lock(&e.st);
        let now = self.now();
        let ttl = nanos(self.0.cache_ttl);
        st.built
            && !st.stale
            && same_snapshot(st.sn.as_ref(), sn)
            && (for_call || st.built_at.is_some_and(|b| sub_ns(now, b) < ttl))
            // An expiring membership drops the cached lists.
            && st.expires_at.is_none_or(|x| now.before(x))
    }

    /// `ensure`: refreshes the person's tables when they are missing, from
    /// another snapshot, invalidated, or — for lists — older than the
    /// cache's TTL.
    pub(crate) async fn ensure(
        &self,
        ctx: &server::Ctx,
        e: &Arc<Entry>,
        req: &Request,
        id: &Ident,
        for_call: bool,
    ) {
        let sn = self.snapshot();
        if self.fresh(e, sn.as_ref(), for_call) {
            return;
        }
        let _g = e.refresh_mu.lock().await;
        let sn = self.snapshot();
        if self.fresh(e, sn.as_ref(), for_call) {
            return;
        }
        self.refresh(ctx, e, sn, req, id).await;
    }

    /// `eligible`: every resource the person reaches through the
    /// aggregate, in the file's order.
    fn eligible(&self, sn: Option<&Arc<Snapshot>>, k: &EKey) -> Vec<Upstream> {
        let Some(f) = usable(sn).and_then(|s| s.file.as_ref()) else {
            return Vec::new();
        };
        f.resources()
            .filter_map(|r| self.admit(Some(r), k).ok())
            .collect()
    }

    /// `callTimeout`.
    pub(crate) fn call_timeout(&self, sn: Option<&Arc<Snapshot>>) -> std::time::Duration {
        if !self.0.cfg.call_timeout.is_zero() {
            return self.0.cfg.call_timeout;
        }
        let s = sn
            .and_then(|s| s.file.as_ref())
            .map(|f| f.file().limits.upstream_timeout_s)
            .filter(|s| *s > 0)
            .unwrap_or(config::FIXED_UPSTREAM_TIMEOUT_S);
        std::time::Duration::from_secs(u64::try_from(s).unwrap_or(0))
    }

    /// `allow`: the upstream's per-resource limits.
    pub(crate) fn allow(&self, id: &Ident, url: &str, call: bool) -> bool {
        match &self.0.cfg.limits {
            None => true,
            Some(l) => l.allow(&id.key.user, url, call).is_ok(),
        }
    }

    /// `event`: the access-log line of an aggregate request on resource r.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn event(
        &self,
        id: &Ident,
        req: &Request,
        r: &Resource,
        method: &str,
        tool: &str,
        args: Option<CanonArgs>,
        decision: &str,
        status: i64,
        start: gocompat::gotime::Time,
    ) {
        let mut ev = Event {
            user: id.key.user.clone(),
            client: id.key.client.clone(),
            resource: r.url.clone(),
            via: "aggregate".to_string(),
            method: method.to_string(),
            tool: tool.to_string(),
            args,
            decision: decision.to_string(),
            request_id: super::serve::request_id(req),
            upstream_status: status,
            duration_ns: sub_ns(self.now(), start),
            ..Event::default()
        };
        if r.kind == config::KIND_COMPANION {
            ev.instance = r.instance.clone();
            ev.companion = r.companion.clone();
        }
        self.emit(ev);
    }

    /// `refresh`.
    async fn refresh(
        &self,
        ctx: &server::Ctx,
        e: &Arc<Entry>,
        sn: Option<Arc<Snapshot>>,
        req: &Request,
        id: &Ident,
    ) {
        let ups = self.eligible(sn.as_ref(), &e.key);
        let file_fan = usable(sn.as_ref())
            .and_then(|s| s.file.as_ref())
            .map_or(0, |f| f.file().limits.fanout);
        let fan = usize::try_from(file_fan)
            .ok()
            .filter(|f| *f > 0)
            .unwrap_or(1);
        // §15.9: at most 4, whatever the file says.
        let fan = fan.min(MAX_FANOUT);
        // `context.WithTimeout(ctx, ListTimeout)`: a child cancelled when
        // the refresh ends, and the fan-out's deadline.
        let lc = ctx.cancel.child();
        let now_i = tokio::time::Instant::now();
        let deadline = now_i.checked_add(self.0.list_timeout).unwrap_or(now_i);
        // I3: the list results' charges, dropped after the refresh.
        let keep = Keep::default();
        // However the refresh ends (its normal end, or this future dropped
        // mid-way): the list tasks are cancelled and the charges let go.
        let _end = RefreshEnd {
            lc: lc.clone(),
            keep: keep.clone(),
        };
        let running = Arc::new(AtomicI64::new(0));
        let sem = Arc::new(tokio::sync::Semaphore::new(fan));
        let mut handles = Vec::with_capacity(ups.len());
        for u in &ups {
            let (a, u, req, id) = (self.clone(), u.clone(), req.clone(), id.clone());
            let (lc, sem, running) = (lc.clone(), Arc::clone(&sem), Arc::clone(&running));
            let lctx = server::Ctx {
                cancel: lc.clone(),
                keep: keep.clone(),
                ..ctx.clone()
            };
            let (max_own, max_total) = (self.0.max_upstream, self.0.max_total);
            handles.push(tokio::spawn(async move {
                let end = |lc: gocompat::http::server::Ctx| async move {
                    tokio::select! {
                        () = lc.done() => ListErr::Canceled,
                        () = tokio::time::sleep_until(deadline) => ListErr::Deadline,
                    }
                };
                let permit = tokio::select! {
                    p = Arc::clone(&sem).acquire_owned() => p.ok(),
                    err = end(lc.clone()) => return Err(err),
                };
                let inner = tokio::spawn(async move {
                    let mut sz = Sizer {
                        own: 0,
                        total: running,
                        max_own,
                        max_total,
                    };
                    a.list_one(lctx, deadline, &u, &req, &id, &mut sz).await
                });
                // The whole fan-out's deadline: never waits past it. Biased:
                // the list's own forward shares this deadline, so once it
                // has passed, the fan-out's error wins over the list's
                // timeout text, as Go's outer select does (aggregate.go:641).
                let out = tokio::select! {
                    biased;
                    err = end(lc) => Err(err),
                    r = inner => r.unwrap_or(Err(ListErr::Internal)),
                };
                drop(permit);
                out
            }));
        }
        let mut results = Vec::with_capacity(handles.len());
        for h in handles {
            results.push(h.await.unwrap_or(Err(ListErr::Internal)));
        }

        // Size bounds, then names (G24).
        let mut down: Vec<String> = Vec::new();
        let mut total: usize = 0;
        let mut tool_items = Vec::new();
        let mut prompt_items = Vec::new();
        let mut tool_defs: BTreeMap<Target, Tool> = BTreeMap::new();
        let mut prompt_defs: BTreeMap<Target, Prompt> = BTreeMap::new();
        let mut res_by_uri: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut res_defs: BTreeMap<String, PResource> = BTreeMap::new();
        for (i, (u, r)) in ups.iter().zip(results).enumerate() {
            let r = r.and_then(|l| {
                let n = slice_size(&l.tools, l.tools.is_empty())
                    .saturating_add(slice_size(&l.resources, l.res_nil))
                    .saturating_add(slice_size(&l.prompts, l.prompts_nil));
                if n > self.0.max_upstream || total.saturating_add(n) > self.0.max_total {
                    Err(ListErr::TooBig)
                } else {
                    total = total.saturating_add(n);
                    Ok(l)
                }
            });
            let l = match r {
                Ok(l) => l,
                Err(err) => {
                    down.push(u.label().to_string());
                    if !matches!(err, ListErr::Canceled) {
                        self.log(&format!(
                            "mcp-gate: aggregate: {} for {}: {}",
                            u.res.url,
                            strconv::quote(&e.key.user),
                            err.log_text()
                        ));
                    }
                    continue;
                }
            };
            for t in l.tools {
                tool_items.push(Item {
                    prefix: u.prefix.clone(),
                    url: u.res.url.clone(),
                    name: t.name.clone(),
                });
                tool_defs.insert(
                    Target {
                        url: u.res.url.clone(),
                        name: t.name.clone(),
                    },
                    t,
                );
            }
            for p in l.prompts {
                prompt_items.push(Item {
                    prefix: u.prefix.clone(),
                    url: u.res.url.clone(),
                    name: p.name.clone(),
                });
                prompt_defs.insert(
                    Target {
                        url: u.res.url.clone(),
                        name: p.name.clone(),
                    },
                    p,
                );
            }
            for r in l.resources {
                res_by_uri.entry(r.uri.clone()).or_default().push(i);
                res_defs.insert(r.uri.clone(), r);
            }
        }
        down.sort();
        let (tools_b, dropped) = build_table(&tool_items);
        if let Some(l) = warn_dropped("tool", &dropped) {
            self.log(&l);
        }
        let (prompts_b, dropped) = build_table(&prompt_items);
        if let Some(l) = warn_dropped("prompt", &dropped) {
            self.log(&l);
        }
        // Tool names are ASCII (the tool alphabet and the instance id), so
        // the tool table's names are UTF-8. The prompt table stays Go's,
        // by bytes (I1): a cut name that isn't UTF-8 is registered and
        // listed under its bytes, as Go's server lists it, pruned with the
        // others, and no client name (a decoded JSON string is UTF-8) can
        // equal it, which is Go's `deny:unknown` for a prompts/get of it.
        let mut tools: BTreeMap<String, Target> = tools_b
            .iter()
            .filter_map(|(k, t)| String::from_utf8(k.clone()).ok().map(|k| (k, t.clone())))
            .collect();
        let mut resources: BTreeMap<String, Target> = BTreeMap::new();
        for (uri, idx) in &res_by_uri {
            if idx.len() > 1 {
                if let Some(l) = warn_dropped("resource", &[uri.as_bytes().to_vec()]) {
                    self.log(&l);
                }
                continue;
            }
            if let Some(u) = idx.first().and_then(|i| ups.get(*i)) {
                resources.insert(
                    uri.clone(),
                    Target {
                        url: u.res.url.clone(),
                        name: uri.clone(),
                    },
                );
            }
        }
        let prefix_of: BTreeMap<&str, String> = ups
            .iter()
            .map(|u| {
                (
                    u.res.url.as_str(),
                    format!("[{} · {}] ", u.res.label, u.res.host),
                )
            })
            .collect();
        let prefix = |url: &str| prefix_of.get(url).cloned().unwrap_or_default();

        // The registry: only what changed, so list_changed means a change.
        let mut want_tools = BTreeMap::new();
        for (name, t) in &tools {
            if let Some(mut def) = tool_defs.remove(t) {
                def.name = name.clone();
                def.description = format!("{}{}", prefix(&t.url), def.description);
                def.meta = GoMap(None);
                want_tools.insert(name.clone(), def);
            }
        }
        // Every name of Go's table, by its bytes (the name itself is set
        // by `add_prompt_as`).
        let mut want_prompts = BTreeMap::new();
        for (name, t) in &prompts_b {
            if let Some(mut def) = prompt_defs.remove(t) {
                def.description = format!("{}{}", prefix(&t.url), def.description);
                def.meta = GoMap(None);
                want_prompts.insert(name.clone(), def);
            }
        }
        let mut want_res = BTreeMap::new();
        for (uri, t) in &resources {
            if let Some(mut def) = res_defs.remove(uri) {
                def.description = format!("{}{}", prefix(&t.url), def.description);
                def.meta = GoMap(None);
                want_res.insert(uri.clone(), def);
            }
        }

        let now = self.now();
        let mut st = lock(&e.st);
        sync_tools(e, &mut st, want_tools, &mut tools);
        sync_prompts(e, &mut st, want_prompts);
        sync_resources(e, &mut st, want_res, &mut resources);
        st.tools = tools;
        st.prompts = prompts_b;
        st.resources = resources;
        st.down = down;
        st.sn = sn;
        st.built_at = Some(now);
        st.built = true;
        st.expires_at = None;
        for u in &ups {
            if let Some(at) = u.res.expiring.0.as_ref().and_then(|m| m.get(&e.key.user)) {
                if st.expires_at.is_none_or(|x| at.0.before(x)) {
                    st.expires_at = Some(at.0);
                }
            }
        }
        // A refresh cut short by the person's own request leaves the
        // tables usable but not cached.
        st.stale = ctx.cancel.is_done();
        drop(st);
        // `_end` cancels `lc` and releases `keep` here.
    }

    /// `list`: one upstream's tools, resources and prompts.
    async fn list_one(
        &self,
        ctx: server::Ctx,
        deadline: tokio::time::Instant,
        u: &Upstream,
        req: &Request,
        id: &Ident,
        sz: &mut Sizer,
    ) -> Result<Listing, ListErr> {
        if u.people {
            return self.list_people(ctx, deadline, u, req, id, sz).await;
        }
        let via = Via {
            user: id.key.user.clone(),
            bound: id.url.clone(),
        };
        // The upstream's per-resource limits (§15.9), once per refresh for
        // all three lists (final review M4).
        if !self.allow(id, &u.res.url, false) {
            self.event(
                id,
                req,
                &u.res,
                "tools/list",
                "",
                None,
                "rate_limited",
                0,
                self.now(),
            );
            return Err(ListErr::RateLimited);
        }
        let page_req = |cursor: &str| Request {
            params: Some(Arc::new(list_params(cursor))),
            decoded: Arc::new(Decoded::List {
                cursor: cursor.to_string(),
            }),
            ..req.clone()
        };
        let fwd = |method: &'static str, cursor: String| {
            let r = page_req(&cursor);
            let ctx = ctx.clone();
            let via = &via;
            async move {
                self.0
                    .cfg
                    .bridge
                    .forward_routed(ctx, Some(deadline), via, &u.res, method, r, None)
                    .await
            }
        };
        let mut l = Listing::default();
        let mut cursor = String::new();
        let mut page = 0;
        loop {
            if page == MAX_PAGES || l.tools.len() >= MAX_ITEMS {
                return Err(ListErr::TooBig);
            }
            let r = fwd("tools/list", cursor.clone())
                .await
                .map_err(ListErr::Forward)?;
            let Some(ServerResult::List(lt)) = r else {
                return Err(ListErr::NotList);
            };
            if lt.key != "tools" {
                return Err(ListErr::NotList);
            }
            let items: Vec<Option<Tool>> = lt
                .items
                .iter()
                .map(|b| decode_item(b))
                .collect::<Result<_, _>>()?;
            if !sz.add(slice_size(&items, lt.nil_items)) {
                return Err(ListErr::TooBig);
            }
            for t in items {
                l.tools.push(t.ok_or(ListErr::NilItem)?);
            }
            if lt.next_cursor.is_empty() {
                break;
            }
            cursor = lt.next_cursor;
            page = page.saturating_add(1);
        }
        // Resources and prompts: an upstream without them (or failing
        // them) still offers its tools.
        let mut cursor = String::new();
        let mut page = 0;
        while page < MAX_PAGES && l.resources.len() < MAX_ITEMS {
            let Ok(Some(ServerResult::List(lr))) = fwd("resources/list", cursor.clone()).await
            else {
                break;
            };
            if lr.key != "resources" {
                break;
            }
            #[cfg(feature = "test-hooks")]
            let lr = self.list_fault(&u.res.url, "resources/list", lr);
            let items: Vec<Option<PResource>> = lr
                .items
                .iter()
                .map(|b| decode_item(b))
                .collect::<Result<_, _>>()?;
            if !sz.add(slice_size(&items, lr.nil_items)) {
                return Err(ListErr::TooBig);
            }
            for r in items {
                l.resources.push(r.ok_or(ListErr::NilItem)?);
            }
            if lr.next_cursor.is_empty() {
                break;
            }
            cursor = lr.next_cursor;
            page = page.saturating_add(1);
        }
        let mut cursor = String::new();
        let mut page = 0;
        while page < MAX_PAGES && l.prompts.len() < MAX_ITEMS {
            let Ok(Some(ServerResult::List(lp))) = fwd("prompts/list", cursor.clone()).await else {
                break;
            };
            if lp.key != "prompts" {
                break;
            }
            #[cfg(feature = "test-hooks")]
            let lp = self.list_fault(&u.res.url, "prompts/list", lp);
            let items: Vec<Option<Prompt>> = lp
                .items
                .iter()
                .map(|b| decode_item(b))
                .collect::<Result<_, _>>()?;
            if !sz.add(slice_size(&items, lp.nil_items)) {
                return Err(ListErr::TooBig);
            }
            for p in items {
                l.prompts.push(p.ok_or(ListErr::NilItem)?);
            }
            if lp.next_cursor.is_empty() {
                break;
            }
            cursor = lp.next_cursor;
            page = page.saturating_add(1);
        }
        l.resources = cap_items(l.resources);
        l.prompts = cap_items(l.prompts);
        // Appended to Go's nil slices: nil when empty.
        l.res_nil = l.resources.is_empty();
        l.prompts_nil = l.prompts.is_empty();
        Ok(l)
    }

    /// Tests only: the injected fault of this list, taken by the real
    /// paths: Decode replaces the bridge's items with one that doesn't
    /// decode (`decode_item`'s `ListErr::Internal`); Panic unwinds the
    /// list task (its JoinError is `ListErr::Internal` too).
    #[cfg(feature = "test-hooks")]
    fn list_fault(
        &self,
        url: &str,
        method: &str,
        mut l: crate::mcpsdk::server::ListResult,
    ) -> crate::mcpsdk::server::ListResult {
        match self.0.cfg.list_fault.as_ref().and_then(|f| f(url, method)) {
            Some(super::ListFault::Decode) => {
                l.items = vec![Arc::new(b"{\"name\":".to_vec())];
                l
            }
            Some(super::ListFault::Panic) => {
                std::panic::resume_unwind(Box::new("injected list fault"))
            }
            None => l,
        }
    }

    /// `listPeople`: the people resource's lists through the gate's own
    /// client to the Hub (no delegate tool, G38).
    async fn list_people(
        &self,
        ctx: server::Ctx,
        deadline: tokio::time::Instant,
        u: &Upstream,
        req: &Request,
        id: &Ident,
        sz: &mut Sizer,
    ) -> Result<Listing, ListErr> {
        let Some(p) = self.0.cfg.portcullis.clone() else {
            return Err(ListErr::Internal);
        };
        // `detach`: the fan-out's cancellation and deadline; I3: the
        // person's share of the pool, the charges kept for the refresh.
        let (dctx, budget) = ClientCtx::from_cancel(ctx.cancel.clone())
            .with_deadline(deadline)
            .with_keep(ctx.keep.clone())
            .with_claim(self.0.cfg.bridge.claim(&ctx.cancel))
            .with_budget(Some(&id.key.user));
        let start = self.now();
        if !self.allow(id, &u.res.url, false) {
            self.event(
                id,
                req,
                &u.res,
                "tools/list",
                "",
                None,
                "rate_limited",
                0,
                start,
            );
            return Err(ListErr::RateLimited);
        }
        let cs = match p
            .people(&dctx, &id.key.user, &id.key.client, &u.res.url)
            .await
        {
            Ok(cs) => cs,
            Err(_) if budget.is_refused() => {
                self.event(
                    id,
                    req,
                    &u.res,
                    "tools/list",
                    "",
                    None,
                    "deny:result_budget",
                    0,
                    start,
                );
                return Err(ListErr::Budget);
            }
            Err(err) => {
                self.event(
                    id,
                    req,
                    &u.res,
                    "tools/list",
                    "",
                    None,
                    "deny:upstream",
                    0,
                    start,
                );
                return Err(ListErr::People(err));
            }
        };
        let refused = |method: &str, start| {
            self.event(
                id,
                req,
                &u.res,
                method,
                "",
                None,
                "deny:result_budget",
                200,
                start,
            );
            p.broken(&id.key.user, &cs);
            ListErr::Budget
        };
        let mut l = Listing::default();
        let mut cursor = String::new();
        let mut page = 0;
        loop {
            if page == MAX_PAGES || l.tools.len() >= MAX_ITEMS {
                return Err(ListErr::TooBig);
            }
            let start = self.now();
            let r = match cs
                .list_tools(
                    &dctx,
                    &ListParams {
                        cursor: cursor.clone(),
                        ..ListParams::default()
                    },
                )
                .await
            {
                Ok(r) if !budget.is_refused() => r,
                Ok(_) => return Err(refused("tools/list", start)),
                Err(_) if budget.is_refused() => return Err(refused("tools/list", start)),
                Err(err) => {
                    self.event(
                        id,
                        req,
                        &u.res,
                        "tools/list",
                        "",
                        None,
                        "deny:upstream",
                        502,
                        start,
                    );
                    p.broken(&id.key.user, &cs);
                    return Err(ListErr::Client(err));
                }
            };
            self.event(id, req, &u.res, "tools/list", "", None, "allow", 200, start);
            if !sz.add(json::marshal(&r.tools).len()) {
                return Err(ListErr::TooBig);
            }
            for t in r.tools.as_slice().iter().flatten() {
                if crate::bridge::policy::valid_tool_name(&t.name) && !super::is_delegate(&t.name) {
                    l.tools.push(copy_of(t).ok_or(ListErr::Internal)?);
                }
            }
            if r.next_cursor.is_empty() {
                break;
            }
            cursor = r.next_cursor.clone();
            page = page.saturating_add(1);
        }
        let caps = cs.initialize_result();
        let caps = caps.as_ref().and_then(|i| i.capabilities.as_ref());
        l.res_nil = true;
        l.prompts_nil = true;
        if caps.is_some_and(|c| c.resources.is_some()) {
            let start = self.now();
            match cs.list_resources(&dctx, &ListParams::default()).await {
                Ok(_) | Err(_) if budget.is_refused() => {
                    return Err(refused("resources/list", start));
                }
                Ok(r) => {
                    self.event(
                        id,
                        req,
                        &u.res,
                        "resources/list",
                        "",
                        None,
                        "allow",
                        200,
                        start,
                    );
                    if !sz.add(json::marshal(&r.resources).len()) {
                        return Err(ListErr::TooBig);
                    }
                    l.res_nil = r.resources.is_nil();
                    for x in cap_items(r.resources.as_slice().iter().collect()) {
                        let x = x.as_ref().ok_or(ListErr::NilItem)?;
                        l.resources.push(copy_of(x).ok_or(ListErr::Internal)?);
                    }
                }
                Err(_) => {}
            }
        }
        if caps.is_some_and(|c| c.prompts.is_some()) {
            let start = self.now();
            match cs.list_prompts(&dctx, &ListParams::default()).await {
                Ok(_) | Err(_) if budget.is_refused() => {
                    return Err(refused("prompts/list", start));
                }
                Ok(r) => {
                    self.event(
                        id,
                        req,
                        &u.res,
                        "prompts/list",
                        "",
                        None,
                        "allow",
                        200,
                        start,
                    );
                    if !sz.add(json::marshal(&r.prompts).len()) {
                        return Err(ListErr::TooBig);
                    }
                    l.prompts_nil = r.prompts.is_nil();
                    for x in cap_items(r.prompts.as_slice().iter().collect()) {
                        let x = x.as_ref().ok_or(ListErr::NilItem)?;
                        l.prompts.push(copy_of(x).ok_or(ListErr::Internal)?);
                    }
                }
                Err(_) => {}
            }
        }
        Ok(l)
    }
}

/// `syncTools` (the entry's lock held): remove what went, add what is new
/// or changed; a tool the SDK refuses leaves the table too.
fn sync_tools(
    e: &Entry,
    st: &mut super::EntrySt,
    want: BTreeMap<String, Tool>,
    tab: &mut BTreeMap<String, Target>,
) {
    let gone: Vec<String> = st
        .reg_tools
        .keys()
        .filter(|n| !want.contains_key(*n))
        .cloned()
        .collect();
    if !gone.is_empty() {
        e.server.remove_tools(&gone);
        for n in &gone {
            st.reg_tools.remove(n);
        }
    }
    for (name, t) in want {
        let enc = json::marshal_no_html(&t);
        if st.reg_tools.get(&name) == Some(&enc) {
            continue;
        }
        if !object_schema(&t) || e.server.add_tool(t, Some(not_routed_tool())).is_err() {
            tab.remove(&name);
            if st.reg_tools.remove(&name).is_some() {
                e.server.remove_tools(&[name.as_str()]);
            }
            continue;
        }
        st.reg_tools.insert(name, enc);
    }
}

/// `syncPrompts`.
fn sync_prompts(e: &Entry, st: &mut super::EntrySt, want: BTreeMap<Vec<u8>, Prompt>) {
    let gone: Vec<Vec<u8>> = st
        .reg_prompt
        .keys()
        .filter(|n| !want.contains_key(*n))
        .cloned()
        .collect();
    if !gone.is_empty() {
        e.server.remove_prompts(&gone);
        for n in &gone {
            st.reg_prompt.remove(n);
        }
    }
    for (name, mut p) in want {
        // Go's `encode(p)` with `p.Name` = the name: its JSON form.
        p.name = crate::mcpsdk::server::go_lossy(&name);
        let enc = json::marshal_no_html(&p);
        if st.reg_prompt.get(&name) == Some(&enc) {
            continue;
        }
        // AddPrompt never refuses; the prompt is kept under the name's
        // bytes, as go-sdk keeps it.
        e.server.add_prompt_as(&name, p, Some(not_routed_prompt()));
        st.reg_prompt.insert(name, enc);
    }
}

/// `syncResources`: a URI that isn't absolute (or that the SDK refuses)
/// leaves the table; the old registration stays, as Go's.
fn sync_resources(
    e: &Entry,
    st: &mut super::EntrySt,
    want: BTreeMap<String, PResource>,
    tab: &mut BTreeMap<String, Target>,
) {
    let gone: Vec<String> = st
        .reg_res
        .keys()
        .filter(|n| !want.contains_key(*n))
        .cloned()
        .collect();
    if !gone.is_empty() {
        e.server.remove_resources(&gone);
        for n in &gone {
            st.reg_res.remove(n);
        }
    }
    for (uri, r) in want {
        let enc = json::marshal_no_html(&r);
        if st.reg_res.get(&uri) == Some(&enc) {
            continue;
        }
        let abs = gocompat::url::parse(uri.as_bytes()).is_ok_and(|u| u.is_abs());
        if !abs
            || e.server
                .add_resource(r, Some(not_routed_resource()))
                .is_err()
        {
            tab.remove(&uri);
            continue;
        }
        st.reg_res.insert(uri, enc);
    }
}
