//! bridge.go `middleware`, `Forward`, `forward`, `refusal`: the server
//! side. Nothing the client sends is copied upstream: the upstream
//! request is the gate's own SDK client's, and a tools/call's arguments
//! are its canonical bytes from here on (Review Focus 3).

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use super::dispatch::{self, CallP, Cursors, LIST_METHODS};
use super::failure::Fail;
use super::identity::lookup_url;
use super::policy::{call_decision, Policy};
use super::serve::{upgrade, Bridge, Inner, Key};
use super::{rpc_error, Event, MAX_INPUT_REQUESTS, REQUEST_ID_HEADER};
use crate::canon;
use crate::config::{Resource, KIND_COMPANION};
use crate::mcpsdk::client::Ctx as ClientCtx;
use crate::mcpsdk::params::{self, CallToolParamsRaw, InputResponse};
use crate::mcpsdk::server::{
    self, HandlerResult, Middleware, Request, CODE_INTERNAL, CODE_INVALID_PARAMS,
    CODE_METHOD_NOT_FOUND,
};

/// `route`: how a request reaches forward.
#[derive(Debug, Clone)]
pub(crate) struct Route {
    /// "direct" or "aggregate".
    pub(crate) via: &'static str,
    /// The TokenInfo.UserID the downstream session must carry.
    pub(crate) bound: String,
    /// The aggregate's (Task 18): the deadline of its whole fan-out (Go's
    /// `context.WithTimeout(ctx, ListTimeout)`, kept by `detach`); None
    /// for every other request.
    pub(crate) deadline: Option<tokio::time::Instant>,
    /// The aggregate's (Task 18): the upstream's own name of the tool or
    /// prompt (Go's copy of the params with `Name` replaced); None = the
    /// params' own.
    pub(crate) name: Option<String>,
}

/// `Via`: the aggregate's request on one companion: `user` is the
/// person, `bound` the aggregate resource's URL their downstream session
/// is bound to.
#[derive(Debug, Clone, Default)]
pub struct Via {
    pub user: String,
    pub bound: String,
}

/// The seven forwarded methods.
const FORWARDED: &[&str] = &[
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
];

/// `middleware(k)`.
pub(crate) fn middleware(b: Weak<Inner>, k: Key) -> Middleware {
    Arc::new(move |ctx, method, req, next| {
        let (b, k) = (b.clone(), k.clone());
        Box::pin(async move {
            if FORWARDED.contains(&method.as_str()) {
                let Some(b) = upgrade(&b) else {
                    return Err(rpc_error(CODE_INTERNAL, "AI support for this app is off"));
                };
                let rt = Route {
                    via: "direct",
                    bound: format!("{}\0{}", k.user, k.url),
                    deadline: None,
                    name: None,
                };
                return b.forward_key(ctx, &k, &method, req, rt).await;
            }
            match method.as_str() {
                "completion/complete" | "resources/subscribe" | "resources/unsubscribe" => {
                    Err(server::RpcError::wire(
                        CODE_METHOD_NOT_FOUND,
                        "not supported through Portcullis",
                    ))
                }
                "initialize" => {
                    let ss = Arc::clone(&req.session);
                    let res = next(ctx, method, req).await;
                    if res.is_ok() && !ss.id().is_empty() {
                        if let Some(b) = upgrade(&b) {
                            // At most MAX_SESSIONS_PER_KEY live sessions
                            // per (person, resource): a new one evicts the
                            // oldest.
                            let victims = {
                                let mut st = super::serve::lock(&b.0.st);
                                b.track_locked(&mut st, &k, &ss)
                            };
                            b.evict(victims).await;
                        }
                    }
                    res
                }
                // ping, discover, notifications.
                _ => next(ctx, method, req).await,
            }
        })
    })
}

/// `clientOf`: the token's azp.
fn client_of(req: &Request) -> String {
    server::token_info(req)
        .and_then(|t| match t.extra.get("client") {
            Some(gocompat::json::Value::String(s)) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

/// `requestID`: the gate's id of the HTTP request carrying req.
fn request_id(req: &Request) -> String {
    req.extra
        .as_ref()
        .map(|e| String::from_utf8_lossy(e.header.get(REQUEST_ID_HEADER.as_bytes())).into_owned())
        .unwrap_or_default()
}

/// Task 17W: what a cut request's handler returns (never written: its
/// connection is closed). Fix 2 (N-1): its event, `deny:write_timeout`,
/// is the request's line ([`crate::server::Activity::event`]): cut before
/// anything of it was sent upstream, so it never left the gate (no
/// instance or companion, upstream status 0).
fn write_timeout(ev: &mut Event) -> server::RpcError {
    write_timeout_after(ev, crate::mcpsdk::client::CallStatus::NONE)
}

/// [`write_timeout`] of a request cut once its upstream request's fate is
/// `fate` ([`crate::mcpsdk::client::CallStatus`]): forwarded, its line is
/// Go's line of a forwarded call (instance and companion kept) with the
/// upstream status of its response head (0 when none came: never an
/// invented 200); not forwarded, [`write_timeout`]'s.
fn write_timeout_after(ev: &mut Event, fate: i64) -> server::RpcError {
    ev.decision = crate::server::DENY_WRITE_TIMEOUT.to_string();
    if fate == crate::mcpsdk::client::CallStatus::NONE {
        ev.instance.clear();
        ev.companion.clear();
        ev.upstream_status = 0;
    } else {
        ev.upstream_status = fate;
    }
    rpc_error(CODE_INTERNAL, "the answer could not be written in time")
}

/// `refusal`.
pub(crate) fn refusal(reason: &str, tool: &str, label: &str) -> String {
    match reason {
        "never" => format!("{tool} is never available to AI on {label}"),
        "read_only" => format!("{tool} changes things, and AI access to {label} is read-only"),
        "bad_tool" => "not a tool name Portcullis passes on".to_string(),
        _ => "arguments Portcullis can't check (they must be one JSON object without repeated keys, with numbers that keep their exact value)".to_string(),
    }
}

/// The downstream's tools/call params (Go's `*mcp.CallToolParamsRaw`).
struct RawCall {
    name: String,
    arguments: Vec<u8>,
    input_responses: BTreeMap<String, InputResponse>,
    request_state: String,
}

/// `req.GetParams().(*mcp.CallToolParamsRaw)`: None = nil params (the
/// server's decode already refused anything else).
fn raw_call(req: &Request) -> Option<RawCall> {
    let raw = req.params.as_deref().map(Vec::as_slice);
    let p: CallToolParamsRaw =
        server::decode_into(raw, server::MISSING_PARAMS_OK, "*mcp.CallToolParamsRaw").ok()??;
    // The server decoded the same bytes: an error here can't happen (fail
    // closed: treated as missing params).
    let input_responses = params::input_responses(raw.unwrap_or_default()).ok()?;
    Some(RawCall {
        name: p.name,
        // Moved, not copied (round 5): `bytes()`'s value.
        arguments: p.arguments.0.unwrap_or_default(),
        input_responses,
        request_state: p.request_state,
    })
}

impl Bridge {
    /// `Forward`: one request of the aggregate on companion `res`, through
    /// the same pipeline as a direct request on the person's pooled
    /// upstream link, with one Event via "aggregate".
    pub async fn forward(
        &self,
        ctx: server::Ctx,
        v: &Via,
        res: &Resource,
        method: &str,
        req: Request,
    ) -> HandlerResult {
        self.forward_routed(ctx, None, v, res, method, req, None)
            .await
    }

    /// The aggregate's `Forward` (Task 18): `deadline` is its fan-out's
    /// (Go's `lctx`, which `detach` keeps: the connect and the call end
    /// there, `deny:timeout`), `name` the upstream's own name of a
    /// tools/call's tool or a prompts/get's prompt (Go's copy of the
    /// params with `Name` replaced; every other field is the request's).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn forward_routed(
        &self,
        ctx: server::Ctx,
        deadline: Option<tokio::time::Instant>,
        v: &Via,
        res: &Resource,
        method: &str,
        req: Request,
        name: Option<String>,
    ) -> HandlerResult {
        if v.user.is_empty() || v.bound.is_empty() {
            return Err(rpc_error(CODE_INVALID_PARAMS, "not allowed"));
        }
        let k = Key {
            user: v.user.clone(),
            url: res.url.clone(),
        };
        let rt = Route {
            via: "aggregate",
            bound: format!("{}\0{}", v.user, v.bound),
            deadline,
            name,
        };
        self.forward_key(ctx, &k, method, req, rt).await
    }

    /// `forward`: one Event per request, whatever happens.
    pub(crate) async fn forward_key(
        &self,
        ctx: server::Ctx,
        k: &Key,
        method: &str,
        req: Request,
        rt: Route,
    ) -> HandlerResult {
        let start = self.now();
        let mut ev = Event {
            user: k.user.clone(),
            client: client_of(&req),
            resource: k.url.clone(),
            via: rt.via.to_string(),
            method: method.to_string(),
            decision: "allow".to_string(),
            request_id: request_id(&req),
            ..Event::default()
        };
        let mut call = if method == "tools/call" {
            raw_call(&req)
        } else {
            None
        };
        if let (Some(c), Some(n)) = (call.as_mut(), rt.name.as_ref()) {
            c.name = n.clone();
        }
        if let Some(c) = &call {
            ev.tool = c.name.clone();
            // Go's Args is the raw arguments here; the access log
            // canonicalises them for the digest.
            ev.args = canon::arguments(&c.arguments).ok();
        }
        let out = self
            .forward_inner(&ctx, k, method, &req, &rt, call, &mut ev)
            .await;
        ev.duration_ns = super::sub_ns(self.now(), start);
        // Task 17W fix 2 (N-1): a cut request's event (`deny:write_timeout`)
        // is the line the access log writes for its timeout.
        self.emit(ev);
        out
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_inner(
        &self,
        ctx: &server::Ctx,
        k: &Key,
        method: &str,
        req: &Request,
        rt: &Route,
        call: Option<RawCall>,
        ev: &mut Event,
    ) -> HandlerResult {
        // The session's TokenInfo is bound to this key by the SDK; check it.
        if server::token_info(req).is_none_or(|t| t.user_id != rt.bound) {
            ev.decision = "deny:token".to_string();
            return Err(rpc_error(CODE_INVALID_PARAMS, "not allowed"));
        }
        let sn = self
            .snapshot()
            .filter(|s| s.err.is_none() && !s.off && s.file.is_some());
        let r = sn.as_ref().and_then(|s| lookup_url(s, &k.url));
        let Some(r) =
            r.filter(|r| r.kind == KIND_COMPANION && (rt.via != "aggregate" || r.aggregate))
        else {
            ev.decision = "deny:off".to_string();
            return Err(rpc_error(CODE_INTERNAL, "AI support for this app is off"));
        };
        ev.instance = r.instance.clone();
        ev.companion = r.companion.clone();
        // The companion's own clients (§15.2): authz checked them for a
        // direct request; through the aggregate they are checked here too.
        if !r.allows_client(&ev.client) {
            ev.decision = "deny:client".to_string();
            return Err(rpc_error(
                CODE_INVALID_PARAMS,
                &format!("{} isn't available to this AI client", r.label),
            ));
        }
        if !r.member(&k.user, self.now()) {
            ev.decision = "deny:population".to_string();
            return Err(rpc_error(
                CODE_INVALID_PARAMS,
                &format!("you no longer have access to {}", r.label),
            ));
        }
        let ss = Arc::clone(&req.session);
        // The aggregate uses the pooled link: one aggregate session reaches
        // many upstreams.
        let lss = (rt.via != "aggregate").then_some(&ss);
        let l = self.link_for(k, &r, lss);
        // Task 17W fix 1 (C-1): the request's claim exists before its
        // in-flight entry, so a companion's request relayed to it at any
        // point sees its cut. Armed below, where it was made before; a
        // request refused before then never arms it (nothing upstream).
        let claim = self.claim_pending(&ctx.cancel, &ev.request_id);
        let _leave = l.enter(ctx, &ev.client, &ev.request_id, claim.as_ref());
        #[cfg(feature = "test-hooks")]
        self.entered(method).await;

        // R8 (deny-only): a direct list request's cursor must be one this
        // process issued for this method, person, session and upstream;
        // refused before anything is sent (or minted). Never echoed. The
        // link is made first, as Go's linkFor makes it (it connects
        // lazily: nothing goes upstream).
        let mut cursors = None;
        if rt.via == "direct" && LIST_METHODS.contains(&method) {
            let mut c = Cursors {
                inner: String::new(),
                method: method.to_string(),
                person: k.user.clone(),
                session: req.session.id(),
                upstream: k.url.clone(),
            };
            match self.unwrap_cursor(&c, &dispatch::cursor(req)) {
                Ok(inner) => c.inner = inner,
                Err(e) => {
                    ev.decision = "deny:cursor".to_string();
                    return Err(rpc_error(CODE_INVALID_PARAMS, &e.to_string()));
                }
            }
            cursors = Some(c);
        }

        // Policy first for tools/call: a refused call never needs the
        // upstream.
        let mut cp = None;
        if method == "tools/call" {
            let Some(mut call) = call else {
                ev.decision = "deny:bad_arguments".to_string();
                return Err(rpc_error(CODE_INVALID_PARAMS, "missing params"));
            };
            if call.input_responses.len() > MAX_INPUT_REQUESTS {
                ev.decision = "deny:too_many_inputs".to_string();
                return Err(rpc_error(CODE_INVALID_PARAMS, "too many input responses"));
            }
            if call
                .input_responses
                .values()
                .any(|ir| !matches!(ir, InputResponse::Elicit(_)))
            {
                ev.decision = "deny:sampling".to_string();
                return Err(rpc_error(
                    CODE_INVALID_PARAMS,
                    &format!("Portcullis passes only elicitation answers to {}", r.label),
                ));
            }
            // The one form of the arguments from here on: the canonical
            // bytes are what is checked, hashed, confirmed, logged and
            // forwarded.
            let Ok(c) = canon::arguments(&call.arguments) else {
                ev.decision = "deny:bad_arguments".to_string();
                return Err(rpc_error(
                    CODE_INVALID_PARAMS,
                    &refusal("bad_arguments", &call.name, &r.label),
                ));
            };
            // From here on the canonical bytes are the arguments (round 5:
            // the raw ones aren't kept while the call runs).
            call.arguments = Vec::new();
            ev.args = Some(c.clone());
            let d = call_decision(&Policy::of(&r), &call.name, &c, None);
            if !d.allow {
                ev.decision = format!("deny:{}", d.reason);
                return Err(rpc_error(
                    CODE_INVALID_PARAMS,
                    &refusal(d.reason, &call.name, &r.label),
                ));
            }
            let mut inputs = BTreeMap::new();
            for (id, ir) in call.input_responses {
                if let InputResponse::Elicit(e) = ir {
                    inputs.insert(id, e);
                }
            }
            cp = Some(CallP {
                name: call.name,
                args: c,
                input_responses: inputs,
                request_state: call.request_state,
            });
        }

        // Upstream calls get the downstream's cancellation but none of its
        // values (`detach`).
        // I3: the results' charges are kept with the downstream request
        // until its answer is written.
        // The call's own share of the pool: a response that finds no room
        // cancels this call alone (Go's cancel path), never its link.
        // C2: its upstream requests are sent under one claim; SIGTERM
        // before the first one cancels the call (Go's cancel path).
        // Task 17W: the claim is the request's (its gate id): a stalled
        // answer cuts it (Drain::cut).
        if let Some(c) = &claim {
            c.arm();
        }
        let cut = || claim.as_ref().is_some_and(crate::drain::Claim::is_cut);
        let (mut uctx, budget) = ClientCtx::from_cancel(ctx.cancel.clone())
            .with_keep(ctx.keep.clone())
            .with_claim(claim.clone())
            .with_budget(Some(&ev.user));
        // The aggregate's fan-out deadline (Go's detach keeps it): the
        // connect and the call end there.
        if let Some(d) = rt.deadline {
            uctx = uctx.with_deadline(d);
        }
        // The snapshot's shared resource (a refcount, not a roster copy):
        // the snapshot itself is dropped here.
        let res: Arc<Resource> = r.shared();
        drop(sn);
        let cs = match l.session(&uctx).await {
            Ok(cs) => cs,
            // Task 17W: the request was cut; its line is written
            // (`deny:write_timeout`) and its session kept (no DELETE).
            Err(_) if cut() => return Err(write_timeout(ev)),
            Err(_) if budget.is_refused() => return self.result_budget(ev, method, &l, None),
            Err(e) => return self.failure(ev, method, &res, &l, None, Fail::Link(e)),
        };
        ev.upstream_status = 200;
        // Task 17W fix 2 (N-1): whether the request left the gate, and its
        // response head's status, for a cut request's line.
        let fate = crate::mcpsdk::client::CallStatus::new();
        let cctx = uctx
            .with_timeout(self.limits().timeout())
            .with_call_status(fate.clone());
        match self
            .dispatch(
                &cctx,
                ctx,
                ev,
                method,
                req,
                &res,
                &l,
                &cs,
                cp,
                &ss,
                cursors.as_ref(),
                rt.name.as_deref(),
            )
            .await
        {
            // Task 17W fix 1 (I-2): the answer arrived although the
            // request was cut: the call keeps its own line (Go logs it so),
            // and the access log adds `deny:write_timeout` after it.
            Ok(out) if cut() && !budget.is_refused() => Ok(Some(out)),
            // Task 17W: cut while in flight: no failure handling (it would
            // drop the session, a DELETE Go never sends), no answer read.
            // Fix 2 (N-1): its line says whether it was forwarded.
            _ if cut() => Err(write_timeout_after(ev, fate.get())),
            // I3: one of this call's responses found no room in the pool:
            // the call was cancelled (whatever it answered) and is refused.
            _ if budget.is_refused() => self.result_budget(ev, method, &l, Some(&cs)),
            Ok(out) => Ok(Some(out)),
            Err(f) => self.failure(ev, method, &res, &l, Some(&cs), f),
        }
    }
}
