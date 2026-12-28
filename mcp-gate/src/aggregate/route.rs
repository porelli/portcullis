//! aggregate.go `route`, `people`, `unavailable`: tools/call,
//! resources/read and prompts/get through the table to their upstream,
//! with that upstream's own rules.

use std::sync::Arc;

use gocompat::strconv;

use super::refresh::Upstream;
use super::serve::request_id;
use super::{by_url, lock, Aggregate, Entry, Ident, Target};
use crate::bridge::identity::ERR_RESULT_BUDGET;
use crate::bridge::{clip, is_error_result, policy, rpc_error, sub_ns, Event, Via};
use crate::canon::{self, CanonArgs};
use crate::config::Resource;
use crate::mcpsdk::client::{
    CallToolParams, ClientError, Ctx as ClientCtx, GetPromptParams as CGetPromptParams,
    ReadResourceParams as CReadResourceParams,
};
use crate::mcpsdk::params::{CallToolParamsRaw, GetPromptParams, ReadResourceParams};
use crate::mcpsdk::protocol::{GetPromptResult, ReadResourceResult};
use crate::mcpsdk::server::{
    self, HandlerResult, Request, ServerResult, CODE_INTERNAL, CODE_INVALID_PARAMS,
};

/// `denyText`.
fn deny_text(reason: &str, label: &str) -> String {
    match reason {
        "population" => format!("you no longer have access to {label}"),
        "sign_in" => format!("{label} needs a stronger sign-in than this connection has"),
        "client" => format!("{label} isn't available to this AI client"),
        _ => format!("AI support for {label} is off"),
    }
}

/// `toolOf`.
fn tool_of<'n>(method: &str, name: &'n str) -> &'n str {
    if method == "tools/call" {
        name
    } else {
        ""
    }
}

/// The request's name (tool, URI or prompt) from its params.
fn name_of(method: &str, req: &Request) -> Option<String> {
    let raw = req.params.as_deref().map(Vec::as_slice);
    let ok = server::MISSING_PARAMS_OK;
    match method {
        "tools/call" => server::decode_into::<CallToolParamsRaw>(raw, ok, "*mcp.CallToolParamsRaw")
            .ok()?
            .map(|p| p.name),
        "resources/read" => {
            server::decode_into::<ReadResourceParams>(raw, ok, "*mcp.ReadResourceParams")
                .ok()?
                .map(|p| p.uri)
        }
        "prompts/get" => server::decode_into::<GetPromptParams>(raw, ok, "*mcp.GetPromptParams")
            .ok()?
            .map(|p| p.name),
        _ => None,
    }
}

/// A people call's failure.
enum PeopleFail {
    /// The Hub answered with an error (or an input request the aggregate
    /// doesn't pass on): passed on.
    Rpc(i64, String),
    /// Anything else.
    Client(ClientError),
}

impl Aggregate {
    /// `route`.
    pub(crate) async fn route(
        &self,
        ctx: &server::Ctx,
        e: &Arc<Entry>,
        method: &str,
        req: &Request,
        id: &Ident,
    ) -> HandlerResult {
        let start = self.now();
        let Some(name) = name_of(method, req) else {
            self.refused(req, &id.key, &id.url, method, "deny:bad_arguments");
            return Err(rpc_error(CODE_INVALID_PARAMS, "missing params"));
        };
        let lookup = || -> Option<Target> {
            let st = lock(&e.st);
            match method {
                "tools/call" => st.tools.get(&name).cloned(),
                // Go's table, by bytes: a client's name (UTF-8) never
                // equals a cut name that isn't, which is `deny:unknown`.
                "prompts/get" => st.prompts.get(name.as_bytes()).cloned(),
                _ => st.resources.get(&name).cloned(),
            }
        };
        // The name in the table before a refresh: if the refresh drops it,
        // the refusal is logged with that upstream's own reason.
        let before = lookup();
        self.ensure(ctx, e, req, id, true).await;
        let mut t = lookup();
        if t.is_none() {
            if let Some(b) = before {
                // Logged with the old upstream's reason only when that
                // upstream refuses the person now; otherwise the name is
                // simply gone.
                let sn = self.snapshot();
                if self.admit(by_url(sn.as_ref(), &b.url), &e.key).is_err() {
                    t = Some(b);
                }
            }
        }
        let Some(t) = t else {
            // Logged on the aggregate itself: no upstream was chosen.
            self.emit(Event {
                user: id.key.user.clone(),
                client: id.key.client.clone(),
                resource: id.url.clone(),
                via: "aggregate".to_string(),
                method: method.to_string(),
                tool: tool_of(method, &name).to_string(),
                decision: "deny:unknown".to_string(),
                request_id: request_id(req),
                duration_ns: sub_ns(self.now(), start),
                ..Event::default()
            });
            return Err(rpc_error(
                CODE_INVALID_PARAMS,
                &format!("unknown name {}", strconv::quote(&clip(&name, 128))),
            ));
        };
        let admitted = {
            let sn = self.snapshot();
            let cur = by_url(sn.as_ref(), &t.url);
            let res = cur.as_ref().map(|r| r.shared());
            self.admit(cur, &e.key).map_err(|reason| (reason, res))
        };
        let u: Upstream = match admitted {
            Ok(u) => u,
            Err((reason, res)) => {
                let res = res.unwrap_or_else(|| {
                    Arc::new(Resource {
                        url: t.url.clone(),
                        label: "this app".to_string(),
                        ..Resource::default()
                    })
                });
                let tool = tool_of(method, &t.name);
                let d = format!("deny:{reason}");
                self.event(id, req, &res, method, tool, None, &d, 0, start);
                return Err(rpc_error(
                    CODE_INVALID_PARAMS,
                    &deny_text(reason, &res.label),
                ));
            }
        };
        if !self.allow(id, &u.res.url, method == "tools/call") {
            let tool = tool_of(method, &t.name);
            self.event(
                id,
                req,
                &u.res,
                method,
                tool,
                None,
                "rate_limited",
                0,
                start,
            );
            let msg = format!("Too many requests to {}; try again later", u.label());
            if method == "tools/call" {
                return Ok(Some(ServerResult::CallTool(is_error_result(&msg))));
            }
            return Err(rpc_error(CODE_INTERNAL, &msg));
        }
        if u.people {
            return self.people(ctx, req, method, &u, id, &t.name, start).await;
        }
        let via = Via {
            user: id.key.user.clone(),
            bound: id.url.clone(),
        };
        let rename = (method != "resources/read").then(|| t.name.clone());
        self.0
            .cfg
            .bridge
            .forward_routed(ctx.clone(), None, &via, &u.res, method, req.clone(), rename)
            .await
    }

    /// `unavailable`.
    fn unavailable(u: &Upstream) -> HandlerResult {
        Err(rpc_error(
            CODE_INTERNAL,
            &format!("{} is unavailable right now", u.label()),
        ))
    }

    /// `people`: one call on the Hub's /mcp/people: canonical arguments,
    /// the delegate tools refused (G38), the Hub's answer as it is —
    /// never an input request passed on (R12).
    #[allow(clippy::too_many_arguments)]
    async fn people(
        &self,
        ctx: &server::Ctx,
        req: &Request,
        method: &str,
        u: &Upstream,
        id: &Ident,
        name: &str,
        start: gocompat::gotime::Time,
    ) -> HandlerResult {
        let Some(p) = self.0.cfg.portcullis.clone() else {
            return Self::unavailable(u);
        };
        let raw = req.params.as_deref().map(Vec::as_slice);
        let ok = server::MISSING_PARAMS_OK;
        let mut args: Option<CanonArgs> = None;
        if method == "tools/call" {
            let a = server::decode_into::<CallToolParamsRaw>(raw, ok, "*mcp.CallToolParamsRaw")
                .ok()
                .flatten()
                .ok_or(())
                .and_then(|p| canon::arguments(p.arguments.bytes()).map_err(|_| ()));
            let Ok(c) = a else {
                self.event(
                    id,
                    req,
                    &u.res,
                    method,
                    name,
                    None,
                    "deny:bad_arguments",
                    0,
                    start,
                );
                return Err(rpc_error(
                    CODE_INVALID_PARAMS,
                    "arguments Portcullis can't check (they must be one JSON object without repeated keys, with numbers that keep their exact value)",
                ));
            };
            if super::is_delegate(name) || !policy::valid_tool_name(name) {
                self.event(
                    id,
                    req,
                    &u.res,
                    method,
                    name,
                    Some(c),
                    "deny:never",
                    0,
                    start,
                );
                return Err(rpc_error(
                    CODE_INVALID_PARAMS,
                    &format!("{name} is only on your Portcullis connector, not in All my apps"),
                ));
            }
            args = Some(c);
        }
        let tool = tool_of(method, name);
        // `detach` + the call timeout; I3: the person's share of the pool,
        // the results' charges kept with this request.
        let (cctx, budget) = ClientCtx::from_cancel(ctx.cancel.clone())
            .with_timeout(self.call_timeout(self.snapshot().as_ref()))
            .with_keep(ctx.keep.clone())
            .with_claim(self.0.cfg.bridge.claim(&ctx.cancel))
            .with_budget(Some(&id.key.user));
        // Status 0 when the connect's initialize was refused, 200 once the
        // Hub answered the call (the bridge's, bridge_i3_result_budget.json).
        let budget_refused = |cs: Option<&crate::mcpsdk::client::ClientSession>,
                              args: Option<CanonArgs>| {
            self.event(
                id,
                req,
                &u.res,
                method,
                tool,
                args,
                "deny:result_budget",
                if cs.is_some() { 200 } else { 0 },
                start,
            );
            if let Some(cs) = cs {
                p.broken(&id.key.user, cs);
            }
            if method == "tools/call" {
                return Ok(Some(ServerResult::CallTool(is_error_result(
                    ERR_RESULT_BUDGET,
                ))));
            }
            Err(rpc_error(CODE_INTERNAL, ERR_RESULT_BUDGET))
        };
        let cs = match p
            .people(&cctx, &id.key.user, &id.key.client, &u.res.url)
            .await
        {
            Ok(cs) => cs,
            Err(_) if budget.is_refused() => return budget_refused(None, args),
            Err(_) => {
                self.event(
                    id,
                    req,
                    &u.res,
                    method,
                    tool,
                    args,
                    "deny:upstream",
                    0,
                    start,
                );
                return Self::unavailable(u);
            }
        };
        const ASKED: &str = "Portcullis asked for input here, which All my apps doesn't pass on";
        let out: Result<ServerResult, PeopleFail> = match method {
            "tools/call" => {
                let a = args.as_ref().map(|c| c.bytes().to_vec());
                match cs
                    .call_tool(
                        &cctx,
                        &CallToolParams {
                            name: name.to_string(),
                            arguments: a,
                            ..CallToolParams::default()
                        },
                    )
                    .await
                {
                    // R12: a correctly labelled input request keeps Go's
                    // screen; a mislabelled one is refused the same way.
                    Ok(r) if !budget.is_refused() && (r.needs_input() || r.mislabelled_input()) => {
                        self.event(
                            id,
                            req,
                            &u.res,
                            method,
                            name,
                            args,
                            "deny:input",
                            200,
                            start,
                        );
                        return Ok(Some(ServerResult::CallTool(is_error_result(
                            "Portcullis asked for more input here, which All my apps doesn't pass on; use your Portcullis connector",
                        ))));
                    }
                    Ok(r) => Ok(ServerResult::CallTool(r)),
                    Err(e) => Err(PeopleFail::Client(e)),
                }
            }
            "prompts/get" => {
                let a = server::decode_into::<GetPromptParams>(raw, ok, "*mcp.GetPromptParams")
                    .ok()
                    .flatten()
                    .and_then(|p| p.arguments.0);
                match cs
                    .get_prompt(
                        &cctx,
                        &CGetPromptParams {
                            name: name.to_string(),
                            arguments: a,
                            ..CGetPromptParams::default()
                        },
                    )
                    .await
                {
                    Ok(r) if r.needs_input() => {
                        Err(PeopleFail::Rpc(CODE_INTERNAL, ASKED.to_string()))
                    }
                    Ok(r) => Ok(ServerResult::GetPrompt(GetPromptResult {
                        description: r.description,
                        messages: r.messages,
                        ..GetPromptResult::default()
                    })),
                    Err(e) => Err(PeopleFail::Client(e)),
                }
            }
            _ => match cs
                .read_resource(
                    &cctx,
                    &CReadResourceParams {
                        uri: name.to_string(),
                        ..CReadResourceParams::default()
                    },
                )
                .await
            {
                Ok(r) if r.needs_input() => Err(PeopleFail::Rpc(CODE_INTERNAL, ASKED.to_string())),
                Ok(r) => {
                    // The client's result is shared (its cache): the
                    // contents copied as Go copies the slice.
                    let b = gocompat::json::marshal_no_html(&r.contents);
                    let mut contents = gocompat::json::Slice::nil();
                    match crate::mcpsdk::protocol::sdk_unmarshal(&b, &mut contents) {
                        Ok(()) => Ok(ServerResult::ReadResource(ReadResourceResult {
                            contents,
                            ..ReadResourceResult::default()
                        })),
                        Err(_) => Err(PeopleFail::Client(ClientError::leaf("internal error"))),
                    }
                }
                Err(e) => Err(PeopleFail::Client(e)),
            },
        };
        if budget.is_refused() {
            return budget_refused(Some(&cs), args);
        }
        match out {
            Ok(r) => {
                self.event(id, req, &u.res, method, tool, args, "allow", 200, start);
                Ok(Some(r))
            }
            Err(f) => {
                let rpc = match f {
                    PeopleFail::Rpc(c, m) => Some((c, m)),
                    PeopleFail::Client(e) => e.rpc_error().map(|w| (w.code, w.message.clone())),
                };
                if let Some((code, msg)) = rpc {
                    // The Hub answered, with an error: passed on, logged
                    // as a failure of the upstream.
                    self.event(
                        id,
                        req,
                        &u.res,
                        method,
                        tool,
                        args,
                        "deny:upstream",
                        200,
                        start,
                    );
                    return Err(rpc_error(code, &msg));
                }
                self.event(
                    id,
                    req,
                    &u.res,
                    method,
                    tool,
                    args,
                    "deny:upstream",
                    502,
                    start,
                );
                p.broken(&id.key.user, &cs);
                Self::unavailable(u)
            }
        }
    }
}
