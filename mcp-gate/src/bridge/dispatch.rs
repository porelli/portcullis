//! bridge.go `dispatch`: the seven forwarded methods. Each answer is a new
//! result of the gate's own, holding exactly the fields Go copies from the
//! upstream's (`dispatch_field_lists_exact`).
//!
//! Stack depth: the decoders on this path — the client's result decode of
//! a companion's answer and `params::input_responses` of a downstream
//! retry — are held by tests/stack.rs (deeply nested companion results and
//! `inputResponses` bodies on `cli::THREAD_STACK_SIZE` workers, release
//! profile, in CI).

use std::collections::BTreeMap;
use std::sync::Arc;

use gocompat::json::{self, GoEncode};

use super::failure::Fail;
use super::policy::{filter_tools, Policy};
use super::serve::Bridge;
use super::upstream::Link;
use super::{rpc_error, Event};
use crate::canon::CanonArgs;
use crate::config::Resource;
use crate::mcpsdk::client::{
    ClientSession, Ctx as ClientCtx, GetPromptParams, ListParams, ReadResourceParams,
};
use crate::mcpsdk::cursor::envelope;
use crate::mcpsdk::params;
use crate::mcpsdk::protocol::{self, ElicitResult, GetPromptResult, ReadResourceResult};
use crate::mcpsdk::server::{
    self, Decoded, ListResult, Request, RpcError, ServerResult, ServerSession, CODE_INTERNAL,
    CODE_METHOD_NOT_FOUND,
};

/// A tools/call past the policy: its canonical arguments, the client's
/// elicitation answers and its request state.
pub(crate) struct CallP {
    pub(crate) name: String,
    pub(crate) args: CanonArgs,
    pub(crate) input_responses: BTreeMap<String, ElicitResult>,
    pub(crate) request_state: String,
}

/// One list item as Go encodes it in the gate's result.
fn item<T: GoEncode>(v: &T) -> Arc<Vec<u8>> {
    Arc::new(json::marshal_no_html(v))
}

/// The request's own cursor (as the client sent it).
pub(crate) fn cursor(req: &Request) -> String {
    match &*req.decoded {
        Decoded::List { cursor } => cursor.clone(),
        _ => String::new(),
    }
}

/// The four list methods whose cursors R8 wraps.
pub(crate) const LIST_METHODS: [&str; 4] = [
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
];

/// R8 on a direct list request: the client's cursor once verified (the
/// upstream's own bytes) and the scope its `nextCursor` is wrapped for.
/// Through the aggregate (Task 18) the aggregate's own envelope holds
/// the companion's cursor, so `None` here: the cursor passes as it is.
pub(crate) struct Cursors {
    pub(crate) inner: String,
    pub(crate) method: String,
    pub(crate) person: String,
    pub(crate) session: String,
    pub(crate) upstream: String,
}

impl Cursors {
    fn scope(&self) -> envelope::Scope<'_> {
        envelope::Scope {
            method: &self.method,
            person: &self.person,
            session: &self.session,
            upstream: &self.upstream,
        }
    }
}

impl Bridge {
    /// R8: a client's cursor, verified (empty passes as it is). No key
    /// (the RNG failed at start, E2) refuses every non-empty one.
    pub(crate) fn unwrap_cursor(
        &self,
        c: &Cursors,
        cursor: &str,
    ) -> Result<String, envelope::Refused> {
        self.unwrap_scoped(&c.scope(), cursor)
    }

    /// R8 under the ONE process key, for any scope (the bridge's and the
    /// aggregate's own lists, Task 18 fix round 1, I3): a client's cursor
    /// verified, empty passing as it is; no key (E2) refuses every
    /// non-empty one.
    pub(crate) fn unwrap_scoped(
        &self,
        scope: &envelope::Scope<'_>,
        cursor: &str,
    ) -> Result<String, envelope::Refused> {
        match &self.0.cursor_key {
            Some(k) => envelope::unwrap_client(k, scope, cursor),
            None if cursor.is_empty() => Ok(String::new()),
            None => Err(envelope::Refused::Tag),
        }
    }

    /// R8 under the one process key: a non-empty `nextCursor` wrapped for
    /// `scope` (empty passes); no key (E2) or a wrap refusal is -32603
    /// "Portcullis is busy; try again".
    pub(crate) fn wrap_scoped(
        &self,
        scope: &envelope::Scope<'_>,
        next: &str,
    ) -> Result<String, RpcError> {
        if next.is_empty() {
            return Ok(String::new());
        }
        self.0
            .cursor_key
            .as_ref()
            .and_then(|k| envelope::wrap_next(k, scope, next).ok())
            .ok_or_else(|| rpc_error(CODE_INTERNAL, "Portcullis is busy; try again"))
    }

    /// R8: an upstream's `nextCursor` as the client gets it.
    fn wrap_cursor(&self, c: Option<&Cursors>, next: &str) -> Result<String, Fail> {
        let Some(c) = c else {
            return Ok(next.to_string());
        };
        self.wrap_scoped(&c.scope(), next).map_err(Fail::Cursor)
    }
}

/// The cursor sent upstream: the verified inner, or the client's own
/// through the aggregate.
fn upstream_cursor(req: &Request, c: Option<&Cursors>) -> String {
    c.map_or_else(|| cursor(req), |c| c.inner.clone())
}

fn list(
    key: &'static str,
    next_cursor: String,
    items: Vec<Arc<Vec<u8>>>,
    nil: bool,
) -> ServerResult {
    ServerResult::List(ListResult {
        key,
        next_cursor,
        items,
        nil_items: nil,
        ..ListResult::default()
    })
}

/// `asked for input here`: an input-required read or prompt.
fn asked_here(label: &str) -> Fail {
    Fail::Rpc(rpc_error(
        CODE_INTERNAL,
        &format!("{label} asked for input here, which Portcullis doesn't pass on"),
    ))
}

impl Bridge {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn dispatch(
        &self,
        cctx: &ClientCtx,
        ctx: &server::Ctx,
        ev: &mut Event,
        method: &str,
        req: &Request,
        r: &Arc<Resource>,
        l: &Link,
        cs: &ClientSession,
        call: Option<CallP>,
        ss: &Arc<ServerSession>,
        cursors: Option<&Cursors>,
        prompt_name: Option<&str>,
    ) -> Result<ServerResult, Fail> {
        let caps = cs.initialize_result().and_then(|i| {
            i.capabilities.as_ref().map(|c| {
                (
                    c.tools.is_some(),
                    c.resources.is_some(),
                    c.prompts.is_some(),
                )
            })
        });
        let (has_tools, has_res, has_prompts) = caps.unwrap_or((false, false, false));
        let not_found = || {
            Fail::Rpc(rpc_error(
                CODE_METHOD_NOT_FOUND,
                &format!("{} doesn't offer this", r.label),
            ))
        };
        match method {
            "tools/list" => {
                if !has_tools {
                    return Ok(list("tools", String::new(), Vec::new(), false));
                }
                let up = cs
                    .list_tools(
                        cctx,
                        &ListParams {
                            cursor: upstream_cursor(req, cursors),
                            ..ListParams::default()
                        },
                    )
                    .await
                    .map_err(Fail::Client)?;
                l.record_tools(up.tools.as_slice());
                let items = filter_tools(&Policy::of(r), up.tools.as_slice())
                    .into_iter()
                    .map(item)
                    .collect();
                Ok(list(
                    "tools",
                    self.wrap_cursor(cursors, &up.next_cursor)?,
                    items,
                    false,
                ))
            }
            "tools/call" => {
                if !has_tools {
                    return Err(not_found());
                }
                let Some(call) = call else {
                    return Err(not_found());
                };
                self.call_tool(cctx, ctx, ev, req, r, l, cs, call, ss).await
            }
            "resources/list" => {
                if !has_res {
                    return Ok(list("resources", String::new(), Vec::new(), false));
                }
                let up = cs
                    .list_resources(
                        cctx,
                        &ListParams {
                            cursor: upstream_cursor(req, cursors),
                            ..ListParams::default()
                        },
                    )
                    .await
                    .map_err(Fail::Client)?;
                let items = up.resources.as_slice().iter().map(item).collect();
                Ok(list(
                    "resources",
                    self.wrap_cursor(cursors, &up.next_cursor)?,
                    items,
                    up.resources.is_nil(),
                ))
            }
            "resources/templates/list" => {
                if !has_res {
                    return Ok(list("resourceTemplates", String::new(), Vec::new(), false));
                }
                let up = cs
                    .list_resource_templates(
                        cctx,
                        &ListParams {
                            cursor: upstream_cursor(req, cursors),
                            ..ListParams::default()
                        },
                    )
                    .await
                    .map_err(Fail::Client)?;
                let items = up.resource_templates.as_slice().iter().map(item).collect();
                Ok(list(
                    "resourceTemplates",
                    self.wrap_cursor(cursors, &up.next_cursor)?,
                    items,
                    up.resource_templates.is_nil(),
                ))
            }
            "resources/read" => {
                let uri = match &*req.decoded {
                    Decoded::ReadResource { uri } if has_res => uri.clone(),
                    _ => return Err(not_found()),
                };
                let up = cs
                    .read_resource(
                        cctx,
                        &ReadResourceParams {
                            uri,
                            ..ReadResourceParams::default()
                        },
                    )
                    .await
                    .map_err(Fail::Client)?;
                if up.needs_input() {
                    return Err(asked_here(&r.label));
                }
                let Some(contents) = contents_of(up) else {
                    return Err(Fail::Gate(
                        "resource contents don't encode again".to_string(),
                    ));
                };
                Ok(ServerResult::ReadResource(ReadResourceResult {
                    contents,
                    ..ReadResourceResult::default()
                }))
            }
            "prompts/list" => {
                if !has_prompts {
                    return Ok(list("prompts", String::new(), Vec::new(), false));
                }
                let up = cs
                    .list_prompts(
                        cctx,
                        &ListParams {
                            cursor: upstream_cursor(req, cursors),
                            ..ListParams::default()
                        },
                    )
                    .await
                    .map_err(Fail::Client)?;
                let items = up.prompts.as_slice().iter().map(item).collect();
                Ok(list(
                    "prompts",
                    self.wrap_cursor(cursors, &up.next_cursor)?,
                    items,
                    up.prompts.is_nil(),
                ))
            }
            "prompts/get" => {
                // The aggregate's request carries the upstream's own name
                // (Go's params copy with Name replaced).
                let p =
                    get_prompt_params(req).map(|(n, a)| (prompt_name.map_or(n, str::to_string), a));
                let (Some((name, arguments)), true) = (p, has_prompts) else {
                    return Err(not_found());
                };
                let up = cs
                    .get_prompt(
                        cctx,
                        &GetPromptParams {
                            name,
                            arguments,
                            ..GetPromptParams::default()
                        },
                    )
                    .await
                    .map_err(Fail::Client)?;
                if up.needs_input() {
                    return Err(asked_here(&r.label));
                }
                Ok(ServerResult::GetPrompt(GetPromptResult {
                    description: up.description,
                    messages: up.messages,
                    ..GetPromptResult::default()
                }))
            }
            _ => Err(not_found()),
        }
    }
}

/// `up.Contents`: moved out of the result (a cached result is shared with
/// the client's cache: its contents are encoded and decoded again, which
/// gives the same encoding; None, never reached, fails closed).
fn contents_of(
    up: Arc<ReadResourceResult>,
) -> Option<gocompat::json::Slice<Option<protocol::ResourceContents>>> {
    match Arc::try_unwrap(up) {
        Ok(r) => Some(r.contents),
        Err(shared) => {
            let b = json::marshal_no_html(&shared.contents);
            let mut out = gocompat::json::Slice::nil();
            protocol::sdk_unmarshal(&b, &mut out).ok().map(|()| out)
        }
    }
}

/// `req.GetParams().(*mcp.GetPromptParams)`: the name and arguments
/// (None = nil params).
fn get_prompt_params(req: &Request) -> Option<(String, Option<BTreeMap<String, String>>)> {
    let raw = req.params.as_deref().map(Vec::as_slice);
    let p: params::GetPromptParams =
        server::decode_into(raw, server::MISSING_PARAMS_OK, "*mcp.GetPromptParams").ok()??;
    Some((p.name, p.arguments.0))
}
