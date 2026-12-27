//! aggregate.go `middleware`, `identOf`, `instructions`, `refused`: the
//! aggregate server's receiving middleware, and R8's envelope around its
//! own list cursors.

use std::sync::{Arc, Weak};

use super::{lock, upgrade, Aggregate, EKey, Entry, Ident, Inner};
use crate::bridge::{rpc_error, Event, REQUEST_ID_HEADER};
use crate::mcpsdk::cursor::envelope;
use crate::mcpsdk::server::{
    self, Decoded, HandlerResult, ListResult, Middleware, Request, RpcError, ServerResult,
    CODE_INTERNAL, CODE_INVALID_PARAMS, CODE_METHOD_NOT_FOUND,
};

/// R8: the upstream id the aggregate's own cursors are bound to.
pub(crate) const CURSOR_UPSTREAM: &str = "aggregate";

/// `errNotAllowed`.
pub(crate) fn not_allowed() -> RpcError {
    rpc_error(CODE_INVALID_PARAMS, "not allowed")
}

/// `requestID`: the gate's id of the HTTP request carrying req.
pub(crate) fn request_id(req: &Request) -> String {
    req.extra
        .as_ref()
        .map(|e| String::from_utf8_lossy(e.header.get(REQUEST_ID_HEADER.as_bytes())).into_owned())
        .unwrap_or_default()
}

/// `identOf`: the request's identity, checked against the entry it
/// reached.
pub(crate) fn ident_of(req: &Request, e: &Entry) -> Option<Ident> {
    let ti = server::token_info(req)?;
    let (user, url) = ti.user_id.split_once('\0')?;
    if user != e.key.user {
        return None;
    }
    let s = |k: &str| match ti.extra.get(k) {
        Some(gocompat::json::Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    if s("methods") != e.key.methods || s("client") != e.key.client {
        return None;
    }
    Some(Ident {
        key: e.key.clone(),
        url: url.to_string(),
    })
}

impl Entry {
    /// `instructions`.
    pub(crate) fn instructions(&self) -> String {
        let st = lock(&self.st);
        let mut lines = vec!["All your Portcullis apps in one place: each tool's name starts with its app's id, each description with the app's name and host.".to_string()];
        for l in &st.down {
            lines.push(format!("{l} is unavailable right now"));
        }
        lines.join("\n")
    }
}

impl Aggregate {
    /// `refused`: a request the aggregate refused before any upstream
    /// (final review M2): the aggregate resource's line, never "allow".
    pub(crate) fn refused(
        &self,
        req: &Request,
        key: &EKey,
        url: &str,
        method: &str,
        decision: &str,
    ) {
        self.emit(Event {
            user: key.user.clone(),
            client: key.client.clone(),
            resource: url.to_string(),
            via: "direct".to_string(),
            method: method.to_string(),
            decision: decision.to_string(),
            request_id: request_id(req),
            ..Event::default()
        });
    }

    /// R8: a client's cursor on the aggregate's own list, verified (empty
    /// passes); no key refuses every non-empty one (E2).
    fn unwrap_cursor(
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

    /// The three list methods: identOf, R8, ensure, then the server's own
    /// list (the registry) with the verified inner cursor, its
    /// `nextCursor` wrapped.
    async fn list(
        &self,
        ctx: server::Ctx,
        e: &Arc<Entry>,
        method: String,
        req: Request,
        next: server::MethodHandler,
    ) -> HandlerResult {
        let Some(id) = ident_of(&req, e) else {
            return Err(not_allowed());
        };
        let person = server::token_info(&req)
            .map(|t| t.user_id.clone())
            .unwrap_or_default();
        let session = req.session.id();
        let scope = envelope::Scope {
            method: &method,
            person: &person,
            session: &session,
            upstream: CURSOR_UPSTREAM,
        };
        let cursor = match &*req.decoded {
            Decoded::List { cursor } => cursor.clone(),
            _ => String::new(),
        };
        let inner = match self.unwrap_cursor(&scope, &cursor) {
            Ok(i) => i,
            Err(r) => {
                self.refused(&req, &id.key, &id.url, &method, "deny:cursor");
                return Err(rpc_error(CODE_INVALID_PARAMS, &r.to_string()));
            }
        };
        self.ensure(&ctx, e, &req, &id, false).await;
        let inner_req = Request {
            decoded: Arc::new(Decoded::List { cursor: inner }),
            ..req.clone()
        };
        let out = next(ctx, method.clone(), inner_req).await?;
        let Some(ServerResult::List(mut l)) = out else {
            return Ok(out);
        };
        if !l.next_cursor.is_empty() {
            let wrapped = self
                .0
                .cursor_key
                .as_ref()
                .and_then(|k| envelope::wrap_next(k, &scope, &l.next_cursor).ok());
            let Some(w) = wrapped else {
                self.refused(&req, &id.key, &id.url, &method, "deny:cursor");
                return Err(rpc_error(CODE_INTERNAL, "Portcullis is busy; try again"));
            };
            l.next_cursor = w;
        }
        Ok(Some(ServerResult::List(l)))
    }
}

/// `middleware(e)`.
pub(crate) fn middleware(a: Weak<Inner>, e: Weak<Entry>) -> Middleware {
    Arc::new(move |ctx, method, req, next| {
        let (a, e) = (a.clone(), e.clone());
        Box::pin(async move {
            let (Some(a), Some(e)) = (upgrade(&a), e.upgrade()) else {
                return Err(rpc_error(
                    CODE_INTERNAL,
                    "AI support is off on this Portcullis",
                ));
            };
            match method.as_str() {
                "initialize" | "server/discover" => {
                    let ss = Arc::clone(&req.session);
                    let res = next(ctx.clone(), method.clone(), req.clone()).await?;
                    if method == "initialize" && !ss.id().is_empty() {
                        a.track(&e, &ss).await;
                    }
                    if let Some(id) = ident_of(&req, &e) {
                        a.ensure(&ctx, &e, &req, &id, false).await;
                    }
                    let ins = e.instructions();
                    Ok(match res {
                        Some(ServerResult::Initialize(mut r)) => {
                            r.instructions = ins;
                            Some(ServerResult::Initialize(r))
                        }
                        Some(ServerResult::Discover(mut r)) => {
                            r.instructions = ins;
                            Some(ServerResult::Discover(r))
                        }
                        other => other,
                    })
                }
                "tools/list" | "resources/list" | "prompts/list" => {
                    a.list(ctx, &e, method, req, next).await
                }
                "resources/templates/list" => Ok(Some(ServerResult::List(ListResult {
                    key: "resourceTemplates",
                    ..ListResult::default()
                }))),
                "tools/call" | "resources/read" | "prompts/get" => {
                    let Some(id) = ident_of(&req, &e) else {
                        // Logged as refused, never left to the handler's
                        // fallback (an error in a 200 reads "allow": M2).
                        a.refused(&req, &e.key, "", &method, "deny:token");
                        return Err(not_allowed());
                    };
                    a.route(&ctx, &e, &method, &req, &id).await
                }
                "completion/complete" | "resources/subscribe" | "resources/unsubscribe" => Err(
                    rpc_error(CODE_METHOD_NOT_FOUND, "not supported through Portcullis"),
                ),
                // ping, notifications, subscriptions/listen.
                _ => next(ctx, method, req).await,
            }
        })
    })
}
