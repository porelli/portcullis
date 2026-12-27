//! bridge.go `failure`: an error worded for the person and the log.
//!
//! Go's order: an identity refusal (anywhere in the error tree), the
//! link's result-too-large flag, a deadline, an upstream JSON-RPC error
//! (passed on, clipped, the decision left as it is), else the upstream is
//! unavailable (502 when a session existed, the session dropped, one
//! stderr line). Before all of them, R15 (Rust only): the client's
//! tools-cache refusal is `deny:tools_cache` and leaves the session alone.
//! I3's `deny:result_budget` (Rust only) is not decided here: forward.rs
//! reads the call's own `Budget` first and answers through
//! `Bridge::result_budget`, which keeps the session unless go-sdk
//! failed the connection itself.

use super::identity::IdentityError;
use super::serve::Bridge;
use super::upstream::{AnnotationError, Link, LinkError};
use super::{is_error_result, rpc_error, Event};
use crate::config::Resource;
use crate::mcpsdk::client::{ClientError, ClientSession};
use crate::mcpsdk::server::{HandlerResult, RpcError, ServerResult, CODE_INTERNAL};

/// Why a forwarded request has no answer.
#[derive(Debug)]
pub(crate) enum Fail {
    /// `l.session` failed.
    Link(LinkError),
    /// An upstream call failed.
    Client(ClientError),
    /// The annotation lookup failed.
    Ann(AnnotationError),
    /// The gate's own JSON-RPC error (Go returns an `*mcp.RPCError`, which
    /// failure passes on).
    Rpc(RpcError),
    /// The gate's own plain error (the default branch).
    Gate(String),
    /// R8 (deny-side, Rust only): the upstream's `nextCursor` couldn't be
    /// wrapped (no key, or the envelope would pass its size bound): the
    /// answer is refused, logged `deny:cursor`.
    Cursor(RpcError),
}

impl Fail {
    fn client(&self) -> Option<&ClientError> {
        match self {
            Fail::Client(e)
            | Fail::Link(LinkError::Client(e))
            | Fail::Ann(AnnotationError::Client(e)) => Some(e),
            _ => None,
        }
    }

    /// `errors.As(err, &*IdentityError)`.
    fn identity(&self) -> Option<&IdentityError> {
        match self {
            Fail::Link(e) => e.identity(),
            Fail::Ann(AnnotationError::Identity(e)) => Some(e),
            _ => self
                .client()
                .and_then(ClientError::find_cause::<IdentityError>),
        }
    }

    /// R15: the client's tools-cache refusal.
    fn is_tools_cache(&self) -> bool {
        self.client().is_some_and(ClientError::is_tools_cache)
    }

    /// `errors.Is(err, context.DeadlineExceeded)`.
    fn is_deadline(&self) -> bool {
        self.client().is_some_and(ClientError::is_deadline)
    }

    /// `errors.As(err, &*mcp.RPCError)`: the code and message.
    fn rpc(&self) -> Option<(i64, String)> {
        if let Fail::Rpc(e) = self {
            return Some((e.code, e.message.clone()));
        }
        self.client()
            .and_then(ClientError::rpc_error)
            .map(|w| (w.code, w.message.clone()))
    }

    /// E10: the text the stderr line carries (`%v` of Go's error, with
    /// every companion string clipped and quoted).
    fn log_text(&self) -> String {
        match self {
            Fail::Link(LinkError::Closed) => super::upstream::ERR_LINK_CLOSED.to_string(),
            Fail::Link(LinkError::Identity(e)) | Fail::Ann(AnnotationError::Identity(e)) => {
                e.message.clone()
            }
            Fail::Ann(AnnotationError::TooManyPages) => "too many tool pages".to_string(),
            Fail::Rpc(e) | Fail::Cursor(e) => crate::mcpsdk::protocol::quote_clipped(&e.message),
            Fail::Gate(t) => t.clone(),
            Fail::Link(LinkError::Client(e))
            | Fail::Client(e)
            | Fail::Ann(AnnotationError::Client(e)) => e.log_text(),
        }
    }
}

impl Bridge {
    /// I3 (deny-side: Go has no such pool): one of the call's responses
    /// found no room in the gate-wide pool, and the call was cancelled
    /// (Go's cancel path, `Budget::refuse`). `deny:result_budget`; a
    /// tools/call answers an isError result, other methods -32603, with
    /// the fixed text. The session stays (main's ruling: no `l.broken`),
    /// unless the transport failed it itself on the way (go-sdk's
    /// `endCall` → `failConnection`: a cut JSON body on 2025-11-25), where
    /// it is dropped as Go's cancel path drops it: its DELETE, and the next
    /// call connects again.
    pub(crate) fn result_budget(
        &self,
        ev: &mut Event,
        method: &str,
        l: &Link,
        cs: Option<&ClientSession>,
    ) -> HandlerResult {
        ev.decision = "deny:result_budget".to_string();
        if let Some(cs) = cs.filter(|cs| cs.transport_failed()) {
            l.broken(cs);
        }
        let text = super::identity::ERR_RESULT_BUDGET;
        if method == "tools/call" {
            return Ok(Some(ServerResult::CallTool(is_error_result(text))));
        }
        Err(rpc_error(CODE_INTERNAL, text))
    }

    /// `failure`.
    pub(crate) fn failure(
        &self,
        ev: &mut Event,
        method: &str,
        r: &Resource,
        l: &Link,
        cs: Option<&ClientSession>,
        err: Fail,
    ) -> HandlerResult {
        if let Fail::Cursor(e) = err {
            // R8: the upstream answered (its status stays); the answer
            // isn't passed on.
            ev.decision = "deny:cursor".to_string();
            return Err(e);
        }
        if err.is_tools_cache() {
            // R15 (deny-only): the session stays (not `l.broken`).
            ev.decision = "deny:tools_cache".to_string();
            ev.upstream_status = 0;
            return Err(rpc_error(
                CODE_INTERNAL,
                &format!(
                    "{} offers more tools than Portcullis can keep track of. Ask your admin about it.",
                    r.label
                ),
            ));
        }
        if let Some(ie) = err.identity() {
            ev.decision = if ie.reason == "rate_limited" {
                // §15.8: not a deny reason.
                "rate_limited".to_string()
            } else {
                format!("deny:{}", ie.reason)
            };
            ev.upstream_status = 0;
            if ie.tool && method == "tools/call" {
                return Ok(Some(ServerResult::CallTool(is_error_result(&ie.message))));
            }
            return Err(rpc_error(CODE_INTERNAL, &ie.message));
        }
        let broken = |cs: Option<&ClientSession>| {
            if let Some(cs) = cs {
                l.broken(cs);
            }
        };
        if l.take_too_large() {
            ev.decision = "deny:too_large".to_string();
            broken(cs);
            return Err(rpc_error(CODE_INTERNAL, "result too large"));
        }
        if err.is_deadline() {
            ev.decision = "deny:timeout".to_string();
            broken(cs);
            return Err(rpc_error(
                CODE_INTERNAL,
                &format!("{} took too long to answer", r.label),
            ));
        }
        if let Some((code, msg)) = err.rpc() {
            // The upstream answered with a JSON-RPC error: pass it on,
            // clipped.
            return Err(rpc_error(code, &msg));
        }
        ev.decision = "deny:upstream".to_string();
        if cs.is_some() {
            ev.upstream_status = 502;
        }
        broken(cs);
        self.log(&format!(
            "mcp-gate: {method} {} user={}: upstream error: {}",
            gocompat::strconv::quote(&r.url),
            gocompat::strconv::quote(&ev.user),
            err.log_text()
        ));
        Err(rpc_error(
            CODE_INTERNAL,
            &format!("{} is unavailable right now", r.label),
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::Fail;
    use crate::mcpsdk::client::ClientError;
    use crate::mcpsdk::jsonrpc::WireError;
    use crate::mcpsdk::server::RpcError;

    /// E10 / R16: the stderr line never carries a companion's bytes as
    /// they came: a client error logs its log text, a JSON-RPC message is
    /// clipped and quoted (never `Display`'s full text).
    #[test]
    fn log_text_never_raw_companion_bytes() {
        let long = format!("RDSECRET7 {}", "x".repeat(4096));
        let e = Fail::Client(ClientError::leaf_log(
            format!("decode: {long}"),
            "decode: <companion text>",
        ));
        assert_eq!(e.log_text(), "decode: <companion text>");
        let w = Fail::Client(ClientError::wire(WireError {
            code: -32001,
            message: long.clone(),
            data: None,
        }));
        let t = w.log_text();
        assert!(t.starts_with("\"RDSECRET7 x"), "{t}");
        assert!(t.len() < 300, "{}", t.len());
        let r = Fail::Rpc(RpcError::wire(-32603, "line\nbreak"));
        assert_eq!(r.log_text(), "\"line\\nbreak\"");
    }
}
