//! internal/bridge: the per-app MCP endpoint (integration contract §15.5).
//! Part 1 (Task 16): the tool policy, the gate's request states, identity
//! injection and the upstream links. Part 2 (Task 17, bridge.go): the
//! bridge itself — [`serve`] (ServeResource, the per-(person, resource)
//! servers and links), [`forward`] (the receiving middleware and the
//! checks before the upstream), [`dispatch`] (the seven forwarded
//! methods), [`call`] (callTool, the confirmation seam and the input
//! rounds), [`failure`] (the person's and the log's wording of an error)
//! and [`reconcile`] (sessions kept in line with the populations).

use std::time::Duration;

use crate::canon::CanonArgs;
use crate::config::Resource;
use crate::mcpsdk::protocol::{CallToolResult, ElicitParams, ElicitResult};
use crate::mcpsdk::server;
use crate::mcpsdk::streamable_client::BoxFuture;

pub mod call;
pub mod dispatch;
pub mod failure;
pub mod forward;
pub mod gatestate;
pub mod identity;
pub mod policy;
pub mod reconcile;
pub mod serve;
pub mod upstream;

pub use forward::Via;
pub use serve::{Bridge, Config};

/// `DefaultIdleTimeout`: idle sessions (downstream and pooled upstream)
/// close after it.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// `RequestIDHeader`: the gate's own id of an HTTP request, from the
/// handler to the events of that request (never sent upstream).
pub const REQUEST_ID_HEADER: &str = "X-Portcullis-Gate-Request";
/// `maxSessionsPerKey`: live downstream sessions per (person, resource).
pub const MAX_SESSIONS_PER_KEY: usize = 16;
/// `maxInputRequests`: input requests per round.
pub const MAX_INPUT_REQUESTS: usize = 8;
/// `maxInputRounds`.
pub const MAX_INPUT_ROUNDS: usize = 10;

/// `Event`: one MCP request (or a refused server-to-client request) for
/// the access log (§15.8). `args` is the call's canonical arguments, for
/// `args_sha256` only (never written anywhere): Go's `Args` is the raw
/// arguments until they are canonicalised, and the access log's
/// `confirm.ArgsDigest` canonicalises whatever it gets, so the canonical
/// form of the raw bytes is the same digest (`None` = arguments that
/// can't be canonicalised: Go's digest is "").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
    pub user: String,
    pub client: String,
    pub resource: String,
    pub instance: String,
    pub companion: String,
    pub via: String,
    pub method: String,
    pub tool: String,
    pub decision: String,
    pub request_id: String,
    /// The id of the confirmation this call consumed (also on each
    /// continuation of it); "" otherwise.
    pub confirmation: String,
    pub args: Option<CanonArgs>,
    pub upstream_status: i64,
    /// `Duration` in nanoseconds (Go's `b.now().Sub(start)`: an injected
    /// clock may run backwards).
    pub duration_ns: i64,
    /// Task 17W fix 2 (N-2): a link's own event (a refused request of the
    /// companion's, tagged with the newest request in flight): never that
    /// request's own line. Not written to the log.
    pub link: bool,
}

impl Event {
    /// `Duration.Milliseconds()` (truncated toward zero).
    pub fn duration_ms(&self) -> i64 {
        self.duration_ns.checked_div(1_000_000).unwrap_or(0)
    }

    /// gate.go's `digestFor(method, ev.Args)`: tools/call only.
    pub fn args_sha256(&self) -> String {
        if self.method != "tools/call" {
            return String::new();
        }
        self.args
            .as_ref()
            .map(crate::confirm::args_digest)
            .unwrap_or_default()
    }
}

/// `Call`: a tools/call that needs a confirmation (§15.6).
pub struct Call {
    pub user: String,
    pub client: String,
    /// The snapshot's own resource, shared for as long as the
    /// confirmation is pending (never a copy of its roster).
    pub resource: std::sync::Arc<Resource>,
    pub tool: String,
    pub args: CanonArgs,
    /// "confirm" (a confirm pattern) or "destructive" (the annotation).
    pub reason: &'static str,
    /// The person's answer to the gate's own URL elicitation of this
    /// call's confirmation (a 2026-07-28 retry carrying the gate's state).
    pub elicited: Option<ElicitResult>,
}

impl std::fmt::Debug for Call {
    // The elicitation answer is what the person typed: only its action
    // in Debug (the arguments are CanonArgs', redacted too).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Call")
            .field("user", &self.user)
            .field("client", &self.client)
            .field("resource", &self.resource)
            .field("tool", &self.tool)
            .field("args", &self.args)
            .field("reason", &self.reason)
            .field(
                "elicited",
                &self.elicited.as_ref().map(|e| e.action.as_str()),
            )
            .finish()
    }
}

/// `Outcome`: a [`Confirmer`]'s decision. `proceed` only when a matching
/// approved confirmation was consumed; else `answer` is what the person's
/// client gets and `decision` the access log's ("" = "confirm").
#[derive(Debug, Default)]
pub struct Outcome {
    pub proceed: bool,
    pub answer: Option<CallToolResult>,
    pub decision: String,
    /// The URL-mode elicitation of a confirmation just created.
    pub elicit: Option<ElicitParams>,
    /// With `proceed`: the consumed confirmation's id.
    pub confirmation_id: String,
}

/// A [`Confirmer`]'s failure: fails closed ("can't check this right now",
/// the upstream never called, G26).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmError(pub String);

/// `Confirmer`: decides calls that need a confirmation (internal/confirm).
pub trait Confirmer: Send + Sync + 'static {
    fn before<'a>(
        &'a self,
        ctx: &'a server::Ctx,
        c: Call,
    ) -> BoxFuture<'a, Result<Outcome, ConfirmError>>;
}

/// `t.Sub(u)` in nanoseconds (saturating, as Go's).
pub(crate) fn sub_ns(t: gocompat::gotime::Time, u: gocompat::gotime::Time) -> i64 {
    t.unix_nano().saturating_sub(u.unix_nano())
}

/// `clip`: at most `n` bytes, cut back to valid UTF-8 (a `&str` is always
/// valid, so the cut moves back to a char boundary).
pub(crate) fn clip(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    s.get(..end).unwrap_or_default().to_string()
}

/// `rpcError`: a JSON-RPC error with a clipped message.
pub(crate) fn rpc_error(code: i64, msg: &str) -> server::RpcError {
    server::RpcError::wire(code, clip(msg, 1024))
}

/// `isErrorResult`.
pub(crate) fn is_error_result(msg: &str) -> CallToolResult {
    CallToolResult {
        content: vec![crate::mcpsdk::protocol::Content::Text {
            text: msg.to_string(),
            meta: gocompat::json::GoMap(None),
            annotations: None,
        }],
        is_error: true,
        ..CallToolResult::default()
    }
}
