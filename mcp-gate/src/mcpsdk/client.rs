//! go-sdk v1.9.1's client (`mcp/client.go`, the client half of
//! `mcp/shared.go` / `mcp/transport.go`, `mcp/cache.go`) over its
//! `internal/jsonrpc2` connection (`conn.go`), as the gate uses it: the
//! bridge's client to a companion and the people client to the Hub.
//!
//! - [`Client::connect`]: for 2026-07-28 `server/discover` (at most twice:
//!   a -32022 with `data.supported` renegotiates), falling back to
//!   `initialize` 2025-11-25 on any other outcome; then `initialize`
//!   (no version header), the version check, `notifications/initialized`.
//!   On 2026-07-28 with a tool list-changed handler and a server that
//!   offers it, `subscriptions/listen` runs until [`ClientSession::close`].
//! - The calls: every one through jsonrpc2's `Call` / `Await` and
//!   transport.go's `call` (`calling "<m>": …`, `connection closed:
//!   calling "<m>": …`, the caller's context error with
//!   `notifications/cancelled` sent off its path). Results are decoded
//!   as go-sdk's `Await` decodes them: `internal/json` (segmentio, exact
//!   keys) for plain structs, the types' own `UnmarshalJSON` otherwise
//!   ([`super::protocol::SdkResult`]). They are passed through as
//!   decoded: multi round-trip is off, an `inputRequests` result is the
//!   caller's (Tasks 17 / 18).
//! - 2026-07-28: the request `_meta` on every call, the list / read
//!   caches (`cache.go`; the tools cache is go-sdk's `put`, bounded here
//!   (R15), the others `putCacheable`, 512 entries), invalid tools
//!   dropped from `tools/list`, the `Mcp-Param-*` headers from the cached
//!   tool and one retry after -32020 with a refreshed tool whose bindings
//!   differ, each send through R15's one send invariant
//!   (`SessionInner::tools_send_gate`).
//! - Requests from the server (`clientMethodInfos`): `ping`,
//!   `elicitation/create` (the form / URL checks, `validateElicitSchema`,
//!   the handler, the answer's schema check: [`super::elicit_schema`]),
//!   `roots/list` and `sampling/createMessage` refused as go-sdk refuses
//!   them without roots / a sampling handler, the receiving
//!   [`ClientOptions::middleware`] first (the gate's decline);
//!   notifications invalidate the caches and call
//!   [`ClientOptions::on_tool_list_changed`]. `completion/complete` is
//!   refused (-32601): go-sdk sends it back to the server (PORTING
//!   reviewed exception, deny side).
//!
//! go-sdk's logger is a discard logger here (the gate passes none), so
//! nothing is logged; [`ClientError::log_text`] is the text a caller logs
//! (E10: no decoder text, upstream fragments clipped).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;

use gocompat::http::server::Ctx as CancelCtx;
use gocompat::json::{self, DecodeError, Encoder, GoDecode, GoEncode, GoMap, RawMessage, Value};
use gocompat::strconv;
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, Mutex};
use tokio::time::Instant;

use super::elicit_schema;
use super::jsonrpc::{self, Id, Message, Raw, WireError};
use super::protocol::{
    self, sdk_unmarshal, CallToolResult, ElicitParams, ElicitResult, GetPromptResult, GoAny,
    Implementation, InitializeResult, ListPromptsResult, ListResourceTemplatesResult,
    ListResourcesResult, ListToolsResult, Meta, ReadResourceResult, SdkResult, ServerCapabilities,
    Tool,
};
use super::server::{
    self, BoxFuture, RpcError, CODE_CONN_CLOSING, CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS,
    CODE_REJECTED, CODE_UNSUPPORTED_PROTOCOL_VERSION, META_KEY_CLIENT_CAPABILITIES,
    META_KEY_CLIENT_INFO, META_KEY_PROTOCOL_VERSION, META_KEY_SERVER_INFO, MISSING_PARAMS_OK,
    NOTIFICATION, V20241105, V20250326, V20250618, V20251125, V20260728,
};
use super::streamable_client::{
    self, Budget, Channel, ChannelHook, Incoming, Keep, Lease, StreamConn, Transport,
};

/// `supportedProtocolVersions`, newest first.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 5] =
    [V20260728, V20251125, V20250618, V20250326, V20241105];
/// `latestProtocolVersion`.
pub const LATEST_PROTOCOL_VERSION: &str = V20251125;
/// `codeUnsupportedMethod`.
pub const CODE_UNSUPPORTED_METHOD: i64 = -31001;
/// `notifyCancellationTimeout`.
const NOTIFY_CANCELLATION_TIMEOUT: Duration = Duration::from_secs(5);
/// `maxCacheEntries`.
const MAX_CACHE_ENTRIES: usize = 512;
/// R15: the most `tools/list` pages a refresh asks for (the bridge's own
/// `maxToolPages`, internal/bridge/upstream.go).
pub const MAX_TOOL_PAGES: usize = 100;
/// R15: the tools cache keeps at most this many pages…
pub const MAX_TOOLS_CACHE_PAGES: usize = 100;
/// …and at most this many bytes of results as received plus their keys
/// (the request cursors); the oldest other pages go first, and a page
/// over the cap alone isn't kept. go-sdk's tools cache has no bound.
/// A decoded page holds about 28× its raw bytes (the fix round 1
/// re-review measured 28.2× on a 4 MB page of numbers: each `Value` is
/// 32 bytes plus its own heap string), so a full cache holds about
/// 85 MiB decoded, well under the 1 GiB container limit.
pub const MAX_TOOLS_CACHE_BYTES: usize = 3 << 20;
/// R15: the text of a [`Kind::ToolsCache`] refusal. Nothing inside the
/// session recovers it (only a new session does, and a companion still
/// over the cap loses a page again), so it asks for nothing to be
/// retried.
pub const TOOLS_CACHE_REFUSED: &str = "more tools than Portcullis can keep track of";

/// Fix round 3: a tools/call refused on a session whose list_changed
/// channel ended (Rust only; never sent upstream).
pub const CHANNEL_ENDED: &str = "the session's list_changed channel ended";

fn lock<T>(m: &StdMutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ------------------------------------------------------------------ errors

/// What an error is besides its text (`errors.Is` targets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Plain,
    /// `context.DeadlineExceeded`.
    Deadline,
    /// `context.Canceled`.
    Canceled,
    /// `io.EOF`.
    Eof,
    /// `mcp.ErrSessionMissing`.
    SessionMissing,
    /// `mcp.ErrConnectionClosed`.
    ConnectionClosed,
    /// R15 (Rust only): the tools cache is no longer go-sdk's (a page
    /// dropped at its cap, not kept, or left unfetched by a cut refresh),
    /// so every `tools/call` and `tools/list` is refused rather than sent
    /// without its `Mcp-Param-*` headers, with stale ones, or refetched
    /// (the bridge logs `deny:tools_cache`). It lasts for the rest of the
    /// session (fix round 6: list_changed and a later -32020 refresh
    /// don't end it); the bridge must not drop its session for it.
    ToolsCache,
}

impl Kind {
    /// A context error's text.
    pub fn ctx_text(self) -> &'static str {
        match self {
            Kind::Deadline => "context deadline exceeded",
            _ => "context canceled",
        }
    }
}

#[derive(Debug)]
enum Node {
    /// A `*jsonrpc.Error` (`errors.As` finds it; `Is` compares codes).
    Wire(WireError),
    Leaf {
        text: String,
        log: String,
        kind: Kind,
    },
    /// `fmt.Errorf` with `%w`s (one child: `Unwrap() error`; more:
    /// `Unwrap() []error`), or `errors.Join`.
    Wrap {
        text: String,
        log: String,
        children: Vec<ClientError>,
    },
    /// A typed error a round-tripper returned (Task 16: the bridge's
    /// `*IdentityError`, which Go's `errors.As` finds through `url.Error`
    /// and go-sdk's `%w` wraps).
    Cause {
        text: String,
        log: String,
        cause: Cause,
    },
}

/// The value of a [`Node::Cause`] (never printed: `Debug` names nothing).
#[derive(Clone)]
pub struct Cause(pub Arc<dyn std::any::Any + Send + Sync>);

impl std::fmt::Debug for Cause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cause")
    }
}

/// A Go `error` tree as go-sdk's client returns it.
#[derive(Clone)]
pub struct ClientError(Arc<Node>);

impl std::fmt::Debug for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.log_text())
    }
}

impl ClientError {
    /// A `*jsonrpc.Error`.
    pub fn wire(we: WireError) -> ClientError {
        ClientError(Arc::new(Node::Wire(we)))
    }

    /// `errors.New(text)`: a text without upstream bytes.
    pub fn leaf(text: impl Into<String>) -> ClientError {
        let text = text.into();
        ClientError(Arc::new(Node::Leaf {
            log: text.clone(),
            text,
            kind: Kind::Plain,
        }))
    }

    /// A text and the text the gate logs for it (E10).
    pub fn leaf_log(text: impl Into<String>, log: impl Into<String>) -> ClientError {
        ClientError(Arc::new(Node::Leaf {
            text: text.into(),
            log: log.into(),
            kind: Kind::Plain,
        }))
    }

    /// A sentinel (`context.DeadlineExceeded`, `io.EOF`, …) or an error
    /// wrapping one.
    pub fn kind(kind: Kind, text: impl Into<String>) -> ClientError {
        let text = text.into();
        ClientError(Arc::new(Node::Leaf {
            log: text.clone(),
            text,
            kind,
        }))
    }

    /// `fmt.Errorf` wrapping `children` (logged as `text`).
    pub fn wrap(text: impl Into<String>, children: Vec<ClientError>) -> ClientError {
        let text = text.into();
        ClientError(Arc::new(Node::Wrap {
            log: text.clone(),
            text,
            children,
        }))
    }

    /// [`ClientError::wrap`] with its own log text.
    pub fn wrap_log(
        text: impl Into<String>,
        log: impl Into<String>,
        children: Vec<ClientError>,
    ) -> ClientError {
        ClientError(Arc::new(Node::Wrap {
            text: text.into(),
            log: log.into(),
            children,
        }))
    }

    /// `fmt.Errorf("%w: %w", a, b)`.
    pub fn wrap2(a: ClientError, b: ClientError) -> ClientError {
        ClientError::wrap_log(
            format!("{}: {}", a.text(), b.text()),
            format!("{}: {}", a.log_text(), b.log_text()),
            vec![a, b],
        )
    }

    /// `jsonrpc2.ErrRejected`.
    pub fn rejected() -> ClientError {
        ClientError::wire(WireError {
            code: CODE_REJECTED,
            message: "rejected by transport".to_string(),
            data: None,
        })
    }

    /// `jsonrpc2.ErrConnClosing`.
    pub fn conn_closing() -> ClientError {
        ClientError::wire(WireError {
            code: CODE_CONN_CLOSING,
            message: "connection is closing".to_string(),
            data: None,
        })
    }

    /// A typed cause (a round-tripper's own error) with its text and log
    /// text.
    pub fn cause(
        text: impl Into<String>,
        log: impl Into<String>,
        cause: Arc<dyn std::any::Any + Send + Sync>,
    ) -> ClientError {
        ClientError(Arc::new(Node::Cause {
            text: text.into(),
            log: log.into(),
            cause: Cause(cause),
        }))
    }

    /// `errors.As(err, &*T)` for a typed cause: the first, depth first.
    pub fn find_cause<T: std::any::Any>(&self) -> Option<&T> {
        match &*self.0 {
            Node::Cause { cause, .. } => cause.0.downcast_ref::<T>(),
            Node::Wrap { children, .. } => children.iter().find_map(ClientError::find_cause::<T>),
            _ => None,
        }
    }

    /// `err.Error()`.
    pub fn text(&self) -> String {
        match &*self.0 {
            Node::Wire(w) => w.message.clone(),
            Node::Leaf { text, .. } | Node::Wrap { text, .. } | Node::Cause { text, .. } => {
                text.clone()
            }
        }
    }

    /// E10: the text to log. go-sdk's texts as they are; an upstream's
    /// JSON-RPC error message clipped ([`protocol::LOG_FRAGMENT_MAX`]);
    /// no decoder text.
    pub fn log_text(&self) -> String {
        match &*self.0 {
            Node::Wire(w) => protocol::quote_clipped(&w.message),
            Node::Leaf { log, .. } | Node::Wrap { log, .. } | Node::Cause { log, .. } => {
                log.clone()
            }
        }
    }

    /// `errors.As(err, &*jsonrpc.Error)`: the first wire error, depth
    /// first.
    pub fn rpc_error(&self) -> Option<&WireError> {
        match &*self.0 {
            Node::Wire(w) => Some(w),
            Node::Leaf { .. } | Node::Cause { .. } => None,
            Node::Wrap { children, .. } => children.iter().find_map(ClientError::rpc_error),
        }
    }

    /// `errors.Is(err, <a wire error with code>)`.
    pub fn is_code(&self, code: i64) -> bool {
        match &*self.0 {
            Node::Wire(w) => w.code == code,
            Node::Leaf { .. } | Node::Cause { .. } => false,
            Node::Wrap { children, .. } => children.iter().any(|c| c.is_code(code)),
        }
    }

    /// `errors.Is(err, jsonrpc2.ErrRejected)`.
    pub fn is_rejected(&self) -> bool {
        self.is_code(CODE_REJECTED)
    }

    /// `errors.Is(err, <sentinel>)`.
    pub fn is(&self, kind: Kind) -> bool {
        match &*self.0 {
            Node::Wire(_) | Node::Cause { .. } => false,
            Node::Leaf { kind: k, .. } => *k == kind,
            Node::Wrap { children, .. } => children.iter().any(|c| c.is(kind)),
        }
    }

    /// `errors.Is(err, context.DeadlineExceeded)`.
    pub fn is_deadline(&self) -> bool {
        self.is(Kind::Deadline)
    }

    /// `errors.Is(err, context.Canceled)`.
    pub fn is_canceled(&self) -> bool {
        self.is(Kind::Canceled)
    }

    /// `errors.Is(err, mcp.ErrConnectionClosed)`.
    pub fn is_connection_closed(&self) -> bool {
        self.is(Kind::ConnectionClosed)
    }

    /// R15: refused because the tools cache is no longer go-sdk's (the
    /// bridge maps it to `deny:tools_cache` and its own text naming the
    /// companion).
    pub fn is_tools_cache(&self) -> bool {
        self.is(Kind::ToolsCache)
    }

    /// `withoutClosingErrors`.
    fn without_closing(&self) -> Option<ClientError> {
        if !self.is_code(CODE_CONN_CLOSING) {
            return Some(self.clone());
        }
        match &*self.0 {
            Node::Wrap { children, .. } if children.len() > 1 => {
                let causes: Vec<ClientError> = children
                    .iter()
                    .filter_map(ClientError::without_closing)
                    .collect();
                if causes.is_empty() {
                    return None;
                }
                let text = causes
                    .iter()
                    .map(ClientError::text)
                    .collect::<Vec<_>>()
                    .join("\n");
                // errors.Join's "\n" is Go's text; the log joins with
                // "; " so one log line stays one line (E10).
                let log = causes
                    .iter()
                    .map(ClientError::log_text)
                    .collect::<Vec<_>>()
                    .join("; ");
                Some(ClientError::wrap_log(text, log, causes))
            }
            Node::Wrap { children, .. } => children.first().and_then(ClientError::without_closing),
            _ => None,
        }
    }
}

/// A result's decode error (`calling "<m>": <err>`): E10 log text.
fn decode_error(e: &DecodeError) -> ClientError {
    let t = e.text();
    ClientError::leaf_log(t.clone(), protocol::upstream_log_text(&t))
}

// ----------------------------------------------------------------- context

/// The caller's `context.Context`: cancellation, a deadline, and the
/// values go-sdk reads (the protocol-version header, the called tool).
#[derive(Clone, Default)]
pub struct Ctx {
    cancel: Option<CancelCtx>,
    deadline: Option<Instant>,
    header_version: Option<String>,
    tool: Option<Arc<Tool>>,
    /// I3: where the charges of the results this context's calls decode
    /// are kept (the bridge's: the downstream request's).
    keep: Option<Keep>,
    /// I3: the call's share of the pool (its responses' refusal cancels
    /// this context alone).
    budget: Option<Budget>,
    /// Task 19 (C2): the claim its upstream requests are sent under.
    claim: Option<crate::drain::Claim>,
    /// Task 17W fix 2 (N-1): where the transport notes its requests'
    /// fate ([`CallStatus`]).
    call_status: Option<CallStatus>,
}

/// Task 17W fix 2 (N-1): the fate of the latest upstream request (one with
/// an id) sent with a context: [`CallStatus::NONE`] = none left the gate,
/// 0 = sent, no response head yet, else the response head's HTTP status.
#[derive(Clone, Debug)]
pub struct CallStatus(Arc<std::sync::atomic::AtomicI64>);

impl CallStatus {
    /// Nothing sent.
    pub const NONE: i64 = -1;

    pub fn new() -> CallStatus {
        CallStatus(Arc::new(std::sync::atomic::AtomicI64::new(Self::NONE)))
    }

    /// What was noted.
    pub fn get(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }

    pub(crate) fn set(&self, v: i64) {
        self.0.store(v, Ordering::SeqCst);
    }
}

impl Default for CallStatus {
    fn default() -> Self {
        CallStatus::new()
    }
}

impl Ctx {
    /// The context whose requests note their fate in `s`.
    pub fn with_call_status(mut self, s: CallStatus) -> Ctx {
        self.call_status = Some(s);
        self
    }

    /// Task 17W fix 3 (m-1): this context without [`Ctx::with_call_status`]'s
    /// note: its requests (the gate's own, e.g. the annotation's tools/list)
    /// aren't the forwarded request's.
    pub fn without_call_status(mut self) -> Ctx {
        self.call_status = None;
        self
    }

    /// Where this context's requests note their fate.
    pub(crate) fn call_status(&self) -> Option<&CallStatus> {
        self.call_status.as_ref()
    }

    /// The context whose upstream requests are sent under `c`.
    pub fn with_claim(mut self, c: Option<crate::drain::Claim>) -> Ctx {
        self.claim = c;
        self
    }

    /// The claim of this context's upstream requests.
    pub(crate) fn claim(&self) -> Option<&crate::drain::Claim> {
        self.claim.as_ref()
    }

    /// The context whose calls keep their results' charges in `k`.
    pub fn with_keep(mut self, k: Keep) -> Ctx {
        self.keep = Some(k);
        self
    }

    /// Where this context's calls keep their results' charges.
    pub fn keep(&self) -> Option<&Keep> {
        self.keep.as_ref()
    }

    /// I3: a child context (`context.WithCancel`) whose calls charge the
    /// pool as `person`'s; a refused response cancels the child only.
    pub fn with_budget(mut self, person: Option<&str>) -> (Ctx, Budget) {
        let child = match &self.cancel {
            Some(c) => c.child(),
            None => CancelCtx::new(),
        };
        let b = Budget::new(child.clone(), person);
        self.cancel = Some(child);
        self.budget = Some(b.clone());
        (self, b)
    }

    /// I3 fix round 2: a child context for a long-lived stream (the
    /// standalone GET, `subscriptions/listen`); a refused event closes
    /// that stream alone ([`Budget::stream`]).
    pub(crate) fn with_stream_budget(mut self) -> Ctx {
        let child = match &self.cancel {
            Some(c) => c.child(),
            None => CancelCtx::new(),
        };
        self.budget = Some(Budget::stream(child.clone()));
        self.cancel = Some(child);
        self
    }

    /// The call's [`Budget`].
    pub(crate) fn budget(&self) -> Option<&Budget> {
        self.budget.as_ref()
    }

    /// `context.Background()`.
    pub fn background() -> Ctx {
        Ctx::default()
    }

    /// A context cancelled with `c`.
    pub fn from_cancel(c: CancelCtx) -> Ctx {
        Ctx {
            cancel: Some(c),
            ..Ctx::default()
        }
    }

    /// `context.WithDeadline` (the earlier deadline wins).
    pub fn with_deadline(mut self, d: Instant) -> Ctx {
        self.deadline = Some(match self.deadline {
            Some(old) if old < d => old,
            _ => d,
        });
        self
    }

    /// `context.WithTimeout`.
    pub fn with_timeout(self, d: Duration) -> Ctx {
        self.with_deadline(streamable_client::add_instant(Instant::now(), d))
    }

    /// `context.WithoutCancel`: the values, no cancellation or deadline.
    pub fn without_cancel(&self) -> Ctx {
        Ctx {
            cancel: None,
            deadline: None,
            header_version: self.header_version.clone(),
            tool: self.tool.clone(),
            keep: self.keep.clone(),
            // Nothing left to cancel: a response here waits for room up
            // to BUDGET_WAIT (fix round 2), then its body errors.
            budget: None,
            // No claim: a send held for its claim's cancel would never
            // end here; once stopping it is refused instead (C2).
            claim: None,
            // Its sends aren't the call's.
            call_status: None,
        }
    }

    fn with_header_version(mut self, v: &str) -> Ctx {
        self.header_version = Some(v.to_string());
        self
    }

    fn with_tool(mut self, t: Option<Arc<Tool>>) -> Ctx {
        if t.is_some() {
            self.tool = t;
        }
        self
    }

    /// `ctx.Err()`.
    pub fn err(&self) -> Option<Kind> {
        if self.cancel.as_ref().is_some_and(CancelCtx::is_done) {
            return Some(Kind::Canceled);
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Some(Kind::Deadline);
        }
        None
    }

    /// `<-ctx.Done()`, then `ctx.Err()`.
    pub async fn done(&self) -> Kind {
        let cancelled = async {
            match &self.cancel {
                Some(c) => c.done().await,
                None => std::future::pending().await,
            }
        };
        let expired = async {
            match self.deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = cancelled => Kind::Canceled,
            () = expired => Kind::Deadline,
        }
    }

    /// The deadline.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// `protocolVersionFromContext` (`None` = unset).
    pub fn header_version(&self) -> Option<&str> {
        self.header_version.as_deref()
    }

    /// The tool `CallTool` put in the context.
    pub fn tool(&self) -> Option<&Tool> {
        self.tool.as_deref()
    }

    fn err_value(k: Kind) -> ClientError {
        ClientError::kind(k, k.ctx_text())
    }
}

// ------------------------------------------------------------------ options

/// `ElicitationCapabilities`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ElicitationCapabilities {
    pub form: bool,
    pub url: bool,
}

/// `ClientCapabilities`, the fields the gate sets (always explicit: the
/// nil default with roots isn't reachable).
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientCapabilities {
    pub elicitation: Option<ElicitationCapabilities>,
}

impl GoEncode for ClientCapabilities {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        if let Some(el) = self.elicitation {
            let mut first = true;
            e.key(&mut first, "elicitation");
            e.begin_object();
            let mut f2 = true;
            if el.form {
                e.key(&mut f2, "form");
                e.raw_bytes(b"{}");
            }
            if el.url {
                e.key(&mut f2, "url");
                e.raw_bytes(b"{}");
            }
            e.end_object();
        }
        e.end_object();
    }
}

/// The elicitation handler: the request's params (mode as sent), the
/// answer or a Go error (a plain one answers -32603).
pub type ElicitationHandler =
    Arc<dyn Fn(Ctx, ElicitParams) -> BoxFuture<Result<ElicitResult, RpcError>> + Send + Sync>;

/// A receiving middleware as the gate writes them: called with each
/// received method after its params decoded; `Some` answers with that
/// error instead of go-sdk's handler.
pub type Middleware = Arc<dyn Fn(&str) -> Option<RpcError> + Send + Sync>;

/// `ClientOptions` (the fields the gate sets).
#[derive(Clone, Default)]
pub struct ClientOptions {
    pub capabilities: ClientCapabilities,
    pub elicitation_handler: Option<ElicitationHandler>,
    pub on_tool_list_changed: Option<Arc<dyn Fn() + Send + Sync>>,
    pub middleware: Option<Middleware>,
    /// Fix round 3 (Rust only): run when the session's list_changed
    /// channel ends without reconnecting ([`ClientSession::channel_ended`]).
    pub on_channel_end: Option<ChannelHook>,
}

/// `mcp.Client`.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

struct ClientInner {
    impl_json: Vec<u8>,
    opts: ClientOptions,
}

impl Client {
    /// `mcp.NewClient(impl, opts)` (multi round-trip off).
    pub fn new(implementation: Implementation, opts: ClientOptions) -> Client {
        Client {
            inner: Arc::new(ClientInner {
                impl_json: json::marshal_no_html(&implementation),
                opts,
            }),
        }
    }

    /// `capabilities(protocolVersion)`.
    fn capabilities(&self, version: &str) -> ClientCapabilities {
        let mut caps = self.inner.opts.capabilities;
        if self.inner.opts.elicitation_handler.is_some() && caps.elicitation.is_none() {
            caps.elicitation = Some(ElicitationCapabilities {
                form: version >= V20251125,
                url: false,
            });
        }
        caps
    }

    /// `Client.Connect(ctx, transport, &ClientSessionOptions{ProtocolVersion:
    /// version})` ("" = the latest).
    // Task 17 fix round 5: Connect's own error paths close the session it
    // never handed out (clippy.toml's ClientSession::close rule).
    #[allow(clippy::disallowed_methods)]
    pub async fn connect(
        &self,
        ctx: &Ctx,
        transport: &Transport,
        version: &str,
    ) -> Result<ClientSession, ClientError> {
        let t = transport.connect();
        let cs = ClientSession::start(self.clone(), t);
        let mut pv = if version.is_empty() {
            LATEST_PROTOCOL_VERSION.to_string()
        } else {
            version.to_string()
        };
        if pv.as_str() >= V20260728 {
            let mut dctx = ctx.clone().with_header_version(&pv);
            for _ in 0..2 {
                match cs.discover(&dctx).await {
                    Ok(res) => {
                        let tools_changed = res
                            .capabilities
                            .as_ref()
                            .and_then(|c| c.tools.as_ref())
                            .is_some_and(|t| t.list_changed);
                        let v = res.protocol_version.clone();
                        cs.inner.set_init(res);
                        cs.inner.conn.t.session_updated(Some(v)).await;
                        if self.inner.opts.on_tool_list_changed.is_some() && tools_changed {
                            cs.start_listen();
                        }
                        return Ok(cs);
                    }
                    Err(e) => {
                        let next = e.rpc_error().and_then(|w| {
                            if w.code != CODE_UNSUPPORTED_PROTOCOL_VERSION {
                                return None;
                            }
                            let data = w.data.as_deref().filter(|d| !d.is_empty())?;
                            let mut d = SupportedData::default();
                            sdk_unmarshal(data, &mut d).ok()?;
                            let v = negotiate(d.supported.as_slice())?;
                            (v >= V20260728).then(|| v.to_string())
                        });
                        match next {
                            Some(v) => dctx = ctx.clone().with_header_version(&v),
                            None => break,
                        }
                    }
                }
            }
            pv = V20251125.to_string();
        }
        let params = InitializeOut {
            client_info: &self.inner.impl_json,
            protocol_version: &pv,
            capabilities: self.capabilities(&pv),
        };
        let ictx = ctx.clone().with_header_version("");
        let res: Result<InitializeResult, ClientError> = cs
            .inner
            .call(
                &ictx,
                "initialize",
                json::marshal_no_html(&params),
                plain_decode,
            )
            .await;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                let _ = cs.close().await;
                return Err(e);
            }
        };
        if !SUPPORTED_PROTOCOL_VERSIONS.contains(&res.protocol_version.as_str()) {
            let _ = cs.close().await;
            return Err(ClientError::leaf_log(
                format!(
                    "unsupported protocol version: {}",
                    strconv::quote(&res.protocol_version)
                ),
                format!(
                    "unsupported protocol version: {}",
                    protocol::quote_clipped(&res.protocol_version)
                ),
            ));
        }
        let v = res.protocol_version.clone();
        cs.inner.set_init(res);
        cs.inner.conn.t.session_updated(Some(v)).await;
        if let Err(e) = cs
            .inner
            .notify(ctx, "notifications/initialized", b"{}".to_vec())
            .await
        {
            let _ = cs.close().await;
            return Err(e);
        }
        Ok(cs)
    }
}

/// `negotiateMutuallySupportedVersion`.
fn negotiate(supported: &[String]) -> Option<&'static str> {
    SUPPORTED_PROTOCOL_VERSIONS
        .into_iter()
        .find(|v| supported.iter().any(|s| s == v))
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct SupportedData: "mcp.UnsupportedProtocolVersionData", "UnsupportedProtocolVersionData" {
        supported: json::Slice<String> => "supported",
    }
}

gocompat::go_struct! {
    decode:
    /// `DiscoverResult` as the client decodes it.
    #[derive(Debug, Default)]
    struct DiscoverResultIn: "mcp.DiscoverResult", "DiscoverResult" {
        result_type: String => "resultType,omitempty",
        meta: Meta => "_meta,omitempty",
        ttl_ms: i64 => "ttlMs",
        cache_scope: String => "cacheScope",
        supported_versions: json::Slice<String> => "supportedVersions",
        capabilities: Option<ServerCapabilities> => "capabilities",
        instructions: String => "instructions,omitempty",
    }
}

/// `initializeParamsV2` as go-sdk writes it.
struct InitializeOut<'a> {
    client_info: &'a [u8],
    protocol_version: &'a str,
    capabilities: ClientCapabilities,
}

impl GoEncode for InitializeOut<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        e.key(&mut first, "clientInfo");
        e.raw_bytes(self.client_info);
        e.key(&mut first, "protocolVersion");
        e.string(self.protocol_version.as_bytes());
        e.key(&mut first, "capabilities");
        self.capabilities.encode_go(e);
        e.end_object();
    }
}

/// Plain result structs: `internal/json` (segmentio, exact keys).
fn plain_decode<T: GoDecode + Default>(raw: &[u8]) -> Result<T, DecodeError> {
    let mut v = T::default();
    sdk_unmarshal(raw, &mut v)?;
    Ok(v)
}

/// [`plain_decode`] with the result's size in bytes (the tools cache's
/// bound).
fn sized_decode<T: GoDecode + Default>(raw: &[u8]) -> Result<(T, usize), DecodeError> {
    plain_decode(raw).map(|v| (v, raw.len()))
}

fn sdk_result<T: SdkResult>(raw: &[u8]) -> Result<T, DecodeError> {
    T::decode(raw)
}

// ------------------------------------------------------------- the params

/// `ListToolsParams` / `ListPromptsParams` / `ListResourcesParams` /
/// `ListResourceTemplatesParams`.
#[derive(Default)]
pub struct ListParams {
    pub meta: Meta,
    pub cursor: String,
}

/// `CallToolParams`: `arguments` raw JSON (`None` = `{}`, as go-sdk
/// sets a nil one); `input_responses` raw (`None` = omitted).
#[derive(Default)]
pub struct CallToolParams {
    pub meta: Meta,
    pub name: String,
    pub arguments: Option<Vec<u8>>,
    pub input_responses: Option<Vec<u8>>,
    pub request_state: String,
}

/// `GetPromptParams`.
#[derive(Default)]
pub struct GetPromptParams {
    pub meta: Meta,
    pub name: String,
    pub arguments: Option<BTreeMap<String, String>>,
    pub input_responses: Option<Vec<u8>>,
    pub request_state: String,
}

/// `ReadResourceParams`.
#[derive(Default)]
pub struct ReadResourceParams {
    pub meta: Meta,
    pub uri: String,
    pub input_responses: Option<Vec<u8>>,
    pub request_state: String,
}

/// One JSON object written member by member (go-sdk's `jsonMarshal`:
/// no HTML escaping).
struct Obj {
    buf: Vec<u8>,
}

impl Obj {
    fn new() -> Obj {
        Obj { buf: vec![b'{'] }
    }

    fn raw(&mut self, k: &str, v: &[u8]) {
        let key = enc(k);
        // Exactly this member and the byte after it (`,` or `}`): a large
        // value isn't followed by a doubling of the buffer (round 5).
        self.buf
            .reserve_exact(key.len().saturating_add(v.len()).saturating_add(3));
        if self.buf.len() > 1 {
            self.buf.push(b',');
        }
        self.buf.extend_from_slice(&key);
        self.buf.push(b':');
        self.buf.extend_from_slice(v);
    }

    fn str(&mut self, k: &str, v: &str) {
        let b = enc(v);
        self.raw(k, &b);
    }

    fn finish(mut self) -> Vec<u8> {
        self.buf.push(b'}');
        self.buf
    }
}

/// A value encoded as go-sdk's `jsonMarshal` writes it.
fn enc<T: GoEncode + ?Sized>(v: &T) -> Vec<u8> {
    json::marshal_no_html(v)
}

/// `injectRequestMeta` merged into the caller's `_meta` (`None` = the old
/// protocol: the caller's `_meta` alone).
fn meta_bytes(meta: &Meta, inject: Option<&[(&str, Vec<u8>)]>) -> Option<Vec<u8>> {
    let mut m: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    if let Some(src) = &meta.0 {
        for (k, v) in src {
            m.insert(k.clone(), enc(v));
        }
    }
    match inject {
        Some(add) => {
            for (k, v) in add {
                m.entry((*k).to_string()).or_insert_with(|| v.clone());
            }
        }
        None if meta.0.as_ref().is_none_or(BTreeMap::is_empty) => return None,
        None => {}
    }
    let mut o = Obj::new();
    for (k, v) in &m {
        o.raw(k, v);
    }
    Some(o.finish())
}

// ------------------------------------------------------------------ caches

struct CacheEntry<R> {
    result: Arc<R>,
    ttl_ms: i64,
    /// The result's bytes as received (the tools cache's bound; 0 in the
    /// others).
    size: usize,
    received_at: Instant,
}

impl<R> CacheEntry<R> {
    fn is_valid(&self) -> bool {
        let ttl = Duration::from_millis(u64::try_from(self.ttl_ms).unwrap_or(0));
        Instant::now().saturating_duration_since(self.received_at) < ttl
    }
}

/// `methodCache`. The flag (the tools cache, R15) is the session's
/// divergence: set when a page go-sdk would hold is missing here (one
/// dropped at the caps, one not kept, one a cut refresh never fetched),
/// set only under the map's lock, and never cleared (fix round 6:
/// `invalidate` empties the map only), so it lasts for the rest of the
/// ClientSession. [`SessionInner::tools_send_gate`] and `list_tools`
/// read it.
struct MethodCache<R>(StdMutex<HashMap<String, CacheEntry<R>>>, AtomicBool);

impl<R> Default for MethodCache<R> {
    fn default() -> Self {
        MethodCache(StdMutex::new(HashMap::new()), AtomicBool::new(false))
    }
}

impl<R> MethodCache<R> {
    /// R15: whether the tools cache diverged from go-sdk's (the unit
    /// tests; the send paths read it under their own lock).
    #[cfg(test)]
    fn diverged(&self) -> bool {
        let _m = lock(&self.0);
        self.1.load(Ordering::SeqCst)
    }

    fn get(&self, key: &str) -> Option<Arc<R>> {
        Self::get_locked(&mut lock(&self.0), key)
    }

    /// R15: `get` unless the cache diverged (`None`), both under one
    /// lock, so that a page dropped meanwhile can't be read as a miss.
    fn get_unless_diverged(&self, key: &str) -> Option<Option<Arc<R>>> {
        let mut m = lock(&self.0);
        if self.1.load(Ordering::SeqCst) {
            return None;
        }
        Some(Self::get_locked(&mut m, key))
    }

    fn get_locked(m: &mut HashMap<String, CacheEntry<R>>, key: &str) -> Option<Arc<R>> {
        let e = m.get(key)?;
        if e.ttl_ms <= 0 || !e.is_valid() {
            m.remove(key);
            return None;
        }
        Some(e.result.clone())
    }

    /// `put` (whatever the TTL: `lookupTool` reads expired pages too),
    /// bounded (R15): at most [`MAX_TOOLS_CACHE_PAGES`] pages and
    /// [`MAX_TOOLS_CACHE_BYTES`] bytes, `size` being the page's result as
    /// received. The oldest other pages are dropped first; the new one
    /// always stays.
    ///
    /// Returns whether a page was lost: one dropped, or this one not kept
    /// because alone it is over the byte cap. A loss sets the divergence
    /// under the same lock (R15: from then on every call and list is
    /// refused).
    fn put(&self, key: &str, result: Arc<R>, ttl_ms: i64, size: usize) -> bool {
        let mut m = lock(&self.0);
        let size = size.saturating_add(key.len());
        if size > MAX_TOOLS_CACHE_BYTES {
            m.remove(key);
            self.1.store(true, Ordering::SeqCst);
            return true;
        }
        m.insert(
            key.to_string(),
            CacheEntry {
                result,
                ttl_ms,
                size,
                received_at: Instant::now(),
            },
        );
        let mut lost = false;
        loop {
            let bytes = m.values().fold(0usize, |a, e| a.saturating_add(e.size));
            if m.len() <= MAX_TOOLS_CACHE_PAGES && bytes <= MAX_TOOLS_CACHE_BYTES {
                return lost;
            }
            let oldest = m
                .iter()
                .filter(|(k, _)| k.as_str() != key)
                .min_by_key(|(_, e)| e.received_at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    m.remove(&k);
                    lost = true;
                    self.1.store(true, Ordering::SeqCst);
                }
                None => return lost,
            }
        }
    }

    fn put_cacheable(&self, key: &str, result: Arc<R>, ttl_ms: i64) {
        if ttl_ms <= 0 {
            self.invalidate_key(key);
            return;
        }
        let mut m = lock(&self.0);
        if !m.contains_key(key) && m.len() >= MAX_CACHE_ENTRIES {
            m.retain(|_, e| e.is_valid());
            if m.len() >= MAX_CACHE_ENTRIES {
                let oldest = m
                    .iter()
                    .min_by_key(|(_, e)| e.received_at)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    m.remove(&k);
                }
            }
        }
        m.insert(
            key.to_string(),
            CacheEntry {
                result,
                ttl_ms,
                size: 0,
                received_at: Instant::now(),
            },
        );
    }

    /// `invalidate`: the map emptied. The divergence stays (R15, fix
    /// round 6): after a cut or a loss, go-sdk's own refresh may still be
    /// paging and caching pages Rust never fetched.
    fn invalidate(&self) {
        lock(&self.0).clear();
    }

    /// R15: pages go-sdk would hold are missing (a refresh cut short).
    fn mark_diverged(&self) {
        let _m = lock(&self.0);
        self.1.store(true, Ordering::SeqCst);
    }

    fn invalidate_key(&self, key: &str) {
        lock(&self.0).remove(key);
    }
}

// -------------------------------------------------------------- jsonrpc2

/// A request the peer sent.
struct InReq {
    id: Id,
    method: String,
    params: Option<Vec<u8>>,
    cancel: CancelCtx,
}

type CallResult = Result<Vec<u8>, ClientError>;

#[derive(Default)]
struct State {
    conn_closing: bool,
    read_err: Option<ClientError>,
    write_err: Option<ClientError>,
    closer_used: bool,
    close_err: Option<ClientError>,
    outgoing: HashMap<i64, oneshot::Sender<CallResult>>,
    /// I3: where an outgoing call's answer's charge goes (its context's
    /// [`Keep`]); a call without one drops the charge at once.
    outgoing_keep: HashMap<i64, Keep>,
    outgoing_notifications: i64,
    incoming: i64,
    incoming_by_id: HashMap<Id, CancelCtx>,
    handler_queue: VecDeque<InReq>,
    handler_running: bool,
    reading: bool,
}

impl State {
    fn idle(&self) -> bool {
        self.outgoing.is_empty()
            && self.outgoing_notifications == 0
            && self.incoming == 0
            && !self.handler_running
    }

    /// `shuttingDown(ErrConnClosing)`.
    fn shutting_down(&self) -> Option<ClientError> {
        if self.conn_closing {
            return Some(ClientError::conn_closing());
        }
        if let Some(e) = &self.read_err {
            return Some(ClientError::wrap2(ClientError::conn_closing(), e.clone()));
        }
        if let Some(e) = &self.write_err {
            return Some(ClientError::wrap2(ClientError::conn_closing(), e.clone()));
        }
        None
    }
}

/// `jsonrpc2.Connection` over the streamable connection.
struct Conn {
    t: Arc<StreamConn>,
    seq: std::sync::atomic::AtomicI64,
    st: Mutex<State>,
    done: CancelCtx,
}

impl Conn {
    /// `updateInFlight`: `f` under the lock, then the close once idle
    /// and shutting down (the closer runs under the lock, as Go's).
    async fn update<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let mut s = self.st.lock().await;
        let r = f(&mut s);
        if self.done.is_done() {
            return r;
        }
        if s.idle() && s.shutting_down().is_some() {
            if !s.closer_used {
                s.closer_used = true;
                s.close_err = self.t.close().await;
            }
            if !s.reading {
                self.done.cancel();
            }
        }
        r
    }

    /// `write`.
    async fn write(&self, ctx: &Ctx, live: bool, msg: Message) -> Result<(), ClientError> {
        let is_note = matches!(&msg, Message::Request { id, .. } if !id.is_valid());
        let err = self
            .update(|s| {
                if is_note && s.outgoing_notifications > 0 {
                    None
                } else {
                    s.shutting_down()
                }
            })
            .await;
        let res = match err {
            Some(e) => Err(e),
            None => self.t.write(ctx, &msg).await,
        };
        if let Err(e) = &res {
            let ctx_live = !live || ctx.err().is_none();
            if ctx_live && !e.is_rejected() {
                let e = e.clone();
                self.update(|s| {
                    if s.write_err.is_none() {
                        s.write_err = Some(e);
                        for c in s.incoming_by_id.values() {
                            c.cancel();
                        }
                    }
                })
                .await;
            }
        }
        res
    }

    /// `Notify`.
    async fn notify(&self, ctx: &Ctx, method: &str, params: Vec<u8>) -> Result<(), ClientError> {
        let refused = self
            .update(|s| {
                if s.outgoing.is_empty() && s.incoming_by_id.is_empty() {
                    if let Some(e) = s.shutting_down() {
                        return Some(e);
                    }
                }
                s.outgoing_notifications = s.outgoing_notifications.saturating_add(1);
                None
            })
            .await;
        if let Some(e) = refused {
            return Err(e);
        }
        let msg = Message::Request {
            id: Id::None,
            method: method.to_string(),
            params: Some(params),
        };
        let r = self.write(ctx, true, msg).await;
        self.update(|s| s.outgoing_notifications = s.outgoing_notifications.saturating_sub(1))
            .await;
        r
    }

    /// `Call`: the id and the channel its answer comes on.
    async fn start_call(
        &self,
        ctx: &Ctx,
        method: &str,
        params: Vec<u8>,
    ) -> (i64, oneshot::Receiver<CallResult>) {
        let id = self
            .seq
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .wrapping_add(1);
        let (tx, rx) = oneshot::channel();
        let keep = ctx.keep.clone();
        let refused = self
            .update(|s| match s.shutting_down() {
                Some(e) => Err((tx, e)),
                None => {
                    s.outgoing.insert(id, tx);
                    if let Some(k) = keep {
                        s.outgoing_keep.insert(id, k);
                    }
                    Ok(())
                }
            })
            .await;
        if let Err((tx, e)) = refused {
            let _ = tx.send(Err(e));
            return (id, rx);
        }
        let msg = Message::Request {
            id: Id::Int(id),
            method: method.to_string(),
            params: Some(params),
        };
        if let Err(e) = self.write(ctx, true, msg).await {
            self.retire(id, e).await;
        }
        (id, rx)
    }

    /// `Retire`.
    async fn retire(&self, id: i64, err: ClientError) {
        self.update(|s| {
            s.outgoing_keep.remove(&id);
            if let Some(tx) = s.outgoing.remove(&id) {
                let _ = tx.send(Err(err));
            }
        })
        .await;
    }

    /// `Close`: no new work, then wait until done.
    async fn close(&self) -> Option<ClientError> {
        self.update(|s| s.conn_closing = true).await;
        self.done.done().await;
        self.st.lock().await.close_err.clone()
    }
}

// ---------------------------------------------------------------- session

/// `mcp.ClientSession`.
#[derive(Clone)]
pub struct ClientSession {
    inner: Arc<SessionInner>,
}

struct SessionInner {
    client: Client,
    conn: Conn,
    init: StdMutex<Option<Arc<InitializeResult>>>,
    listen_cancel: StdMutex<Option<CancelCtx>>,
    tools_cache: MethodCache<ListToolsResult>,
    prompts_cache: MethodCache<ListPromptsResult>,
    resources_cache: MethodCache<ListResourcesResult>,
    templates_cache: MethodCache<ListResourceTemplatesResult>,
    read_cache: MethodCache<ReadResourceResult>,
}

impl ClientSession {
    fn start(client: Client, t: Arc<StreamConn>) -> ClientSession {
        t.set_channel_hook(client.inner.opts.on_channel_end.clone());
        let inner = Arc::new(SessionInner {
            client,
            conn: Conn {
                t,
                seq: std::sync::atomic::AtomicI64::new(0),
                st: Mutex::new(State {
                    reading: true,
                    ..State::default()
                }),
                done: CancelCtx::new(),
            },
            init: StdMutex::new(None),
            listen_cancel: StdMutex::new(None),
            tools_cache: MethodCache::default(),
            prompts_cache: MethodCache::default(),
            resources_cache: MethodCache::default(),
            templates_cache: MethodCache::default(),
            read_cache: MethodCache::default(),
        });
        let reader = inner.clone();
        tokio::spawn(async move { reader.read_incoming().await });
        ClientSession { inner }
    }

    /// Go `cs1 == cs2` (the same `*ClientSession`).
    pub fn same(&self, other: &ClientSession) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// `InitializeResult()`.
    pub fn initialize_result(&self) -> Option<Arc<InitializeResult>> {
        lock(&self.inner.init).clone()
    }

    /// `ID()`: the session id.
    pub fn id(&self) -> String {
        self.inner.conn.t.session_id()
    }

    /// Fix round 3: the list_changed channel's state.
    pub fn channel(&self) -> Channel {
        self.inner.conn.t.channel()
    }

    /// The list_changed channel ended without reconnecting, or is ending
    /// (fix round 4: the standalone stream failing the connection itself,
    /// or the channel's stream refused for room, before `Ended`).
    pub fn channel_ended(&self) -> bool {
        self.inner.conn.t.channel_ending()
    }

    /// go-sdk failed the connection (`failConnection`): every call on it
    /// fails as Go's does.
    pub fn failed(&self) -> bool {
        self.inner.conn.t.failure().is_some()
    }

    /// Fix round 3 (main's ruling): a session that must not serve
    /// tools/call any more and still could (its channel ended, its
    /// connection healthy). A failed connection is left to fail its calls
    /// as Go's does (nothing is sent on it).
    pub fn deaf(&self) -> bool {
        self.channel() == Channel::Ended && !self.failed()
    }

    /// `Close`: the listen call cancelled, then the connection (DELETE).
    pub async fn close(&self) -> Option<ClientError> {
        if let Some(c) = lock(&self.inner.listen_cancel).take() {
            c.cancel();
        }
        self.inner.conn.close().await
    }

    /// `discover`.
    async fn discover(&self, ctx: &Ctx) -> Result<InitializeResult, ClientError> {
        let pv = ctx.header_version().unwrap_or_default().to_string();
        let caps = self.inner.client.capabilities(&pv);
        let inject = [
            (META_KEY_CLIENT_CAPABILITIES, enc(&caps)),
            (
                META_KEY_CLIENT_INFO,
                self.inner.client.inner.impl_json.clone(),
            ),
            (META_KEY_PROTOCOL_VERSION, enc(pv.as_str())),
        ];
        let mut o = Obj::new();
        if let Some(m) = meta_bytes(&Meta::default(), Some(&inject)) {
            o.raw("_meta", &m);
        }
        let res: DiscoverResultIn = self
            .inner
            .call(ctx, "server/discover", o.finish(), plain_decode)
            .await?;
        let sv = res.supported_versions.as_slice();
        let negotiated = if sv.contains(&pv) {
            Some(pv.clone())
        } else {
            negotiate(sv).map(str::to_string)
        };
        let negotiated = match negotiated {
            Some(v) if v.as_str() >= V20260728 => v,
            _ => {
                return Err(ClientError::wire(WireError {
                    code: CODE_UNSUPPORTED_PROTOCOL_VERSION,
                    message: "unsupported protocol version".to_string(),
                    data: None,
                }))
            }
        };
        let server_info = res
            .meta
            .0
            .as_ref()
            .and_then(|m| m.get(META_KEY_SERVER_INFO))
            .and_then(|v| {
                let mut i: Option<Implementation> = None;
                // decodeMetaValue's remarshal: json.Marshal, then
                // internal/json (segmentio).
                sdk_unmarshal(&json::marshal(v), &mut i).ok()?;
                i
            });
        Ok(InitializeResult {
            capabilities: res.capabilities,
            instructions: res.instructions,
            protocol_version: negotiated,
            server_info,
            ..InitializeResult::default()
        })
    }

    /// The listen call (`awaitSubscriptionsListen`) until Close.
    fn start_listen(&self) {
        let c = CancelCtx::new();
        *lock(&self.inner.listen_cancel) = Some(c.clone());
        self.inner.conn.t.channel_open(Channel::Opening);
        let inner = self.inner.clone();
        tokio::spawn(async move {
            // I3 fix round 2: a refused event ends this call alone.
            let ctx = Ctx::from_cancel(c.clone()).with_stream_budget();
            inner.conn.t.set_stream_budget(ctx.budget().cloned());
            let mut o = Obj::new();
            if let Some(m) = meta_bytes(&Meta::default(), inner.inject().as_deref()) {
                o.raw("_meta", &m);
            }
            o.raw("notifications", b"{\"toolsListChanged\":true}");
            let r: Result<Ignored, ClientError> = inner
                .call(&ctx, "subscriptions/listen", o.finish(), plain_decode)
                .await;
            // Fix round 3: go-sdk never listens again (client.go:1449-1463)
            // and serves on; here an end that isn't Close's ends the
            // channel. Fix round 4 (I2): only a JSON-RPC error answer
            // before any message on the listen leaves it `None`.
            let refused = ctx.budget().is_some_and(Budget::is_refused);
            if refused || !c.is_done() {
                // The companion's own error answer: not go-sdk's local
                // ErrConnClosing / ErrRejected.
                let error_answer = matches!(&r, Err(e) if e.rpc_error().is_some_and(|w| {
                    w.code != CODE_CONN_CLOSING && w.code != CODE_REJECTED
                }));
                inner.conn.t.listen_ended(refused, error_answer);
            }
        });
    }

    /// `ListTools`.
    pub async fn list_tools(
        &self,
        ctx: &Ctx,
        p: &ListParams,
    ) -> Result<Arc<ListToolsResult>, ClientError> {
        let s = &self.inner;
        let newp = s.uses_new_protocol();
        if newp {
            // R15: once the cache diverged, no list is answered: a miss
            // may be a page go-sdk still holds (never refetched), and a
            // hit may be older than go-sdk's page (its refresh after a
            // call Rust refused lists again). Fix round 6 refuses hits
            // too; the state lasts for the session.
            match s.tools_cache.get_unless_diverged(&p.cursor) {
                None => return Err(s.tools_cache_refused()),
                Some(Some(r)) => return Ok(r),
                Some(None) => {}
            }
        }
        let (mut r, size): (ListToolsResult, usize) = s
            .call(ctx, "tools/list", s.list_params(p), sized_decode)
            .await?;
        let tools: Vec<Option<Tool>> = std::mem::take(&mut r.tools)
            .into_vec()
            .into_iter()
            .filter(|t| {
                t.as_ref().is_some_and(|t| {
                    server::validate_param_header_annotations(&t.input_schema.0).is_ok()
                })
            })
            .collect();
        r.tools = json::Slice::from_vec(tools);
        let ttl = r.ttl_ms;
        let r = Arc::new(r);
        if newp {
            s.tools_cache.put(&p.cursor, r.clone(), ttl, size);
        }
        Ok(r)
    }

    /// `ListPrompts`.
    pub async fn list_prompts(
        &self,
        ctx: &Ctx,
        p: &ListParams,
    ) -> Result<Arc<ListPromptsResult>, ClientError> {
        let s = &self.inner;
        let newp = s.uses_new_protocol();
        if newp {
            if let Some(r) = s.prompts_cache.get(&p.cursor) {
                return Ok(r);
            }
        }
        let r: ListPromptsResult = s
            .call(ctx, "prompts/list", s.list_params(p), plain_decode)
            .await?;
        let ttl = r.ttl_ms;
        let r = Arc::new(r);
        if newp {
            s.prompts_cache.put_cacheable(&p.cursor, r.clone(), ttl);
        }
        Ok(r)
    }

    /// `ListResources`.
    pub async fn list_resources(
        &self,
        ctx: &Ctx,
        p: &ListParams,
    ) -> Result<Arc<ListResourcesResult>, ClientError> {
        let s = &self.inner;
        let newp = s.uses_new_protocol();
        if newp {
            if let Some(r) = s.resources_cache.get(&p.cursor) {
                return Ok(r);
            }
        }
        let r: ListResourcesResult = s
            .call(ctx, "resources/list", s.list_params(p), plain_decode)
            .await?;
        let ttl = r.ttl_ms;
        let r = Arc::new(r);
        if newp {
            s.resources_cache.put_cacheable(&p.cursor, r.clone(), ttl);
        }
        Ok(r)
    }

    /// `ListResourceTemplates`.
    pub async fn list_resource_templates(
        &self,
        ctx: &Ctx,
        p: &ListParams,
    ) -> Result<Arc<ListResourceTemplatesResult>, ClientError> {
        let s = &self.inner;
        let newp = s.uses_new_protocol();
        if newp {
            if let Some(r) = s.templates_cache.get(&p.cursor) {
                return Ok(r);
            }
        }
        let r: ListResourceTemplatesResult = s
            .call(
                ctx,
                "resources/templates/list",
                s.list_params(p),
                plain_decode,
            )
            .await?;
        let ttl = r.ttl_ms;
        let r = Arc::new(r);
        if newp {
            s.templates_cache.put_cacheable(&p.cursor, r.clone(), ttl);
        }
        Ok(r)
    }

    /// `ReadResource`.
    pub async fn read_resource(
        &self,
        ctx: &Ctx,
        p: &ReadResourceParams,
    ) -> Result<Arc<ReadResourceResult>, ClientError> {
        let s = &self.inner;
        let newp = s.uses_new_protocol();
        let use_cache = newp && p.input_responses.is_none() && p.request_state.is_empty();
        if use_cache {
            if let Some(r) = s.read_cache.get(&p.uri) {
                return Ok(r);
            }
        }
        let mut o = Obj::new();
        if let Some(m) = meta_bytes(&p.meta, s.inject().as_deref()) {
            o.raw("_meta", &m);
        }
        o.str("uri", &p.uri);
        add_mrtr(&mut o, p.input_responses.as_deref(), &p.request_state);
        let r: ReadResourceResult = s
            .call(ctx, "resources/read", o.finish(), sdk_result)
            .await?;
        let ttl = r.ttl_ms;
        let needs = r.needs_input();
        let r = Arc::new(r);
        if use_cache && !needs {
            s.read_cache.put_cacheable(&p.uri, r.clone(), ttl);
        }
        Ok(r)
    }

    /// `GetPrompt`.
    pub async fn get_prompt(
        &self,
        ctx: &Ctx,
        p: &GetPromptParams,
    ) -> Result<GetPromptResult, ClientError> {
        let s = &self.inner;
        let mut o = Obj::new();
        if let Some(m) = meta_bytes(&p.meta, s.inject().as_deref()) {
            o.raw("_meta", &m);
        }
        if let Some(a) = p.arguments.as_ref().filter(|a| !a.is_empty()) {
            o.raw("arguments", &enc(&GoMap(Some(a.clone()))));
        }
        o.str("name", &p.name);
        add_mrtr(&mut o, p.input_responses.as_deref(), &p.request_state);
        s.call(ctx, "prompts/get", o.finish(), sdk_result).await
    }

    /// `CallTool`: the cached tool's `Mcp-Param-*` bindings; on
    /// 2026-07-28 a -32020 refreshes the tool and retries once when its
    /// bindings changed.
    pub async fn call_tool(
        &self,
        ctx: &Ctx,
        p: &CallToolParams,
    ) -> Result<CallToolResult, ClientError> {
        let s = &self.inner;
        // Task 22 round 5: the params are built again (from the same
        // inputs) for the one retry rather than kept as a second copy of a
        // large call.
        let inject = s.inject();
        let build = || {
            let mut o = Obj::new();
            if let Some(m) = meta_bytes(&p.meta, inject.as_deref()) {
                o.raw("_meta", &m);
            }
            o.str("name", &p.name);
            match &p.arguments {
                // Written from the borrowed bytes (no copy first).
                Some(a) => o.raw("arguments", &enc(&Raw(a))),
                None => o.raw("arguments", b"{}"),
            }
            add_mrtr(&mut o, p.input_responses.as_deref(), &p.request_state);
            o.finish()
        };
        s.channel_send_gate()?;
        let tool = s.tools_send_gate(&p.name, None)?;
        let res = s
            .call(
                &ctx.clone().with_tool(tool.clone()),
                "tools/call",
                build(),
                sdk_result,
            )
            .await;
        if let Err(e) = &res {
            if s.uses_new_protocol()
                && e.rpc_error()
                    .is_some_and(|w| w.code == CODE_HEADER_MISMATCH)
            {
                if let Some(fresh) = self.refresh_tool(ctx, &p.name).await {
                    if param_header_paths(tool.as_deref()) != param_header_paths(Some(&fresh)) {
                        s.channel_send_gate()?;
                        let fresh = s.tools_send_gate(&p.name, Some(fresh))?;
                        return s
                            .call(
                                &ctx.clone().with_tool(fresh),
                                "tools/call",
                                build(),
                                sdk_result,
                            )
                            .await;
                    }
                }
            }
        }
        res
    }

    /// `refreshTool`: the tools cache dropped, every page listed until
    /// the tool (go-sdk's pagination: bounded by the context only).
    ///
    /// R15 (Rust only): go-sdk pages until an empty cursor with no bound
    /// (a cached page repeating its cursor spins it for ever, past the
    /// context). Here it stops at a cursor already asked for, after
    /// [`MAX_TOOL_PAGES`] pages, and when the context is done (checked
    /// every round, a cache hit included).
    ///
    /// A stop of R15's own (the page cap, or a cursor already asked for)
    /// leaves pages go-sdk would have fetched and cached, so the cache
    /// diverges (fix round 5; for the rest of the session since fix round
    /// 6): every later call is refused rather than sent without its
    /// `Mcp-Param-*` headers. A done context or a failed list stops
    /// go-sdk's refresh at the same page, so the cache is go-sdk's and
    /// nothing is marked. Once diverged (before or during the refresh),
    /// its later lists are refused, so it finds nothing (or its retry is
    /// refused by [`SessionInner::tools_send_gate`]).
    async fn refresh_tool(&self, ctx: &Ctx, name: &str) -> Option<Arc<Tool>> {
        self.inner.tools_cache.invalidate();
        let mut p = ListParams::default();
        // Each cursor kept as its SHA-256 (a cursor can be megabytes); a
        // collision only stops the refresh early (and the cache diverges,
        // as on a real repeat: deny-side).
        let mut asked: HashSet<Vec<u8>> = HashSet::new();
        for _ in 0..MAX_TOOL_PAGES {
            if ctx.err().is_some() {
                return None;
            }
            let digest = Sha256::digest(p.cursor.as_bytes()).to_vec();
            if !asked.insert(digest) {
                // Only a non-empty cursor can repeat: pages are left.
                self.inner.tools_cache.mark_diverged();
                return None;
            }
            // I3: a page's charge only while it is read here (it never
            // becomes the answer). Task 17W fix 4 (n-1): the refresh's
            // lists aren't the call's own requests: they never set its
            // fate (a cut during them keeps the first attempt's).
            let page = ctx.clone().with_keep(Keep::default()).without_call_status();
            let r = self.list_tools(&page, &p).await.ok()?;
            for t in r.tools.as_slice().iter().flatten() {
                if t.name == name {
                    return Some(Arc::new(clone_tool(t)));
                }
            }
            if r.next_cursor.is_empty() {
                return None;
            }
            p.cursor.clone_from(&r.next_cursor);
        }
        // The page cap with a next cursor still to fetch.
        self.inner.tools_cache.mark_diverged();
        None
    }
}

/// A tool copied through its JSON (the protocol types aren't `Clone`).
fn clone_tool(t: &Tool) -> Tool {
    let mut out = Tool::default();
    let _ = json::unmarshal_bytes(&json::marshal(t), &mut out);
    out
}

/// `paramHeaderPaths`: lowercased header → path (`maps.EqualFunc` holds
/// a nil map equal to an empty one).
fn param_header_paths(t: Option<&Tool>) -> BTreeMap<String, Vec<String>> {
    let mut m = BTreeMap::new();
    if let Some(t) = t {
        for (path, header) in server::header_bindings(&t.input_schema.0) {
            m.insert(gocompat::strings::to_lower_str(&header), path);
        }
    }
    m
}

/// The multi round-trip fields (`omitempty`).
fn add_mrtr(o: &mut Obj, input_responses: Option<&[u8]>, request_state: &str) {
    if let Some(r) = input_responses {
        let b = enc(&RawMessage(Some(r.to_vec())));
        if b != b"{}" && b != b"null" {
            o.raw("inputResponses", &b);
        }
    }
    if !request_state.is_empty() {
        o.str("requestState", request_state);
    }
}

gocompat::go_struct! {
    decode:
    /// A result nobody reads (`subscriptions/listen`'s).
    #[derive(Debug, Default)]
    struct Ignored: "mcp.SubscriptionsListenResult", "SubscriptionsListenResult" {}
}

impl SessionInner {
    fn set_init(&self, r: InitializeResult) {
        *lock(&self.init) = Some(Arc::new(r));
    }

    fn version(&self) -> Option<String> {
        lock(&self.init)
            .as_ref()
            .map(|r| r.protocol_version.clone())
    }

    /// `usesNewProtocol`.
    fn uses_new_protocol(&self) -> bool {
        self.version().is_some_and(|v| v.as_str() >= V20260728)
    }

    /// `injectRequestMeta`'s keys on the new protocol.
    fn inject(&self) -> Option<Vec<(&'static str, Vec<u8>)>> {
        let v = self.version().filter(|v| v.as_str() >= V20260728)?;
        let caps = self.client.capabilities(&v);
        Some(vec![
            (META_KEY_CLIENT_CAPABILITIES, enc(&caps)),
            (META_KEY_CLIENT_INFO, self.client.inner.impl_json.clone()),
            (META_KEY_PROTOCOL_VERSION, enc(v.as_str())),
        ])
    }

    fn list_params(&self, p: &ListParams) -> Vec<u8> {
        let mut o = Obj::new();
        if let Some(m) = meta_bytes(&p.meta, self.inject().as_deref()) {
            o.raw("_meta", &m);
        }
        if !p.cursor.is_empty() {
            o.str("cursor", &p.cursor);
        }
        o.finish()
    }

    /// R15's refusal once the tools cache diverged. The cache is left as
    /// it is and the divergence lasts for the session, so a retry is
    /// refused the same way with nothing sent.
    fn tools_cache_refused(&self) -> ClientError {
        ClientError::kind(Kind::ToolsCache, TOOLS_CACHE_REFUSED)
    }

    /// Fix round 3's one send invariant for the list_changed channel
    /// (main's ruling, the review's C1): a tools/call goes out only while
    /// the session's channel is live, or never was as in Go
    /// ([`Channel::None`]). Every tools/call send path calls it before
    /// [`Self::tools_send_gate`]. A channel that ended on a healthy
    /// connection refuses with nothing sent (the bridge then drops the
    /// session, `deny:upstream`); on a failed connection go-sdk's own
    /// failure answers, as in Go (nothing is sent either).
    ///
    /// Fix round 4 (I1, m9): it refuses as soon as the channel is ending
    /// (`StreamConn::channel_ending`: the standalone stream failing the
    /// connection itself, or the channel's stream budget refused), before
    /// the stream unwinds to `Ended`.
    fn channel_send_gate(&self) -> Result<(), ClientError> {
        let t = &self.conn.t;
        if t.channel_ending() && t.failure().is_none() {
            return Err(ClientError::leaf(CHANNEL_ENDED));
        }
        Ok(())
    }

    /// R15's one send invariant for the tools cache (fix round 6). On
    /// 2026-07-28 a `tools/call` takes its `Mcp-Param-*` headers from the
    /// cached tool (none when it isn't cached), so it goes out only while
    /// the cache is go-sdk's: built by listings and refreshes in this
    /// ClientSession with no page dropped, not kept or left unfetched by
    /// a cut refresh since it began. Every tools/call send path calls
    /// this last before sending: the call (`refreshed` none: the cached
    /// tool, `lookupTool`, the first of that name, read under the same
    /// lock as the divergence, so a page dropped meanwhile can't be read
    /// as an absent tool) and the retry after a -32020 refresh (the
    /// refreshed tool). Once the cache diverged, nothing vouches for it
    /// again in the session — list_changed and a later refresh empty it,
    /// but go-sdk's own refresh may still be paging and caching pages
    /// Rust never fetched, and a call Rust refused may have refreshed
    /// go-sdk's cache — so every call is refused with nothing sent; only
    /// a new ClientSession starts clean. Below 2026-07-28 there is no
    /// cache and no header.
    fn tools_send_gate(
        &self,
        name: &str,
        refreshed: Option<Arc<Tool>>,
    ) -> Result<Option<Arc<Tool>>, ClientError> {
        let newp = self.uses_new_protocol();
        let m = lock(&self.tools_cache.0);
        if newp && self.tools_cache.1.load(Ordering::SeqCst) {
            return Err(self.tools_cache_refused());
        }
        if refreshed.is_some() {
            return Ok(refreshed);
        }
        Ok(m.values().find_map(|e| {
            e.result
                .tools
                .as_slice()
                .iter()
                .flatten()
                .find(|t| t.name == name)
                .map(|t| Arc::new(clone_tool(t)))
        }))
    }

    /// transport.go's `call` with `Await`'s decode.
    async fn call<T>(
        self: &Arc<Self>,
        ctx: &Ctx,
        method: &str,
        params: Vec<u8>,
        decode: fn(&[u8]) -> Result<T, DecodeError>,
    ) -> Result<T, ClientError> {
        let (id, rx) = self.conn.start_call(ctx, method, params).await;
        let answer: CallResult = tokio::select! {
            biased;
            r = rx => r.unwrap_or_else(|_| Err(ClientError::conn_closing())),
            k = ctx.done() => Err(Ctx::err_value(k)),
        };
        let err = match answer {
            Ok(raw) => match decode(&raw) {
                Ok(v) => return Ok(v),
                Err(e) => decode_error(&e),
            },
            Err(e) => e,
        };
        let q = strconv::quote(method);
        if err.is_code(CODE_CONN_CLOSING) {
            return Err(match err.without_closing() {
                Some(cause) => ClientError::wrap_log(
                    format!("connection closed: calling {q}: {}", cause.text()),
                    format!("connection closed: calling {q}: {}", cause.log_text()),
                    vec![
                        ClientError::kind(Kind::ConnectionClosed, "connection closed"),
                        cause,
                    ],
                ),
                None => ClientError::wrap(
                    format!("connection closed: calling {q}"),
                    vec![ClientError::kind(
                        Kind::ConnectionClosed,
                        "connection closed",
                    )],
                ),
            });
        }
        if let Some(k) = ctx.err() {
            let ce = Ctx::err_value(k);
            self.conn.retire(id, ce.clone()).await;
            // Task 17W: claimless as before, but never for a call whose
            // downstream request was cut (`Claim::watch`).
            let nctx = ctx
                .without_cancel()
                .with_claim(ctx.claim().map(crate::drain::Claim::watch))
                .with_timeout(NOTIFY_CANCELLATION_TIMEOUT);
            let mut o = Obj::new();
            o.str("reason", k.ctx_text());
            o.raw("requestId", id.to_string().as_bytes());
            let params = o.finish();
            let me = self.clone();
            tokio::spawn(async move {
                let _ = me
                    .conn
                    .notify(&nctx, "notifications/cancelled", params)
                    .await;
            });
            return Err(ce);
        }
        Err(ClientError::wrap_log(
            format!("calling {q}: {}", err.text()),
            format!("calling {q}: {}", err.log_text()),
            vec![err],
        ))
    }

    /// `handleNotify` (`connection closed: …` when closing).
    async fn notify(&self, ctx: &Ctx, method: &str, params: Vec<u8>) -> Result<(), ClientError> {
        match self.conn.notify(ctx, method, params).await {
            Ok(()) => Ok(()),
            Err(e) if e.is_code(CODE_CONN_CLOSING) => Err(match e.without_closing() {
                Some(cause) => ClientError::wrap_log(
                    format!("connection closed: {}", cause.text()),
                    format!("connection closed: {}", cause.log_text()),
                    vec![
                        ClientError::kind(Kind::ConnectionClosed, "connection closed"),
                        cause,
                    ],
                ),
                None => ClientError::kind(Kind::ConnectionClosed, "connection closed"),
            }),
            Err(e) => Err(e),
        }
    }
}

// ------------------------------------------------------- the receive side

/// `clientMethodInfos`' flags.
fn client_method_flags(method: &str) -> Option<u8> {
    Some(match method {
        "completion/complete" | "sampling/createMessage" | "elicitation/create" => 0,
        "ping" | "roots/list" => MISSING_PARAMS_OK,
        "notifications/cancelled"
        | "notifications/tools/list_changed"
        | "notifications/prompts/list_changed"
        | "notifications/resources/list_changed"
        | "notifications/subscriptions/acknowledged" => NOTIFICATION | MISSING_PARAMS_OK,
        "notifications/resources/updated"
        | "notifications/message"
        | "notifications/progress"
        | "notifications/elicitation/complete" => NOTIFICATION,
        _ => return None,
    })
}

/// `checkRequest(req, clientMethodInfos)`.
fn check_client_request(
    method: &str,
    is_call: bool,
    params: Option<&[u8]>,
) -> Result<u8, RpcError> {
    let q = strconv::quote(method);
    let Some(flags) = client_method_flags(method) else {
        return Err(RpcError::not_handled(&format!("{q} unsupported")));
    };
    if flags & NOTIFICATION != 0 && is_call {
        return Err(RpcError::invalid_request(&format!("unexpected id for {q}")));
    }
    if flags & NOTIFICATION == 0 && !is_call {
        return Err(RpcError::invalid_request(&format!("missing id for {q}")));
    }
    if flags & MISSING_PARAMS_OK == 0 && params.is_none_or(<[u8]>::is_empty) {
        return Err(RpcError::invalid_request("missing required \"params\""));
    }
    Ok(flags)
}

macro_rules! client_meta_params {
    ($($name:ident: $gotype:literal, $goname:literal;)*) => {$(
        gocompat::go_struct! {
            decode:
            #[derive(Debug, Default)]
            struct $name: $gotype, $goname {
                meta: GoMap<json::Any> => "_meta,omitempty",
            }
        }
    )*};
}

client_meta_params! {
    ToolListChangedParams: "mcp.ToolListChangedParams", "ToolListChangedParams";
    PromptListChangedParams: "mcp.PromptListChangedParams", "PromptListChangedParams";
    ResourceListChangedParams: "mcp.ResourceListChangedParams", "ResourceListChangedParams";
    SubscriptionsAcknowledgedParams: "mcp.SubscriptionsAcknowledgedParams", "SubscriptionsAcknowledgedParams";
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct ResourceUpdatedParams: "mcp.ResourceUpdatedNotificationParams", "ResourceUpdatedNotificationParams" {
        meta: GoMap<json::Any> => "_meta,omitempty",
        uri: String => "uri",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct LoggingMessageParams: "mcp.LoggingMessageParams", "LoggingMessageParams" {
        meta: GoMap<json::Any> => "_meta,omitempty",
        data: json::Any => "data",
        level: String => "level",
        logger: String => "logger,omitempty",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct ElicitationCompleteParams: "mcp.ElicitationCompleteParams", "ElicitationCompleteParams" {
        meta: GoMap<json::Any> => "_meta,omitempty",
        elicitation_id: String => "elicitationId",
    }
}

/// A received request's decoded params.
enum Decoded {
    None,
    Elicit(Option<ElicitParams>),
    ResourceUpdated(Option<ResourceUpdatedParams>),
}

/// `newMethodInfo`'s `unmarshalParams` for the client's methods.
fn decode_client_params(method: &str, flags: u8, raw: Option<&[u8]>) -> Result<Decoded, RpcError> {
    use server::decode_into as d;
    Ok(match method {
        "ping" => {
            d::<server::PingParams>(raw, flags, "*mcp.PingParams")?;
            Decoded::None
        }
        "roots/list" => {
            d::<protocol::ListRootsParams>(raw, flags, "*mcp.ListRootsParams")?;
            Decoded::None
        }
        "sampling/createMessage" => {
            d::<protocol::CreateMessageWithToolsParams>(
                raw,
                flags,
                "*mcp.CreateMessageWithToolsParams",
            )?;
            Decoded::None
        }
        "completion/complete" => {
            d::<server::CompleteParams>(raw, flags, "*mcp.CompleteParams")?;
            Decoded::None
        }
        "elicitation/create" => {
            Decoded::Elicit(d::<ElicitParams>(raw, flags, "*mcp.ElicitParams")?)
        }
        "notifications/cancelled" => {
            d::<server::CancelledParams>(raw, flags, "*mcp.CancelledParams")?;
            Decoded::None
        }
        "notifications/tools/list_changed" => {
            d::<ToolListChangedParams>(raw, flags, "*mcp.ToolListChangedParams")?;
            Decoded::None
        }
        "notifications/prompts/list_changed" => {
            d::<PromptListChangedParams>(raw, flags, "*mcp.PromptListChangedParams")?;
            Decoded::None
        }
        "notifications/resources/list_changed" => {
            d::<ResourceListChangedParams>(raw, flags, "*mcp.ResourceListChangedParams")?;
            Decoded::None
        }
        "notifications/subscriptions/acknowledged" => {
            d::<SubscriptionsAcknowledgedParams>(
                raw,
                flags,
                "*mcp.SubscriptionsAcknowledgedParams",
            )?;
            Decoded::None
        }
        "notifications/resources/updated" => Decoded::ResourceUpdated(d::<ResourceUpdatedParams>(
            raw,
            flags,
            "*mcp.ResourceUpdatedNotificationParams",
        )?),
        "notifications/message" => {
            d::<LoggingMessageParams>(raw, flags, "*mcp.LoggingMessageParams")?;
            Decoded::None
        }
        "notifications/progress" => {
            d::<server::ProgressNotificationParams>(raw, flags, "*mcp.ProgressNotificationParams")?;
            Decoded::None
        }
        "notifications/elicitation/complete" => {
            d::<ElicitationCompleteParams>(raw, flags, "*mcp.ElicitationCompleteParams")?;
            Decoded::None
        }
        _ => Decoded::None,
    })
}

type HandlerResult = Result<Option<Vec<u8>>, RpcError>;

fn invalid_params(msg: impl Into<String>) -> RpcError {
    RpcError::wire(CODE_INVALID_PARAMS, msg)
}

impl SessionInner {
    /// `readIncoming`.
    async fn read_incoming(self: Arc<Self>) {
        let err = loop {
            match self.conn.t.read().await {
                Ok(Incoming::Msg(Message::Request { id, method, params }, lease)) => {
                    // Fix round 3: read in order, before the listen's own
                    // answer: the listen is live from its acknowledgement.
                    if method == "notifications/subscriptions/acknowledged" {
                        self.conn.t.channel_acked();
                    } else if method == "notifications/tools/list_changed" {
                        // Fix round 4 (I2): go-sdk handles it before the
                        // acknowledgement too.
                        self.conn.t.listen_heard();
                    }
                    self.accept_request(id, method, params).await;
                    // I3 n1: a request (an elicitation, a notification)
                    // never becomes a result: its charge ends once it is
                    // dispatched.
                    drop(lease);
                }
                Ok(Incoming::Msg(Message::Response { id, result, error }, lease)) => {
                    let r = match error {
                        Some(we) => Err(ClientError::wire(we)),
                        None => Ok(result.unwrap_or_else(|| b"null".to_vec())),
                    };
                    self.answer_leased(&id, r, lease).await;
                }
                Ok(Incoming::Fail { id, err }) => self.answer(&id, Err(err)).await,
                Err(e) => break e,
            }
        };
        self.conn
            .update(|s| {
                s.reading = false;
                s.read_err = Some(err.clone());
                s.outgoing_keep.clear();
                for (_, tx) in s.outgoing.drain() {
                    let _ = tx.send(Err(ClientError::wrap2(
                        ClientError::conn_closing(),
                        err.clone(),
                    )));
                }
                for c in s.incoming_by_id.values() {
                    c.cancel();
                }
            })
            .await;
    }

    async fn answer(&self, id: &Id, r: CallResult) {
        self.answer_leased(id, r, None).await;
    }

    /// The answer, with its I3 charge handed to the call's [`Keep`] (kept
    /// until the call's own answer downstream is written); an answer no
    /// call waits for drops it at once.
    async fn answer_leased(&self, id: &Id, r: CallResult, lease: Option<Lease>) {
        let Id::Int(n) = id else { return };
        let n = *n;
        self.conn
            .update(|s| {
                let keep = s.outgoing_keep.remove(&n);
                if let Some(tx) = s.outgoing.remove(&n) {
                    if let (Some(k), Some(l)) = (keep, lease) {
                        k.push(l);
                    }
                    let _ = tx.send(r);
                }
            })
            .await;
    }

    /// `acceptRequest`.
    async fn accept_request(self: &Arc<Self>, id: Id, method: String, params: Option<Vec<u8>>) {
        let cancel = CancelCtx::new();
        let mut req = InReq {
            id,
            method,
            params,
            cancel,
        };
        let is_call = req.id.is_valid();
        let rid = req.id.clone();
        let c = req.cancel.clone();
        let (err, dup) = self
            .conn
            .update(|s| {
                s.incoming = s.incoming.saturating_add(1);
                if !is_call {
                    return (None, false);
                }
                if s.incoming_by_id.contains_key(&rid) {
                    return (
                        Some(RpcError::invalid_request(&format!(
                            "request ID {} already in use",
                            id_text(&rid)
                        ))),
                        true,
                    );
                }
                s.incoming_by_id.insert(rid.clone(), c);
                (s.shutting_down().map(|e| RpcError::plain(e.text())), false)
            })
            .await;
        if dup {
            req.id = Id::None;
        }
        if let Some(e) = err {
            self.process_result(req, Err(e)).await;
            return;
        }
        if req.method == "notifications/cancelled" {
            // The preempter: cancels the named incoming request.
            let r = self.preempt_cancelled(req.params.as_deref()).await;
            self.process_result(req, r.map(|()| None)).await;
            return;
        }
        let me = self.clone();
        let refused = self
            .conn
            .update(move |s| match s.shutting_down() {
                Some(e) => Err(Box::new((req, RpcError::plain(e.text())))),
                None => {
                    s.handler_queue.push_back(req);
                    let start = !s.handler_running;
                    s.handler_running = true;
                    Ok(start)
                }
            })
            .await;
        match refused {
            Err(b) => {
                let (req, e) = *b;
                self.process_result(req, Err(e)).await;
            }
            Ok(true) => {
                tokio::spawn(async move { me.handle_async().await });
            }
            Ok(false) => {}
        }
    }

    /// `canceller.Preempt`.
    async fn preempt_cancelled(&self, params: Option<&[u8]>) -> Result<(), RpcError> {
        let mut cp = server::CancelledParams::default();
        json::unmarshal_opts(
            params.unwrap_or_default(),
            &mut cp,
            json::UnmarshalOpts {
                mode: json::Mode::Segmentio,
                use_number: true,
                max_depth: 0,
            },
        )
        .map_err(|e| RpcError::plain(e.text()))?;
        let target = jsonrpc::make_id(&cp.request_id.0).map_err(|e| RpcError::plain(e.text()))?;
        if target.is_valid() {
            let c = self
                .conn
                .st
                .lock()
                .await
                .incoming_by_id
                .get(&target)
                .cloned();
            if let Some(c) = c {
                c.cancel();
            }
        }
        Ok(())
    }

    /// `handleAsync`: calls run concurrently (`jsonrpc2.Async`),
    /// notifications one after another.
    async fn handle_async(self: Arc<Self>) {
        loop {
            let next = self
                .conn
                .update(|s| {
                    let r = s.handler_queue.pop_front();
                    if r.is_none() {
                        s.handler_running = false;
                    }
                    r
                })
                .await;
            let Some(req) = next else { return };
            if req.cancel.is_done() {
                self.process_result(req, Err(RpcError::plain("context canceled")))
                    .await;
                continue;
            }
            if req.id.is_valid() {
                let me = self.clone();
                tokio::spawn(async move {
                    let r = me.handle(&req).await;
                    me.process_result(req, r).await;
                });
            } else {
                let r = self.handle(&req).await;
                self.process_result(req, r).await;
            }
        }
    }

    /// `processResult`: a call's response written (a notification's
    /// result dropped).
    async fn process_result(&self, req: InReq, res: HandlerResult) {
        // Task 17W: a handler that says the request is never answered
        // (`RpcError::unanswered`: Go's handler is still blocked there).
        let answer = !matches!(&res, Err(e) if e.is_unanswered());
        if req.id.is_valid() && !answer {
            let id = req.id.clone();
            self.conn
                .update(|s| {
                    s.incoming_by_id.remove(&id);
                })
                .await;
        }
        if req.id.is_valid() && answer {
            let msg = match res {
                Ok(Some(r)) => Message::Response {
                    id: req.id.clone(),
                    result: Some(r),
                    error: None,
                },
                Ok(None) => Message::Response {
                    id: req.id.clone(),
                    result: None,
                    error: Some(WireError {
                        code: server::CODE_INTERNAL,
                        message: format!(
                            "internal error: nil result and nil error for a {} Request that requires a Response",
                            strconv::quote(&req.method)
                        ),
                        data: None,
                    }),
                },
                Err(e) => Message::Response {
                    id: req.id.clone(),
                    result: None,
                    error: Some(e.to_wire(&req.method)),
                },
            };
            let id = req.id.clone();
            self.conn
                .update(|s| {
                    s.incoming_by_id.remove(&id);
                })
                .await;
            let _ = self.conn.write(&Ctx::background(), false, msg).await;
        }
        req.cancel.cancel();
        self.conn
            .update(|s| s.incoming = s.incoming.saturating_sub(1))
            .await;
    }

    /// `ClientSession.handle` → `handleReceive`.
    async fn handle(&self, req: &InReq) -> HandlerResult {
        let method = req.method.as_str();
        let params = req.params.as_deref();
        let flags = check_client_request(method, req.id.is_valid(), params)?;
        let decoded = decode_client_params(method, flags, params)
            .map_err(|e| e.prefixed(&format!("handling '{method}'")))?;
        if let Some(mw) = &self.client.inner.opts.middleware {
            if let Some(e) = mw(method) {
                return Err(e.with_internal_code());
            }
        }
        let ctx = Ctx::from_cancel(req.cancel.clone());
        self.dispatch(&ctx, method, decoded)
            .await
            .map_err(RpcError::with_internal_code)
    }

    async fn dispatch(&self, ctx: &Ctx, method: &str, decoded: Decoded) -> HandlerResult {
        let opts = &self.client.inner.opts;
        match method {
            "ping" => Ok(Some(b"{}".to_vec())),
            "roots/list" => Err(RpcError::wire(
                CODE_UNSUPPORTED_METHOD,
                "client does not support roots",
            )),
            "sampling/createMessage" => Err(RpcError::wire(
                CODE_UNSUPPORTED_METHOD,
                "client does not support CreateMessage",
            )),
            // go-sdk sends it back to the server: refused here (PORTING,
            // reviewed exception, deny side).
            "completion/complete" => Err(RpcError::not_handled(&format!(
                "{} unsupported",
                strconv::quote(method)
            ))),
            "elicitation/create" => {
                let Decoded::Elicit(Some(p)) = decoded else {
                    return Err(RpcError::invalid_request("missing required \"params\""));
                };
                self.elicit(ctx, p).await.map(Some)
            }
            "notifications/tools/list_changed" => {
                self.tools_cache.invalidate();
                if let Some(h) = &opts.on_tool_list_changed {
                    h();
                }
                Ok(None)
            }
            "notifications/prompts/list_changed" => {
                self.prompts_cache.invalidate();
                Ok(None)
            }
            "notifications/resources/list_changed" => {
                self.resources_cache.invalidate();
                self.templates_cache.invalidate();
                Ok(None)
            }
            "notifications/resources/updated" => {
                if let Decoded::ResourceUpdated(Some(p)) = decoded {
                    self.read_cache.invalidate_key(&p.uri);
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// `Client.elicit`.
    async fn elicit(&self, ctx: &Ctx, mut p: ElicitParams) -> Result<Vec<u8>, RpcError> {
        let Some(h) = &self.client.inner.opts.elicitation_handler else {
            return Err(invalid_params("client does not support elicitation"));
        };
        let mode = if p.mode.is_empty() {
            "form".to_string()
        } else {
            p.mode.clone()
        };
        let has_schema = !matches!(p.requested_schema.0, Value::Null);
        match mode.as_str() {
            "form" => {
                if !p.url.is_empty() {
                    return Err(invalid_params("URL must not be set for form elicitation"));
                }
                elicit_schema::precheck(&p.requested_schema.0).map_err(invalid_params)?;
                let schema = std::mem::take(&mut p.requested_schema);
                let mut sent = ElicitParams::default();
                std::mem::swap(&mut sent, &mut p);
                sent.requested_schema = GoAny(clone_value(&schema.0));
                let mut res = h(ctx.clone(), sent).await?;
                if res.action == "accept" && has_schema {
                    if let Some(content) = res.content.0.as_mut() {
                        elicit_schema::check(&schema.0, content).map_err(invalid_params)?;
                    }
                }
                Ok(enc(&res))
            }
            "url" => {
                if has_schema {
                    return Err(invalid_params(
                        "requestedSchema must not be set for URL elicitation",
                    ));
                }
                if p.url.is_empty() {
                    return Err(invalid_params("URL must be set for URL elicitation"));
                }
                let res = h(ctx.clone(), p).await?;
                Ok(enc(&res))
            }
            _ => Err(invalid_params(format!(
                "unsupported elicitation mode: {}",
                strconv::quote(&mode)
            ))),
        }
    }
}

/// A value copied through its JSON (`Value` isn't `Clone`).
fn clone_value(v: &Value) -> Value {
    let mut out = Value::Null;
    let _ = json::unmarshal_bytes(&json::marshal(v), &mut out);
    out
}

/// Go `%v` of an ID.
fn id_text(id: &Id) -> String {
    match id {
        Id::None => "<nil>".to_string(),
        Id::Str(s) => s.clone(),
        Id::Int(i) => i.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn keys(c: &MethodCache<u8>) -> usize {
        lock(&c.0).len()
    }

    /// R15: the tools cache keeps at most 100 pages; the new page stays.
    #[test]
    fn tools_cache_page_cap() {
        let c: MethodCache<u8> = MethodCache::default();
        for i in 0..=MAX_TOOLS_CACHE_PAGES {
            c.put(&format!("c{i}"), Arc::new(0), 0, 1);
        }
        assert_eq!(keys(&c), MAX_TOOLS_CACHE_PAGES);
        let last = format!("c{MAX_TOOLS_CACHE_PAGES}");
        assert!(lock(&c.0).contains_key(&last));
        assert!(c.diverged());
    }

    /// R15: the tools cache keeps at most `MAX_TOOLS_CACHE_BYTES` of
    /// results and keys; a page over the cap alone isn't kept; every loss
    /// sets the divergence, which nothing clears (fix round 6:
    /// `invalidate` empties the map only), and `get_unless_diverged`
    /// answers nothing from then on, a hit included.
    #[test]
    fn tools_cache_byte_cap() {
        let c: MethodCache<u8> = MethodCache::default();
        let half = (MAX_TOOLS_CACHE_BYTES >> 1).saturating_sub(1);
        assert!(!c.put("a", Arc::new(0), 60_000, half));
        assert!(!c.put("b", Arc::new(0), 60_000, half));
        assert_eq!(keys(&c), 2);
        assert!(!c.diverged());
        assert!(c.get_unless_diverged("b").unwrap().is_some());
        assert!(c.put("c", Arc::new(0), 60_000, 1));
        assert_eq!(keys(&c), 2);
        assert!(lock(&c.0).contains_key("c"));
        assert!(c.diverged());
        assert!(c.get("c").is_some());
        assert!(c.get_unless_diverged("c").is_none());
        c.invalidate();
        assert_eq!(keys(&c), 0);
        assert!(c.diverged());
        assert!(!c.put("e", Arc::new(0), 60_000, 1));
        assert!(c.diverged());
        assert!(c.get_unless_diverged("e").is_none());
        // The key's bytes count: a page exactly at the cap with a
        // one-byte key is over it.
        let c: MethodCache<u8> = MethodCache::default();
        assert!(c.put("d", Arc::new(0), 0, MAX_TOOLS_CACHE_BYTES));
        assert_eq!(keys(&c), 0);
        assert!(c.diverged());
    }
}
