//! go-sdk v1.9.1's server (mcp/server.go, the server half of shared.go
//! and the parts of internal/jsonrpc2's `Connection` a server session
//! shows on the wire), as the gate builds it: `NewServer(impl, opts)`,
//! `AddReceivingMiddleware`, `AddTool` / `AddPrompt` / `AddResource` and
//! their removals, sessions bound to a [`Connection`] (the streamable
//! transport, [`super::streamable_server`]).
//!
//! Each incoming message goes through Go's path in order:
//! `checkRequest` (method, id, params presence), `validateRequestMeta`
//! and the protocol-version gates of `ServerSession.handle`, the params
//! decode (`internal/json`, segmentio, into the method's Go type, whose
//! name is in the error), then the receiving middleware chain around the
//! default handlers. Errors keep jsonrpc2's codes: a `*jsonrpc.Error`
//! keeps its code, message and data; any other error its text and the
//! code of the first wire error it wraps (else 0, or -32603 once
//! `withInternalErrorCode` wrapped it); `ErrNotHandled` or any code
//! -32601 becomes `method not found: "<method>"` (`processResult`).
//!
//! The session processes its messages one at a time, as jsonrpc2's
//! handler queue does: a call other than `initialize` is released to run
//! on its own once its checks are done (`jsonrpc2.Async`); `initialize`
//! and notifications finish before the next message starts.
//!
//! Not ported (unreachable from the gate, PORTING "go-sdk reachability"):
//! the multi round-trip middleware's fulfilment (the gate's middleware
//! answers every method it would act on), resource templates' URI
//! matching, `ResourceUpdated`, logging, keepalive, sampling and roots
//! requests and the completion handler. The JSON Schema check of an
//! accepted elicitation result is [`super::elicit_schema`] (the MCP
//! subset; R13 refuses the rest).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use gocompat::go_struct;
use gocompat::http::server::Ctx as CancelCtx;
use gocompat::http::Header;
use gocompat::json::{
    self, Any, DecodeError, Encoder, GoDecode, GoEncode, GoMap, Mode, RawMessage, Slice,
    UnmarshalOpts, Value,
};
use gocompat::strconv;
use tokio::sync::{mpsc, oneshot, Notify};

use super::auth::TokenInfo;
use super::features::{self, FeatureSet};
use super::jsonrpc::{Id, Message, WireError};
use super::params::{self, CallToolParamsRaw, GetPromptParams, ReadResourceParams, SegF64};
use super::protocol::{
    self, CallToolResult, ElicitParams, ElicitResult, Empty, GetPromptResult, GoAny,
    Implementation, ListChanged, Meta, Prompt, ReadResourceResult, Resource, ResourceCapabilities,
    ResourceTemplate, ServerCapabilities, Tool,
};
pub use super::streamable_client::Keep;

/// A boxed, sendable future.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

pub const V20241105: &str = "2024-11-05";
pub const V20250326: &str = "2025-03-26";
pub const V20250618: &str = "2025-06-18";
pub const V20251125: &str = "2025-11-25";
pub const V20260728: &str = "2026-07-28";

/// `supportedProtocolVersions`.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &[V20260728, V20251125, V20250618, V20250326, V20241105];

/// `DefaultPageSize`.
pub const DEFAULT_PAGE_SIZE: usize = 1000;

/// `notificationDelay`: the list-changed debounce.
pub const NOTIFICATION_DELAY: Duration = Duration::from_millis(10);

pub const META_KEY_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_KEY_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
pub const META_KEY_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
pub const META_KEY_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_KEY_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";
pub const META_KEY_SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";

pub const CODE_PARSE_ERROR: i64 = -32700;
pub const CODE_INVALID_REQUEST: i64 = -32600;
pub const CODE_METHOD_NOT_FOUND: i64 = -32601;
pub const CODE_INVALID_PARAMS: i64 = -32602;
pub const CODE_INTERNAL: i64 = -32603;
pub const CODE_CONN_CLOSING: i64 = -32004;
pub const CODE_REJECTED: i64 = -32005;
pub const CODE_HEADER_MISMATCH: i64 = -32020;
pub const CODE_MISSING_CLIENT_CAPABILITIES: i64 = -32021;
pub const CODE_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

pub const NOTIFICATION_TOOL_LIST_CHANGED: &str = "notifications/tools/list_changed";
pub const NOTIFICATION_PROMPT_LIST_CHANGED: &str = "notifications/prompts/list_changed";
pub const NOTIFICATION_RESOURCE_LIST_CHANGED: &str = "notifications/resources/list_changed";

// ------------------------------------------------------------------ errors

/// [`RpcError::unanswered`]'s code: only ever made locally, never sent.
const UNANSWERED: i64 = i64::MIN;

/// A Go `error` as jsonrpc2 answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    /// `err.Error()`.
    pub message: String,
    /// The first wrapped `*WireError`'s code (0 = none).
    pub code: i64,
    /// The error is a `*jsonrpc.Error` itself: `toWireError` keeps it
    /// whole, data included.
    pub wire: bool,
    /// `errors.Is(err, jsonrpc2.ErrNotHandled)`.
    pub not_handled: bool,
    /// A wire error's `data`.
    pub data: Option<Vec<u8>>,
}

impl RpcError {
    /// `&jsonrpc.Error{Code, Message}`.
    pub fn wire(code: i64, message: impl Into<String>) -> RpcError {
        RpcError {
            message: message.into(),
            code,
            wire: true,
            not_handled: false,
            data: None,
        }
    }

    /// `&jsonrpc.Error{Code, Message, Data}`.
    pub fn wire_data(code: i64, message: impl Into<String>, data: Vec<u8>) -> RpcError {
        RpcError {
            data: Some(data),
            ..RpcError::wire(code, message)
        }
    }

    /// `errors.New(text)` / `fmt.Errorf` without a wire error.
    pub fn plain(message: impl Into<String>) -> RpcError {
        RpcError {
            message: message.into(),
            code: 0,
            wire: false,
            not_handled: false,
            data: None,
        }
    }

    /// Task 17W (not go-sdk): a client handler's "never answer this
    /// request" (Go's handler is still blocked on a write that never
    /// returns): `processResult` writes no response.
    pub(crate) fn unanswered() -> RpcError {
        RpcError {
            code: UNANSWERED,
            ..RpcError::plain("unanswered")
        }
    }

    /// [`RpcError::unanswered`].
    pub(crate) fn is_unanswered(&self) -> bool {
        self.code == UNANSWERED && !self.wire && !self.not_handled
    }

    /// `fmt.Errorf("%w: …", jsonrpc2.ErrX)`: `base` is ErrX's message.
    fn wrapping(code: i64, base: &str, rest: &str) -> RpcError {
        RpcError {
            message: format!("{base}: {rest}"),
            code,
            wire: false,
            not_handled: false,
            data: None,
        }
    }

    /// `fmt.Errorf("%w: …", jsonrpc2.ErrInvalidParams)`.
    pub fn invalid_params(rest: &str) -> RpcError {
        RpcError::wrapping(CODE_INVALID_PARAMS, "invalid params", rest)
    }

    /// `fmt.Errorf("%w: …", jsonrpc2.ErrInvalidRequest)`.
    pub fn invalid_request(rest: &str) -> RpcError {
        RpcError::wrapping(CODE_INVALID_REQUEST, "invalid request", rest)
    }

    /// `fmt.Errorf("%w: …", jsonrpc2.ErrNotHandled)`.
    pub(crate) fn not_handled(rest: &str) -> RpcError {
        RpcError {
            not_handled: true,
            ..RpcError::plain(format!("JSON RPC not handled: {rest}"))
        }
    }

    /// `fmt.Errorf("prefix: %w", err)`: the text grows, the chain stays.
    pub fn prefixed(&self, prefix: &str) -> RpcError {
        RpcError {
            message: format!("{prefix}: {}", self.message),
            wire: false,
            data: None,
            ..self.clone()
        }
    }

    /// `withInternalErrorCode`.
    pub(crate) fn with_internal_code(self) -> RpcError {
        if self.wire || self.not_handled {
            return self;
        }
        RpcError {
            code: if self.code != 0 {
                self.code
            } else {
                CODE_INTERNAL
            },
            ..self
        }
    }

    /// `processResult`'s rewrite, then `toWireError`.
    pub fn to_wire(&self, method: &str) -> WireError {
        if self.not_handled || self.code == CODE_METHOD_NOT_FOUND {
            return WireError {
                code: CODE_METHOD_NOT_FOUND,
                message: format!("method not found: {}", strconv::quote(method)),
                data: None,
            };
        }
        WireError {
            code: self.code,
            message: self.message.clone(),
            data: if self.wire { self.data.clone() } else { None },
        }
    }
}

/// A Go `%q` of raw bytes.
fn q(b: &[u8]) -> String {
    strconv::quote_bytes(b)
}

// ------------------------------------------------------------------ context

/// The handler's `context.Context`: its cancellation, the request id
/// (`idContextKey`, which routes what the handler writes to its POST's
/// stream), the HTTP request's `Mcp-Protocol-Version` header
/// (`protocolVersionContextKey`) and the new protocol's log level.
#[derive(Clone, Debug, Default)]
pub struct Ctx {
    pub cancel: CancelCtx,
    pub request_id: Id,
    pub header_version: String,
    pub log_level: String,
    /// I3: memory charges held until this request's answer is written
    /// (the bridge keeps its upstream results' leases here).
    pub keep: Keep,
}

impl Ctx {
    /// `context.WithValue(ctx, idContextKey{}, id)`.
    pub fn with_request_id(&self, id: Id) -> Ctx {
        Ctx {
            request_id: id,
            ..self.clone()
        }
    }
}

// ------------------------------------------------------------- params types

fn sdk_decode<T: GoDecode>(data: &[u8], v: &mut T) -> Result<(), DecodeError> {
    json::unmarshal_opts(
        data,
        v,
        UnmarshalOpts {
            mode: Mode::Segmentio,
            use_number: false,
            max_depth: 0,
        },
    )
}

macro_rules! meta_params {
    ($($name:ident: $gotype:literal, $goname:literal;)*) => {$(
        go_struct! {
            decode:
            #[derive(Debug, Default)]
            pub struct $name: $gotype, $goname {
                pub meta: GoMap<Any> => "_meta,omitempty",
            }
        }
    )*};
}

meta_params! {
    PingParams: "mcp.PingParams", "PingParams";
    DiscoverParams: "mcp.DiscoverParams", "DiscoverParams";
    InitializedParams: "mcp.InitializedParams", "InitializedParams";
    RootsListChangedParams: "mcp.RootsListChangedParams", "RootsListChangedParams";
}

macro_rules! list_params {
    ($($name:ident: $gotype:literal, $goname:literal;)*) => {$(
        go_struct! {
            decode:
            #[derive(Debug, Default)]
            pub struct $name: $gotype, $goname {
                pub meta: GoMap<Any> => "_meta,omitempty",
                pub cursor: String => "cursor,omitempty",
            }
        }
    )*};
}

list_params! {
    ListToolsParams: "mcp.ListToolsParams", "ListToolsParams";
    ListPromptsParams: "mcp.ListPromptsParams", "ListPromptsParams";
    ListResourcesParams: "mcp.ListResourcesParams", "ListResourcesParams";
    ListResourceTemplatesParams: "mcp.ListResourceTemplatesParams", "ListResourceTemplatesParams";
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct CancelledParams: "mcp.CancelledParams", "CancelledParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub reason: String => "reason,omitempty",
        pub request_id: Any => "requestId",
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct ProgressNotificationParams: "mcp.ProgressNotificationParams", "ProgressNotificationParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub progress_token: Any => "progressToken",
        pub message: String => "message,omitempty",
        pub progress: SegF64 => "progress",
        pub total: SegF64 => "total,omitempty",
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct SetLoggingLevelParams: "mcp.SetLoggingLevelParams", "SetLoggingLevelParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub level: String => "level",
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct SubscribeParams: "mcp.SubscribeParams", "SubscribeParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub uri: String => "uri",
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct UnsubscribeParams: "mcp.UnsubscribeParams", "UnsubscribeParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub uri: String => "uri",
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct NotificationSubscriptions: "mcp.NotificationSubscriptions", "NotificationSubscriptions" {
        pub tools_list_changed: bool => "toolsListChanged,omitempty",
        pub prompts_list_changed: bool => "promptsListChanged,omitempty",
        pub resources_list_changed: bool => "resourcesListChanged,omitempty",
        pub resource_subscriptions: Slice<String> => "resourceSubscriptions,omitempty",
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct SubscriptionsListenParams: "mcp.SubscriptionsListenParams", "SubscriptionsListenParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub notifications: Option<NotificationSubscriptions> => "notifications",
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct CompleteParamsArgument: "mcp.CompleteParamsArgument", "CompleteParamsArgument" {
        pub name: String => "name",
        pub value: String => "value",
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct CompleteContext: "mcp.CompleteContext", "CompleteContext" {
        pub arguments: GoMap<String> => "arguments,omitempty",
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct WireCompleteReference: "mcp.wireCompleteReference", "wireCompleteReference" {
        kind: String => "type",
        name: String => "name,omitempty",
        uri: String => "uri,omitempty",
    }
}

/// `CompleteReference` with its `UnmarshalJSON`.
#[derive(Debug, Default)]
pub struct CompleteReference;

impl CompleteReference {
    fn check(data: &[u8]) -> Result<(), DecodeError> {
        let mut r = WireCompleteReference::default();
        sdk_decode(data, &mut r)?;
        let t = r.kind.as_str();
        match t {
            "ref/prompt" if !r.uri.is_empty() => Err(DecodeError::Other(format!(
                "reference of type {} must not have a URI set",
                strconv::quote(t)
            ))),
            "ref/resource" if !r.name.is_empty() => Err(DecodeError::Other(format!(
                "reference of type {} must not have a Name set",
                strconv::quote(t)
            ))),
            "ref/prompt" | "ref/resource" => Ok(()),
            _ => Err(DecodeError::Other(format!(
                "unrecognized content type {}",
                strconv::quote(t)
            ))),
        }
    }
}

impl GoDecode for CompleteReference {
    fn go_type() -> String {
        "mcp.CompleteReference".to_string()
    }
    fn go_name() -> &'static str {
        "CompleteReference"
    }
    fn decode_go(&mut self, u: &mut json::Unmarshaler<'_>) {
        let mut raw = RawMessage::default();
        raw.decode_go(u);
        if let Err(e) = CompleteReference::check(raw.bytes()) {
            u.method_error(e.text());
        }
    }
    fn decode_segmentio(&mut self, d: &mut json::SegDecoder<'_>) -> Result<(), DecodeError> {
        let mut raw = RawMessage::default();
        raw.decode_segmentio(d)?;
        // segmentio calls the method on `null` too (a pointer field).
        CompleteReference::check(raw.bytes())
    }
}

go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct CompleteParams: "mcp.CompleteParams", "CompleteParams" {
        pub meta: GoMap<Any> => "_meta,omitempty",
        pub argument: CompleteParamsArgument => "argument",
        pub context: Option<CompleteContext> => "context,omitempty",
        pub reference: Option<CompleteReference> => "ref",
    }
}

go_struct! {
    decode:
    /// `extractRequestMeta`'s probe.
    #[derive(Debug, Default)]
    struct MetaProbe: "struct { Meta mcp.Meta \"json:\\\"_meta\\\"\" }", "" {
        meta: GoMap<GoAny> => "_meta",
    }
}

// ----------------------------------------------------------------- requests

/// What the server knows of the client: `InitializeParams` (from
/// `initialize`, from a 2026-07-28 request's `_meta`, or synthesized by
/// the stateless transport).
#[derive(Debug, Clone, Default)]
pub struct InitInfo {
    pub protocol_version: String,
    /// `Capabilities != nil`.
    pub has_capabilities: bool,
    /// `Capabilities.Elicitation`: `(Form != nil, URL != nil)`.
    pub elicitation: Option<(bool, bool)>,
    pub client_name: String,
}

impl InitInfo {
    fn from_params(p: &params::InitializeParams) -> InitInfo {
        let mut info = InitInfo {
            protocol_version: p.protocol_version.clone(),
            ..InitInfo::default()
        };
        if let Some(c) = &p.capabilities {
            info.has_capabilities = true;
            info.elicitation = c
                .elicitation
                .as_ref()
                .map(|e| (e.form.is_some(), e.url.is_some()));
        }
        if let Some(ci) = &p.client_info {
            info.client_name = ci.name.clone();
        }
        info
    }
}

/// `RequestExtra`: the transport's view of the HTTP request.
#[derive(Debug, Default)]
pub struct RequestExtra {
    pub token_info: Option<Arc<TokenInfo>>,
    pub header: Header,
    /// Task 17W fix 1 (I-2): the transport's `on_request` value (Rust
    /// only), dropped with the last of the POST's messages and handlers.
    pub hold: Option<Box<dyn std::any::Any + Send + Sync>>,
}

/// The decoded params the default handlers read.
#[derive(Debug, Default)]
pub enum Decoded {
    #[default]
    None,
    Initialize(InitInfo),
    List {
        cursor: String,
    },
    CallTool {
        name: String,
    },
    GetPrompt {
        name: String,
        arguments: Vec<String>,
    },
    ReadResource {
        uri: String,
    },
    Listen {
        tools: bool,
        prompts: bool,
        resources: bool,
        resource_subscriptions: Vec<String>,
    },
    SetLevel {
        level: String,
    },
    /// `server/discover`: the request's validated `_meta`.
    Discover(Option<InitInfo>),
    /// `completion/complete`: what `complete` checks first.
    Complete {
        has_ref: bool,
        argument_name: String,
    },
}

/// `ServerRequest[P]` (any `P`): the raw params and what was decoded.
#[derive(Clone)]
pub struct Request {
    pub session: Arc<ServerSession>,
    pub id: Id,
    /// `jreq.Params` (`None` = absent).
    pub params: Option<Arc<Vec<u8>>>,
    pub decoded: Arc<Decoded>,
    pub extra: Option<Arc<RequestExtra>>,
}

// ------------------------------------------------------------------ results

/// One list result (`ListToolsResult`, …): the features as encoded.
#[derive(Debug, Default)]
pub struct ListResult {
    /// The list's JSON name: `tools`, `prompts`, `resources`,
    /// `resourceTemplates`.
    pub key: &'static str,
    pub result_type: String,
    pub meta: Meta,
    pub ttl_ms: i64,
    pub cache_scope: String,
    pub next_cursor: String,
    pub items: Vec<Arc<Vec<u8>>>,
    /// The list is Go's nil slice (`null`): the bridge relays an
    /// upstream's list as it decoded (`up.Resources`, …).
    pub nil_items: bool,
}

impl GoEncode for ListResult {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "resultType,omitempty", &self.result_type);
        e.field(&mut first, "_meta,omitempty", &self.meta);
        e.field(&mut first, "ttlMs", &self.ttl_ms);
        e.field(&mut first, "cacheScope", &self.cache_scope);
        e.field(&mut first, "nextCursor,omitempty", &self.next_cursor);
        let items: Vec<RawMessage> = self
            .items
            .iter()
            .map(|b| RawMessage(Some(b.as_ref().clone())))
            .collect();
        let items = if self.nil_items {
            Slice::nil()
        } else {
            Slice::from_vec(items)
        };
        e.field(&mut first, self.key, &items);
        e.end_object();
    }
}

go_struct! {
    encode:
    /// `DiscoverResult`.
    #[derive(Debug, Default)]
    pub struct DiscoverResult: "mcp.DiscoverResult", "DiscoverResult" {
        pub result_type: String => "resultType,omitempty",
        pub meta: Meta => "_meta,omitempty",
        pub ttl_ms: i64 => "ttlMs",
        pub cache_scope: String => "cacheScope",
        pub supported_versions: Slice<String> => "supportedVersions",
        pub capabilities: Option<ServerCapabilities> => "capabilities",
        pub instructions: String => "instructions,omitempty",
    }
}

go_struct! {
    encode:
    /// `SubscriptionsListenResult` (`_meta` without `omitempty`).
    #[derive(Debug, Default)]
    pub struct SubscriptionsListenResult: "mcp.SubscriptionsListenResult", "SubscriptionsListenResult" {
        pub result_type: String => "resultType,omitempty",
        pub meta: Meta => "_meta",
    }
}

/// A handler's result (Go's `Result`).
#[derive(Debug)]
pub enum ServerResult {
    /// `emptyResult`: `{}`.
    Empty,
    Initialize(protocol::InitializeResult),
    Discover(DiscoverResult),
    List(ListResult),
    CallTool(CallToolResult),
    GetPrompt(GetPromptResult),
    ReadResource(ReadResourceResult),
    Listen(SubscriptionsListenResult),
    /// Any other result, already encoded (never annotated).
    Raw(Vec<u8>),
}

impl ServerResult {
    /// The result's bytes (`json.Marshal`, no HTML escaping).
    pub fn encode(&self) -> Vec<u8> {
        match self {
            ServerResult::Empty => b"{}".to_vec(),
            ServerResult::Initialize(r) => json::marshal_no_html(r),
            ServerResult::Discover(r) => json::marshal_no_html(r),
            ServerResult::List(r) => json::marshal_no_html(r),
            ServerResult::CallTool(r) => json::marshal_no_html(r),
            ServerResult::GetPrompt(r) => json::marshal_no_html(r),
            ServerResult::ReadResource(r) => json::marshal_no_html(r),
            ServerResult::Listen(r) => json::marshal_no_html(r),
            ServerResult::Raw(b) => b.clone(),
        }
    }

    /// `annotateResultType` + `annotateServerInfo` (2026-07-28).
    fn annotate(&mut self, server_info: &Value) {
        let (meta, rt): (&mut Meta, &mut String) = match self {
            ServerResult::Empty | ServerResult::Raw(_) | ServerResult::Initialize(_) => return,
            ServerResult::Discover(r) => (&mut r.meta, &mut r.result_type),
            ServerResult::List(r) => (&mut r.meta, &mut r.result_type),
            ServerResult::Listen(r) => (&mut r.meta, &mut r.result_type),
            ServerResult::CallTool(r) => {
                let ask = r.input_requests.0.is_some() || !r.request_state.is_empty();
                r.result_type = if ask { "input_required" } else { "complete" }.to_string();
                (&mut r.meta, &mut String::new())
            }
            ServerResult::GetPrompt(r) => {
                let ask = r.input_requests.0.is_some() || !r.request_state.is_empty();
                r.result_type = if ask { "input_required" } else { "complete" }.to_string();
                (&mut r.meta, &mut String::new())
            }
            ServerResult::ReadResource(r) => {
                let ask = r.input_requests.0.is_some() || !r.request_state.is_empty();
                r.result_type = if ask { "input_required" } else { "complete" }.to_string();
                (&mut r.meta, &mut String::new())
            }
        };
        if rt.is_empty() {
            *rt = "complete".to_string();
        }
        let m = meta.0.get_or_insert_with(BTreeMap::new);
        if !m.contains_key(META_KEY_SERVER_INFO) {
            m.insert(
                META_KEY_SERVER_INFO.to_string(),
                GoAny(clone_value(server_info)),
            );
        }
    }
}

/// A deep copy of a value (gocompat's `Value` has no `Clone`).
fn clone_value(v: &Value) -> Value {
    let mut out = Any::default();
    let _ = json::unmarshal_bytes(&json::marshal(v), &mut out);
    out.0
}

/// `Implementation` as `map[string]any` holds it in a result's `_meta`
/// (encoded in key order: Go encodes the struct in field order, the same
/// for the gate's name / title / version).
fn implementation_value(i: &Implementation) -> Value {
    let mut out = Any::default();
    let _ = json::unmarshal_bytes(&json::marshal_no_html(i), &mut out);
    out.0
}

fn clone_implementation(i: &Implementation) -> Implementation {
    let mut out = Implementation::default();
    let _ = json::unmarshal_bytes(&json::marshal_no_html(i), &mut out);
    out
}

// ---------------------------------------------------------------- handlers

/// The handler's answer: `Ok(None)` is Go's `(nil, nil)`.
pub type HandlerResult = Result<Option<ServerResult>, RpcError>;

/// `MethodHandler`.
pub type MethodHandler =
    Arc<dyn Fn(Ctx, String, Request) -> BoxFuture<HandlerResult> + Send + Sync>;

/// A receiving middleware: the method, the request and the next handler.
pub type Middleware =
    Arc<dyn Fn(Ctx, String, Request, MethodHandler) -> BoxFuture<HandlerResult> + Send + Sync>;

/// `ToolHandler`.
pub type ToolHandler =
    Arc<dyn Fn(Ctx, Request) -> BoxFuture<Result<CallToolResult, RpcError>> + Send + Sync>;

/// `PromptHandler`.
pub type PromptHandler =
    Arc<dyn Fn(Ctx, Request) -> BoxFuture<Result<GetPromptResult, RpcError>> + Send + Sync>;

/// `ResourceHandler`.
pub type ResourceHandler =
    Arc<dyn Fn(Ctx, Request) -> BoxFuture<Result<ReadResourceResult, RpcError>> + Send + Sync>;

struct Feature<H> {
    encoded: Arc<Vec<u8>>,
    handler: Option<H>,
    /// A prompt's required arguments.
    required: Vec<String>,
}

// ----------------------------------------------------------------- options

/// The `ServerCapabilities` the options give (`Capabilities`, cloned per
/// answer): `Some(list_changed)` per feature.
#[derive(Debug, Clone, Default)]
pub struct Capabilities {
    pub logging: bool,
    pub completions: bool,
    pub prompts: Option<bool>,
    /// `(listChanged, subscribe)`.
    pub resources: Option<(bool, bool)>,
    pub tools: Option<bool>,
}

/// `ServerOptions` (the fields the gate sets).
#[derive(Clone, Default)]
pub struct ServerOptions {
    pub instructions: String,
    /// `None` = `&ServerCapabilities{Logging: {}}`.
    pub capabilities: Option<Capabilities>,
    pub supported_protocol_versions: Vec<String>,
    /// 0 = [`DEFAULT_PAGE_SIZE`].
    pub page_size: usize,
    pub has_tools: bool,
    pub has_prompts: bool,
    pub has_resources: bool,
    /// `GetSessionID` (None = `crypto/rand.Text`).
    pub get_session_id: Option<Arc<dyn Fn() -> String + Send + Sync>>,
}

/// `AddTool`'s refusals (Go panics; the aggregate catches them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddToolError(pub String);

/// `AddResource`'s refusal (`url.Parse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddResourceError(pub String);

// ------------------------------------------------------------------ server

/// The list-changed timer of one notification.
struct Pending {
    deadline: Arc<Mutex<tokio::time::Instant>>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct ServerState {
    tools: FeatureSet<Feature<ToolHandler>>,
    prompts: FeatureSet<Feature<PromptHandler>>,
    resources: FeatureSet<Feature<ResourceHandler>>,
    templates: FeatureSet<Feature<ResourceHandler>>,
    sessions: Vec<Arc<ServerSession>>,
    pending: HashMap<&'static str, Pending>,
    /// listen subscriptions per notification: (session id ptr, request id).
    listens: HashMap<&'static str, Vec<(u64, Id)>>,
}

pub(crate) struct ServerInner {
    implementation: Implementation,
    server_info: Value,
    opts: ServerOptions,
    pub(crate) protocol_versions: Vec<String>,
    state: Mutex<ServerState>,
    handler: Mutex<MethodHandler>,
}

/// `*mcp.Server`.
#[derive(Clone)]
pub struct Server {
    pub(crate) inner: Arc<ServerInner>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A Go string's bytes as encoding/json writes them: valid UTF-8 as it
/// is, each byte of an invalid sequence one U+FFFD (`utf8.DecodeRune`'s
/// width 1), so marshalling the result gives Go's bytes for the original.
pub fn go_lossy(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    let mut rest = b;
    while !rest.is_empty() {
        let (r, w) = gocompat::utf8::decode_rune(rest);
        out.push(r);
        rest = rest.get(w.max(1)..).unwrap_or_default();
    }
    out
}

impl Server {
    /// `NewServer(impl, opts)` (an unsupported version in
    /// `SupportedProtocolVersions` is dropped where Go panics: the gate's
    /// list is fixed).
    pub fn new(implementation: Implementation, mut opts: ServerOptions) -> Server {
        if opts.page_size == 0 {
            opts.page_size = DEFAULT_PAGE_SIZE;
        }
        let protocol_versions: Vec<String> = SUPPORTED_PROTOCOL_VERSIONS
            .iter()
            .filter(|v| {
                opts.supported_protocol_versions.is_empty()
                    || opts.supported_protocol_versions.iter().any(|o| o == *v)
            })
            .map(|v| (*v).to_string())
            .collect();
        let server_info = implementation_value(&implementation);
        let default: MethodHandler = Arc::new(|ctx, method, req| {
            Box::pin(async move { default_handler(ctx, method, req).await })
        });
        Server {
            inner: Arc::new(ServerInner {
                implementation,
                server_info,
                opts,
                protocol_versions,
                state: Mutex::new(ServerState::default()),
                handler: Mutex::new(default),
            }),
        }
    }

    /// The versions the server speaks (`server.protocolVersions`).
    pub fn protocol_versions(&self) -> &[String] {
        &self.inner.protocol_versions
    }

    /// `AddReceivingMiddleware(m)`: `m` runs before what was added earlier.
    pub fn add_receiving_middleware(&self, m: Middleware) {
        let mut h = lock(&self.inner.handler);
        let next = h.clone();
        *h = Arc::new(move |ctx, method, req| m(ctx, method, req, next.clone()));
    }

    fn handler(&self) -> MethodHandler {
        lock(&self.inner.handler).clone()
    }

    /// `GetSessionID()`; an RNG failure is E2 (the caller answers 503).
    pub fn new_session_id(&self) -> Result<String, gocompat::rand_text::RngError> {
        match &self.inner.opts.get_session_id {
            Some(f) => Ok(f()),
            None => rand_text(),
        }
    }

    /// `AddTool(t, h)` with go-sdk's refusals.
    pub fn add_tool(&self, t: Tool, h: Option<ToolHandler>) -> Result<(), AddToolError> {
        check_tool(&t)?;
        let encoded = Arc::new(json::marshal_no_html(&t));
        let name = t.name.clone();
        self.change_and_notify(NOTIFICATION_TOOL_LIST_CHANGED, |st| {
            st.tools.add(
                &name,
                Feature {
                    encoded,
                    handler: h,
                    required: Vec::new(),
                },
            );
            true
        });
        Ok(())
    }

    /// `RemoveTools(names...)`.
    pub fn remove_tools<S: AsRef<str>>(&self, names: &[S]) {
        self.change_and_notify(NOTIFICATION_TOOL_LIST_CHANGED, |st| st.tools.remove(names));
    }

    /// `AddPrompt(p, h)` (no refusal).
    pub fn add_prompt(&self, p: Prompt, h: Option<PromptHandler>) {
        let name = p.name.clone();
        self.add_prompt_keyed(name.as_bytes(), p, h);
    }

    /// `AddPrompt(p, h)` with `p.Name` = `uid`, a Go string that may not be
    /// UTF-8 (the aggregate's byte-cut names, Task 18 fix round 1, I1):
    /// the prompt is kept and paged under those bytes, as go-sdk keeps it,
    /// and listed with the name encoding/json writes for them (each byte
    /// of an invalid sequence one U+FFFD), which replaces `p.name`.
    pub fn add_prompt_as(&self, uid: &[u8], mut p: Prompt, h: Option<PromptHandler>) {
        p.name = go_lossy(uid);
        self.add_prompt_keyed(uid, p, h);
    }

    fn add_prompt_keyed(&self, uid: &[u8], p: Prompt, h: Option<PromptHandler>) {
        let required = p
            .arguments
            .as_slice()
            .iter()
            .flatten()
            .filter(|a| a.required)
            .map(|a| a.name.clone())
            .collect();
        let encoded = Arc::new(json::marshal_no_html(&p));
        let name = uid.to_vec();
        self.change_and_notify(NOTIFICATION_PROMPT_LIST_CHANGED, |st| {
            st.prompts.add(
                &name,
                Feature {
                    encoded,
                    handler: h,
                    required,
                },
            );
            true
        });
    }

    /// `RemovePrompts(names...)` (Go strings: any bytes).
    pub fn remove_prompts<S: AsRef<[u8]>>(&self, names: &[S]) {
        self.change_and_notify(NOTIFICATION_PROMPT_LIST_CHANGED, |st| {
            st.prompts.remove_bytes(names)
        });
    }

    /// `AddResource(r, h)`: refused where `url.Parse(r.URI)` fails.
    pub fn add_resource(
        &self,
        r: Resource,
        h: Option<ResourceHandler>,
    ) -> Result<(), AddResourceError> {
        if let Err(e) = gocompat::url::parse(r.uri.as_bytes()) {
            return Err(AddResourceError(e));
        }
        let encoded = Arc::new(json::marshal_no_html(&r));
        let uri = r.uri.clone();
        self.change_and_notify(NOTIFICATION_RESOURCE_LIST_CHANGED, |st| {
            st.resources.add(
                &uri,
                Feature {
                    encoded,
                    handler: h,
                    required: Vec::new(),
                },
            );
            true
        });
        Ok(())
    }

    /// `RemoveResources(uris...)`.
    pub fn remove_resources<S: AsRef<str>>(&self, uris: &[S]) {
        self.change_and_notify(NOTIFICATION_RESOURCE_LIST_CHANGED, |st| {
            st.resources.remove(uris)
        });
    }

    /// `AddResourceTemplate(t, h)` (the URI template isn't checked: the
    /// gate answers `resources/templates/list` itself, R-T14).
    pub fn add_resource_template(&self, t: ResourceTemplate, h: Option<ResourceHandler>) {
        let encoded = Arc::new(json::marshal_no_html(&t));
        let key = t.uri_template.clone();
        self.change_and_notify(NOTIFICATION_RESOURCE_LIST_CHANGED, |st| {
            st.templates.add(
                &key,
                Feature {
                    encoded,
                    handler: h,
                    required: Vec::new(),
                },
            );
            true
        });
    }

    /// `RemoveResourceTemplates(templates...)`.
    pub fn remove_resource_templates<S: AsRef<str>>(&self, templates: &[S]) {
        self.change_and_notify(NOTIFICATION_RESOURCE_LIST_CHANGED, |st| {
            st.templates.remove(templates)
        });
    }

    /// The tool's encoded form (`getServerTool`), for the transport's
    /// header checks.
    pub fn tool_json(&self, name: &str) -> Option<Arc<Vec<u8>>> {
        lock(&self.inner.state)
            .tools
            .get(name)
            .map(|t| t.encoded.clone())
    }

    /// The sessions connected (`Sessions()`).
    pub fn sessions(&self) -> Vec<Arc<ServerSession>> {
        lock(&self.inner.state).sessions.clone()
    }

    fn should_send_list_changed(&self, n: &str) -> bool {
        let Some(caps) = &self.inner.opts.capabilities else {
            return true;
        };
        match n {
            NOTIFICATION_TOOL_LIST_CHANGED => caps.tools.unwrap_or(true),
            NOTIFICATION_PROMPT_LIST_CHANGED => caps.prompts.unwrap_or(true),
            NOTIFICATION_RESOURCE_LIST_CHANGED => caps.resources.map(|r| r.0).unwrap_or(true),
            _ => true,
        }
    }

    /// `changeAndNotify`: the change, then the 10 ms debounced
    /// notification (reset by every change inside the window; stopped
    /// when no session is left).
    fn change_and_notify(&self, n: &'static str, change: impl FnOnce(&mut ServerState) -> bool) {
        let mut st = lock(&self.inner.state);
        if !(change(&mut st) && self.should_send_list_changed(n)) {
            return;
        }
        if st.sessions.is_empty() {
            if let Some(p) = st.pending.remove(n) {
                p.task.abort();
            }
            return;
        }
        let deadline = add_instant(tokio::time::Instant::now(), NOTIFICATION_DELAY);
        if let Some(p) = st.pending.get(n) {
            *lock(&p.deadline) = deadline;
            return;
        }
        let shared = Arc::new(Mutex::new(deadline));
        let weak = Arc::downgrade(&self.inner);
        let d = shared.clone();
        let task = tokio::spawn(async move {
            loop {
                let at = *lock(&d);
                tokio::time::sleep_until(at).await;
                if *lock(&d) <= tokio::time::Instant::now() {
                    break;
                }
            }
            if let Some(inner) = weak.upgrade() {
                Server { inner }.notify_sessions(n).await;
            }
        });
        st.pending.insert(
            n,
            Pending {
                deadline: shared,
                task,
            },
        );
    }

    /// `notifySessions(n)`: every legacy session, then the listen
    /// subscribers with their subscription id.
    async fn notify_sessions(&self, n: &'static str) {
        let (legacy, subscribers) = {
            let mut st = lock(&self.inner.state);
            st.pending.remove(n);
            let legacy: Vec<_> = st
                .sessions
                .iter()
                .filter(|s| s.negotiated_legacy_protocol())
                .cloned()
                .collect();
            let subs: Vec<(Arc<ServerSession>, Id)> = st
                .listens
                .get(n)
                .map(|v| {
                    v.iter()
                        .filter_map(|(key, id)| {
                            st.sessions
                                .iter()
                                .find(|s| session_key(s) == *key)
                                .map(|s| (s.clone(), id.clone()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            (legacy, subs)
        };
        // shared.go notifySessions, then notifySubscribedSessions: one
        // task per notification, each under its own notifyTimeout (a
        // stalled peer neither delays nor fails the others), joined.
        fan_out(legacy.into_iter().map(|s| (s, b"{}".to_vec())), n).await;
        fan_out(
            subscribers
                .into_iter()
                .map(|(s, id)| (s, subscription_meta_params(&id))),
            n,
        )
        .await;
    }

    /// `capabilities()`.
    fn capabilities(&self) -> ServerCapabilities {
        let st = lock(&self.inner.state);
        let opts = &self.inner.opts;
        let mut caps = match &opts.capabilities {
            Some(c) => c.clone(),
            None => Capabilities {
                logging: true,
                ..Capabilities::default()
            },
        };
        if (opts.has_tools || !st.tools.is_empty()) && caps.tools.is_none() {
            caps.tools = Some(true);
        }
        if (opts.has_prompts || !st.prompts.is_empty()) && caps.prompts.is_none() {
            caps.prompts = Some(true);
        }
        if (opts.has_resources || !st.resources.is_empty() || !st.templates.is_empty())
            && caps.resources.is_none()
        {
            caps.resources = Some((true, false));
        }
        ServerCapabilities {
            completions: caps.completions.then(Empty::default),
            logging: caps.logging.then(Empty::default),
            prompts: caps.prompts.map(|l| ListChanged { list_changed: l }),
            resources: caps.resources.map(|(l, s)| ResourceCapabilities {
                list_changed: l,
                subscribe: s,
            }),
            tools: caps.tools.map(|l| ListChanged { list_changed: l }),
            ..ServerCapabilities::default()
        }
    }

    /// `Connect(ctx, t, opts)`: a session on `conn`.
    pub fn connect(
        &self,
        conn: Arc<dyn Connection>,
        state: Option<SessionState>,
        on_close: Option<Box<dyn FnOnce() + Send>>,
    ) -> Arc<ServerSession> {
        let supported: Vec<String> = self
            .inner
            .protocol_versions
            .iter()
            .filter(|v| conn.supports_protocol_version(v))
            .cloned()
            .collect();
        let (tx, rx) = mpsc::channel(10);
        let ss = Arc::new(ServerSession {
            server: Arc::downgrade(&self.inner),
            conn,
            state: Mutex::new(state.unwrap_or_default()),
            supported_versions: supported,
            incoming: tx,
            seq: AtomicI64::new(0),
            outgoing: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            busy: AtomicI64::new(0),
            idle: Notify::new(),
            closing: AtomicBool::new(false),
            write_err: Mutex::new(None),
            closed: CancelCtx::new(),
            on_close: Mutex::new(on_close),
            listen_ids: Mutex::new(Vec::new()),
            key: SESSION_KEYS.fetch_add(1, Ordering::Relaxed),
        });
        lock(&self.inner.state).sessions.push(ss.clone());
        let (qtx, qrx) = mpsc::unbounded_channel();
        let reader = ss.clone();
        tokio::spawn(async move { reader.read_loop(rx, qtx).await });
        let handler = ss.clone();
        tokio::spawn(async move { handler.handle_async(qrx).await });
        ss
    }

    fn disconnect(&self, ss: &ServerSession) {
        let key = ss.key;
        let mut st = lock(&self.inner.state);
        st.sessions.retain(|s| session_key(s) != key);
        for v in st.listens.values_mut() {
            v.retain(|(k, _)| *k != key);
        }
    }
}

/// `t.Add(d)` (Go's time saturates; an Instant this far out never comes).
pub(crate) fn add_instant(t: tokio::time::Instant, d: Duration) -> tokio::time::Instant {
    t.checked_add(d)
        .or_else(|| t.checked_add(Duration::from_secs(1 << 40)))
        .unwrap_or(t)
}

/// The next session's [`ServerSession`] key.
static SESSION_KEYS: AtomicU64 = AtomicU64::new(1);

fn session_key(s: &Arc<ServerSession>) -> u64 {
    s.key
}

fn subscription_meta_params(id: &Id) -> Vec<u8> {
    let mut out = b"{\"_meta\":{".to_vec();
    out.extend_from_slice(&json::marshal_no_html(META_KEY_SUBSCRIPTION_ID));
    out.push(b':');
    out.extend_from_slice(&json::marshal_no_html(id));
    out.extend_from_slice(b"}}");
    out
}

/// go-sdk's `notifyTimeout`.
pub const NOTIFY_TIMEOUT: Duration = Duration::from_secs(10);

/// One notification per (session, params), concurrently, each under
/// [`NOTIFY_TIMEOUT`] (its context ends there too); returns once every
/// one was attempted (`wg.Wait`).
async fn fan_out(to: impl Iterator<Item = (Arc<ServerSession>, Vec<u8>)>, n: &'static str) {
    let mut set = tokio::task::JoinSet::new();
    for (s, params) in to {
        set.spawn(async move {
            let ctx = Ctx::default();
            let _ = tokio::time::timeout(NOTIFY_TIMEOUT, s.notify(&ctx, n, params)).await;
            ctx.cancel.cancel();
        });
    }
    while set.join_next().await.is_some() {}
}

/// `crypto/rand.Text()`. Go's is fatal on an RNG failure; this one
/// fails closed (E2): the caller answers 503, never an empty id.
pub fn rand_text() -> Result<String, gocompat::rand_text::RngError> {
    gocompat::rand_text::text(|b| getrandom::fill(b).map_err(|_| gocompat::rand_text::RngError))
}

// ------------------------------------------------------- AddTool's refusals

/// Go `%v` of an `any` decoded from JSON.
fn go_sprint(v: &Value) -> String {
    match v {
        Value::Null => "<nil>".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n
            .as_str()
            .parse::<f64>()
            .map(|f| strconv::format_float(f, b'g', -1, 64))
            .unwrap_or_else(|_| n.as_str().to_string()),
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(go_sprint).collect();
            format!("[{}]", parts.join(" "))
        }
        Value::Object(m) => {
            let parts: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("{k}:{}", go_sprint(v)))
                .collect();
            format!("map[{}]", parts.join(" "))
        }
    }
}

fn check_tool(t: &Tool) -> Result<(), AddToolError> {
    let name = strconv::quote(&t.name);
    let schema = &t.input_schema.0;
    if schema.is_null() {
        return Err(AddToolError(format!(
            "AddTool {name}: missing input schema"
        )));
    }
    let Value::Object(m) = schema else {
        // `remarshal(t.InputSchema, &m)`: json.Marshal, then go-sdk's
        // internal (segmentio) Unmarshal into a map[string]any, whose
        // refusal is the text.
        let raw = json::marshal(&t.input_schema);
        let mut probe: GoMap<Any> = GoMap::default();
        let text = match sdk_decode(&raw, &mut probe) {
            Err(e) => e.text(),
            Ok(()) => String::new(),
        };
        return Err(AddToolError(format!(
            "AddTool {name}: can't marshal input schema to a JSON object: {text}"
        )));
    };
    match m.get("type") {
        Some(Value::String(s)) if s == "object" => {}
        other => {
            let got = other.map(go_sprint).unwrap_or_else(|| "<nil>".to_string());
            return Err(AddToolError(format!(
                "AddTool {name}: input schema must have type \"object\" (got {got})"
            )));
        }
    }
    if let Err(e) = validate_param_header_annotations(schema) {
        return Err(AddToolError(format!(
            "AddTool {name}: invalid parameter header annotations: {e}"
        )));
    }
    Ok(())
}

const SUBSCHEMA_KEYWORDS: &[&str] = &[
    "additionalItems",
    "additionalProperties",
    "allOf",
    "anyOf",
    "contains",
    "contentSchema",
    "else",
    "if",
    "items",
    "not",
    "oneOf",
    "prefixItems",
    "propertyNames",
    "then",
    "unevaluatedItems",
    "unevaluatedProperties",
];
const SUBSCHEMA_MAP_KEYWORDS: &[&str] = &[
    "$defs",
    "definitions",
    "dependencies",
    "dependentSchemas",
    "patternProperties",
];

/// `validateParamHeaderAnnotations` (streamable_headers.go:312). Whether
/// it refuses doesn't depend on Go's map order; which text it picks
/// does (D3): here the first in key order.
pub(crate) fn validate_param_header_annotations(schema: &Value) -> Result<(), String> {
    if let Value::Object(m) = schema {
        if m.contains_key("x-mcp-header") {
            return Err("x-mcp-header cannot be applied to the schema root".to_string());
        }
        check_param_header_placement(schema, true)?;
    }
    let Some(props) = header_properties(schema) else {
        return Ok(());
    };
    let mut seen = Vec::new();
    validate_param_headers_in(&props, "", &mut seen)
}

fn check_param_header_placement(schema: &Value, reachable: bool) -> Result<(), String> {
    let Value::Object(m) = schema else {
        return Ok(());
    };
    if let Some(h) = m.get("x-mcp-header") {
        if !reachable {
            return Err(format!(
                "x-mcp-header {} is not on a property reached from the schema root through \"properties\" alone",
                strconv::quote(&go_sprint(h))
            ));
        }
    }
    if let Some(Value::Object(props)) = m.get("properties") {
        for p in props.values() {
            check_param_header_placement(p, reachable)?;
        }
    }
    for kw in SUBSCHEMA_KEYWORDS {
        match m.get(*kw) {
            Some(v @ Value::Object(_)) => check_param_header_placement(v, false)?,
            Some(Value::Array(a)) => {
                for sub in a {
                    check_param_header_placement(sub, false)?;
                }
            }
            _ => {}
        }
    }
    for kw in SUBSCHEMA_MAP_KEYWORDS {
        if let Some(Value::Object(subs)) = m.get(*kw) {
            for sub in subs.values() {
                check_param_header_placement(sub, false)?;
            }
        }
    }
    Ok(())
}

/// `headerSchemaProperty` as decoded from a schema.
struct HeaderProp {
    kind: Option<Vec<u8>>,
    header: Option<Vec<u8>>,
    properties: Vec<(String, HeaderProp)>,
}

/// `unmarshalSchemaProperties`: `None` where Go's decode fails (or
/// finds no properties).
fn header_properties(schema: &Value) -> Option<Vec<(String, HeaderProp)>> {
    let p = header_prop(schema)?;
    if p.properties.is_empty() {
        None
    } else {
        Some(p.properties)
    }
}

/// `headerSchemaProperty.UnmarshalJSON`: `true` / `false` are empty,
/// `null` leaves it empty, an object decodes its three fields, anything
/// else fails.
fn header_prop(v: &Value) -> Option<HeaderProp> {
    let empty = HeaderProp {
        kind: None,
        header: None,
        properties: Vec::new(),
    };
    match v {
        Value::Bool(_) | Value::Null => Some(empty),
        Value::Object(m) => {
            let mut p = empty;
            if let Some(t) = m.get("type") {
                p.kind = Some(json::marshal_no_html(t));
            }
            if let Some(h) = m.get("x-mcp-header") {
                p.header = Some(json::marshal_no_html(h));
            }
            match m.get("properties") {
                None | Some(Value::Null) => {}
                Some(Value::Object(props)) => {
                    for (k, sub) in props {
                        p.properties.push((k.clone(), header_prop(sub)?));
                    }
                }
                Some(_) => return None,
            }
            Some(p)
        }
        _ => None,
    }
}

/// `extractParamHeaderAnnotations`: every `(path, header)` binding.
pub(crate) fn header_bindings(schema: &Value) -> Vec<(Vec<String>, String)> {
    fn collect(
        props: &[(String, HeaderProp)],
        prefix: &[String],
        out: &mut Vec<(Vec<String>, String)>,
    ) {
        for (name, p) in props {
            let mut path = prefix.to_vec();
            path.push(name.clone());
            if let Some(h) = &p.header {
                let mut s = String::new();
                if json::unmarshal_bytes(h, &mut s).is_ok() && !s.is_empty() {
                    out.push((path.clone(), s));
                }
            }
            if !p.properties.is_empty() {
                collect(&p.properties, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    if let Some(props) = header_properties(schema) {
        collect(&props, &[], &mut out);
    }
    out
}

fn validate_param_headers_in(
    props: &[(String, HeaderProp)],
    prefix: &str,
    seen: &mut Vec<Vec<u8>>,
) -> Result<(), String> {
    for (name, prop) in props {
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}.{name}")
        };
        let qp = strconv::quote(&path);
        if let Some(h) = &prop.header {
            let t: Option<String> = prop.kind.as_ref().and_then(|k| {
                let mut s = String::new();
                json::unmarshal_bytes(k, &mut s).ok().map(|_| s)
            });
            if !matches!(t.as_deref(), Some("string" | "integer" | "boolean")) {
                let mut got = prop
                    .kind
                    .as_ref()
                    .map(|k| String::from_utf8_lossy(k).into_owned())
                    .unwrap_or_default();
                if got.is_empty() {
                    got = "\"\"".to_string();
                }
                return Err(format!(
                    "property {qp}: x-mcp-header can only be applied to primitive types (integer, string, boolean), got {got}"
                ));
            }
            let mut header_name = String::new();
            if json::unmarshal_bytes(h, &mut header_name).is_err() || header_name.is_empty() {
                return Err(format!(
                    "property {qp}: x-mcp-header must be a non-empty string"
                ));
            }
            for c in header_name.chars() {
                if !is_tchar(c) {
                    return Err(format!(
                        "property {qp}: x-mcp-header value {} contains invalid character {}",
                        strconv::quote(&header_name),
                        strconv::quote_rune(c)
                    ));
                }
            }
            let lower = gocompat::strings::to_lower(header_name.as_bytes());
            if seen.contains(&lower) {
                return Err(format!(
                    "property {qp}: duplicate x-mcp-header value {} (case-insensitive)",
                    strconv::quote(&header_name)
                ));
            }
            seen.push(lower);
        }
        if !prop.properties.is_empty() {
            validate_param_headers_in(&prop.properties, &path, seen)?;
        }
    }
    Ok(())
}

fn is_tchar(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '.'
                | '^'
                | '_'
                | '`'
                | '|'
                | '~'
        )
}

// ----------------------------------------------------------------- session

/// `ServerSessionState` (the parts the server reads).
#[derive(Debug, Clone, Default)]
pub struct SessionState {
    pub initialize_params: Option<InitInfo>,
    pub initialized: bool,
    pub negotiated_version: String,
    pub log_level: String,
}

/// A transport write's failure: Go's error text and whether it wraps
/// `jsonrpc2.ErrRejected` (one message not delivered, the connection
/// still usable: a write to a closed or disconnected stream). Any other
/// failure breaks the connection (jsonrpc2's `writeErr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteError {
    pub text: String,
    pub rejected: bool,
    /// Task 17W fix 1 (C-1): the write stalled past the listener's
    /// `write_stall` (Rust only; the text is Go's rejected one).
    pub stalled: bool,
}

impl WriteError {
    /// `fmt.Errorf("%w: …", jsonrpc2.ErrRejected)`.
    pub fn rejected(text: impl Into<String>) -> WriteError {
        WriteError {
            text: text.into(),
            rejected: true,
            stalled: false,
        }
    }

    /// Any other write error.
    pub fn broken(text: impl Into<String>) -> WriteError {
        WriteError {
            text: text.into(),
            rejected: false,
            stalled: false,
        }
    }

    /// A rejected write that stalled past the write deadline.
    pub fn stalled(text: impl Into<String>) -> WriteError {
        WriteError {
            stalled: true,
            ..WriteError::rejected(text)
        }
    }
}

/// [`ServerSession::elicit_relayed`]'s failure: Go's error, and whether
/// the request's own write stalled (Task 17W fix 1, C-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElicitFailure {
    pub error: ElicitError,
    pub write_timed_out: bool,
}

/// A session's transport (`mcp.Connection`, the streamable server conn).
pub trait Connection: Send + Sync + 'static {
    /// `Write(ctx, msg)`: Go's error, rejected or not.
    fn write(&self, ctx: Ctx, msg: Message) -> BoxFuture<Result<(), WriteError>>;
    /// `SessionID()`.
    fn session_id(&self) -> String;
    /// `SupportsProtocolVersion`.
    fn supports_protocol_version(&self, v: &str) -> bool;
    /// `Close()`.
    fn close(&self);
}

struct InFlight {
    cancel: CancelCtx,
    /// `context.Cause` once cancelled with one: the peer's
    /// (peerCancelledError's text) or a broken write's (`connection is
    /// closing: <err>`); the first wins.
    cause: Option<String>,
}

/// A message the transport handed in, boxed in the `incoming` channel.
/// tokio's bounded channel allocates a block of 32 slots at creation
/// whatever its capacity: unboxed, every session paid 32 × ~220 bytes
/// (perf people_200x16). The capacity (10) and so the backpressure are
/// unchanged.
type Delivered = Box<(Message, Option<Arc<RequestExtra>>, Ctx)>;

/// A request in the handler queue (`incomingRequest`), boxed there for
/// the same reason as [`Delivered`].
struct Queued {
    ctx: Ctx,
    id: Id,
    method: String,
    params: Option<Arc<Vec<u8>>>,
    extra: Option<Arc<RequestExtra>>,
}

/// jsonrpc2's `ErrConnClosing`.
fn conn_closing() -> RpcError {
    RpcError::wire(CODE_CONN_CLOSING, "connection is closing")
}

/// `*mcp.ServerSession` with its jsonrpc2 connection.
pub struct ServerSession {
    server: Weak<ServerInner>,
    conn: Arc<dyn Connection>,
    state: Mutex<SessionState>,
    supported_versions: Vec<String>,
    incoming: mpsc::Sender<Delivered>,
    seq: AtomicI64,
    outgoing: Mutex<HashMap<i64, oneshot::Sender<Message>>>,
    in_flight: Mutex<HashMap<Id, InFlight>>,
    /// Incoming requests not finished + outgoing calls not answered.
    busy: AtomicI64,
    idle: Notify,
    closing: AtomicBool,
    /// jsonrpc2's `writeErr`: the first write that failed with a live
    /// context and not rejected (set once, under `in_flight`'s lock).
    write_err: Mutex<Option<String>>,
    closed: CancelCtx,
    on_close: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    listen_ids: Mutex<Vec<Id>>,
    /// The session's identity in the server's lists (Go compares the
    /// `*ServerSession` pointers).
    key: u64,
}

impl std::fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerSession")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

/// `ElicitationRequest`'s failure (Go's error text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElicitError(pub String);

impl ServerSession {
    /// `ID()`.
    pub fn id(&self) -> String {
        self.conn.session_id()
    }

    fn server(&self) -> Option<Server> {
        self.server.upgrade().map(|inner| Server { inner })
    }

    /// The session's server (`ss.server`).
    pub fn server_handle(&self) -> Option<Server> {
        self.server()
    }

    /// `InitializeParams() != nil`, with them.
    pub fn initialize_params(&self) -> Option<InitInfo> {
        lock(&self.state).initialize_params.clone()
    }

    /// `protocolVersion()`.
    pub fn protocol_version(&self) -> String {
        let st = lock(&self.state);
        if !st.negotiated_version.is_empty() {
            return st.negotiated_version.clone();
        }
        st.initialize_params
            .as_ref()
            .map(|p| p.protocol_version.clone())
            .unwrap_or_default()
    }

    fn negotiated_legacy_protocol(&self) -> bool {
        self.protocol_version().as_str() < V20260728
    }

    /// Whether the session is done (closed).
    pub fn is_closed(&self) -> bool {
        self.closed.is_done()
    }

    /// Done once the session closed.
    pub async fn wait_closed(&self) {
        self.closed.done().await;
    }

    /// The transport hands a client message in (Go's `c.incoming <- msg`):
    /// false once the session is closing.
    pub async fn deliver(&self, msg: Message, extra: Option<Arc<RequestExtra>>, ctx: Ctx) -> bool {
        tokio::select! {
            r = self.incoming.send(Box::new((msg, extra, ctx))) => r.is_ok(),
            _ = self.closed.done() => false,
        }
    }

    /// `inFlightState.shuttingDown(ErrConnClosing)`'s text: Close was
    /// called, or a write broke the connection (`writeErr`). Go's
    /// readErr comes only after Close here: the transport's read side
    /// ends when the session closes.
    fn shutting_down_err(&self) -> Option<String> {
        if self.closing.load(Ordering::SeqCst) {
            return Some("connection is closing".to_string());
        }
        lock(&self.write_err)
            .as_ref()
            .map(|e| format!("connection is closing: {e}"))
    }

    fn shutting_down(&self) -> bool {
        self.shutting_down_err().is_some()
    }

    /// jsonrpc2's `write`: a call or a response is refused at once while
    /// shutting down (a notification from `notify` goes on); a failure
    /// with a live context that isn't `ErrRejected` breaks the
    /// connection ([`Self::break_writes`]). `ctx_live` is
    /// `ctx.Err() == nil` (a response's `notDone` context is always
    /// live).
    async fn write(&self, ctx: Ctx, msg: Message, ctx_live: bool) -> Result<(), String> {
        self.write_e(ctx, msg, ctx_live).await.map_err(|e| e.text)
    }

    /// [`Self::write`] with the whole failure.
    async fn write_e(&self, ctx: Ctx, msg: Message, ctx_live: bool) -> Result<(), WriteError> {
        let notification = matches!(&msg, Message::Request { id, .. } if !id.is_valid());
        let refused = if notification {
            None
        } else {
            self.shutting_down_err()
        };
        let res = match refused {
            Some(e) => Err(WriteError::broken(e)),
            None => self.conn.write(ctx, msg).await,
        };
        res.inspect_err(|e| {
            if ctx_live && !e.rejected {
                self.break_writes(&e.text);
            }
        })
    }

    /// The write side broke (`writeErr`, set once): every call in flight
    /// or queued is cancelled with the cause `connection is closing:
    /// <err>` (a running handler sees its context end; a queued one is
    /// answered with the cause and never run), and from now on
    /// [`Self::shutting_down`] holds.
    fn break_writes(&self, err: &str) {
        let mut fl = lock(&self.in_flight);
        {
            let mut we = lock(&self.write_err);
            if we.is_some() {
                return;
            }
            *we = Some(err.to_string());
        }
        let cause = format!("connection is closing: {err}");
        for f in fl.values_mut() {
            if f.cause.is_none() && !f.cancel.is_done() {
                f.cause = Some(cause.clone());
            }
            f.cancel.cancel();
        }
    }

    fn busy_add(&self, n: i64) {
        let left = self.busy.fetch_add(n, Ordering::SeqCst).saturating_add(n);
        if left <= 0 {
            self.idle.notify_waiters();
        }
    }

    /// jsonrpc2's `readIncoming`: responses retire outgoing calls,
    /// requests go through `acceptRequest` ([`Self::accept`]) into the
    /// handler queue that [`Self::handle_async`] drains.
    async fn read_loop(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<Delivered>,
        queue: mpsc::UnboundedSender<Box<Queued>>,
    ) {
        loop {
            let next = tokio::select! {
                m = rx.recv() => m,
                _ = self.closed.done() => None,
            };
            let Some(next) = next else {
                break;
            };
            let (msg, extra, ctx) = *next;
            match msg {
                Message::Response { id: Id::Int(n), .. } => {
                    let tx = lock(&self.outgoing).remove(&n);
                    if let Some(tx) = tx {
                        let _ = tx.send(msg);
                    }
                }
                Message::Response { .. } => {}
                Message::Request { id, method, params } => {
                    self.accept(ctx, id, method, params.map(Arc::new), extra, &queue)
                        .await;
                }
            }
        }
        // The read loop's end: outgoing calls fail, incoming ones cancel.
        lock(&self.outgoing).clear();
        for f in lock(&self.in_flight).values() {
            f.cancel.cancel();
        }
    }

    /// jsonrpc2's `acceptRequest`, on the read side: `incoming++`, a
    /// call registered by id, the canceller, then the handler queue.
    async fn accept(
        &self,
        ctx: Ctx,
        id: Id,
        method: String,
        params: Option<Arc<Vec<u8>>>,
        extra: Option<Arc<RequestExtra>>,
        queue: &mpsc::UnboundedSender<Box<Queued>>,
    ) {
        let is_call = id.is_valid();
        // The request's own cancel, under the transport's base (never
        // done unless the transport propagates the HTTP request's).
        let hctx = Ctx {
            cancel: ctx.cancel.child(),
            // I3: this request's own charges, dropped with the last clone
            // of its context (after `finish` wrote the answer).
            keep: Keep::default(),
            ..ctx
        };
        self.busy_add(1);
        if is_call {
            let dup = {
                let mut fl = lock(&self.in_flight);
                if fl.contains_key(&id) {
                    true
                } else {
                    fl.insert(
                        id.clone(),
                        InFlight {
                            cancel: hctx.cancel.clone(),
                            cause: None,
                        },
                    );
                    false
                }
            };
            if dup {
                // acceptRequest$1 clears the id ("Don't misattribute this
                // error to the existing request"): processResult then
                // treats it as a notification, so nothing is sent.
                self.busy_add(-1);
                return;
            }
            if self.shutting_down() {
                // Registered, then refused: processResult's write is
                // refused during shutdown, so nothing is sent.
                self.finish(hctx, id, method, Err(conn_closing())).await;
                return;
            }
        }
        // The canceller (`canceller.Preempt`), after the in-flight
        // registration. A params that doesn't decode or a requestId
        // MakeID refuses is processResult's: a notification is dropped
        // (never reaches the handler), a call gets the error.
        if method == "notifications/cancelled" {
            if let Err(e) = self.preempt_cancelled(params.as_deref().map(Vec::as_slice)) {
                self.finish(hctx, id, method, Err(e)).await;
                return;
            }
        }
        // Nothing is enqueued once shutdown began, not even a
        // notification.
        if self.shutting_down() {
            self.finish(hctx, id, method, Err(conn_closing())).await;
            return;
        }
        let q = Box::new(Queued {
            ctx: hctx,
            id,
            method,
            params,
            extra,
        });
        if let Err(mpsc::error::SendError(q)) = queue.send(q) {
            // The handler task is gone (the session closed).
            self.finish(q.ctx, q.id, q.method, Err(conn_closing()))
                .await;
        }
    }

    /// jsonrpc2's `handleAsync`: the queue in order; a request whose
    /// context ended while it waited is answered with that context's
    /// error (its cause: the peer's cancellation) and never run; a call
    /// other than initialize is released to its own task once
    /// `ServerSession.handle`'s checks pass (`jsonrpc2.Async`), initialize
    /// and notifications run to their end before the next.
    async fn handle_async(self: Arc<Self>, mut queue: mpsc::UnboundedReceiver<Box<Queued>>) {
        while let Some(q) = queue.recv().await {
            let Queued {
                ctx: hctx,
                id,
                method,
                params,
                extra,
            } = *q;
            if hctx.cancel.is_done() {
                let cause = if id.is_valid() {
                    lock(&self.in_flight).get(&id).and_then(|f| f.cause.clone())
                } else {
                    None
                };
                let text = cause.unwrap_or_else(|| "context canceled".to_string());
                self.finish(hctx, id, method, Err(RpcError::plain(text)))
                    .await;
                continue;
            }
            // R16: once the session is closing no queued call starts,
            // whatever the write timing (Go runs one that was queued
            // before Close until a refused write cancels it). Its answer
            // is refused like any other during shutdown.
            if id.is_valid() && self.shutting_down() {
                self.finish(hctx, id, method, Err(conn_closing())).await;
                continue;
            }
            self.clone()
                .run_handler(hctx, id, method, params, extra)
                .await;
        }
    }

    /// One dequeued request: `ServerSession.handle` and processResult.
    async fn run_handler(
        self: Arc<Self>,
        hctx: Ctx,
        id: Id,
        method: String,
        params: Option<Arc<Vec<u8>>>,
        extra: Option<Arc<RequestExtra>>,
    ) {
        let is_call = id.is_valid();
        let pre = self.pre_handle(&hctx, &id, &method, params.as_deref().map(Vec::as_slice));
        match pre {
            Err(e) => self.finish(hctx, id, method, Err(e)).await,
            Ok(pre) => {
                let async_call = is_call && method != "initialize";
                let ss = self.clone();
                let run = async move {
                    let hctx = Ctx {
                        log_level: pre.log_level.clone(),
                        ..hctx.with_request_id(id.clone())
                    };
                    let res = ss
                        .handle_receive(&hctx, &id, &method, params, extra, pre)
                        .await;
                    ss.finish(hctx, id, method, res).await;
                };
                if async_call {
                    tokio::spawn(run);
                } else {
                    run.await;
                }
            }
        }
    }

    /// `canceller.Preempt`: `UnmarshalUseNumber` (segmentio) into
    /// CancelledParams, `MakeID`, `CancelFromPeer`.
    fn preempt_cancelled(&self, params: Option<&[u8]>) -> Result<(), RpcError> {
        let mut cp = CancelledParams::default();
        json::unmarshal_opts(
            params.unwrap_or_default(),
            &mut cp,
            UnmarshalOpts {
                mode: Mode::Segmentio,
                use_number: true,
                max_depth: 0,
            },
        )
        .map_err(|e| RpcError::plain(e.text()))?;
        let target = super::jsonrpc::make_id(&cp.request_id.0)
            .map_err(|e| RpcError::wire(CODE_PARSE_ERROR, e.text()))?;
        if target.is_valid() {
            if let Some(f) = lock(&self.in_flight).get_mut(&target) {
                // peerCancelledError, set before the cancel as Go's
                // cancel(cause).
                if f.cause.is_none() && !f.cancel.is_done() {
                    f.cause = Some(if cp.reason.is_empty() {
                        "request cancelled by the peer".to_string()
                    } else {
                        format!("request cancelled by the peer: {}", cp.reason)
                    });
                }
                f.cancel.cancel();
            }
        }
        Ok(())
    }

    /// `processResult`: the response for a call (a notification's
    /// result is dropped), then the request's own context cancelled, for
    /// calls and notifications alike (go-sdk v1.9.1
    /// internal/jsonrpc2/conn.go:770 `req.cancel(nil)`), only once the
    /// write returned: the transport acknowledged the answer's bytes
    /// (`Ack::Written`) or refused them, so the cancel never races the
    /// answer. Whatever still waits on that context ends there, as in
    /// Go: a companion's relayed elicitation is declined at once instead
    /// of after ELICIT_WAIT (round 5, harness CI 52241503506:
    /// companion_server_requests_declared).
    async fn finish(&self, ctx: Ctx, id: Id, method: String, res: HandlerResult) {
        if id.is_valid() {
            let msg = match res {
                Ok(Some(r)) => Message::Response {
                    id: id.clone(),
                    result: Some(r.encode()),
                    error: None,
                },
                Ok(None) => Message::Response {
                    id: id.clone(),
                    result: None,
                    error: Some(WireError {
                        code: CODE_INTERNAL,
                        message: format!(
                            "internal error: nil result and nil error for a {} Request that requires a Response",
                            strconv::quote(&method)
                        ),
                        data: None,
                    }),
                },
                Err(e) => Message::Response {
                    id: id.clone(),
                    result: None,
                    error: Some(e.to_wire(&method)),
                },
            };
            lock(&self.in_flight).remove(&id);
            // jsonrpc2's write: refused at once during shutdown (an
            // answer finished after Close began is never sent), and that
            // refusal — like a transport failure that isn't ErrRejected —
            // breaks the connection: the other calls are cancelled.
            let _ = self.write(ctx.with_request_id(id), msg, true).await;
        }
        // "Cancel the request to free any associated resources."
        ctx.cancel.cancel();
        self.busy_add(-1);
    }

    /// `ServerSession.handle` up to `jsonrpc2.Async`: the meta and
    /// protocol-version gates.
    fn pre_handle(
        &self,
        _ctx: &Ctx,
        id: &Id,
        method: &str,
        params: Option<&[u8]>,
    ) -> Result<PreHandled, RpcError> {
        let server = self
            .server()
            .ok_or_else(|| RpcError::plain("server gone"))?;
        let initialized = lock(&self.state).initialize_params.is_some();
        let vm = validate_request_meta(id.is_valid(), params)?;
        let versions = &server.inner.protocol_versions;
        if vm.uses_new_protocol {
            let requested = vm
                .init
                .as_ref()
                .map(|i| i.protocol_version.clone())
                .unwrap_or_default();
            if !versions.contains(&requested) {
                return Err(RpcError::wire_data(
                    CODE_UNSUPPORTED_PROTOCOL_VERSION,
                    "unsupported protocol version",
                    unsupported_version_data(versions, Some(&requested)),
                ));
            }
        }
        if !vm.uses_new_protocol
            && id.is_valid()
            && !versions.iter().any(|v| v.as_str() < V20260728)
        {
            return Err(RpcError::wire_data(
                CODE_UNSUPPORTED_PROTOCOL_VERSION,
                "legacy protocol version requests are not supported by this server",
                unsupported_version_data(versions, None),
            ));
        }
        match method {
            "initialize"
            | "ping"
            | "notifications/initialized"
            | "notifications/roots/list_changed"
            | "logging/setLevel"
            | "resources/subscribe"
            | "resources/unsubscribe" => {
                if vm.uses_new_protocol {
                    return Err(RpcError::wire(
                        CODE_METHOD_NOT_FOUND,
                        format!(
                            "{} is not supported in the new protocol",
                            strconv::quote(method)
                        ),
                    ));
                }
            }
            "server/discover" => {
                if !vm.uses_new_protocol {
                    return Err(RpcError::wire(
                        CODE_METHOD_NOT_FOUND,
                        format!(
                            "{} is only supported in protocol version >= {V20260728}",
                            strconv::quote(method)
                        ),
                    ));
                }
            }
            _ => {
                if !initialized && vm.uses_new_protocol {
                    if let Some(init) = &vm.init {
                        let mut st = lock(&self.state);
                        st.negotiated_version = init.protocol_version.clone();
                        st.initialize_params = Some(init.clone());
                    }
                }
            }
        }
        if !initialized
            && !vm.uses_new_protocol
            && id.is_valid()
            && method != "initialize"
            && method != "ping"
        {
            return Err(RpcError::wire(
                CODE_INVALID_REQUEST,
                format!(
                    "method {} is invalid during session initialization",
                    strconv::quote(method)
                ),
            ));
        }
        Ok(PreHandled {
            uses_new_protocol: vm.uses_new_protocol,
            log_level: vm.log_level,
            init: vm.init,
        })
    }

    /// `handleReceive` (and the rest of `handle`): `checkRequest`, the
    /// params decode, the middleware chain, the 2026-07-28 annotations.
    async fn handle_receive(
        self: &Arc<Self>,
        ctx: &Ctx,
        id: &Id,
        method: &str,
        params: Option<Arc<Vec<u8>>>,
        extra: Option<Arc<RequestExtra>>,
        pre: PreHandled,
    ) -> HandlerResult {
        let uses_new_protocol = pre.uses_new_protocol;
        let server = self
            .server()
            .ok_or_else(|| RpcError::plain("server gone"))?;
        let is_call = id.is_valid();
        let flags = check_request(method, is_call, params.as_deref().map(Vec::as_slice))?;
        let mut decoded = decode_params(method, flags, params.as_deref().map(Vec::as_slice))
            .map_err(|e| e.prefixed(&format!("handling '{method}'")))?;
        if method == "server/discover" {
            decoded = Decoded::Discover(pre.init);
        }
        let listen = method == "subscriptions/listen";
        if listen {
            lock(&self.listen_ids).push(id.clone());
        }
        let req = Request {
            session: self.clone(),
            id: id.clone(),
            params,
            decoded: Arc::new(decoded),
            extra,
        };
        let h = server.handler();
        let res = h(ctx.clone(), method.to_string(), req).await;
        if listen {
            let mut ids = lock(&self.listen_ids);
            if let Some(i) = ids.iter().position(|x| x == id) {
                ids.remove(i);
            }
        }
        let mut res = res.map_err(RpcError::with_internal_code)?;
        if uses_new_protocol {
            if let Some(r) = res.as_mut() {
                r.annotate(&server.inner.server_info);
            }
        }
        Ok(res)
    }

    /// `handleNotify` from the server: a notification to the client.
    pub async fn notify(&self, ctx: &Ctx, method: &str, params: Vec<u8>) -> Result<(), String> {
        if let Some(e) = self.shutting_down_err() {
            if lock(&self.outgoing).is_empty() && lock(&self.in_flight).is_empty() {
                return Err(e);
            }
        }
        let msg = Message::Request {
            id: Id::None,
            method: method.to_string(),
            params: Some(params),
        };
        self.write(ctx.clone(), msg, !ctx.cancel.is_done()).await
    }

    /// Test hook (the fake companions): a server-to-client request with
    /// raw params (go-sdk's `CreateMessage` / `ListRoots`, which the gate
    /// never sends itself). `Ok` = the result's bytes, `Err` = the error's
    /// message or the transport's failure.
    #[cfg(feature = "test-hooks")]
    pub async fn request_raw(
        &self,
        ctx: &Ctx,
        method: &str,
        params: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let n = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        let (tx, rx) = oneshot::channel();
        lock(&self.outgoing).insert(n, tx);
        self.busy_add(1);
        let call = Message::Request {
            id: Id::Int(n),
            method: method.to_string(),
            params: Some(params),
        };
        let out = match self.write(ctx.clone(), call, !ctx.cancel.is_done()).await {
            Err(e) => Err(e),
            Ok(()) => match tokio::time::timeout(timeout, rx).await {
                Ok(Ok(Message::Response { error: Some(e), .. })) => Err(e.message),
                Ok(Ok(Message::Response { result, .. })) => Ok(result.unwrap_or_default()),
                Ok(_) => Err("connection closed".to_string()),
                Err(_) => Err("context deadline exceeded".to_string()),
            },
        };
        lock(&self.outgoing).remove(&n);
        self.busy_add(-1);
        out
    }

    /// `assertServerInitiatedRequestAllowed`.
    fn assert_server_request_allowed(&self, method: &str) -> Result<(), String> {
        let v = self.protocol_version();
        if v.as_str() >= V20260728 {
            return Err(format!(
                "{} cannot be sent while serving a request on protocol version {v}: return an InputRequests map instead (multi round-trip requests, SEP-2322)",
                strconv::quote(method)
            ));
        }
        Ok(())
    }

    /// `Elicit(ctx, params)` with the handler's context ending after
    /// `timeout` (the gate's 60 s): on the deadline the call is retired
    /// and `notifications/cancelled` goes out (best effort), as Go's
    /// `call` does.
    pub async fn elicit(
        &self,
        ctx: &Ctx,
        params: &ElicitParams,
        timeout: Duration,
    ) -> Result<ElicitResult, ElicitError> {
        let mut stalled = false;
        self.elicit_inner(ctx, params, timeout, &mut stalled).await
    }

    /// [`Self::elicit`], saying whether it failed because its write to
    /// the client stalled past the listener's `write_stall` (Task 17W fix
    /// 1, C-1: a relay never answers the companion then).
    pub async fn elicit_relayed(
        &self,
        ctx: &Ctx,
        params: &ElicitParams,
        timeout: Duration,
    ) -> Result<ElicitResult, ElicitFailure> {
        let mut stalled = false;
        self.elicit_inner(ctx, params, timeout, &mut stalled)
            .await
            .map_err(|error| ElicitFailure {
                error,
                write_timed_out: stalled,
            })
    }

    async fn elicit_inner(
        &self,
        ctx: &Ctx,
        params: &ElicitParams,
        timeout: Duration,
        stalled: &mut bool,
    ) -> Result<ElicitResult, ElicitError> {
        const M: &str = "elicitation/create";
        {
            let st = lock(&self.state);
            if st.initialize_params.is_none() {
                return Err(ElicitError(format!(
                    "method {} is invalid during session initialization",
                    strconv::quote(M)
                )));
            }
        }
        self.assert_server_request_allowed(M).map_err(ElicitError)?;
        let mode = params.inferred_mode().to_string();
        let caps = self
            .initialize_params()
            .filter(|p| p.has_capabilities)
            .and_then(|p| p.elicitation);
        let Some((form, url)) = caps else {
            return Err(ElicitError(
                "client does not support elicitation".to_string(),
            ));
        };
        if mode == "form" && !form && url {
            return Err(ElicitError(
                "client does not support \"form\" elicitation".to_string(),
            ));
        }
        if mode == "url" && !url {
            return Err(ElicitError(
                "client does not support \"url\" elicitation".to_string(),
            ));
        }
        let body = elicit_params_bytes(params, &mode);
        let n = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        let (tx, rx) = oneshot::channel();
        if let Some(e) = self.shutting_down_err() {
            return Err(ElicitError(format!(
                "connection closed: calling {}: {e}",
                strconv::quote(M)
            )));
        }
        lock(&self.outgoing).insert(n, tx);
        self.busy_add(1);
        let call = Message::Request {
            id: Id::Int(n),
            method: M.to_string(),
            params: Some(body),
        };
        let out = self.await_call(ctx, n, call, rx, timeout, stalled).await;
        self.busy_add(-1);
        let mut res = out?;
        // An accepted answer's content is checked against the requested
        // schema and gets its defaults (validateElicitSchema, Resolve,
        // Validate, ApplyDefaults: elicit_schema; R13 outside the subset).
        if res.action == "accept" && !params.requested_schema.0.is_null() {
            if let Some(content) = res.content.0.as_mut() {
                super::elicit_schema::check(&params.requested_schema.0, content)
                    .map_err(ElicitError)?;
            }
        }
        Ok(res)
    }

    async fn await_call(
        &self,
        ctx: &Ctx,
        n: i64,
        call: Message,
        rx: oneshot::Receiver<Message>,
        timeout: Duration,
        stalled: &mut bool,
    ) -> Result<ElicitResult, ElicitError> {
        const M: &str = "elicitation/create";
        if let Err(e) = self.write_e(ctx.clone(), call, !ctx.cancel.is_done()).await {
            lock(&self.outgoing).remove(&n);
            *stalled = e.stalled;
            return Err(ElicitError(format!(
                "calling {}: {}",
                strconv::quote(M),
                e.text
            )));
        }
        let reason = tokio::select! {
            r = rx => match r {
                Ok(Message::Response { error: Some(e), .. }) => {
                    return Err(ElicitError(format!("calling {}: {}", strconv::quote(M), e.message)));
                }
                Ok(Message::Response { result, .. }) => {
                    let mut out = ElicitResult::default();
                    let data = result.unwrap_or_else(|| b"null".to_vec());
                    // `AsyncCall.Await`: go-sdk's internal (segmentio)
                    // json.Unmarshal: exact keys.
                    return sdk_decode(&data, &mut out)
                        .map(|_| out)
                        .map_err(|e| ElicitError(format!("calling {}: {}", strconv::quote(M), e.text())));
                }
                _ => {
                    return Err(ElicitError(format!(
                        "connection closed: calling {}: client is closing: EOF",
                        strconv::quote(M)
                    )));
                }
            },
            _ = tokio::time::sleep(timeout) => "context deadline exceeded",
            _ = ctx.cancel.done() => "context canceled",
        };
        lock(&self.outgoing).remove(&n);
        let mut p = b"{\"reason\":".to_vec();
        p.extend_from_slice(&json::marshal_no_html(reason));
        p.extend_from_slice(b",\"requestId\":");
        p.extend_from_slice(n.to_string().as_bytes());
        p.push(b'}');
        let conn = self.conn.clone();
        let nctx = ctx.clone();
        tokio::spawn(async move {
            let msg = Message::Request {
                id: Id::None,
                method: "notifications/cancelled".to_string(),
                params: Some(p),
            };
            let _ = conn.write(nctx, msg).await;
        });
        Err(ElicitError(reason.to_string()))
    }

    /// `Close()`: cancel the listens, wait until nothing is in flight,
    /// close the transport, leave the server, `onClose` once. The wait is
    /// jsonrpc2's `Close`: new calls are refused (`connection is
    /// closing`) and Close itself cancels nothing, but the first answer
    /// written after it began is refused, and that refused write cancels
    /// every call in flight or queued (`break_writes`, cause
    /// `connection is closing: connection is closing`), as in Go; a call
    /// still queued never starts (R16). Until then a running handler
    /// ends only on its own or on the peer's `notifications/cancelled`
    /// (the handler context is detached: a client gone mid-call is a
    /// rejected write, which breaks nothing).
    pub async fn close(&self) {
        let ids: Vec<Id> = std::mem::take(&mut *lock(&self.listen_ids));
        for id in ids {
            if let Some(f) = lock(&self.in_flight).get(&id) {
                f.cancel.cancel();
            }
        }
        self.closing.store(true, Ordering::SeqCst);
        loop {
            let notified = self.idle.notified();
            if self.busy.load(Ordering::SeqCst) <= 0 {
                break;
            }
            notified.await;
        }
        self.conn.close();
        self.closed.cancel();
        if let Some(s) = self.server() {
            s.disconnect(self);
            let st = lock(&s.inner.state);
            if st.sessions.is_empty() {
                drop(st);
            }
        }
        let f = lock(&self.on_close).take();
        if let Some(f) = f {
            f();
        }
    }
}

fn elicit_params_bytes(p: &ElicitParams, mode: &str) -> Vec<u8> {
    struct WithMode<'a>(&'a ElicitParams, &'a str);
    impl GoEncode for WithMode<'_> {
        fn encode_go(&self, e: &mut Encoder) {
            e.begin_object();
            let mut first = true;
            e.field(&mut first, "_meta,omitempty", &self.0.meta);
            e.field(&mut first, "mode", self.1);
            e.field(&mut first, "message", &self.0.message);
            e.field(
                &mut first,
                "requestedSchema,omitempty",
                &self.0.requested_schema,
            );
            e.field(&mut first, "url,omitempty", &self.0.url);
            e.field(
                &mut first,
                "elicitationId,omitempty",
                &self.0.elicitation_id,
            );
            e.end_object();
        }
    }
    json::marshal_no_html(&WithMode(p, mode))
}

/// `json.Marshal(UnsupportedProtocolVersionData{…})` (HTML-escaped).
pub fn unsupported_version_data(supported: &[String], requested: Option<&str>) -> Vec<u8> {
    let mut out = b"{\"supported\":".to_vec();
    out.extend_from_slice(&json::marshal(&Slice::from_vec(supported.to_vec())));
    if let Some(r) = requested.filter(|r| !r.is_empty()) {
        out.extend_from_slice(b",\"requested\":");
        out.extend_from_slice(&json::marshal(r));
    }
    out.push(b'}');
    out
}

struct PreHandled {
    uses_new_protocol: bool,
    log_level: String,
    init: Option<InitInfo>,
}

struct ValidatedMeta {
    uses_new_protocol: bool,
    init: Option<InitInfo>,
    log_level: String,
}

/// `extractRequestMeta`.
pub fn extract_request_meta(params: Option<&[u8]>) -> Option<BTreeMap<String, GoAny>> {
    let p = params.filter(|p| !p.is_empty())?;
    let mut probe = MetaProbe::default();
    sdk_decode(p, &mut probe).ok()?;
    probe.meta.0
}

/// `validateRequestMeta`.
fn validate_request_meta(is_call: bool, params: Option<&[u8]>) -> Result<ValidatedMeta, RpcError> {
    let legacy = ValidatedMeta {
        uses_new_protocol: false,
        init: None,
        log_level: String::new(),
    };
    if !is_call {
        return Ok(legacy);
    }
    let Some(meta) = extract_request_meta(params) else {
        return Ok(legacy);
    };
    let version = match meta.get(META_KEY_PROTOCOL_VERSION).map(|v| &v.0) {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => return Ok(legacy),
    };
    let supported = SUPPORTED_PROTOCOL_VERSIONS.contains(&version.as_str());
    if supported && version.as_str() < V20260728 {
        return Ok(legacy);
    }
    if !supported {
        return Ok(ValidatedMeta {
            uses_new_protocol: true,
            init: Some(InitInfo {
                protocol_version: version,
                ..InitInfo::default()
            }),
            log_level: String::new(),
        });
    }
    let mut info = InitInfo {
        protocol_version: version,
        ..InitInfo::default()
    };
    if let Some(ci) = meta.get(META_KEY_CLIENT_INFO) {
        let mut imp = Implementation::default();
        if ci.0.is_null() || sdk_decode(&json::marshal(&ci.0), &mut imp).is_err() {
            return Err(RpcError::wire(
                CODE_INVALID_PARAMS,
                format!(
                    "invalid _meta field {}",
                    strconv::quote(META_KEY_CLIENT_INFO)
                ),
            ));
        }
        info.client_name = imp.name;
    }
    let caps = meta
        .get(META_KEY_CLIENT_CAPABILITIES)
        .filter(|c| !c.0.is_null())
        .and_then(|c| {
            let mut cc = params::ClientCapabilities::default();
            sdk_decode(&json::marshal(&c.0), &mut cc).ok().map(|_| cc)
        });
    let Some(caps) = caps else {
        return Err(RpcError::wire(
            CODE_INVALID_PARAMS,
            format!(
                "missing or invalid _meta field {}",
                strconv::quote(META_KEY_CLIENT_CAPABILITIES)
            ),
        ));
    };
    info.has_capabilities = true;
    info.elicitation = caps
        .elicitation
        .as_ref()
        .map(|e| (e.form.is_some(), e.url.is_some()));
    let log_level = match meta.get(META_KEY_LOG_LEVEL).map(|v| &v.0) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    Ok(ValidatedMeta {
        uses_new_protocol: true,
        init: Some(info),
        log_level,
    })
}

pub(crate) const NOTIFICATION: u8 = 1;
pub(crate) const MISSING_PARAMS_OK: u8 = 2;

/// `serverMethodInfos`' flags.
fn method_flags(method: &str) -> Option<u8> {
    Some(match method {
        "completion/complete"
        | "initialize"
        | "prompts/get"
        | "tools/call"
        | "resources/read"
        | "logging/setLevel"
        | "resources/subscribe"
        | "subscriptions/listen"
        | "resources/unsubscribe" => 0,
        "server/discover"
        | "ping"
        | "prompts/list"
        | "tools/list"
        | "resources/list"
        | "resources/templates/list" => MISSING_PARAMS_OK,
        "notifications/cancelled"
        | "notifications/initialized"
        | "notifications/roots/list_changed" => NOTIFICATION | MISSING_PARAMS_OK,
        "notifications/progress" => NOTIFICATION,
        _ => return None,
    })
}

/// `checkRequest(req, serverMethodInfos)`.
pub fn check_request(method: &str, is_call: bool, params: Option<&[u8]>) -> Result<u8, RpcError> {
    let Some(flags) = method_flags(method) else {
        return Err(RpcError::not_handled(&format!(
            "{} unsupported",
            strconv::quote(method)
        )));
    };
    if flags & NOTIFICATION != 0 && is_call {
        return Err(RpcError::invalid_request(&format!(
            "unexpected id for {}",
            strconv::quote(method)
        )));
    }
    if flags & NOTIFICATION == 0 && !is_call {
        return Err(RpcError::invalid_request(&format!(
            "missing id for {}",
            strconv::quote(method)
        )));
    }
    if flags & MISSING_PARAMS_OK == 0 && params.is_none_or(<[u8]>::is_empty) {
        return Err(RpcError::invalid_request("missing required \"params\""));
    }
    Ok(flags)
}

/// `newMethodInfo`'s `unmarshalParams`: segmentio into `*P`; `null`
/// leaves the pointer nil.
pub(crate) fn decode_into<T: GoDecode + Default>(
    raw: Option<&[u8]>,
    flags: u8,
    go_type: &str,
) -> Result<Option<T>, RpcError> {
    let Some(m) = raw else {
        return if flags & MISSING_PARAMS_OK == 0 {
            Err(RpcError::invalid_request("missing required \"params\""))
        } else {
            Ok(None)
        };
    };
    let mut p: Option<T> = None;
    if let Err(e) = sdk_decode(m, &mut p) {
        return Err(RpcError::invalid_params(&format!(
            "unmarshaling {} into a {go_type}: {}",
            q(m),
            e.text()
        )));
    }
    if flags & MISSING_PARAMS_OK == 0 && p.is_none() {
        return Err(RpcError::invalid_request("missing required \"params\""));
    }
    Ok(p)
}

fn decode_params(method: &str, flags: u8, raw: Option<&[u8]>) -> Result<Decoded, RpcError> {
    Ok(match method {
        "initialize" => {
            // initializeMethodInfo: no ErrInvalidParams in its errors.
            let m = raw.ok_or_else(|| RpcError::plain("missing required \"params\""))?;
            let mut p: Option<params::InitializeParams> = None;
            if let Err(e) = sdk_decode(m, &mut p) {
                return Err(RpcError::plain(format!(
                    "unmarshaling {} into a *mcp.initializeParamsV2: {}",
                    q(m),
                    e.text()
                )));
            }
            let p = p.ok_or_else(|| RpcError::plain("missing required \"params\""))?;
            Decoded::Initialize(InitInfo::from_params(&p))
        }
        "ping" => {
            decode_into::<PingParams>(raw, flags, "*mcp.PingParams")?;
            Decoded::None
        }
        "server/discover" => {
            decode_into::<DiscoverParams>(raw, flags, "*mcp.DiscoverParams")?;
            Decoded::None
        }
        "tools/list" => Decoded::List {
            cursor: decode_into::<ListToolsParams>(raw, flags, "*mcp.ListToolsParams")?
                .map(|p| p.cursor)
                .unwrap_or_default(),
        },
        "prompts/list" => Decoded::List {
            cursor: decode_into::<ListPromptsParams>(raw, flags, "*mcp.ListPromptsParams")?
                .map(|p| p.cursor)
                .unwrap_or_default(),
        },
        "resources/list" => Decoded::List {
            cursor: decode_into::<ListResourcesParams>(raw, flags, "*mcp.ListResourcesParams")?
                .map(|p| p.cursor)
                .unwrap_or_default(),
        },
        "resources/templates/list" => Decoded::List {
            cursor: decode_into::<ListResourceTemplatesParams>(
                raw,
                flags,
                "*mcp.ListResourceTemplatesParams",
            )?
            .map(|p| p.cursor)
            .unwrap_or_default(),
        },
        "tools/call" => {
            let p = decode_into::<CallToolParamsRaw>(raw, flags, "*mcp.CallToolParamsRaw")?;
            Decoded::CallTool {
                name: p.map(|p| p.name).unwrap_or_default(),
            }
        }
        "prompts/get" => {
            let p = decode_into::<GetPromptParams>(raw, flags, "*mcp.GetPromptParams")?;
            let (name, arguments) = p
                .map(|p| {
                    let args = p
                        .arguments
                        .0
                        .map(|m| m.into_keys().collect())
                        .unwrap_or_default();
                    (p.name, args)
                })
                .unwrap_or_default();
            Decoded::GetPrompt { name, arguments }
        }
        "resources/read" => {
            let p = decode_into::<ReadResourceParams>(raw, flags, "*mcp.ReadResourceParams")?;
            Decoded::ReadResource {
                uri: p.map(|p| p.uri).unwrap_or_default(),
            }
        }
        "completion/complete" => {
            let p = decode_into::<CompleteParams>(raw, flags, "*mcp.CompleteParams")?;
            Decoded::Complete {
                has_ref: p.as_ref().is_some_and(|p| p.reference.is_some()),
                argument_name: p.map(|p| p.argument.name).unwrap_or_default(),
            }
        }
        "logging/setLevel" => {
            let p = decode_into::<SetLoggingLevelParams>(raw, flags, "*mcp.SetLoggingLevelParams")?;
            Decoded::SetLevel {
                level: p.map(|p| p.level).unwrap_or_default(),
            }
        }
        "resources/subscribe" => {
            decode_into::<SubscribeParams>(raw, flags, "*mcp.SubscribeParams")?;
            Decoded::None
        }
        "resources/unsubscribe" => {
            decode_into::<UnsubscribeParams>(raw, flags, "*mcp.UnsubscribeParams")?;
            Decoded::None
        }
        "subscriptions/listen" => {
            let p = decode_into::<SubscriptionsListenParams>(
                raw,
                flags,
                "*mcp.SubscriptionsListenParams",
            )?;
            match p.and_then(|p| p.notifications) {
                None => Decoded::None,
                Some(n) => Decoded::Listen {
                    tools: n.tools_list_changed,
                    prompts: n.prompts_list_changed,
                    resources: n.resources_list_changed,
                    resource_subscriptions: n.resource_subscriptions.into_vec(),
                },
            }
        }
        "notifications/cancelled" => {
            decode_into::<CancelledParams>(raw, flags, "*mcp.CancelledParams")?;
            Decoded::None
        }
        "notifications/initialized" => {
            decode_into::<InitializedParams>(raw, flags, "*mcp.InitializedParams")?;
            Decoded::None
        }
        "notifications/roots/list_changed" => {
            decode_into::<RootsListChangedParams>(raw, flags, "*mcp.RootsListChangedParams")?;
            Decoded::None
        }
        "notifications/progress" => {
            decode_into::<ProgressNotificationParams>(
                raw,
                flags,
                "*mcp.ProgressNotificationParams",
            )?;
            Decoded::None
        }
        _ => Decoded::None,
    })
}

// ------------------------------------------------------- default handlers

/// `defaultReceivingMethodHandler`: the server's own methods.
async fn default_handler(ctx: Ctx, method: String, req: Request) -> HandlerResult {
    let ss = req.session.clone();
    let server = ss.server().ok_or_else(|| RpcError::plain("server gone"))?;
    match method.as_str() {
        "initialize" => {
            let Decoded::Initialize(info) = req.decoded.as_ref() else {
                return Err(RpcError::invalid_params("\"params\" must be be provided"));
            };
            let negotiated = {
                let mut st = lock(&ss.state);
                if st.initialize_params.is_some() {
                    return Err(RpcError::plain("duplicate \"initialize\" received"));
                }
                st.negotiated_version =
                    negotiated_version(&info.protocol_version, &server.inner.protocol_versions);
                st.initialize_params = Some(info.clone());
                st.negotiated_version.clone()
            };
            Ok(Some(ServerResult::Initialize(protocol::InitializeResult {
                capabilities: Some(server.capabilities()),
                instructions: server.inner.opts.instructions.clone(),
                protocol_version: negotiated,
                server_info: Some(clone_implementation(&server.inner.implementation)),
                ..protocol::InitializeResult::default()
            })))
        }
        "notifications/initialized" => {
            let mut st = lock(&ss.state);
            if st.initialize_params.is_none() {
                return Err(RpcError::plain(
                    "\"notifications/initialized\" before \"initialize\"",
                ));
            }
            if st.initialized {
                return Err(RpcError::plain(
                    "duplicate \"notifications/initialized\" received",
                ));
            }
            st.initialized = true;
            Ok(None)
        }
        "ping" => Ok(Some(ServerResult::Empty)),
        "notifications/cancelled"
        | "notifications/roots/list_changed"
        | "notifications/progress" => Ok(None),
        "logging/setLevel" => {
            if let Decoded::SetLevel { level } = req.decoded.as_ref() {
                lock(&ss.state).log_level = level.clone();
            }
            Ok(Some(ServerResult::Empty))
        }
        "server/discover" => {
            let versions = ss.supported_versions.clone();
            // `req.ProtocolVersion()` etc.: the request's `_meta`, else
            // the session's.
            let init = match req.decoded.as_ref() {
                Decoded::Discover(Some(i)) => Some(i.clone()),
                _ => ss.initialize_params(),
            };
            if let Some(init) = init {
                if versions.contains(&init.protocol_version) {
                    let mut st = lock(&ss.state);
                    st.negotiated_version = init.protocol_version.clone();
                    st.initialize_params = Some(init);
                }
            }
            Ok(Some(ServerResult::Discover(DiscoverResult {
                cache_scope: "public".to_string(),
                supported_versions: Slice::from_vec(versions),
                capabilities: Some(server.capabilities()),
                instructions: server.inner.opts.instructions.clone(),
                ..DiscoverResult::default()
            })))
        }
        "tools/list" | "prompts/list" | "resources/list" | "resources/templates/list" => {
            let cursor = match req.decoded.as_ref() {
                Decoded::List { cursor } => cursor.as_str(),
                _ => "",
            };
            server
                .list(&method, cursor)
                .map(|r| Some(ServerResult::List(r)))
        }
        "tools/call" => {
            let Decoded::CallTool { name } = req.decoded.as_ref() else {
                return Err(RpcError::invalid_params("missing params"));
            };
            let h = lock(&server.inner.state)
                .tools
                .get(name)
                .map(|t| t.handler.clone());
            let Some(h) = h else {
                return Err(RpcError::wire(
                    CODE_INVALID_PARAMS,
                    format!("unknown tool {}", strconv::quote(name)),
                ));
            };
            let Some(h) = h else {
                return Ok(Some(ServerResult::CallTool(CallToolResult::default())));
            };
            h(ctx, req.clone())
                .await
                .map(|r| Some(ServerResult::CallTool(r)))
        }
        "prompts/get" => {
            let Decoded::GetPrompt { name, arguments } = req.decoded.as_ref() else {
                return Err(RpcError::invalid_params("missing params"));
            };
            let found = lock(&server.inner.state)
                .prompts
                .get(name)
                .map(|p| (p.handler.clone(), p.required.clone()));
            let Some((h, required)) = found else {
                return Err(RpcError::wire(
                    CODE_INVALID_PARAMS,
                    format!("unknown prompt {}", strconv::quote(name)),
                ));
            };
            for a in &required {
                if !arguments.contains(a) {
                    return Err(RpcError::invalid_params(&format!(
                        "missing required argument {} for prompt {}",
                        strconv::quote(a),
                        strconv::quote(name)
                    )));
                }
            }
            let Some(h) = h else {
                return Ok(Some(ServerResult::GetPrompt(GetPromptResult::default())));
            };
            h(ctx, req.clone())
                .await
                .map(|r| Some(ServerResult::GetPrompt(r)))
        }
        "resources/read" => {
            let Decoded::ReadResource { uri } = req.decoded.as_ref() else {
                return Err(RpcError::invalid_params("missing params"));
            };
            let h = lock(&server.inner.state)
                .resources
                .get(uri)
                .and_then(|r| r.handler.clone());
            let Some(h) = h else {
                // ResourceNotFoundError: CodeResourceNotFound is
                // CodeInvalidParams (SEP-2164). Templates aren't looked
                // up: the gate registers none.
                let mut data = b"{\"uri\":".to_vec();
                data.extend_from_slice(&json::marshal(uri.as_str()));
                data.push(b'}');
                return Err(RpcError::wire_data(
                    CODE_INVALID_PARAMS,
                    "Resource not found",
                    data,
                ));
            };
            h(ctx, req.clone())
                .await
                .map(|r| Some(ServerResult::ReadResource(r)))
        }
        "subscriptions/listen" => server.listen(&ctx, &req).await,
        // `complete`: the gate sets no CompletionHandler.
        "completion/complete" => match req.decoded.as_ref() {
            Decoded::Complete { has_ref: false, .. } => {
                Err(RpcError::invalid_params("missing required 'ref' field"))
            }
            Decoded::Complete { argument_name, .. } if argument_name.is_empty() => Err(
                RpcError::invalid_params("missing required 'argument.name' field"),
            ),
            _ => Err(RpcError::wire(CODE_METHOD_NOT_FOUND, "method not found")),
        },
        // `subscribe` / `unsubscribe`: no Subscribe / UnsubscribeHandler
        // (ErrMethodNotFound; processResult rewrites the text).
        "resources/subscribe" | "resources/unsubscribe" => {
            Err(RpcError::wire(CODE_METHOD_NOT_FOUND, "method not found"))
        }
        _ => Err(RpcError::not_handled(&format!(
            "{} unsupported",
            strconv::quote(&method)
        ))),
    }
}

/// `negotiatedVersion`.
pub fn negotiated_version(client: &str, supported: &[String]) -> String {
    if supported.iter().any(|v| v == client) && client < V20260728 {
        return client.to_string();
    }
    supported
        .iter()
        .find(|v| v.as_str() < V20260728)
        .cloned()
        .unwrap_or_default()
}

impl Server {
    /// `listTools` / `listPrompts` / `listResources` /
    /// `listResourceTemplates`: one page.
    fn list(&self, method: &str, cursor: &str) -> Result<ListResult, RpcError> {
        let st = lock(&self.inner.state);
        let ps = self.inner.opts.page_size;
        /// One page: the encoded items and the next cursor.
        type Encoded = (Vec<Arc<Vec<u8>>>, String);
        fn page<H>(
            fs: &FeatureSet<Feature<H>>,
            ps: usize,
            cursor: &str,
        ) -> Result<Encoded, RpcError> {
            let p = features::paginate(fs, ps, cursor)
                .map_err(|_| RpcError::wire(CODE_INVALID_PARAMS, "invalid params"))?;
            Ok((
                p.items.iter().map(|f| f.encoded.clone()).collect(),
                p.next_cursor,
            ))
        }
        let (key, (items, next)) = match method {
            "tools/list" => ("tools", page(&st.tools, ps, cursor)?),
            "prompts/list" => ("prompts", page(&st.prompts, ps, cursor)?),
            "resources/list" => ("resources", page(&st.resources, ps, cursor)?),
            _ => ("resourceTemplates", page(&st.templates, ps, cursor)?),
        };
        Ok(ListResult {
            key,
            cache_scope: "public".to_string(),
            next_cursor: next,
            items,
            ..ListResult::default()
        })
    }

    /// `subscriptionsListen`.
    async fn listen(&self, ctx: &Ctx, req: &Request) -> HandlerResult {
        let id = ctx.request_id.clone();
        if !id.is_valid() {
            return Err(RpcError::invalid_request(
                "subscriptions/listen requires a request ID",
            ));
        }
        let Decoded::Listen {
            tools,
            prompts,
            resources,
            resource_subscriptions,
        } = req.decoded.as_ref()
        else {
            return Err(RpcError::invalid_params(
                "missing required 'notifications' field",
            ));
        };
        let caps = self.capabilities();
        let tools = *tools && caps.tools.as_ref().is_some_and(|t| t.list_changed);
        let prompts = *prompts && caps.prompts.as_ref().is_some_and(|t| t.list_changed);
        let resources = *resources && caps.resources.as_ref().is_some_and(|t| t.list_changed);
        let subs: Vec<String> = if caps.resources.as_ref().is_some_and(|r| r.subscribe) {
            resource_subscriptions.clone()
        } else {
            Vec::new()
        };
        let key = session_key(&req.session);
        let kinds: Vec<&'static str> = [
            (tools, NOTIFICATION_TOOL_LIST_CHANGED),
            (prompts, NOTIFICATION_PROMPT_LIST_CHANGED),
            (resources, NOTIFICATION_RESOURCE_LIST_CHANGED),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, n)| *n)
        .collect();
        {
            let mut st = lock(&self.inner.state);
            for n in &kinds {
                st.listens.entry(n).or_default().push((key, id.clone()));
            }
        }
        // subscriptions/acknowledged.
        let mut ack = b"{\"_meta\":{".to_vec();
        ack.extend_from_slice(&json::marshal_no_html(META_KEY_SUBSCRIPTION_ID));
        ack.push(b':');
        ack.extend_from_slice(&json::marshal_no_html(&id));
        ack.extend_from_slice(b"},\"notifications\":{");
        let mut parts: Vec<Vec<u8>> = Vec::new();
        for (on, k) in [
            (tools, "toolsListChanged"),
            (prompts, "promptsListChanged"),
            (resources, "resourcesListChanged"),
        ] {
            if on {
                parts.push(format!("\"{k}\":true").into_bytes());
            }
        }
        if !subs.is_empty() {
            let mut p = b"\"resourceSubscriptions\":".to_vec();
            p.extend_from_slice(&json::marshal_no_html(&Slice::from_vec(subs.clone())));
            parts.push(p);
        }
        ack.extend_from_slice(&parts.join(&b',')[..]);
        ack.extend_from_slice(b"}}");
        let sent = req
            .session
            .notify(ctx, "notifications/subscriptions/acknowledged", ack)
            .await;
        let out = match sent {
            Err(e) => Err(RpcError::plain(format!(
                "sending subscriptions/acknowledged: {e}"
            ))),
            Ok(()) => {
                if !kinds.is_empty() || !subs.is_empty() {
                    ctx.cancel.done().await;
                }
                let mut meta = BTreeMap::new();
                meta.insert(META_KEY_SUBSCRIPTION_ID.to_string(), GoAny(id_value(&id)));
                Ok(Some(ServerResult::Listen(SubscriptionsListenResult {
                    meta: GoMap(Some(meta)),
                    ..SubscriptionsListenResult::default()
                })))
            }
        };
        let mut st = lock(&self.inner.state);
        for n in &kinds {
            if let Some(v) = st.listens.get_mut(n) {
                if let Some(i) = v.iter().position(|(k, x)| *k == key && *x == id) {
                    v.remove(i);
                }
            }
        }
        out
    }
}

fn id_value(id: &Id) -> Value {
    match id {
        Id::None => Value::Null,
        Id::Str(s) => Value::String(s.clone()),
        Id::Int(n) => Value::Number(json::Number::from_i64(*n)),
    }
}

/// `RequestExtra`'s token info, from the request.
pub fn token_info(req: &Request) -> Option<Arc<TokenInfo>> {
    req.extra.as_ref().and_then(|e| e.token_info.clone())
}
