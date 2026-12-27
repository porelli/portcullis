//! go-sdk v1.9.1's `StreamableClientTransport` and `streamableClientConn`
//! (mcp/streamable.go:2150-3064), the client side of the streamable HTTP
//! transport the gate uses to reach companions and the Hub's people
//! listener.
//!
//! Every outgoing message is one POST (`Content-Type: application/json`,
//! `Accept: application/json, text/event-stream`, the session's
//! `Mcp-Session-Id`, `Mcp-Protocol-Version` from the message's `_meta`,
//! else the negotiated version, else the context's, and on 2026-07-28 the
//! standard headers `Mcp-Method` / `Mcp-Name` / `Mcp-Param-*`). A call's
//! answer is a JSON body or an event stream ([`super::sse::Parser`] with the
//! transport's `MaxEventSize`); a stream that ends after an event id is
//! resumed with a GET carrying `Last-Event-ID`, after the server's `retry`
//! or go-sdk's backoff (1 s × 1.5^(n−1), at most 30 s, plus full jitter),
//! at most `MaxRetries` times without progress (default 5; negative = 0).
//! For versions before 2026-07-28 the standalone GET stream is opened once
//! the session is initialized (405, another content type or a 4xx are
//! ignored). Redirects are never followed: [`RoundTrip`] is
//! `CheckRedirect = ErrUseLastResponse` (the gate's http.Clients set it,
//! so go-sdk's `RestrictRedirects` keeps theirs). `Close` sends DELETE with
//! the session id (5 s), unless the session is missing or has no id.
//!
//! Bounded as go-sdk is: the incoming queue holds 10 messages, every event
//! is capped, reconnects stop after `MaxRetries` without progress; bodies
//! are bounded by the round-tripper (the gate's identity transport, Task
//! 16), as go-sdk relies on its `http.Client`.
//!
//! Not ported (unreachable from the gate, PORTING "go-sdk reachability"):
//! the OAuth handler, `DisableStandaloneSSE`, `strict`, the logger (go-sdk's
//! is a discard logger: the gate passes none).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use gocompat::http::client::{self as goclient, Body, BodyStream, ClientError as HttpError};
use gocompat::http::server::Ctx as CancelCtx;
use gocompat::http::Header;
use gocompat::strconv;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::client::{ClientError, Ctx, Kind};
use super::jsonrpc::{self, Id, Message};
use super::protocol::{quote_clipped, Tool};
use super::server::{self, V20260728};

/// A boxed future borrowing for `'a`.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Why a request wasn't sent: `NewRequest` refused it (returned as it
/// is), or `client.Do` failed (wrapped with `ErrRejected`).
enum SendError {
    NewRequest(ClientError),
    Do(ClientError),
}

impl SendError {
    fn into_inner(self) -> ClientError {
        match self {
            SendError::NewRequest(e) | SendError::Do(e) => e,
        }
    }
}
use super::sse::{self, Parser};

/// `reconnectGrowFactor`.
const RECONNECT_GROW_FACTOR: f64 = 1.5;
/// `reconnectMaxDelay`.
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(30);
/// `reconnectInitialDelay`.
const RECONNECT_INITIAL_DELAY: Duration = Duration::from_secs(1);
/// `closeDeleteTimeout`.
pub const CLOSE_DELETE_TIMEOUT: Duration = Duration::from_secs(5);
/// The default `MaxRetries` (0 → 5).
pub const DEFAULT_MAX_RETRIES: u64 = 5;
/// R15: the reconnects of one SSE stream (a call's or the standalone
/// one), progress or not; go-sdk has no such cap.
pub const MAX_SSE_RECONNECTS: u64 = 100;
/// The incoming queue's capacity (`make(chan jsonrpc.Message, 10)`).
const INCOMING_CAP: usize = 10;

const PROTOCOL_VERSION_HEADER: &[u8] = b"Mcp-Protocol-Version";
const SESSION_ID_HEADER: &[u8] = b"Mcp-Session-Id";
const LAST_EVENT_ID_HEADER: &[u8] = b"Last-Event-ID";
const METHOD_HEADER: &[u8] = b"Mcp-Method";
const NAME_HEADER: &[u8] = b"Mcp-Name";
const PARAM_HEADER_PREFIX: &str = "Mcp-Param-";

// ------------------------------------------------------------ round trips

/// A response as the transport reads it: the status, the header and a body
/// read chunk by chunk.
pub struct RtResponse {
    pub status: u16,
    pub header: Header,
    pub body: Box<dyn RtBody>,
}

/// A response body.
pub trait RtBody: Send {
    /// The next bytes, `None` at the clean end; an error ends the body.
    fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, HttpError>>;

    /// I3: the memory charge of the next message read from this body (a
    /// JSON body: the whole body; SSE: the oldest event finished so far,
    /// or, once the body ended, what is left). The client hands it on
    /// with the decoded message; `None` = nothing charged.
    fn take_lease(&mut self) -> Option<Lease> {
        None
    }

    /// I3: the [`Budget`] of the call this body answers (`None`: no
    /// call's, e.g. the standalone stream). Given by the client right
    /// after the round trip, before the first read.
    fn set_budget(&mut self, _budget: Option<Budget>) {}
}

/// A memory charge that lives as long as the value it covers (I3).
pub type Lease = Box<dyn std::any::Any + Send + Sync>;

/// I3: one call's share of the gate-wide pool. A response of the call
/// that finds no room [`Budget::refuse`]s: the call's own context is
/// cancelled (Go's cancel path for that call alone: its read ends, no
/// reconnect, `notifications/cancelled`), and the refusal stays with the
/// call ([`Budget::is_refused`]), never with its link.
#[derive(Clone)]
pub struct Budget(Arc<BudgetInner>);

struct BudgetInner {
    cancel: CancelCtx,
    refused: std::sync::atomic::AtomicBool,
    person: Option<Arc<str>>,
    /// A stream no answer waits on (the standalone GET, `subscriptions/
    /// listen`): its events wait for room up to `BUDGET_WAIT`, then its
    /// refusal closes that stream alone.
    waits: bool,
}

impl std::fmt::Debug for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Budget")
    }
}

impl Budget {
    pub(crate) fn new(cancel: CancelCtx, person: Option<&str>) -> Budget {
        Budget(Arc::new(BudgetInner {
            cancel,
            refused: std::sync::atomic::AtomicBool::new(false),
            person: person.map(Arc::from),
            waits: false,
        }))
    }

    /// A long-lived stream's budget (fix round 2): waits for room up to
    /// `BUDGET_WAIT`, then cancels `cancel` (that stream's own context).
    pub(crate) fn stream(cancel: CancelCtx) -> Budget {
        Budget(Arc::new(BudgetInner {
            cancel,
            refused: std::sync::atomic::AtomicBool::new(false),
            person: None,
            waits: true,
        }))
    }

    /// Whether the stream's events may wait for room (bounded).
    pub fn waits(&self) -> bool {
        self.0.waits
    }

    /// No room for one of the call's responses: the call is refused and
    /// cancelled.
    pub fn refuse(&self) {
        self.0
            .refused
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.0.cancel.cancel();
    }

    /// Whether one of the call's responses was refused.
    pub fn is_refused(&self) -> bool {
        self.0.refused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The person whose share of the pool the call's leases take
    /// (`limits::PER_PERSON_CAP`).
    pub fn person(&self) -> Option<&str> {
        self.0.person.as_deref()
    }
}

/// Charges kept until a request's answer is written (I3): the server's
/// handler context holds one per request; a client call's context may
/// name one, and the leases of the results it decodes go into it.
#[derive(Clone, Default)]
pub struct Keep(Arc<Mutex<Vec<Lease>>>);

impl std::fmt::Debug for Keep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keep")
    }
}

impl Keep {
    /// Keeps `l` until every clone of this Keep is dropped (or
    /// [`Keep::release`]).
    pub fn push(&self, l: Lease) {
        match self.0.lock() {
            Ok(mut g) => g.push(l),
            Err(p) => p.into_inner().push(l),
        }
    }

    /// Drops every lease kept so far.
    pub fn release(&self) {
        let v = match self.0.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(p) => std::mem::take(&mut *p.into_inner()),
        };
        drop(v);
    }

    /// Hands every lease kept so far to `other` (the response that became
    /// the answer: kept until the answer is written).
    pub fn move_to(&self, other: &Keep) {
        if Arc::ptr_eq(&self.0, &other.0) {
            return;
        }
        let v = match self.0.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(p) => std::mem::take(&mut *p.into_inner()),
        };
        for l in v {
            other.push(l);
        }
    }

    /// How many leases are kept (tests).
    pub fn len(&self) -> usize {
        match self.0.lock() {
            Ok(g) => g.len(),
            Err(p) => p.into_inner().len(),
        }
    }

    /// No lease kept.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl RtBody for BodyStream {
    fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, HttpError>> {
        Box::pin(BodyStream::next_chunk(self, deadline))
    }
}

/// A round trip's error: the HTTP client's, or a typed refusal of the
/// round-tripper itself (Go: a `RoundTrip` returning its own error type,
/// which `http.Client.Do` wraps in a `url.Error` and go-sdk in `%w`s, so
/// the caller's `errors.As` still finds it). `text` is the error's
/// `Error()`, without upstream bytes.
pub enum RtError {
    Http(HttpError),
    Refused {
        text: String,
        cause: Arc<dyn std::any::Any + Send + Sync>,
    },
}

impl From<HttpError> for RtError {
    fn from(e: HttpError) -> RtError {
        RtError::Http(e)
    }
}

/// The transport's `http.Client`: `Do` with `CheckRedirect =
/// ErrUseLastResponse` (a redirect comes back as it is). A transport error
/// is Go's `url.Error` text; the deadline is [`HttpError::Deadline`].
pub trait RoundTrip: Send + Sync + 'static {
    fn round_trip(
        &self,
        method: &'static str,
        req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>>;
}

impl RoundTrip for goclient::Client {
    fn round_trip(
        &self,
        _method: &'static str,
        req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        let c = self.clone();
        Box::pin(async move {
            let r = c.send(req, deadline).await?;
            Ok(RtResponse {
                status: r.status,
                header: r.header,
                body: Box::new(r.body),
            })
        })
    }
}

// --------------------------------------------------------------- transport

/// `StreamableClientTransport` (the fields the gate sets).
#[derive(Clone)]
pub struct Transport {
    endpoint: String,
    rt: Arc<dyn RoundTrip>,
    max_retries: i64,
    max_event_size: usize,
}

impl Transport {
    /// `&StreamableClientTransport{Endpoint: url, HTTPClient: &http.Client{
    /// Transport: …, CheckRedirect: ErrUseLastResponse}, MaxEventSize}`
    /// over gocompat's client. `max_event_size` 0 = 16 MiB.
    pub fn new(url: &str, http: goclient::Client, max_event_size: usize) -> Transport {
        Transport::with_round_trip(url, Arc::new(http), max_event_size)
    }

    /// The same over another round-tripper (the gate's identity transport).
    pub fn with_round_trip(url: &str, rt: Arc<dyn RoundTrip>, max_event_size: usize) -> Transport {
        Transport {
            endpoint: url.to_string(),
            rt,
            max_retries: 0,
            max_event_size,
        }
    }

    /// `MaxRetries` (0 = 5, negative = none: the people client's -1).
    pub fn max_retries(mut self, n: i64) -> Transport {
        self.max_retries = n;
        self
    }

    /// `Connect`: the connection with go-sdk's defaults.
    pub(crate) fn connect(&self) -> Arc<StreamConn> {
        let max_retries = match self.max_retries {
            0 => DEFAULT_MAX_RETRIES,
            n => u64::try_from(n).unwrap_or(0),
        };
        let max_event_size = match self.max_event_size {
            0 => sse::DEFAULT_MAX_EVENT_SIZE,
            n => n,
        };
        let (tx, rx) = mpsc::channel(INCOMING_CAP);
        Arc::new(StreamConn {
            channel: Mutex::new(Channel::None),
            channel_hook: Mutex::new(None),
            own_end: std::sync::atomic::AtomicBool::new(false),
            listen_heard: std::sync::atomic::AtomicBool::new(false),
            stream_budget: Mutex::new(None),
            url: self.endpoint.clone(),
            rt: self.rt.clone(),
            max_retries,
            max_event_size,
            ctx: CancelCtx::new(),
            incoming_tx: tx,
            incoming_rx: AsyncMutex::new(rx),
            done: CancelCtx::new(),
            failed: CancelCtx::new(),
            failure: Mutex::new(None),
            close: AsyncMutex::new(None),
            st: Mutex::new(ConnState::default()),
        })
    }
}

// -------------------------------------------------------------- connection

/// What the reader gets: a decoded message, or a call failed by the
/// transport (`failCall`: a Response whose Error is any Go error).
pub(crate) enum Incoming {
    /// With its I3 charge ([`RtBody::take_lease`]).
    Msg(Message, Option<Lease>),
    Fail {
        id: Id,
        err: ClientError,
    },
}

#[derive(Default)]
struct ConnState {
    /// `initializedResult.ProtocolVersion` (`None` = no result yet).
    version: Option<String>,
    session_id: String,
}

/// A call a stream answers: its id and whether its own `_meta` names a
/// version at or after 2026-07-28 (`canFailIndependently`).
#[derive(Clone)]
struct ForCall {
    id: Id,
    meta_version: Option<String>,
}

/// The session's list_changed channel (fix round 3, main's ruling: a
/// session serves tools/call only while it is live). 2025-11-25: the
/// standalone GET; 2026-07-28: Connect's `subscriptions/listen`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Channel {
    /// None yet, or none at all as in Go (a 405, non-SSE or 4xx answer to
    /// the first GET, streamable.go:2386-2405; no listen; a listen that
    /// ended before its acknowledgement): Go is as blind, so the session
    /// serves on (dropping it would loop).
    #[default]
    None,
    /// The listen sent, its acknowledgement not yet read.
    Opening,
    /// Open, or reconnecting within go-sdk's bounds.
    Live,
    /// Ended without reconnecting while the session lives.
    Ended,
}

/// Called once the channel is [`Channel::Ended`].
pub type ChannelHook = Arc<dyn Fn() + Send + Sync>;

/// `streamableClientConn`.
pub(crate) struct StreamConn {
    channel: Mutex<Channel>,
    channel_hook: Mutex<Option<ChannelHook>>,
    /// The standalone stream failed the connection itself (set before
    /// the failure).
    own_end: std::sync::atomic::AtomicBool,
    /// Fix round 4 (I2): a message (the acknowledgement or a
    /// list_changed) arrived on the 2026-07-28 listen.
    listen_heard: std::sync::atomic::AtomicBool,
    /// Fix round 4 (m9): the channel's stream budget (the standalone GET
    /// or the listen), refused before the stream unwinds.
    stream_budget: Mutex<Option<Budget>>,
    url: String,
    rt: Arc<dyn RoundTrip>,
    max_retries: u64,
    max_event_size: usize,
    /// The connection's context (detached from Connect's).
    ctx: CancelCtx,
    incoming_tx: mpsc::Sender<Incoming>,
    incoming_rx: AsyncMutex<mpsc::Receiver<Incoming>>,
    /// Closed by Close.
    done: CancelCtx,
    /// Closed by failConnection.
    failed: CancelCtx,
    failure: Mutex<Option<ClientError>>,
    /// `closeOnce` + `closeErr`: `Some(result)` once closed.
    close: AsyncMutex<Option<Option<ClientError>>>,
    st: Mutex<ConnState>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `protocolVersionFromMessage`: a request's `_meta` protocol version.
fn version_from_message(msg: &Message) -> Option<String> {
    let Message::Request { params, .. } = msg else {
        return None;
    };
    let meta = server::extract_request_meta(params.as_deref())?;
    match meta.get(server::META_KEY_PROTOCOL_VERSION) {
        Some(super::protocol::GoAny(gocompat::json::Value::String(s))) if !s.is_empty() => {
            Some(s.clone())
        }
        _ => None,
    }
}

/// Go `%v` of an ID's raw value.
fn id_raw(id: &Id) -> String {
    match id {
        Id::None => "<nil>".to_string(),
        Id::Str(s) => s.clone(),
        Id::Int(i) => i.to_string(),
    }
}

/// `isTransientHTTPStatus`.
fn is_transient(code: u16) -> bool {
    matches!(code, 500 | 502 | 503 | 504 | 429)
}

/// `http.StatusText`.
fn status_text(code: u16) -> &'static str {
    gocompat::http::status_text(code)
}

/// `calculateReconnectDelay`.
fn reconnect_delay(attempt: u64) -> Duration {
    if attempt == 0 {
        return Duration::ZERO;
    }
    let exp = i32::try_from(attempt.saturating_sub(1)).unwrap_or(i32::MAX);
    let base = RECONNECT_INITIAL_DELAY.as_secs_f64() * RECONNECT_GROW_FACTOR.powi(exp);
    let backoff = Duration::try_from_secs_f64(base)
        .unwrap_or(RECONNECT_MAX_DELAY)
        .min(RECONNECT_MAX_DELAY);
    backoff.saturating_add(jitter(backoff))
}

/// `rand.N(d)`: uniform in [0, d).
fn jitter(d: Duration) -> Duration {
    let n = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    if n == 0 {
        return Duration::ZERO;
    }
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_err() {
        return Duration::ZERO;
    }
    Duration::from_nanos(u64::from_le_bytes(b).checked_rem(n).unwrap_or(0))
}

/// `strconv.ParseInt(evt.Retry, 10, 64)` milliseconds as a Duration
/// (Go's int64 product wraps; a non-positive delay isn't honoured).
fn retry_delay(retry: &[u8]) -> Option<i64> {
    let n = strconv::parse_int(retry, 10, 64).ok()?;
    Some(n.wrapping_mul(1_000_000))
}

/// The Go context error a request ended with, as `url.Error` text.
fn ctx_url_error(method: &str, u: &gocompat::url::Url, kind: Kind) -> ClientError {
    let t = goclient::url_error(method, u, kind.ctx_text().as_bytes());
    ClientError::kind(kind, String::from_utf8_lossy(&t).into_owned())
}

/// `http.Client.Do`'s error.
fn http_error(method: &str, u: &gocompat::url::Url, e: RtError) -> ClientError {
    match e {
        RtError::Http(HttpError::Deadline) => ctx_url_error(method, u, Kind::Deadline),
        RtError::Http(HttpError::Text(t)) => transport_text(&t),
        // `&url.Error{Op, URL, Err: cause}`: Go's Error() text, the cause
        // kept for errors.As.
        RtError::Refused { text, cause } => {
            let t = goclient::url_error(method, u, text.as_bytes());
            let t = String::from_utf8_lossy(&t).into_owned();
            ClientError::cause(t.clone(), t, cause)
        }
    }
}

/// An HTTP client error text: it can hold the companion's bytes (a
/// malformed status line, a header), so its log form is quoted and
/// clipped (E10).
fn transport_text(t: &[u8]) -> ClientError {
    let s = String::from_utf8_lossy(t).into_owned();
    let log = quote_clipped(&s);
    ClientError::leaf_log(s, log)
}

impl StreamConn {
    fn session(&self) -> String {
        lock(&self.st).session_id.clone()
    }

    pub(crate) fn session_id(&self) -> String {
        self.session()
    }

    /// The list_changed channel's state.
    pub(crate) fn channel(&self) -> Channel {
        *lock(&self.channel)
    }

    /// The hook run when the channel ends (the session's client options).
    pub(crate) fn set_channel_hook(&self, hook: Option<ChannelHook>) {
        *lock(&self.channel_hook) = hook;
    }

    /// The channel opened (`Live`) or its listen sent (`Opening`).
    pub(crate) fn channel_open(&self, c: Channel) {
        *lock(&self.channel) = c;
    }

    /// The listen's acknowledgement read: an `Opening` channel is live.
    pub(crate) fn channel_acked(&self) {
        self.listen_heard();
        let mut c = lock(&self.channel);
        if *c == Channel::Opening {
            *c = Channel::Live;
        }
    }

    /// Fix round 4 (I2): a message arrived on the listen (its
    /// acknowledgement or a list_changed, which go-sdk handles before the
    /// acknowledgement too): Go had a channel from then on.
    pub(crate) fn listen_heard(&self) {
        self.listen_heard
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Fix round 4 (m9): the channel's stream budget.
    pub(crate) fn set_stream_budget(&self, b: Option<Budget>) {
        *lock(&self.stream_budget) = b;
    }

    /// Fix round 4 (I1, m9): the channel has ended or is ending: `Ended`,
    /// the standalone stream failing the connection itself (`own_end`,
    /// set before `failConnection`, so a call failing with it sees the
    /// end), or the channel's stream refused for room (before the stream
    /// unwinds to `Ended`). The send gate refuses on it.
    pub(crate) fn channel_ending(&self) -> bool {
        self.channel() == Channel::Ended
            || self.own_end.load(std::sync::atomic::Ordering::SeqCst)
            || lock(&self.stream_budget)
                .as_ref()
                .is_some_and(Budget::is_refused)
    }

    /// The standalone stream fails the connection itself (call `None`):
    /// recorded before the failure, since go-sdk then closes the
    /// connection at once and the stream's end can't tell its own failure
    /// from a Close.
    fn standalone_fails(&self, call: Option<&ForCall>) {
        if call.is_none() {
            self.own_end
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The channel ended without reconnecting: `Ended` and the hook, once.
    pub(crate) fn channel_ended(&self) {
        {
            let mut c = lock(&self.channel);
            if *c == Channel::Ended {
                return;
            }
            *c = Channel::Ended;
        }
        let hook = lock(&self.channel_hook).clone();
        if let Some(h) = hook {
            h();
        }
    }

    /// A listen that ended (not by Close). Fix round 4 (main's ruling on
    /// I2): back to `None` (Go's "never had a channel", the 405 analogue)
    /// only when the companion answered the listen with a JSON-RPC error
    /// before any message on it; every other end (live, refused for room,
    /// an EOF, a decode error or a result before the acknowledgement) is
    /// `Ended`.
    pub(crate) fn listen_ended(&self, refused: bool, error_answer: bool) {
        let heard = self.listen_heard.load(std::sync::atomic::Ordering::SeqCst);
        let blind = !refused && error_answer && !heard && self.channel() == Channel::Opening;
        if blind {
            let mut c = lock(&self.channel);
            if *c == Channel::Opening {
                *c = Channel::None;
            }
        } else {
            self.channel_ended();
        }
    }

    /// `failConnection`.
    fn fail_connection(&self, err: ClientError) {
        let mut f = lock(&self.failure);
        if f.is_none() {
            *f = Some(err);
            self.failed.cancel();
        }
    }

    /// `failure`.
    pub(crate) fn failure(&self) -> Option<ClientError> {
        if self.failed.is_done() {
            lock(&self.failure).clone()
        } else {
            None
        }
    }

    /// `failCall`.
    async fn fail_call(&self, call: &ForCall, err: ClientError) {
        tokio::select! {
            biased;
            () = self.done.done() => {}
            _ = self.incoming_tx.send(Incoming::Fail { id: call.id.clone(), err }) => {}
        }
    }

    /// `canFailIndependently` (MCPGODEBUG is never read: R4).
    fn can_fail_independently(&self, call: &ForCall) -> bool {
        if let Some(pv) = &call.meta_version {
            return pv.as_str() >= V20260728;
        }
        lock(&self.st)
            .version
            .as_deref()
            .is_some_and(|v| v >= V20260728)
    }

    /// `endCall`.
    async fn end_call(&self, call: Option<&ForCall>, err: ClientError) {
        match call {
            Some(c) if self.can_fail_independently(c) => self.fail_call(c, err).await,
            _ => self.fail_connection(err),
        }
    }

    /// `clientSessionUpdated`: the negotiated version; before 2026-07-28
    /// the standalone stream.
    pub(crate) async fn session_updated(self: &Arc<Self>, version: Option<String>) {
        lock(&self.st).version = version.clone();
        match version {
            Some(v) if v.as_str() < V20260728 => self.connect_standalone_sse().await,
            _ => {}
        }
    }

    /// `connectStandaloneSSE`.
    async fn connect_standalone_sse(self: &Arc<Self>) {
        // I3 fix round 2: its own budget; a refused event closes this
        // stream alone (the connection's context lives on).
        let ctx = Ctx::from_cancel(self.ctx.clone()).with_stream_budget();
        self.set_stream_budget(ctx.budget().cloned());
        let resp = match self.connect_sse(&ctx, &[], 0, true).await {
            Ok(r) => r,
            Err(e) => {
                if !self.ctx.is_done() {
                    // Fix round 4 (I1): the end is recorded before the
                    // failure, as on the stream's own paths.
                    self.standalone_fails(None);
                    let text = format!(
                        "standalone SSE request failed (session ID: {}): {}",
                        self.session(),
                        e.text()
                    );
                    let log = format!(
                        "standalone SSE request failed (session ID: {}): {}",
                        quote_clipped(&self.session()),
                        e.log_text()
                    );
                    self.fail_connection(ClientError::leaf_log(text, log));
                    self.channel_ended();
                }
                return;
            }
        };
        // Fix round 3: these three are Go's "no standalone stream at all"
        // (streamable.go:2386-2405): the channel stays `None`.
        if resp.status == 405 {
            return;
        }
        if super::streamable_server::base_media_type(resp.header.get(b"Content-Type"))
            != b"text/event-stream"
        {
            return;
        }
        if (400..500).contains(&resp.status) {
            return;
        }
        let summary = Summary::plain("standalone SSE stream");
        let resp = match self.check_response(&ctx, &summary, resp).await {
            Ok(r) => r,
            Err(e) => {
                self.standalone_fails(None);
                self.fail_connection(e);
                self.channel_ended();
                return;
            }
        };
        self.channel_open(Channel::Live);
        let me = self.clone();
        tokio::spawn(async move {
            let me2 = me.clone();
            let refused = ctx.budget().cloned();
            me.handle_sse(ctx, summary, resp, None).await;
            // Fix round 3: the stream ends with Close (the connection's
            // context: not an end of its own), with its own
            // failConnection (streamable.go:2765-2806 and the decode /
            // malformed arms of processStream, 2890-2903: every other
            // exit), or with Rust's own refusal for room.
            let own = me2.own_end.load(std::sync::atomic::Ordering::SeqCst);
            if own || refused.is_some_and(|b| b.is_refused()) {
                me2.channel_ended();
            }
        });
    }

    /// `Read`.
    pub(crate) async fn read(&self) -> Result<Incoming, ClientError> {
        if let Some(f) = self.failure() {
            return Err(f);
        }
        let mut rx = self.incoming_rx.lock().await;
        tokio::select! {
            biased;
            () = self.failed.done() => Err(self.failure().unwrap_or_else(|| ClientError::kind(Kind::Eof, "EOF"))),
            m = rx.recv() => match m {
                Some(m) => Ok(m),
                None => Err(ClientError::kind(Kind::Eof, "EOF")),
            },
            () = self.done.done() => Err(ClientError::kind(Kind::Eof, "EOF")),
        }
    }

    /// `setMCPHeaders`.
    fn set_mcp_headers(&self, h: &mut Header, msg_version: Option<&str>, ctx: &Ctx) {
        let st = lock(&self.st);
        if let Some(pv) = msg_version {
            h.set(PROTOCOL_VERSION_HEADER, pv.as_bytes());
        } else if let Some(v) = &st.version {
            h.set(PROTOCOL_VERSION_HEADER, v.as_bytes());
        } else if let Some(pv) = ctx.header_version().filter(|v| !v.is_empty()) {
            h.set(PROTOCOL_VERSION_HEADER, pv.as_bytes());
        }
        if !st.session_id.is_empty() {
            h.set(SESSION_ID_HEADER, st.session_id.as_bytes());
        }
    }

    /// `http.NewRequestWithContext` + `client.Do` under the context.
    async fn send(
        &self,
        ctx: &Ctx,
        method: &'static str,
        header: Header,
        body: Body,
    ) -> Result<RtResponse, SendError> {
        let u = gocompat::url::parse(self.url.as_bytes())
            .map_err(|e| SendError::NewRequest(ClientError::leaf(e)))?;
        let req = goclient::Request {
            method,
            url: u.clone(),
            host: Vec::new(),
            header,
            secret_header: Vec::new(),
            body,
        };
        if let Some(k) = ctx.err() {
            return Err(SendError::Do(ctx_url_error(method, &u, k)));
        }
        // C2: the transport's send point reads the context's claim.
        let rt = crate::drain::scope(
            ctx.claim().cloned(),
            self.rt.round_trip(method, req, ctx.deadline()),
        );
        // Go's `client.Do` returns whatever `RoundTrip` returns, so a
        // round trip that answers at the deadline (an identity refusal
        // from its own wait on the same deadline) wins over the context's
        // own error: biased, the round trip first.
        let mut resp = tokio::select! {
            biased;
            r = rt => r.map_err(|e| SendError::Do(http_error(method, &u, e)))?,
            k = ctx.done() => return Err(SendError::Do(ctx_url_error(method, &u, k))),
        };
        // I3: the body charges the pool as the call's (its refusal is the
        // call's alone).
        resp.body.set_budget(ctx.budget().cloned());
        Ok(resp)
    }

    /// `Write`.
    pub(crate) async fn write(
        self: &Arc<Self>,
        ctx: &Ctx,
        msg: &Message,
    ) -> Result<(), ClientError> {
        if let Some(f) = self.failure() {
            return Err(f);
        }
        let msg_version = version_from_message(msg);
        let (summary, for_call, method) = match msg {
            Message::Request { id, method, .. } => {
                let s = Summary::plain(format!("sending {}", strconv::quote(method)));
                if id.is_valid() {
                    (
                        s,
                        Some(ForCall {
                            id: id.clone(),
                            meta_version: msg_version.clone(),
                        }),
                        method.as_str(),
                    )
                } else {
                    (s, None, "")
                }
            }
            Message::Response { id, .. } => (
                Summary {
                    text: format!("sending jsonrpc response #{}", id_raw(id)),
                    log: format!("sending jsonrpc response #{}", quote_clipped(&id_raw(id))),
                },
                None,
                "",
            ),
        };
        let data = jsonrpc::encode(msg);
        let mut h = Header::new();
        h.set(b"Content-Type", b"application/json");
        h.set(b"Accept", b"application/json, text/event-stream");
        self.set_mcp_headers(&mut h, msg_version.as_deref(), ctx);
        set_standard_headers(ctx.tool(), &mut h, msg);
        // Task 17W fix 2 (N-1): a request with an id notes whether it left
        // the gate (its claim's send count moved; no claim = sent) and, once
        // it came, its response head's status.
        let note = ctx.call_status().filter(|_| for_call.is_some());
        let before = ctx.claim().map(crate::drain::Claim::commits);
        let sent = |ctx: &Ctx| match (ctx.claim(), before) {
            (Some(c), Some(b)) => c.commits() > b,
            _ => true,
        };
        let res = self
            .send(ctx, "POST", h, Body::InMemory(Zeroizing::new(data)))
            .await;
        if let Some(n) = note {
            match &res {
                Ok(r) => n.set(i64::from(r.status)),
                Err(_) if sent(ctx) => n.set(0),
                Err(_) => {}
            }
        }
        let resp = match res {
            Ok(r) => r,
            Err(SendError::NewRequest(e)) => return Err(e),
            Err(SendError::Do(e)) => return Err(rejected_wrap(&summary, e)),
        };
        let resp = match self.check_response(ctx, &summary, resp).await {
            Ok(r) => r,
            Err(err) => {
                let rejected = err.is_rejected();
                let err = if !rejected
                    && (method == "server/discover"
                        || method == "subscriptions/listen"
                        || self.can_fail_independently_msg(msg_version.as_deref()))
                {
                    ClientError::wrap2(err, ClientError::rejected())
                } else {
                    if !rejected {
                        self.fail_connection(err.clone());
                    }
                    err
                };
                return Err(err);
            }
        };
        let sid = resp.header.get(SESSION_ID_HEADER);
        if !sid.is_empty() {
            let sid = String::from_utf8_lossy(sid).into_owned();
            let had = {
                let mut st = lock(&self.st);
                let had = st.session_id.clone();
                if had.is_empty() && method == "initialize" {
                    st.session_id = sid.clone();
                }
                had
            };
            if !had.is_empty() && had != sid {
                return Err(ClientError::leaf_log(
                    format!(
                        "mismatching session IDs {} and {}",
                        strconv::quote(&had),
                        strconv::quote(&sid)
                    ),
                    format!(
                        "mismatching session IDs {} and {}",
                        quote_clipped(&had),
                        quote_clipped(&sid)
                    ),
                ));
            }
        }
        let Some(for_call) = for_call else {
            // A non-call answered with anything but 202 / 204 only warns
            // (go-sdk's logger: a discard logger).
            return Ok(());
        };
        let ct = super::streamable_server::base_media_type(resp.header.get(b"Content-Type"));
        match ct.as_slice() {
            b"application/json" => {
                let me = self.clone();
                let ctx = ctx.clone();
                tokio::spawn(async move { me.handle_json(ctx, summary, resp, for_call).await });
            }
            b"text/event-stream" => {
                let me = self.clone();
                let ctx = ctx.clone();
                tokio::spawn(
                    async move { me.handle_sse(ctx, summary, resp, Some(for_call)).await },
                );
            }
            _ => {
                return Err(ClientError::leaf_log(
                    format!(
                        "{}: unsupported content type {}",
                        summary.text,
                        strconv::quote_bytes(&ct)
                    ),
                    format!(
                        "{}: unsupported content type {}",
                        summary.log,
                        quote_clipped(&String::from_utf8_lossy(&ct))
                    ),
                ));
            }
        }
        Ok(())
    }

    /// `canFailIndependently(msg)` for the message being written.
    fn can_fail_independently_msg(&self, msg_version: Option<&str>) -> bool {
        if let Some(pv) = msg_version {
            return pv >= V20260728;
        }
        lock(&self.st)
            .version
            .as_deref()
            .is_some_and(|v| v >= V20260728)
    }

    /// `handleJSON`.
    async fn handle_json(
        self: Arc<Self>,
        ctx: Ctx,
        summary: Summary,
        mut resp: RtResponse,
        call: ForCall,
    ) {
        let body = match read_all(&ctx, &mut resp.body).await {
            Ok(b) => b,
            Err(e) => {
                let err = ClientError::leaf_log(
                    format!("{}: failed to read body: {}", summary.text, e.text()),
                    format!("{}: failed to read body: {}", summary.log, e.log_text()),
                );
                self.end_call(Some(&call), err).await;
                return;
            }
        };
        let lease = resp.body.take_lease();
        drop(resp);
        let msg = match jsonrpc::decode_message(&body) {
            Ok(m) => m,
            Err(e) => {
                let err = ClientError::leaf_log(
                    format!("{}: failed to decode response: {}", summary.text, e.text()),
                    format!(
                        "{}: failed to decode response: {}",
                        summary.log,
                        e.log_text()
                    ),
                );
                self.end_call(Some(&call), err).await;
                return;
            }
        };
        tokio::select! {
            biased;
            () = self.done.done() => {}
            _ = self.incoming_tx.send(Incoming::Msg(msg, lease)) => {}
        }
    }

    /// `handleSSE`.
    async fn handle_sse(
        self: Arc<Self>,
        ctx: Ctx,
        summary: Summary,
        mut resp: RtResponse,
        call: Option<ForCall>,
    ) {
        let mut prev_last: Vec<u8> = Vec::new();
        let mut retries_without_progress: u64 = 0;
        // R15: every reconnect of this stream counted, progress or not.
        let mut reconnects: u64 = 0;
        loop {
            let (last, delay, client_closed) = self
                .process_stream(&ctx, &summary, resp, call.as_ref())
                .await;
            if client_closed {
                return;
            }
            if last.is_empty() && call.is_some() {
                return;
            }
            let exceeded = if !last.is_empty() && last != prev_last {
                retries_without_progress = 0;
                prev_last.clone_from(&last);
                None
            } else {
                retries_without_progress = retries_without_progress.saturating_add(1);
                (retries_without_progress > self.max_retries).then_some(self.max_retries)
            };
            reconnects = reconnects.saturating_add(1);
            // Past R15's cap, Go's text with the cap's count.
            let exceeded =
                exceeded.or((reconnects > MAX_SSE_RECONNECTS).then_some(MAX_SSE_RECONNECTS));
            if let Some(n) = exceeded {
                if ctx.err().is_none() {
                    self.standalone_fails(call.as_ref());
                    let sid = self.session();
                    self.fail_connection(ClientError::leaf_log(
                        format!(
                            "{}: exceeded {n} retries without progress (session ID: {sid})",
                            summary.text
                        ),
                        format!(
                            "{}: exceeded {n} retries without progress (session ID: {})",
                            summary.log,
                            quote_clipped(&sid)
                        ),
                    ));
                }
                return;
            }
            let new_resp = match self.connect_sse(&ctx, &last, delay, false).await {
                Ok(r) => r,
                Err(e) => {
                    if ctx.err().is_none() {
                        self.standalone_fails(call.as_ref());
                        let sid = self.session();
                        self.fail_connection(ClientError::leaf_log(
                            format!(
                                "{}: failed to reconnect (session ID: {sid}): {}",
                                summary.text,
                                e.text()
                            ),
                            format!(
                                "{}: failed to reconnect (session ID: {}): {}",
                                summary.log,
                                quote_clipped(&sid),
                                e.log_text()
                            ),
                        ));
                    }
                    return;
                }
            };
            resp = match self.check_response(&ctx, &summary, new_resp).await {
                Ok(r) => r,
                Err(e) => {
                    self.standalone_fails(call.as_ref());
                    self.fail_connection(e);
                    return;
                }
            };
        }
    }

    /// `checkResponse`: the response back when it passes.
    async fn check_response(
        &self,
        ctx: &Ctx,
        summary: &Summary,
        mut resp: RtResponse,
    ) -> Result<RtResponse, ClientError> {
        let code = resp.status;
        if is_transient(code) {
            return Err(ClientError::wrap_log(
                format!(
                    "rejected by transport: {}: {}",
                    summary.text,
                    status_text(code)
                ),
                format!(
                    "rejected by transport: {}: {}",
                    summary.log,
                    status_text(code)
                ),
                vec![ClientError::rejected()],
            ));
        }
        if !(200..300).contains(&code) {
            let body = read_all(ctx, &mut resp.body).await.unwrap_or_default();
            if let Ok(Message::Response {
                error: Some(we), ..
            }) = jsonrpc::decode_message(&body)
            {
                let text = format!(
                    "{}: {}: rejected by transport: {}",
                    summary.text,
                    we.message,
                    status_text(code)
                );
                // E10: the companion's message is quoted and clipped.
                let log = format!(
                    "{}: {}: rejected by transport: {}",
                    summary.log,
                    quote_clipped(&we.message),
                    status_text(code)
                );
                return Err(ClientError::wrap_log(
                    text,
                    log,
                    vec![ClientError::wire(we), ClientError::rejected()],
                ));
            }
        }
        let sid = self.session();
        if code == 404 && !sid.is_empty() {
            return Err(ClientError::wrap_log(
                format!(
                    "{}: failed to connect (session ID: {sid}): session not found",
                    summary.text
                ),
                format!(
                    "{}: failed to connect (session ID: {}): session not found",
                    summary.log,
                    quote_clipped(&sid)
                ),
                vec![ClientError::kind(Kind::SessionMissing, "session not found")],
            ));
        }
        if !(200..300).contains(&code) {
            return Err(ClientError::leaf_log(
                format!("{}: {}", summary.text, status_text(code)),
                format!("{}: {}", summary.log, status_text(code)),
            ));
        }
        Ok(resp)
    }

    /// `processStream`: (lastEventID, the server's retry delay in ns,
    /// clientClosed).
    async fn process_stream(
        &self,
        ctx: &Ctx,
        summary: &Summary,
        mut resp: RtResponse,
        call: Option<&ForCall>,
    ) -> (Vec<u8>, i64, bool) {
        let out = self.scan_stream(ctx, summary, &mut resp, call).await;
        // defer io.Copy(io.Discard, resp.Body): the rest of the body.
        while let Ok(Some(_)) = next_chunk(ctx, &mut resp.body).await {}
        out
    }

    async fn scan_stream(
        &self,
        ctx: &Ctx,
        summary: &Summary,
        resp: &mut RtResponse,
        call: Option<&ForCall>,
    ) -> (Vec<u8>, i64, bool) {
        let mut parser = Parser::new(self.max_event_size);
        let mut last: Vec<u8> = Vec::new();
        let mut delay: i64 = 0;
        'read: loop {
            let (events, end) = match next_chunk(ctx, &mut resp.body).await {
                Ok(Some(b)) => (parser.push(&b), false),
                Ok(None) => (parser.finish(), true),
                Err(_) => {
                    if ctx.err().is_some() {
                        return (Vec::new(), 0, true);
                    }
                    break 'read;
                }
            };
            for ev in events {
                // I3: this event's charge; dropped below with any event
                // that carries no message (n1).
                let lease = resp.body.take_lease();
                let evt = match ev {
                    Ok(e) => e,
                    Err(e) => {
                        if ctx.err().is_some() {
                            return (Vec::new(), 0, true);
                        }
                        let err = ClientError::leaf_log(
                            format!("{}: {}", summary.text, e.text()),
                            format!("{}: {}", summary.log, e.text()),
                        );
                        self.standalone_fails(call);
                        self.end_call(call, err).await;
                        return (Vec::new(), 0, true);
                    }
                };
                if !evt.id.is_empty() {
                    last.clone_from(&evt.id);
                }
                if !evt.retry.is_empty() {
                    if let Some(d) = retry_delay(&evt.retry) {
                        delay = d;
                    }
                }
                if evt.data.is_empty() {
                    continue;
                }
                if !evt.name.is_empty() && evt.name != b"message" {
                    continue;
                }
                let msg = match jsonrpc::decode_message(&evt.data) {
                    Ok(m) => m,
                    Err(e) => {
                        let err = ClientError::leaf_log(
                            format!("{}: failed to decode event: {}", summary.text, e.text()),
                            format!("{}: failed to decode event: {}", summary.log, e.log_text()),
                        );
                        self.standalone_fails(call);
                        self.end_call(call, err).await;
                        return (Vec::new(), 0, true);
                    }
                };
                let answers = match (&msg, call) {
                    (Message::Response { id, .. }, Some(c)) => *id == c.id,
                    _ => false,
                };
                tokio::select! {
                    biased;
                    () = self.done.done() => return (Vec::new(), 0, true),
                    r = self.incoming_tx.send(Incoming::Msg(msg, lease)) => {
                        if r.is_err() {
                            return (Vec::new(), 0, true);
                        }
                        if answers {
                            return (Vec::new(), 0, true);
                        }
                    }
                }
            }
            if end {
                break 'read;
            }
        }
        if last.is_empty() {
            if let Some(c) = call {
                self.fail_call(c, ClientError::leaf("request terminated without response"))
                    .await;
            }
        }
        (last, delay, false)
    }

    /// `connectSSE`.
    async fn connect_sse(
        &self,
        ctx: &Ctx,
        last_event_id: &[u8],
        server_delay: i64,
        initial: bool,
    ) -> Result<RtResponse, ClientError> {
        let mut final_err: Option<ClientError> = None;
        let mut attempt: u64 = if initial { 0 } else { 1 };
        let mut delay = reconnect_delay(attempt);
        if server_delay > 0 {
            delay = Duration::from_nanos(u64::try_from(server_delay).unwrap_or(0));
        }
        while attempt <= self.max_retries {
            tokio::select! {
                biased;
                () = self.done.done() => {
                    return Err(ClientError::leaf("connection closed by client during reconnect"));
                }
                k = ctx.done() => return Err(ClientError::kind(k, k.ctx_text())),
                () = tokio::time::sleep(delay) => {}
            }
            let mut h = Header::new();
            self.set_mcp_headers(&mut h, None, ctx);
            if !last_event_id.is_empty() {
                h.set(LAST_EVENT_ID_HEADER, last_event_id);
            }
            h.set(b"Accept", b"text/event-stream");
            match self.send(ctx, "GET", h, Body::None).await {
                Ok(r) => return Ok(r),
                Err(SendError::NewRequest(e)) => return Err(e),
                // C2: the stopping gate sends nothing new; retrying would
                // only hold the connect (or the stream) for the backoff.
                Err(SendError::Do(e)) if e.find_cause::<crate::drain::Stopping>().is_some() => {
                    return Err(e)
                }
                Err(SendError::Do(e)) => {
                    final_err = Some(e);
                    delay = reconnect_delay(attempt.saturating_add(1));
                }
            }
            attempt = attempt.saturating_add(1);
        }
        match final_err {
            Some(e) => Err(ClientError::wrap_log(
                format!(
                    "connection failed after {} attempts: {}",
                    self.max_retries,
                    e.text()
                ),
                format!(
                    "connection failed after {} attempts: {}",
                    self.max_retries,
                    e.log_text()
                ),
                vec![e],
            )),
            None => Err(ClientError::leaf(format!(
                "connection aborted after {} attempts",
                self.max_retries
            ))),
        }
    }

    /// `Close`: DELETE (unless the session is missing or has no id),
    /// then the connection's context and `done`.
    pub(crate) async fn close(&self) -> Option<ClientError> {
        let mut c = self.close.lock().await;
        if let Some(r) = &*c {
            return r.clone();
        }
        let missing = self.failure().is_some_and(|f| f.is(Kind::SessionMissing));
        let mut close_err = None;
        if !missing && !self.session().is_empty() {
            let mut h = Header::new();
            let ctx = Ctx::from_cancel(self.ctx.clone())
                .with_deadline(add_instant(Instant::now(), CLOSE_DELETE_TIMEOUT));
            self.set_mcp_headers(&mut h, None, &ctx);
            match self.send(&ctx, "DELETE", h, Body::None).await {
                Ok(resp) => drop(resp),
                Err(e) => close_err = Some(e.into_inner()),
            }
        }
        self.ctx.cancel();
        self.done.cancel();
        *c = Some(close_err.clone());
        close_err
    }
}

pub(crate) use super::server::add_instant;

/// A request summary (`requestSummary`): Go's text, and the one the log
/// gets (E10: a companion's request id quoted and clipped).
#[derive(Clone)]
struct Summary {
    text: String,
    log: String,
}

impl Summary {
    /// A summary without companion bytes.
    fn plain(s: impl Into<String>) -> Summary {
        let text = s.into();
        Summary {
            log: text.clone(),
            text,
        }
    }
}

/// `fmt.Errorf("%s: %w: %w", requestSummary, jsonrpc2.ErrRejected, err)`.
fn rejected_wrap(summary: &Summary, err: ClientError) -> ClientError {
    ClientError::wrap_log(
        format!("{}: rejected by transport: {}", summary.text, err.text()),
        format!("{}: rejected by transport: {}", summary.log, err.log_text()),
        vec![ClientError::rejected(), err],
    )
}

/// One read of the body under the request's context.
async fn next_chunk(
    ctx: &Ctx,
    body: &mut Box<dyn RtBody>,
) -> Result<Option<Zeroizing<Vec<u8>>>, ClientError> {
    if let Some(k) = ctx.err() {
        return Err(ClientError::kind(k, k.ctx_text()));
    }
    let deadline = ctx.deadline();
    tokio::select! {
        r = body.next_chunk(deadline) => r.map_err(|e| match e {
            HttpError::Deadline => ClientError::kind(Kind::Deadline, Kind::Deadline.ctx_text()),
            HttpError::Text(t) => transport_text(&t),
        }),
        k = ctx.done() => Err(ClientError::kind(k, k.ctx_text())),
    }
}

/// `io.ReadAll(resp.Body)`.
async fn read_all(ctx: &Ctx, body: &mut Box<dyn RtBody>) -> Result<Vec<u8>, ClientError> {
    let mut out = Vec::new();
    while let Some(b) = next_chunk(ctx, body).await? {
        out.extend_from_slice(&b);
    }
    Ok(out)
}

// -------------------------------------------------------- standard headers

/// `extractName`: tools/call's name, prompts/get's name, resources/read's
/// uri (go-sdk's segmentio decode).
fn extract_name(method: &str, params: Option<&[u8]>) -> Option<String> {
    let p = params.unwrap_or(b"null");
    let field = match method {
        "tools/call" | "prompts/get" => "name",
        "resources/read" => "uri",
        _ => return None,
    };
    let mut probe = NameProbe::default();
    super::protocol::sdk_unmarshal(p, &mut probe).ok()?;
    Some(if field == "uri" {
        probe.uri
    } else {
        probe.name
    })
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct NameProbe: "mcp.CallToolParams", "CallToolParams" {
        name: String => "name",
        uri: String => "uri",
    }
}

/// `requiresBase64Encoding`.
fn requires_base64(s: &str) -> bool {
    let b = s.as_bytes();
    let (Some(first), Some(last)) = (b.first(), b.last()) else {
        return false;
    };
    if matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t') {
        return true;
    }
    s.chars().any(|c| !('\u{20}'..='\u{7e}').contains(&c))
}

/// `encodeHeaderValue` of a string.
fn encode_header_value(s: &str) -> String {
    if requires_base64(s) {
        format!("=?base64?{}?=", gocompat::base64::std_encode(s.as_bytes()))
    } else {
        s.to_string()
    }
}

/// `setStandardHeaders`: only for 2026-07-28 and later.
fn set_standard_headers(tool: Option<&Tool>, h: &mut Header, msg: &Message) {
    let pv = String::from_utf8_lossy(h.get(PROTOCOL_VERSION_HEADER)).into_owned();
    if pv.is_empty() || pv.as_str() < V20260728 {
        return;
    }
    let Message::Request { method, params, .. } = msg else {
        return;
    };
    h.set(METHOD_HEADER, method.as_bytes());
    if let Some(name) = extract_name(method, params.as_deref()) {
        h.set(NAME_HEADER, encode_header_value(&name).as_bytes());
    }
    if method == "tools/call" {
        if let Some(t) = tool {
            for (k, v) in generate_param_headers(t, params.as_deref()) {
                h.set(k.as_bytes(), v.as_bytes());
            }
        }
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct ArgsProbe: "struct { Arguments map[string]json.RawMessage \"json:\\\"arguments\\\"\" }", "" {
        arguments: gocompat::json::GoMap<gocompat::json::RawMessage> => "arguments",
    }
}

/// `generateParamHeaders`: header → value, in the bindings' order (a
/// later binding of the same header replaces an earlier one, as Go's map
/// write does; validated tools have none).
fn generate_param_headers(tool: &Tool, params: Option<&[u8]>) -> Vec<(String, String)> {
    let bindings = server::header_bindings(&tool.input_schema.0);
    if bindings.is_empty() {
        return Vec::new();
    }
    let mut raw = ArgsProbe::default();
    if super::protocol::sdk_unmarshal(params.unwrap_or(b"null"), &mut raw).is_err() {
        return Vec::new();
    }
    let Some(args) = raw.arguments.0 else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = Vec::new();
    for (path, header) in bindings {
        let Some(arg) = lookup_argument(&args, &path) else {
            continue;
        };
        if arg == b"null" {
            continue;
        }
        let Some(s) = unmarshal_primitive(&arg) else {
            continue;
        };
        let k = format!("{PARAM_HEADER_PREFIX}{header}");
        let v = encode_header_value(&s);
        if let Some(e) = out.iter_mut().find(|(ek, _)| {
            gocompat::http::canonical_mime_header_key(ek.as_bytes())
                == gocompat::http::canonical_mime_header_key(k.as_bytes())
        }) {
            e.1 = v;
        } else {
            out.push((k, v));
        }
    }
    out
}

/// `lookupArgument`.
fn lookup_argument(
    args: &std::collections::BTreeMap<String, gocompat::json::RawMessage>,
    path: &[String],
) -> Option<Vec<u8>> {
    let (first, rest) = path.split_first()?;
    let mut cur = args.get(first)?.bytes().to_vec();
    for part in rest {
        let mut obj: gocompat::json::GoMap<gocompat::json::RawMessage> = Default::default();
        super::protocol::sdk_unmarshal(&cur, &mut obj).ok()?;
        cur = obj.0?.get(part)?.bytes().to_vec();
    }
    Some(cur)
}

/// `unmarshalPrimitive` + `primitiveToString`: a string, a bool, or a
/// float64 that is a safe integer.
fn unmarshal_primitive(raw: &[u8]) -> Option<String> {
    let mut v = gocompat::json::Value::Null;
    super::protocol::sdk_unmarshal(raw, &mut v).ok()?;
    match &v {
        gocompat::json::Value::String(s) => Some(s.clone()),
        gocompat::json::Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        gocompat::json::Value::Number(n) => {
            let f: f64 = n.as_str().parse().ok()?;
            if !f.is_finite() || f != f.trunc() {
                return None;
            }
            const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
            if !(-MAX_SAFE..=MAX_SAFE).contains(&f) {
                return None;
            }
            // A safe integer: exact as an i64.
            let i = safe_int(f)?;
            Some(i.to_string())
        }
        _ => None,
    }
}

/// An integral f64 within ±(2^53 − 1) as an i64.
fn safe_int(f: f64) -> Option<i64> {
    let s = format!("{f:.0}");
    s.parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn conn() -> Arc<StreamConn> {
        let http = goclient::Client::new(goclient::ClientConfig::default());
        Transport::new("http://127.0.0.1:9/mcp", http, 0).connect()
    }

    /// m9 (fix round 4): the channel is ending — and the send gate
    /// refuses (`channel_send_gate` reads `channel_ending`) — the moment
    /// its stream budget is refused, while the stream is still `Live`
    /// (before it unwinds to `Ended`).
    #[tokio::test]
    async fn refused_stream_budget_ends_the_channel_at_once() {
        let t = conn();
        let ctx = Ctx::from_cancel(CancelCtx::new()).with_stream_budget();
        t.set_stream_budget(ctx.budget().cloned());
        t.channel_open(Channel::Live);
        assert!(!t.channel_ending());
        ctx.budget().unwrap().refuse();
        assert_eq!(t.channel(), Channel::Live);
        assert!(t.channel_ending());
        assert!(t.failure().is_none());
    }

    /// I1 (fix round 4): the standalone stream failing the connection
    /// itself is an end from before the failure (a call failing with it
    /// sees the channel ending); a call's own failure isn't.
    #[tokio::test]
    async fn own_failure_ends_the_channel_before_ended() {
        let t = conn();
        t.channel_open(Channel::Live);
        t.standalone_fails(Some(&ForCall {
            id: Id::Str("1".to_string()),
            meta_version: None,
        }));
        assert!(!t.channel_ending());
        t.standalone_fails(None);
        assert_eq!(t.channel(), Channel::Live);
        assert!(t.channel_ending());
    }

    /// I2 (fix round 4, main's ruling): a listen back to `None` only for
    /// an error answer before any message on it; every other end, and an
    /// error after a message, is `Ended`.
    #[tokio::test]
    async fn listen_end_before_the_acknowledgement() {
        let t = conn();
        t.channel_open(Channel::Opening);
        t.listen_ended(false, true);
        assert_eq!(t.channel(), Channel::None);
        for (heard, error) in [(false, false), (true, true), (true, false)] {
            let t = conn();
            t.channel_open(Channel::Opening);
            if heard {
                t.listen_heard();
            }
            t.listen_ended(false, error);
            assert_eq!(t.channel(), Channel::Ended, "heard {heard} error {error}");
        }
        let t = conn();
        t.channel_open(Channel::Opening);
        t.listen_ended(true, true);
        assert_eq!(t.channel(), Channel::Ended);
    }
}
