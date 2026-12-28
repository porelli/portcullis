//! go-sdk v1.9.1's `StreamableHTTPHandler` and the server side of its
//! transport (mcp/streamable.go, streamable_headers.go), with the gate's
//! options: local-host protection off, no event store (so no event ids
//! and no replay), no JSON responses, the 30 s keepalive, and either
//! stateful (`SessionTimeout` 10 min) or stateless.
//!
//! Every refusal is Go's text and status (`http.Error`, or a JSON-RPC
//! error body where Go writes one). A POST with calls answers on its own
//! SSE stream (`event: message`, flushed per event); what a handler
//! writes while serving a call (an `elicitation/create`, a cancel) goes
//! to that call's stream (`idContextKey`), anything else to a listen
//! stream or the standalone GET stream. Sessions are bound to the
//! bearer's `TokenInfo.UserID`: another user gets 403
//! `session user mismatch`, an unknown id 404 `session not found`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use gocompat::http::server::{
    read_all, Body, Ctx as CancelCtx, HandlerFuture, MaxBytes, Reply, Request, ResponseWriter,
};
use gocompat::http::{self, form, Answer, Header};
use gocompat::{base64, strconv, strings};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time::Instant;

use super::auth::{TokenHandler, TokenInfo};
use super::jsonrpc::{self, Id, Message, WireError};
use super::params::CallToolParams;
use super::server::{
    add_instant, check_request, extract_request_meta, unsupported_version_data, BoxFuture,
    Connection, Ctx, InitInfo, RequestExtra, Server, ServerSession, SessionState, WriteError,
    CODE_HEADER_MISMATCH, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST, CODE_METHOD_NOT_FOUND,
    CODE_MISSING_CLIENT_CAPABILITIES, CODE_UNSUPPORTED_PROTOCOL_VERSION, META_KEY_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS, V20250326, V20250618, V20260728,
};
use super::sse;

const PROTOCOL_VERSION_HEADER: &[u8] = b"Mcp-Protocol-Version";
const SESSION_ID_HEADER: &[u8] = b"Mcp-Session-Id";
const LAST_EVENT_ID_HEADER: &[u8] = b"Last-Event-ID";
/// E2: no session or stream id without the CSPRNG (Go's is fatal).
const RNG_FAILED: &str = "no random source for an id";

/// `DefaultStreamKeepAlive`.
pub const DEFAULT_STREAM_KEEP_ALIVE: Duration = Duration::from_secs(30);

/// `StreamableHTTPOptions` (the fields the gate sets).
#[derive(Debug, Clone)]
pub struct HandlerOptions {
    pub stateless: bool,
    /// `SessionTimeout` (None = none).
    pub session_timeout: Option<Duration>,
    /// `MaxRequestBodyBytes`.
    pub max_body: u64,
    /// `StreamKeepAlive` (None = off).
    pub keep_alive: Option<Duration>,
    /// Not go-sdk (mcp-gate Task 17W): called once per stream, with the
    /// stream's request, when one of its writes stalled past the
    /// listener's `write_stall` (the connection is closed), before the
    /// write is acknowledged to the session. None = nothing called.
    pub on_write_timeout: Option<OnWriteTimeout>,
    /// Not go-sdk (mcp-gate Task 17W fix 1): called once per POST that
    /// carries messages, before they reach the session; its value is kept
    /// with them (`RequestExtra::hold`) until the HTTP request and every
    /// handler of them have ended. None = nothing called.
    pub on_request: Option<OnRequest>,
}

/// [`HandlerOptions::on_write_timeout`].
#[derive(Clone)]
pub struct OnWriteTimeout(pub Arc<dyn Fn(&Request) + Send + Sync>);

impl std::fmt::Debug for OnWriteTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnWriteTimeout")
    }
}

/// [`HandlerOptions::on_request`]'s value.
pub type RequestHold = Box<dyn std::any::Any + Send + Sync>;

/// [`OnRequest`]'s function: a POST's request to its hold.
pub type OnRequestFn = Arc<dyn Fn(&Request) -> Option<RequestHold> + Send + Sync>;

/// [`HandlerOptions::on_request`].
#[derive(Clone)]
pub struct OnRequest(pub OnRequestFn);

impl std::fmt::Debug for OnRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnRequest")
    }
}

impl Default for HandlerOptions {
    fn default() -> Self {
        HandlerOptions {
            stateless: false,
            session_timeout: None,
            max_body: 4 << 20,
            keep_alive: Some(DEFAULT_STREAM_KEEP_ALIVE),
            on_write_timeout: None,
            on_request: None,
        }
    }
}

/// `getServer`.
pub type GetServer = Arc<dyn Fn(&Request) -> Option<Server> + Send + Sync>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn error(text: &str, code: u16) -> Reply {
    Reply::from(http::error(Header::new(), text.as_bytes(), code))
}

fn error_with(header: Header, text: &str, code: u16) -> Reply {
    Reply::from(http::error(header, text.as_bytes(), code))
}

/// `writeJSONRPCError(w, status, id, jerr)` on a writer whose header map
/// is `header`.
fn json_rpc_error(mut header: Header, status: u16, id: Id, e: WireError) -> Reply {
    header.set(b"Content-Type", b"application/json");
    let body = jsonrpc::encode(&Message::Response {
        id,
        result: None,
        error: Some(e),
    });
    Reply::from(Answer {
        status,
        header,
        body: http::Body::Plain(body),
    })
}

/// The end of an answer written through `body.writer()`: the handler
/// returns (status 0: no further `WriteHeader`; nothing written yet = Go's
/// implicit 200 with the header set so far).
fn streamed() -> Reply {
    Reply::from(Answer {
        status: 0,
        ..Answer::default()
    })
}

fn status_only(status: u16) -> Reply {
    Reply::from(Answer {
        status,
        header: Header::new(),
        body: http::Body::Plain(Vec::new()),
    })
}

/// `streamableAccepts`.
fn accepts(values: &[Vec<u8>]) -> (bool, bool) {
    let (mut json_ok, mut stream_ok) = (false, false);
    for v in values {
        for raw in strings::split(v, b",") {
            let token = strings::trim_space(raw);
            let (base, _, _) = strings::cut(token, b";");
            match strings::to_lower(strings::trim_space(base)).as_slice() {
                b"application/json" | b"application/*" => json_ok = true,
                b"text/event-stream" | b"text/*" => stream_ok = true,
                b"*/*" => {
                    json_ok = true;
                    stream_ok = true;
                }
                _ => {}
            }
        }
    }
    (json_ok, stream_ok)
}

/// `baseMediaType`.
pub(crate) fn base_media_type(v: &[u8]) -> Vec<u8> {
    match form::parse_media_type(v) {
        (m, None) => m,
        _ => Vec::new(),
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// ------------------------------------------------------------------ streams

enum Cmd {
    /// An SSE `message` event with this data.
    Event(Vec<u8>),
    /// `deliverLocked`'s override: a JSON body with this status.
    Override(u16, Vec<u8>),
}

/// The pump's answer to one queued write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ack {
    Written,
    Failed,
    /// Task 17W fix 1 (C-1): it failed because it stalled past the
    /// listener's `write_stall`.
    Stalled,
}

/// One queued write and its ack, boxed: tokio's bounded channel allocates
/// a block of 32 slots at creation whatever its capacity (1 here), so
/// unboxed every connected stream paid 32 × 48 bytes (perf
/// people_200x16).
type Queued = Box<(Cmd, oneshot::Sender<Ack>)>;

type CmdTx = mpsc::Sender<Queued>;

struct StreamState {
    /// The connected writer (`s.w`), as the HTTP handler's queue.
    tx: Option<CmdTx>,
    requests: HashSet<Id>,
    written: bool,
    /// `s.done`.
    done: Option<CancelCtx>,
}

struct Stream {
    id: String,
    st: tokio::sync::Mutex<StreamState>,
    is_listen: bool,
}

impl Stream {
    fn new(id: String, requests: HashSet<Id>, is_listen: bool) -> Arc<Stream> {
        Arc::new(Stream {
            id,
            is_listen,
            st: tokio::sync::Mutex::new(StreamState {
                tx: None,
                requests,
                written: false,
                done: None,
            }),
        })
    }
}

#[derive(Default)]
struct ConnState {
    streams: HashMap<String, Arc<Stream>>,
    request_streams: HashMap<Id, String>,
    is_done: bool,
}

/// `streamableServerConn`.
struct StreamConn {
    session_id: String,
    stateless: bool,
    keep_alive: Option<Duration>,
    state: Arc<Mutex<ConnState>>,
    done: CancelCtx,
}

impl StreamConn {
    fn new(session_id: String, stateless: bool, keep_alive: Option<Duration>) -> Arc<StreamConn> {
        let c = Arc::new(StreamConn {
            session_id,
            stateless,
            keep_alive,
            state: Arc::new(Mutex::new(ConnState::default())),
            done: CancelCtx::new(),
        });
        lock(&c.state).streams.insert(
            String::new(),
            Stream::new(String::new(), HashSet::new(), false),
        );
        c
    }
}

/// `extractErrorStatus`.
fn error_status(header_version: &str, msg: &Message) -> u16 {
    let Message::Response { error: Some(e), .. } = msg else {
        return 0;
    };
    if e.code == CODE_UNSUPPORTED_PROTOCOL_VERSION {
        return 400;
    }
    if header_version < V20260728 {
        return 0;
    }
    match e.code {
        CODE_METHOD_NOT_FOUND => 404,
        CODE_INVALID_PARAMS | CODE_MISSING_CLIENT_CAPABILITIES => 400,
        _ => 0,
    }
}

impl Connection for StreamConn {
    fn write(&self, ctx: Ctx, msg: Message) -> BoxFuture<Result<(), WriteError>> {
        let data = jsonrpc::encode(&msg);
        let is_call = matches!(&msg, Message::Request { id, .. } if id.is_valid());
        if is_call && (self.stateless || self.session_id.is_empty()) {
            return Box::pin(async {
                Err(WriteError::rejected(
                    "rejected by transport: stateless servers cannot make requests",
                ))
            });
        }
        let (related, response_to) = match &msg {
            Message::Response { id, .. } => (id.clone(), id.clone()),
            Message::Request { .. } => (ctx.request_id.clone(), Id::None),
        };
        let (stream, closed) = {
            let mut st = lock(&self.state);
            let s = if related.is_valid() {
                st.request_streams
                    .get(&related)
                    .and_then(|sid| st.streams.get(sid))
                    .cloned()
            } else {
                st.streams
                    .values()
                    .find(|s| s.is_listen)
                    .cloned()
                    .or_else(|| st.streams.get("").cloned())
            };
            if response_to.is_valid() {
                st.request_streams.remove(&response_to);
            }
            (s, st.is_done)
        };
        let override_status = error_status(&ctx.header_version, &msg);
        let state = self.state.clone();
        Box::pin(async move {
            let Some(s) = stream else {
                return Err(WriteError::rejected(
                    "rejected by transport: write to closed stream",
                ));
            };
            if closed {
                // Not ErrRejected: it breaks the connection (writeErr).
                return Err(WriteError::broken("session is closed"));
            }
            let mut g = s.st.lock().await;
            if response_to.is_valid() {
                g.requests.remove(&response_to);
            }
            // deliverLocked: `done` first, and Write drops a done stream
            // whatever the delivery gave (a client gone mid-call leaves
            // no stream behind).
            let done = g.requests.is_empty() && !s.id.is_empty();
            let Some(tx) = g.tx.clone() else {
                if done {
                    if let Some(d) = g.done.take() {
                        d.cancel();
                    }
                    lock(&state).streams.remove(&s.id);
                }
                return Err(WriteError::rejected(
                    "rejected by transport: undelivered message: stream not connected or already closed",
                ));
            };
            let cmd = if override_status != 0 && !g.written {
                Cmd::Override(override_status, data)
            } else {
                g.written = true;
                Cmd::Event(data)
            };
            let (ack_tx, ack_rx) = oneshot::channel();
            let ack = if tx.send(Box::new((cmd, ack_tx))).await.is_ok() {
                ack_rx.await.unwrap_or(Ack::Failed)
            } else {
                Ack::Failed
            };
            if done {
                if let Some(d) = g.done.take() {
                    d.cancel();
                }
                lock(&state).streams.remove(&s.id);
            }
            const FAILED: &str = "rejected by transport: undelivered message: write failed";
            match ack {
                Ack::Written => Ok(()),
                Ack::Failed => Err(WriteError::rejected(FAILED)),
                Ack::Stalled => Err(WriteError::stalled(FAILED)),
            }
        })
    }

    fn session_id(&self) -> String {
        self.session_id.clone()
    }

    fn supports_protocol_version(&self, v: &str) -> bool {
        if v >= V20260728 {
            return self.stateless && SUPPORTED_PROTOCOL_VERSIONS.contains(&v);
        }
        SUPPORTED_PROTOCOL_VERSIONS.contains(&v)
    }

    fn close(&self) {
        let mut st = lock(&self.state);
        if !st.is_done {
            st.is_done = true;
            self.done.cancel();
        }
    }
}

/// The HTTP side of a connected stream: writes what the session sends
/// (in order, flushing each event), the keepalive comment, until the
/// stream is done, the session closes or the client goes.
/// A stream's keepalive: the period (`StreamKeepAlive`) and whether it
/// waits for the stream's first write (a listen stream's acknowledgement).
#[derive(Clone, Copy)]
struct KeepAlive {
    every: Option<Duration>,
    wait_commit: bool,
}

#[allow(clippy::too_many_arguments)]
async fn pump(
    w: &mut ResponseWriter<'_>,
    req: &Request,
    stream: &Arc<Stream>,
    mut rx: mpsc::Receiver<Queued>,
    done: &CancelCtx,
    conn_done: &CancelCtx,
    ka: KeepAlive,
    on_wt: Option<&OnWriteTimeout>,
) {
    // Task 17W: the first stalled write calls the hook, before its ack.
    let mut stalled = false;
    let mut check_stall = |w: &ResponseWriter<'_>| {
        if !stalled && w.write_timed_out() {
            stalled = true;
            if let Some(h) = on_wt {
                (h.0)(req);
            }
        }
    };
    let keep_alive = ka.every;
    let mut last_write: Option<Instant> = None;
    let mut ka_at = keep_alive
        .filter(|_| !ka.wait_commit)
        .map(|d| add_instant(Instant::now(), d));
    loop {
        let ka = async {
            match ka_at {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            cmd = rx.recv() => {
                let Some(cmd) = cmd else { break };
                let (cmd, ack) = *cmd;
                let ok = match cmd {
                    Cmd::Event(data) => {
                        let mut b = Vec::new();
                        sse::write_event(&mut b, &sse::Event { name: b"message".to_vec(), data, ..sse::Event::default() });
                        let ok = w.write(&b).await.is_ok();
                        let _ = w.flush().await;
                        ok
                    }
                    Cmd::Override(status, data) => {
                        w.header().set(b"Content-Type", b"application/json");
                        w.header().del(b"X-Accel-Buffering");
                        w.write_header(status).await;
                        w.write(&data).await.is_ok()
                    }
                };
                check_stall(w);
                // A stalled flush after a buffered write fails it too.
                let res = if w.write_timed_out() {
                    Ack::Stalled
                } else if ok {
                    Ack::Written
                } else {
                    Ack::Failed
                };
                let ok = res == Ack::Written;
                let now = Instant::now();
                if last_write.is_none() {
                    if let Some(d) = keep_alive {
                        if ka_at.is_none() {
                            ka_at = Some(add_instant(now, d));
                        }
                    }
                }
                last_write = Some(now);
                let _ = ack.send(res);
                if !ok {
                    break;
                }
            }
            () = ka => {
                let Some(d) = keep_alive else { break };
                if let Some(lw) = last_write {
                    let next = add_instant(lw, d);
                    if next > Instant::now() {
                        ka_at = Some(next);
                        continue;
                    }
                }
                // Skipped while a write holds the stream (that write counts).
                if let Ok(mut g) = stream.st.try_lock() {
                    if g.tx.is_none() {
                        break;
                    }
                    let ok = w.write(b":\n\n").await.is_ok();
                    if ok {
                        let _ = w.flush().await;
                        check_stall(w);
                        g.written = true;
                        last_write = Some(Instant::now());
                    } else {
                        check_stall(w);
                        if let Some(dn) = g.done.take() {
                            dn.cancel();
                        }
                        break;
                    }
                }
                ka_at = Some(add_instant(Instant::now(), d));
            }
            () = done.done() => break,
            () = conn_done.done() => break,
            () = req.client_gone() => break,
        }
    }
}

// ----------------------------------------------------------------- handler

struct SessionInfo {
    session: Arc<ServerSession>,
    conn: Arc<StreamConn>,
    user_id: String,
    timer: Mutex<Timer>,
    timer_wake: Notify,
}

struct Timer {
    /// None = stopped for good.
    on: bool,
    refs: i64,
    deadline: Option<Instant>,
}

impl SessionInfo {
    fn start_post(&self, timeout: Option<Duration>) {
        if timeout.is_none() {
            return;
        }
        let mut t = lock(&self.timer);
        if !t.on {
            return;
        }
        if t.refs == 0 {
            t.deadline = None;
        }
        t.refs = t.refs.saturating_add(1);
    }

    fn end_post(&self, timeout: Option<Duration>) {
        let Some(d) = timeout else { return };
        let mut t = lock(&self.timer);
        if !t.on {
            return;
        }
        t.refs = t.refs.saturating_sub(1);
        if t.refs == 0 {
            t.deadline = Some(add_instant(Instant::now(), d));
            self.timer_wake.notify_one();
        }
    }

    fn stop_timer(&self) {
        let mut t = lock(&self.timer);
        t.on = false;
        t.deadline = None;
        self.timer_wake.notify_one();
    }
}

struct HandlerInner {
    get_server: GetServer,
    opts: HandlerOptions,
    sessions: Mutex<HashMap<String, Arc<SessionInfo>>>,
}

/// `*StreamableHTTPHandler`.
#[derive(Clone)]
pub struct Handler {
    inner: Arc<HandlerInner>,
}

/// A held body: Go's `io.ReadAll(req.Body)` outcome.
enum BodyRead {
    Ok(Vec<u8>),
    TooLarge(u64),
    Failed(String),
}

async fn read_body(body: &mut Body<'_>, max: u64) -> BodyRead {
    // The gate's own replaced body (`r.Body = bytes.NewReader(b)`) within
    // the limit: the bytes this read would return, without a copy (round 5).
    if let Some(mut b) = body.take_replaced_within(max) {
        return BodyRead::Ok(std::mem::take(&mut *b));
    }
    let mut r = MaxBytes::new(body, max);
    let (mut data, err) = read_all(&mut r).await;
    match err {
        // Moved out, not copied (round 5).
        None => BodyRead::Ok(std::mem::take(&mut *data)),
        Some(e) => {
            let text = e.to_string();
            if text == gocompat::http::io::MAX_BYTES_ERROR {
                BodyRead::TooLarge(r.limit())
            } else {
                BodyRead::Failed(text)
            }
        }
    }
}

/// What a POST carries, once read and checked.
struct Post {
    incoming: Vec<Message>,
    calls: HashSet<Id>,
    is_initialize: bool,
    is_listen: bool,
    effective_version: String,
}

impl Handler {
    /// `NewStreamableHTTPHandler(getServer, opts)`.
    pub fn new(get_server: GetServer, opts: HandlerOptions) -> Handler {
        Handler {
            inner: Arc::new(HandlerInner {
                get_server,
                opts,
                sessions: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// The live sessions' ids.
    pub fn session_ids(&self) -> Vec<String> {
        lock(&self.inner.sessions).keys().cloned().collect()
    }

    /// The session of an id.
    pub fn session(&self, id: &str) -> Option<Arc<ServerSession>> {
        lock(&self.inner.sessions)
            .get(id)
            .map(|i| i.session.clone())
    }

    /// A session's open streams and in-flight request routes (the
    /// standalone stream `""` counts as one), for tests.
    pub fn open_streams(&self, id: &str) -> Option<(usize, usize)> {
        let conn = lock(&self.inner.sessions).get(id).map(|i| i.conn.clone())?;
        let st = lock(&conn.state);
        Some((st.streams.len(), st.request_streams.len()))
    }

    /// `closeAll`.
    pub async fn close_all(&self) {
        let all: Vec<_> = lock(&self.inner.sessions).drain().map(|(_, v)| v).collect();
        for s in all {
            s.session.close().await;
        }
    }

    /// `ServeHTTP(w, r)` with `TokenInfoFromContext(r) = token`.
    pub async fn serve(
        &self,
        req: &Request,
        body: &mut Body<'_>,
        token: Option<Arc<TokenInfo>>,
    ) -> Reply {
        let header_version = lossy(req.header.get(PROTOCOL_VERSION_HEADER));
        if self.inner.opts.stateless {
            self.serve_stateless(req, body, token, header_version).await
        } else {
            match req.method.as_slice() {
                b"GET" => self.serve_get(req, body, token, header_version).await,
                b"POST" => {
                    self.serve_stateful_post(req, body, token, header_version)
                        .await
                }
                b"DELETE" => self.serve_delete(req, token, header_version).await,
                _ => {
                    let mut h = Header::new();
                    h.set(b"Allow", b"GET, POST, DELETE");
                    error_with(h, "Method Not Allowed", 405)
                }
            }
        }
    }

    /// `validateProtocolVersion`.
    fn check_version(&self, v: &str, server: Option<&Server>) -> Option<Reply> {
        let supported: Vec<String> = match server {
            Some(s) => s.protocol_versions().to_vec(),
            None => SUPPORTED_PROTOCOL_VERSIONS
                .iter()
                .map(|v| (*v).to_string())
                .collect(),
        };
        if !v.is_empty() && !supported.iter().any(|s| s == v) && v < V20260728 {
            return Some(error(
                &format!(
                    "Bad Request: Unsupported protocol version (supported versions: {})",
                    supported.join(",")
                ),
                400,
            ));
        }
        None
    }

    fn lookup(&self, id: &[u8], token: &Option<Arc<TokenInfo>>) -> Result<Arc<SessionInfo>, Reply> {
        let info = lock(&self.inner.sessions).get(&lossy(id)).cloned();
        let Some(info) = info else {
            return Err(error("session not found", 404));
        };
        if !info.user_id.is_empty() {
            let ok = token.as_ref().is_some_and(|t| t.user_id == info.user_id);
            if !ok {
                return Err(error("session user mismatch", 403));
            }
        }
        Ok(info)
    }

    async fn serve_stateless(
        &self,
        req: &Request,
        body: &mut Body<'_>,
        token: Option<Arc<TokenInfo>>,
        header_version: String,
    ) -> Reply {
        if req.method != b"POST" {
            let mut h = Header::new();
            h.set(b"Allow", b"POST");
            return error_with(h, "Method Not Allowed", 405);
        }
        if base_media_type(req.header.get(b"Content-Type")) != b"application/json" {
            return error("Content-Type must be 'application/json'", 415);
        }
        let (j, s) = accepts(req.header.values(b"Accept"));
        if !j || !s {
            return error(
                "Accept must contain both 'application/json' and 'text/event-stream'",
                400,
            );
        }
        let server = (self.inner.get_server)(req);
        if let Some(r) = self.check_version(&header_version, server.as_ref()) {
            return r;
        }
        let Some(server) = server else {
            return error("no server available", 400);
        };
        let data = match read_body(body, self.inner.opts.max_body).await {
            BodyRead::Ok(d) => d,
            BodyRead::TooLarge(n) => {
                return error(&format!("request body exceeds {n} bytes"), 413);
            }
            BodyRead::Failed(t) => return error(&format!("failed to read body: {t}"), 400),
        };
        let (state, uses_new, is_listen) = ephemeral_state(&header_version, &data);
        let conn = StreamConn::new(String::new(), true, self.inner.opts.keep_alive);
        let session = server.connect(conn.clone(), Some(state), None);
        let propagate = uses_new && is_listen;
        let reply = self
            .serve_post(
                req,
                body,
                Some(data),
                token,
                header_version,
                &conn,
                &session,
                &server,
                propagate,
            )
            .await;
        session.close().await;
        reply
    }

    async fn serve_get(
        &self,
        req: &Request,
        body: &mut Body<'_>,
        token: Option<Arc<TokenInfo>>,
        header_version: String,
    ) -> Reply {
        let _ = token.as_ref();
        if !accepts(req.header.values(b"Accept")).1 {
            return error(
                "Accept must contain 'text/event-stream' for GET requests",
                400,
            );
        }
        let sid = req.header.get(SESSION_ID_HEADER);
        if sid.is_empty() {
            return error("Bad Request: GET requires an Mcp-Session-Id header", 400);
        }
        let info = match self.lookup(sid, &token) {
            Ok(i) => i,
            Err(r) => return r,
        };
        let server = info.session_server();
        if let Some(r) = self.check_version(&header_version, server.as_ref()) {
            return r;
        }
        if !req.header.values(LAST_EVENT_ID_HEADER).is_empty() {
            let eid = req.header.get(LAST_EVENT_ID_HEADER);
            if sse::parse_event_id(&lossy(eid)).is_none() {
                return error(
                    &format!("malformed Last-Event-ID {}", strconv::quote_bytes(eid)),
                    400,
                );
            }
            return error("stream replay unsupported", 400);
        }
        let conn = info.conn.clone();
        let stream = lock(&conn.state).streams.get("").cloned();
        let (stream, temp) = match stream {
            Some(s) => (s, false),
            None => {
                let s = Stream::new(String::new(), HashSet::new(), false);
                lock(&conn.state).streams.insert(String::new(), s.clone());
                (s, true)
            }
        };
        let (tx, rx) = mpsc::channel(1);
        let done = CancelCtx::new();
        {
            let mut g = stream.st.lock().await;
            if !temp && g.tx.is_some() {
                return error("stream ID conflicts with ongoing stream", 409);
            }
            if !temp {
                g.tx = Some(tx);
                g.done = Some(done.clone());
                g.written = false;
            }
        }
        let mut w = body.writer();
        w.header().set(b"Cache-Control", b"no-cache, no-transform");
        w.header().set(b"Content-Type", b"text/event-stream");
        w.header().set(b"Connection", b"keep-alive");
        w.write_header(200).await;
        let _ = w.write(b": ok\n\n").await;
        let _ = w.flush().await;
        if temp {
            lock(&conn.state).streams.remove("");
            return streamed();
        }
        let ka = KeepAlive {
            every: None,
            wait_commit: false,
        };
        let on_wt = self.inner.opts.on_write_timeout.as_ref();
        pump(&mut w, req, &stream, rx, &done, &conn.done, ka, on_wt).await;
        let mut g = stream.st.lock().await;
        g.tx = None;
        g.done = None;
        g.written = false;
        streamed()
    }

    async fn serve_delete(
        &self,
        req: &Request,
        token: Option<Arc<TokenInfo>>,
        header_version: String,
    ) -> Reply {
        let sid = req.header.get(SESSION_ID_HEADER);
        if sid.is_empty() {
            return error("Bad Request: DELETE requires an Mcp-Session-Id header", 400);
        }
        let info = match self.lookup(sid, &token) {
            Ok(i) => i,
            Err(r) => return r,
        };
        if let Some(r) = self.check_version(&header_version, info.session_server().as_ref()) {
            return r;
        }
        info.session.close().await;
        status_only(204)
    }

    async fn serve_stateful_post(
        &self,
        req: &Request,
        body: &mut Body<'_>,
        token: Option<Arc<TokenInfo>>,
        header_version: String,
    ) -> Reply {
        if base_media_type(req.header.get(b"Content-Type")) != b"application/json" {
            return error("Content-Type must be 'application/json'", 415);
        }
        let (j, s) = accepts(req.header.values(b"Accept"));
        if !j || !s {
            return error(
                "Accept must contain both 'application/json' and 'text/event-stream'",
                400,
            );
        }
        let timeout = self.inner.opts.session_timeout;
        let sid = req.header.get(SESSION_ID_HEADER).to_vec();
        if !sid.is_empty() {
            let info = match self.lookup(&sid, &token) {
                Ok(i) => i,
                Err(r) => return r,
            };
            let server = info.session_server();
            if let Some(r) = self.check_version(&header_version, server.as_ref()) {
                return r;
            }
            let Some(server) = server else {
                return error("transport not connected", 500);
            };
            info.start_post(timeout);
            let r = self
                .serve_post(
                    req,
                    body,
                    None,
                    token,
                    header_version,
                    &info.conn,
                    &info.session,
                    &server,
                    false,
                )
                .await;
            info.end_post(timeout);
            return r;
        }
        let server = (self.inner.get_server)(req);
        if let Some(r) = self.check_version(&header_version, server.as_ref()) {
            return r;
        }
        let Some(server) = server else {
            return error("no server available", 400);
        };
        let Ok(session_id) = server.new_session_id() else {
            return error(RNG_FAILED, 503);
        };
        let conn = StreamConn::new(session_id.clone(), false, self.inner.opts.keep_alive);
        let weak = Arc::downgrade(&self.inner);
        let key = session_id.clone();
        let on_close: Box<dyn FnOnce() + Send> = Box::new(move || {
            if let Some(h) = weak.upgrade() {
                if let Some(info) = lock(&h.sessions).remove(&key) {
                    info.stop_timer();
                }
            }
        });
        let session = server.connect(conn.clone(), None, Some(on_close));
        let user_id = token
            .as_ref()
            .map(|t| t.user_id.clone())
            .unwrap_or_default();
        let info = Arc::new(SessionInfo {
            session: session.clone(),
            conn: conn.clone(),
            user_id,
            timer: Mutex::new(Timer {
                on: timeout.is_some(),
                refs: 0,
                deadline: timeout.map(|d| add_instant(Instant::now(), d)),
            }),
            timer_wake: Notify::new(),
        });
        if timeout.is_some() {
            let w = Arc::downgrade(&info);
            tokio::spawn(session_timer(w));
        }
        lock(&self.inner.sessions).insert(session_id, info.clone());
        info.start_post(timeout);
        let r = self
            .serve_post(
                req,
                body,
                None,
                token,
                header_version,
                &conn,
                &session,
                &server,
                false,
            )
            .await;
        info.end_post(timeout);
        if session.initialize_params().is_none() {
            session.close().await;
        }
        r
    }

    /// `streamableServerConn.servePOST`.
    #[allow(clippy::too_many_arguments)]
    async fn serve_post(
        &self,
        req: &Request,
        body: &mut Body<'_>,
        read: Option<Vec<u8>>,
        token: Option<Arc<TokenInfo>>,
        header_version: String,
        conn: &Arc<StreamConn>,
        session: &Arc<ServerSession>,
        server: &Server,
        propagate: bool,
    ) -> Reply {
        if !req.header.values(LAST_EVENT_ID_HEADER).is_empty() {
            return error("can't send Last-Event-ID for POST request", 400);
        }
        // Zeroed wherever it drops, a refusal's early return included, as
        // the gate's own read of it was (it may be that buffer, handed
        // over by `read_body`; round 5).
        let data = zeroize::Zeroizing::new(match read {
            Some(d) => d,
            None => match read_body(body, self.inner.opts.max_body).await {
                BodyRead::Ok(d) => d,
                BodyRead::TooLarge(n) => {
                    return error(&format!("request body exceeds {n} bytes"), 413);
                }
                BodyRead::Failed(_) => return error("failed to read body", 400),
            },
        });
        let post = match self.check_post(req, &data, &header_version, conn, server) {
            Ok(p) => p,
            Err(r) => return r,
        };
        // Decoded: the body's bytes aren't needed while the call runs
        // (round 5; Go's are garbage from here), so they are zeroed and
        // freed now.
        drop(data);
        let extra = Arc::new(RequestExtra {
            token_info: token,
            header: req.header.clone(),
            hold: self.inner.opts.on_request.as_ref().and_then(|h| (h.0)(req)),
        });
        let base = Ctx {
            cancel: if propagate {
                req.ctx.child()
            } else {
                CancelCtx::new()
            },
            request_id: Id::None,
            header_version: header_version.clone(),
            log_level: String::new(),
            keep: Default::default(),
        };
        if post.calls.is_empty() {
            for m in post.incoming {
                if !session.deliver(m, Some(extra.clone()), base.clone()).await {
                    return error("session is closing", 404);
                }
            }
            return status_only(202);
        }
        let Ok(stream_id) = super::server::rand_text() else {
            return error(RNG_FAILED, 503);
        };
        let stream = Stream::new(stream_id.clone(), post.calls.clone(), post.is_listen);
        let mut preset = Header::new();
        preset.set(b"Cache-Control", b"no-cache, no-transform");
        preset.set(b"Content-Type", b"text/event-stream");
        preset.set(b"Connection", b"keep-alive");
        preset.set(b"X-Accel-Buffering", b"no");
        if !conn.session_id.is_empty() && post.is_initialize {
            preset.set(SESSION_ID_HEADER, conn.session_id.as_bytes());
        }
        let (tx, rx) = mpsc::channel(1);
        let done = CancelCtx::new();
        {
            let mut g = stream.st.lock().await;
            g.tx = Some(tx);
            g.done = Some(done.clone());
        }
        {
            let mut st = lock(&conn.state);
            // Go ranges over its calls map (random order: with several
            // ids in flight the one named is any of them, D3); the
            // first in message order is one of Go's outcomes.
            let ids = post.incoming.iter().filter_map(|m| match m {
                Message::Request { id, .. } if id.is_valid() => Some(id),
                _ => None,
            });
            for id in ids {
                if st.request_streams.contains_key(id) {
                    drop(st);
                    return json_rpc_error(
                        preset,
                        400,
                        id.clone(),
                        WireError {
                            code: CODE_INVALID_REQUEST,
                            message: format!("duplicate in-flight request ID {}", id_raw_text(id)),
                            data: None,
                        },
                    );
                }
            }
            st.streams.insert(stream_id.clone(), stream.clone());
            for id in &post.calls {
                st.request_streams.insert(id.clone(), stream_id.clone());
            }
        }
        let mut w = body.writer();
        for (k, vs) in preset.iter() {
            for v in vs {
                w.header().add(k, v);
            }
        }
        let _ = post.effective_version;
        let mut pushed = true;
        for m in post.incoming {
            if !session.deliver(m, Some(extra.clone()), base.clone()).await {
                pushed = false;
                break;
            }
        }
        if pushed {
            pump(
                &mut w,
                req,
                &stream,
                rx,
                &done,
                &conn.done,
                KeepAlive {
                    every: conn.keep_alive,
                    wait_commit: post.is_listen,
                },
                self.inner.opts.on_write_timeout.as_ref(),
            )
            .await;
        }
        // stream.release().
        let mut g = stream.st.lock().await;
        g.tx = None;
        g.done = None;
        drop(g);
        // Only a propagated context ends with the request (Go's
        // r.Context()); otherwise the handlers run to completion, as
        // go-sdk's detached context does, and their late answers drop
        // the stream in `write`.
        if propagate {
            base.cancel.cancel();
        }
        streamed()
    }

    /// `servePOST`'s checks before anything is handed to the session.
    fn check_post(
        &self,
        req: &Request,
        data: &[u8],
        header_version: &str,
        conn: &Arc<StreamConn>,
        server: &Server,
    ) -> Result<Post, Reply> {
        if data.is_empty() {
            return Err(error("POST requires a non-empty body", 400));
        }
        let (incoming, is_batch) = jsonrpc::read_batch(data)
            .map_err(|e| error(&format!("malformed payload: {}", e.text()), 400))?;
        let version = if header_version.is_empty() {
            V20250326.to_string()
        } else {
            header_version.to_string()
        };
        if is_batch && version.as_str() >= V20250618 {
            return Err(error(
                &format!(
                    "JSON-RPC batching is not supported in {V20250618} and later (request version: {version})"
                ),
                400,
            ));
        }
        let mut post = Post {
            incoming: Vec::new(),
            calls: HashSet::new(),
            is_initialize: false,
            is_listen: false,
            effective_version: version.clone(),
        };
        let mut init_version = String::new();
        for msg in &incoming {
            let Message::Request { id, method, params } = msg else {
                continue;
            };
            let is_call = id.is_valid();
            if let Err(e) = check_request(method, is_call, params.as_deref()) {
                if version.as_str() >= V20260728 && e.not_handled && is_call {
                    return Err(json_rpc_error(
                        Header::new(),
                        404,
                        id.clone(),
                        WireError {
                            code: CODE_METHOD_NOT_FOUND,
                            message: e.message,
                            data: None,
                        },
                    ));
                }
                return Err(error(&e.message, 400));
            }
            if method == "initialize" {
                post.is_initialize = true;
                let mut p = super::params::InitializeParams::default();
                if super::protocol::sdk_unmarshal(params.as_deref().unwrap_or_default(), &mut p)
                    .is_ok()
                {
                    init_version = p.protocol_version;
                }
            }
            if method == "subscriptions/listen" {
                post.is_listen = true;
            }
            let meta_version = extract_request_meta(params.as_deref())
                .and_then(|m| match m.get(META_KEY_PROTOCOL_VERSION).map(|v| &v.0) {
                    Some(gocompat::json::Value::String(s)) => Some(s.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            if (is_call && version.as_str() >= V20260728) || !meta_version.is_empty() {
                if !conn.stateless && method != "server/discover" {
                    let legacy: Vec<String> = server
                        .protocol_versions()
                        .iter()
                        .filter(|v| v.as_str() < V20260728)
                        .cloned()
                        .collect();
                    return Err(json_rpc_error(
                        Header::new(),
                        400,
                        id.clone(),
                        WireError {
                            code: CODE_UNSUPPORTED_PROTOCOL_VERSION,
                            message: format!(
                                "protocol version {} is not supported by this server",
                                strconv::quote(&version)
                            ),
                            data: Some(unsupported_version_data(&legacy, Some(&version))),
                        },
                    ));
                }
                if header_version.is_empty() {
                    return Err(json_rpc_error(
                        Header::new(),
                        400,
                        id.clone(),
                        WireError {
                            code: CODE_HEADER_MISMATCH,
                            message: format!(
                                "Mcp-Protocol-Version header is required for requests carrying {}",
                                strconv::quote(META_KEY_PROTOCOL_VERSION)
                            ),
                            data: None,
                        },
                    ));
                }
                if meta_version.is_empty() {
                    return Err(json_rpc_error(
                        Header::new(),
                        400,
                        id.clone(),
                        WireError {
                            code: CODE_INVALID_PARAMS,
                            message: format!(
                                "missing or invalid _meta field {}",
                                strconv::quote(META_KEY_PROTOCOL_VERSION)
                            ),
                            data: None,
                        },
                    ));
                }
                if header_version != meta_version {
                    return Err(json_rpc_error(
                        Header::new(),
                        400,
                        id.clone(),
                        WireError {
                            code: CODE_HEADER_MISMATCH,
                            message: format!(
                                "Mcp-Protocol-Version header {} does not match request {} {}",
                                strconv::quote(header_version),
                                META_KEY_PROTOCOL_VERSION,
                                strconv::quote(&meta_version)
                            ),
                            data: None,
                        },
                    ));
                }
            }
            if is_call {
                post.calls.insert(id.clone());
            }
        }
        if !is_batch && incoming.len() == 1 {
            if let Some(msg) = incoming.first() {
                if let Err(text) = validate_mcp_headers(&req.header, msg, server) {
                    let id = match msg {
                        Message::Request { id, .. } => id.clone(),
                        Message::Response { .. } => Id::None,
                    };
                    return Err(json_rpc_error(
                        Header::new(),
                        400,
                        id,
                        WireError {
                            code: CODE_HEADER_MISMATCH,
                            message: text,
                            data: None,
                        },
                    ));
                }
            }
        }
        if post.is_initialize && !init_version.is_empty() {
            post.effective_version = init_version;
        }
        post.incoming = incoming;
        Ok(post)
    }
}

impl SessionInfo {
    fn session_server(&self) -> Option<Server> {
        self.session.server_handle()
    }
}

async fn session_timer(info: std::sync::Weak<SessionInfo>) {
    loop {
        let Some(i) = info.upgrade() else { return };
        let (on, deadline) = {
            let t = lock(&i.timer);
            (t.on, t.deadline)
        };
        if !on {
            return;
        }
        let wake = i.timer_wake.notified();
        match deadline {
            Some(d) if d <= Instant::now() => {
                let s = i.session.clone();
                drop(wake);
                drop(i);
                s.close().await;
                return;
            }
            Some(d) => {
                tokio::select! {
                    () = tokio::time::sleep_until(d) => {}
                    () = wake => {}
                }
            }
            None => wake.await,
        }
    }
}

/// `%v` of `id.Raw()`.
fn id_raw_text(id: &Id) -> String {
    match id {
        Id::None => "<nil>".to_string(),
        Id::Str(s) => s.clone(),
        Id::Int(n) => n.to_string(),
    }
}

/// `ephemeralConnectOpts`'s state.
fn ephemeral_state(header_version: &str, body: &[u8]) -> (SessionState, bool, bool) {
    let version = if header_version.is_empty() {
        V20250326
    } else {
        header_version
    };
    let (mut has_init, mut has_initd, mut uses_new, mut is_listen) = (false, false, false, false);
    if let Ok((msgs, _)) = jsonrpc::read_batch(body) {
        for m in msgs {
            if let Message::Request { method, .. } = m {
                match method.as_str() {
                    "initialize" => has_init = true,
                    "notifications/initialized" => has_initd = true,
                    "subscriptions/listen" => is_listen = true,
                    _ => {}
                }
                if version >= V20260728 {
                    uses_new = true;
                }
            }
        }
    }
    let mut st = SessionState::default();
    if !has_init && !uses_new {
        st.initialize_params = Some(InitInfo {
            protocol_version: version.to_string(),
            ..InitInfo::default()
        });
        st.negotiated_version = version.to_string();
    }
    if !has_initd && !uses_new {
        st.initialized = true;
    }
    if !uses_new {
        st.log_level = "info".to_string();
    }
    (st, uses_new, is_listen)
}

// ------------------------------------------------- the standard headers

/// `singletonHeader`.
fn singleton<'h>(h: &'h Header, name: &str) -> Result<Option<&'h [u8]>, String> {
    let vs = h.values(name.as_bytes());
    match vs {
        [] => Ok(None),
        [v] => Ok(Some(v.as_slice())),
        _ => Err(format!(
            "header mismatch: {name} header must not be repeated"
        )),
    }
}

/// `decodeHeaderValue`.
fn decode_header_value(v: &[u8]) -> Option<Vec<u8>> {
    if let Some(rest) = v.strip_prefix(b"=?base64?") {
        if let Some(enc) = rest.strip_suffix(b"?=") {
            return base64::std_decode(enc).ok();
        }
    }
    Some(v.to_vec())
}

/// `validateMcpHeaders` (2026-07-28 and later).
fn validate_mcp_headers(h: &Header, msg: &Message, server: &Server) -> Result<(), String> {
    let v = singleton(h, "Mcp-Protocol-Version")?.unwrap_or_default();
    if v.is_empty() || v < V20260728.as_bytes() {
        return Ok(());
    }
    let Message::Request { id, method, params } = msg else {
        return Ok(());
    };
    let m = singleton(h, "Mcp-Method")?.unwrap_or_default();
    if m.is_empty() {
        if !id.is_valid() {
            return Ok(());
        }
        return Err("missing required Mcp-Method header".to_string());
    }
    if m != method.as_bytes() {
        return Err(format!(
            "header mismatch: Mcp-Method header value '{}' does not match body value '{method}'",
            lossy(m)
        ));
    }
    let mut name_in_body = String::new();
    if matches!(
        method.as_str(),
        "tools/call" | "resources/read" | "prompts/get"
    ) {
        let Some(n) = singleton(h, "Mcp-Name")? else {
            return Err(format!(
                "missing required Mcp-Name header for method {}",
                strconv::quote(method)
            ));
        };
        let Some(decoded) = decode_header_value(n) else {
            return Err(
                "header mismatch: Mcp-Name header contains invalid Base64 encoding".to_string(),
            );
        };
        let Some(body_name) = extract_name(method, params.as_deref().unwrap_or_default()) else {
            return Err(format!(
                "failed to extract name from parameters for method {}",
                strconv::quote(method)
            ));
        };
        if decoded != body_name.as_bytes() {
            return Err(format!(
                "header mismatch: Mcp-Name header value '{}' does not match body value '{body_name}'",
                lossy(&decoded)
            ));
        }
        name_in_body = body_name;
    }
    if method == "tools/call" {
        if let Some(tool) = server.tool_json(&name_in_body) {
            validate_param_headers(h, params.as_deref().unwrap_or_default(), &tool)?;
        }
    }
    Ok(())
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct NameProbe: "mcp.ReadResourceParams", "ReadResourceParams" {
        meta: gocompat::json::GoMap<gocompat::json::Any> => "_meta,omitempty",
        uri: String => "uri",
    }
}

/// `extractName`.
fn extract_name(method: &str, params: &[u8]) -> Option<String> {
    match method {
        "tools/call" => {
            let mut p = CallToolParams::default();
            super::protocol::sdk_unmarshal(params, &mut p)
                .ok()
                .map(|_| p.name)
        }
        "prompts/get" => {
            let mut p = super::params::GetPromptParams::default();
            super::protocol::sdk_unmarshal(params, &mut p)
                .ok()
                .map(|_| p.name)
        }
        "resources/read" => {
            let mut p = NameProbe::default();
            super::protocol::sdk_unmarshal(params, &mut p)
                .ok()
                .map(|_| p.uri)
        }
        _ => None,
    }
}

/// `validateParamHeaders`.
fn validate_param_headers(h: &Header, params: &[u8], tool_json: &[u8]) -> Result<(), String> {
    use gocompat::json::{Any, Value};
    let mut tool = Any::default();
    if gocompat::json::unmarshal_bytes(tool_json, &mut tool).is_err() {
        return Ok(());
    }
    let bindings = tool
        .0
        .get("inputSchema")
        .map(super::server::header_bindings)
        .unwrap_or_default();
    if bindings.is_empty() {
        return Ok(());
    }
    let mut args = Any::default();
    if super::protocol::sdk_unmarshal(params, &mut args).is_err() {
        return Ok(());
    }
    let arguments = match args.0.get("arguments") {
        Some(Value::Object(_)) | None | Some(Value::Null) => args.0.get("arguments"),
        Some(_) => return Ok(()),
    };
    for (path, header) in bindings {
        let full = format!("Mcp-Param-{header}");
        let present = singleton(h, &full)?;
        let joined = path.join(".");
        let arg = lookup_argument(arguments, &path);
        let Some(arg) = arg.filter(|a| !a.is_null()) else {
            if present.is_some() {
                return Err(format!(
                    "header mismatch: unexpected {full} header for absent or null parameter {}",
                    strconv::quote(&joined)
                ));
            }
            continue;
        };
        let Some(hv) = present else {
            return Err(format!(
                "header mismatch: missing {full} header for parameter {}",
                strconv::quote(&joined)
            ));
        };
        if hv
            .iter()
            .any(|&c| c != b'\t' && !(0x20..=0x7e).contains(&c))
        {
            return Err(format!(
                "header mismatch: {full} header contains invalid characters"
            ));
        }
        let Some(decoded) = decode_header_value(hv) else {
            return Err(format!(
                "header mismatch: {full} header contains invalid Base64 encoding"
            ));
        };
        let body_val = match arg {
            Value::String(s) => Some(s.clone().into_bytes()),
            Value::Bool(b) => Some(b.to_string().into_bytes()),
            Value::Number(n) => n.as_str().parse::<f64>().ok().and_then(|f| {
                (f.is_finite() && f == f.trunc() && f.abs() <= 9_007_199_254_740_991.0)
                    .then(|| format!("{f:.0}").into_bytes())
            }),
            _ => None,
        };
        let Some(expected) = body_val else {
            return Err(format!(
                "header mismatch: {full} header present but body parameter {} is not a primitive type",
                strconv::quote(&joined)
            ));
        };
        let equal = if let Value::Number(_) = arg {
            std::str::from_utf8(&decoded)
                .ok()
                .and_then(gocompat_parse_float)
                .is_some_and(|f| {
                    f.is_finite()
                        && f == f.trunc()
                        && f.abs() <= 9_007_199_254_740_991.0
                        && format!("{f:.0}").as_bytes() == expected.as_slice()
                })
        } else {
            decoded == expected
        };
        if !equal {
            return Err(format!(
                "header mismatch: {full} header value '{}' does not match body value",
                lossy(hv)
            ));
        }
    }
    Ok(())
}

/// Go `strconv.ParseFloat(s, 64)` for the header's integer check.
fn gocompat_parse_float(s: &str) -> Option<f64> {
    let t = s.strip_prefix('+').unwrap_or(s);
    if t.is_empty() || t.contains('_') {
        return None;
    }
    t.parse::<f64>().ok()
}

fn lookup_argument<'v>(
    args: Option<&'v gocompat::json::Value>,
    path: &[String],
) -> Option<&'v gocompat::json::Value> {
    let mut cur = args?;
    for (i, part) in path.iter().enumerate() {
        match cur {
            gocompat::json::Value::Object(m) => cur = m.get(part)?,
            _ if i == 0 => return None,
            _ => return None,
        }
    }
    Some(cur)
}

impl TokenHandler for Handler {
    fn serve_token<'a, 'c: 'a>(
        &'a self,
        req: &'a Request,
        body: &'a mut Body<'c>,
        token: Arc<TokenInfo>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move { self.serve(req, body, Some(token)).await })
    }
}
