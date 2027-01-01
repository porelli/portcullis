//! internal/portcullis (proxy.go): the Portcullis MCP resources
//! (integration contract §15.7, §15.10). `hub.<d>/mcp` goes to the Hub's
//! `/mcp/admin` and `people.<d>/mcp` to `/mcp/people`, on the Hub's MCP
//! listener (`MCP_GATE_HUB_URL`), never to a URL from the gate file. The
//! Hub learns the person from exactly four headers the gate sets,
//! replacing anything the client sent: `X-Portcullis-MCP-Secret`,
//! `X-Forwarded-User`, `X-Portcullis-AI-Client` and
//! `X-Portcullis-AI-Resource`.
//!
//! [`Hub::serve`] is `Hub.Serve`: a raw streaming reverse proxy over
//! gocompat's HTTP client (no SDK). The pipeline in front (authz, the
//! protocol and header checks, limits, body caps, the access-log line) is
//! the gate handler's; it hands over the body it read and checked, which
//! goes out as Go's `io.NopCloser(bytes.NewReader(body))` with its
//! ContentLength ([`Body::Opaque`]: never rewound, so never retried and no
//! 307 / 308 followed). The request id of M11 is carried out of band by
//! the gate and is never a header here: only the allowlist below and the
//! four identity headers reach the Hub. [`ProxyOutcome::decision`] is
//! main.go's line for this request: gate.go's `fallbackDecision` of the
//! status the gate wrote (its `statusWriter`), `deny:upstream` when the
//! Hub didn't answer and the gate wrote 502.
//!
//! One difference, R1 (reviewed exception, Q3): an `https://` Hub URL and
//! a non-ASCII host are refused by [`Hub::new`] after Go's own checks, as
//! `hubapi::Client::new` refuses them first at start-up (step 3, so a
//! shipped gate never gets here with one).
//!
//! [`Hub::people`] is the aggregate's client to `/mcp/people` (Task 18).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use gocompat::http::client::{self as goclient, Body, ClientConfig, ClientError, Request};
use gocompat::http::server::{Request as Inbound, ResponseWriter};
use gocompat::http::{is_token, Header};
use gocompat::url::{self, Url};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::authz::Admitted;
use crate::config::{
    Log, Resource, FIXED_MAX_RESULT_BYTES, FIXED_UPSTREAM_TIMEOUT_S, KIND_ADMIN, KIND_PEOPLE,
};
use crate::secret::Secret;

/// `AdminPath`, `PeoplePath`: the paths on the Hub's MCP listener (§15.7).
pub const ADMIN_PATH: &str = "/mcp/admin";
pub const PEOPLE_PATH: &str = "/mcp/people";

/// The identity headers of §15.7 as Go's `Header.Set` writes them
/// (`CanonicalMIMEHeaderKey` of `X-Portcullis-MCP-Secret`, …).
pub const HEADER_SECRET: &[u8] = b"X-Portcullis-Mcp-Secret";
pub const HEADER_USER: &[u8] = b"X-Forwarded-User";
pub const HEADER_CLIENT: &[u8] = b"X-Portcullis-Ai-Client";
pub const HEADER_RESOURCE: &[u8] = b"X-Portcullis-Ai-Resource";

const MIN_SECRET_CHARS: usize = 32;

/// `requestHeaders`: the client's headers that reach the Hub. Everything
/// else is dropped: the person's token, cookies, every X-Forwarded-*,
/// X-Auth-Request-*, Remote-* and X-Portcullis-* header (the gate request
/// header too, M11), and the client's Mcp-Param-*.
pub const REQUEST_HEADERS: [&[u8]; 6] = [
    b"Content-Type",
    b"Accept",
    b"Mcp-Protocol-Version",
    b"Mcp-Method",
    b"Mcp-Name",
    b"Mcp-Session-Id",
];

/// `answerHeaders`: the Hub's answer headers that reach the client.
pub const ANSWER_HEADERS: [&[u8]; 4] = [
    b"Content-Type",
    b"Mcp-Session-Id",
    b"Mcp-Protocol-Version",
    b"Cache-Control",
];

const ERR_URL: &str = "portcullis: the Hub URL must be http(s)://host[:port]";
const ERR_SECRET: &str = "portcullis: the Hub secret must be at least 32 printable characters";
/// R1: Go accepts an https Hub URL; the gate has no TLS stack.
const ERR_HTTPS: &str = "portcullis: MCP_GATE_HUB_URL must be http://host[:port] (https is not supported: the gate has no TLS)";
/// R1: Go accepts a non-ASCII host (raw or %-escaped).
const ERR_HOST: &str =
    "portcullis: MCP_GATE_HUB_URL must name an ASCII host (a non-ASCII host is not supported)";

const UNAVAILABLE: &str = "Portcullis is unavailable right now";

/// io.Copy-sized reads: copyBounded's 32 KiB buffer.
const COPY_BUF: usize = 32 << 10;

/// The Portcullis kinds `Hub.Serve` forwards (`pathFor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Admin,
    People,
}

impl Kind {
    /// `pathFor`'s kinds: `None` for any other resource kind.
    pub fn of(res: &Resource) -> Option<Kind> {
        match res.kind.as_str() {
            KIND_ADMIN => Some(Kind::Admin),
            KIND_PEOPLE => Some(Kind::People),
            _ => None,
        }
    }

    /// The Hub path.
    pub fn path(self) -> &'static str {
        match self {
            Kind::Admin => ADMIN_PATH,
            Kind::People => PEOPLE_PATH,
        }
    }
}

/// What `Serve` returned and the line main.go writes for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyOutcome {
    /// The Hub's HTTP status; 0 when the Hub didn't answer.
    pub upstream_status: u16,
    /// The status the gate wrote (gate.go's `statusWriter`; 0 = none).
    pub status: u16,
    /// main.go's decision for the access-log line.
    pub decision: &'static str,
}

/// gate.go `fallbackDecision`: the decision for a status the gate wrote.
pub fn fallback_decision(status: u16) -> &'static str {
    match status {
        0 => "deny:client_gone",
        200..=299 => "allow",
        400 => "deny:protocol",
        403 => "deny:population",
        404 => "deny:session",
        405 => "deny:method",
        413 => "deny:too_large",
        503 => "deny:off",
        _ => "deny:refused",
    }
}

/// The request the gate checked: its head as the server read it and the
/// body it read whole (zeroed on drop).
pub struct Forward<'a> {
    pub request: &'a Inbound,
    pub body: Zeroizing<Vec<u8>>,
}

/// The Hub's MCP listener. `Debug` never shows the secret.
pub struct Hub {
    base: Url,
    secret: Secret,
    http: goclient::Client,
    /// §15.9: 16 MiB per answer; 120 s per request.
    max_result: i64,
    timeout: Duration,
    log: Log,
}

impl fmt::Debug for Hub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hub")
            .field("base", &String::from_utf8_lossy(&self.base.string()))
            .field("secret", &self.secret)
            .field("max_result", &self.max_result)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// `New`'s transport: Proxy nil, a 5 s dialer (Go's default 15 s
/// keep-alive), DisableCompression, MaxIdleConns 50, IdleConnTimeout 90 s,
/// no ResponseHeaderTimeout; redirects never followed (gocompat never
/// follows one: CheckRedirect = ErrUseLastResponse).
fn transport() -> ClientConfig {
    ClientConfig {
        name: "mcp-gate",
        service: "Hub",
        dial_timeout: Duration::from_secs(5),
        keep_alive: Duration::from_secs(15),
        disable_compression: true,
        max_idle_conns: 50,
        max_idle_conns_per_host: 0,
        idle_conn_timeout: Duration::from_secs(90),
        response_header_timeout: None,
    }
}

/// Go `http.Error(w, text, code)` through the statusWriter.
async fn http_error(w: &mut ResponseWriter<'_>, status: &mut u16, text: &str, code: u16) {
    let h = w.header();
    h.del(b"Content-Length");
    h.set(b"Content-Type", b"text/plain; charset=utf-8");
    h.set(b"X-Content-Type-Options", b"nosniff");
    write_header(w, status, code).await;
    let mut b = Vec::with_capacity(text.len().saturating_add(1));
    b.extend_from_slice(text.as_bytes());
    b.push(b'\n');
    let _ = w.write(&b).await;
}

/// statusWriter.WriteHeader: the first code is the one recorded.
async fn write_header(w: &mut ResponseWriter<'_>, status: &mut u16, code: u16) {
    if *status == 0 {
        *status = code;
    }
    w.write_header(code).await;
}

impl Hub {
    /// `New(hubURL, secret, nil)`: `hub_url` is `http://host[:port]` (no
    /// path but `/`, query, userinfo, fragment or opaque part); `secret` at
    /// least 32 printable ASCII characters. Go's texts; then R1.
    pub fn new(hub_url: &str, secret: &Secret) -> Result<Hub, String> {
        let mut u = match url::parse(hub_url.as_bytes()) {
            Ok(u) => u,
            Err(_) => return Err(ERR_URL.to_string()),
        };
        if (u.scheme != b"http" && u.scheme != b"https")
            || u.host.is_empty()
            || u.user.is_some()
            || (!u.path.is_empty() && u.path != b"/")
            || !u.raw_query.is_empty()
            || !u.fragment.is_empty()
            || !u.opaque.is_empty()
        {
            return Err(ERR_URL.to_string());
        }
        u.path.clear();
        let s = secret.expose();
        if s.len() < MIN_SECRET_CHARS || s.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
            return Err(ERR_SECRET.to_string());
        }
        if u.scheme == b"https" {
            return Err(ERR_HTTPS.to_string());
        }
        if !u.host.is_ascii() {
            return Err(ERR_HOST.to_string());
        }
        Ok(Hub {
            base: u,
            secret: secret.clone(),
            http: goclient::Client::new(transport()),
            max_result: FIXED_MAX_RESULT_BYTES,
            timeout: Duration::from_secs(FIXED_UPSTREAM_TIMEOUT_S.unsigned_abs()),
            log: Arc::new(gocompat::log::printf),
        })
    }

    /// Go's `h.base.String()`.
    pub fn base(&self) -> Vec<u8> {
        self.base.string()
    }

    /// Go's tests' `h.timeout = …` (production: 120 s; zero = a deadline
    /// already past).
    #[cfg(feature = "test-hooks")]
    pub fn set_timeout_for_tests(&mut self, d: Duration) {
        self.timeout = d;
    }

    /// Go's tests' `h.maxResult = …` (production: 16 MiB).
    #[cfg(feature = "test-hooks")]
    pub fn set_max_result_for_tests(&mut self, n: i64) {
        self.max_result = n;
    }

    /// Where the log lines go (production: Go's standard logger).
    #[cfg(feature = "test-hooks")]
    pub fn set_log_for_tests(&mut self, log: Log) {
        self.log = log;
    }

    /// `h.hc.CloseIdleConnections()`.
    pub fn close_idle(&self) {
        self.http.close_idle();
    }

    /// The aggregate's client to `/mcp/people` (`People`, Task 18).
    pub fn people(&self) -> PeopleClient {
        let mut endpoint = self.base.clone();
        endpoint.path = PEOPLE_PATH.as_bytes().to_vec();
        PeopleClient {
            endpoint,
            secret: self.secret.clone(),
            http: self.http.clone(),
            max_result: self.max_result,
            timeout: self.timeout,
        }
    }

    /// `Serve`: forwards one admitted request of a Portcullis resource and
    /// streams the answer into `w` (flushed after every write), bounded
    /// to 16 MiB and 120 s. `kind` is the dispatch's `Kind::of` the
    /// admitted resource; any other resource is Go's 503.
    pub async fn serve(
        &self,
        admitted: &Admitted,
        req: Forward<'_>,
        w: &mut ResponseWriter<'_>,
        kind: Kind,
    ) -> ProxyOutcome {
        let mut status = 0u16;
        let upstream = self.forward(admitted, req, w, kind, &mut status).await;
        let mut decision = fallback_decision(status);
        if upstream == 0 && status == 502 {
            decision = "deny:upstream";
        }
        ProxyOutcome {
            upstream_status: upstream,
            status,
            decision,
        }
    }

    async fn forward(
        &self,
        admitted: &Admitted,
        req: Forward<'_>,
        w: &mut ResponseWriter<'_>,
        kind: Kind,
        status: &mut u16,
    ) -> u16 {
        // `!d.Allowed() || d.User == "" || d.Resource == nil`: an Admitted
        // is allowed and has its resource; a user is never empty from
        // `check`.
        if admitted.user().is_empty() {
            http_error(w, status, "forbidden", 403).await;
            return 0;
        }
        if Kind::of(admitted.resource()) != Some(kind) {
            http_error(
                w,
                status,
                "MCP forwarding is not available for this resource",
                503,
            )
            .await;
            return 0;
        }
        let path = kind.path();
        // context.WithTimeout(r.Context(), h.timeout): the request's own
        // context ends when the client goes (`client_gone`).
        let dl = Instant::now()
            .checked_add(self.timeout)
            .unwrap_or_else(Instant::now);
        let inbound = req.request;
        // NewRequestWithContext: validMethod (the server already read a
        // token: unreachable).
        let method = match std::str::from_utf8(&inbound.method) {
            Ok(m) if is_token(m.as_bytes()) => m,
            _ => {
                http_error(w, status, UNAVAILABLE, 502).await;
                return 0;
            }
        };
        let mut u = self.base.clone();
        u.path = path.as_bytes().to_vec();
        u.raw_path.clear();
        let mut header = Header::new();
        for k in REQUEST_HEADERS {
            let v = inbound.header.values(k);
            if !v.is_empty() {
                header.insert_raw(k.to_vec(), v.to_vec());
            }
        }
        // Never the client's Mcp-Param-* (§15.5).
        header.set(b"User-Agent", b"portcullis-mcp-gate");
        header.set(HEADER_USER, admitted.user().as_bytes());
        header.set(HEADER_CLIENT, admitted.client().as_bytes());
        header.set(HEADER_RESOURCE, admitted.resource().url.as_bytes());
        let out = Request {
            // Not read: send_method takes the inbound method.
            method: "",
            url: u.clone(),
            host: Vec::new(),
            header,
            secret_header: vec![goclient::SecretHeader::new(
                HEADER_SECRET,
                self.secret.expose().as_bytes(),
            )],
            // `NewRequestWithContext(…, r.Body)` of the gate's
            // io.NopCloser(bytes.NewReader(body)), out.ContentLength =
            // r.ContentLength.
            body: Body::Opaque(req.body),
        };
        // Biased: a context already done sends nothing (client.Do on a
        // cancelled context; the gate's SIGTERM cancels it, C2).
        let sent = tokio::select! {
            biased;
            () = inbound.client_gone() => Err(ClientError::Text(goclient::url_error(
                method,
                &u,
                b"context canceled",
            ))),
            r = self.http.send_method(method, out, Some(dl)) => r,
        };
        let resp = match sent {
            Ok(r) => r,
            Err(e) => {
                let text = match e {
                    ClientError::Deadline => {
                        goclient::url_error(method, &u, b"context deadline exceeded")
                    }
                    ClientError::Text(t) => t,
                };
                (self.log)(&format!(
                    "mcp-gate: {method} {path} user={}: Hub error: {}",
                    gocompat::strconv::quote(admitted.user()),
                    String::from_utf8_lossy(&text)
                ));
                http_error(w, status, UNAVAILABLE, 502).await;
                return 0;
            }
        };
        let code = resp.status;
        if (300..400).contains(&code) {
            http_error(w, status, UNAVAILABLE, 502).await;
            return code;
        }
        if resp.content_length > self.max_result {
            http_error(w, status, "result too large", 502).await;
            return code;
        }
        let h = w.header();
        for k in ANSWER_HEADERS {
            let v = resp.header.values(k);
            if !v.is_empty() {
                h.insert_raw(k.to_vec(), v.to_vec());
            }
        }
        h.del(b"Set-Cookie");
        write_header(w, status, code).await;
        let mut body = resp.body;
        let max = u64::try_from(self.max_result).unwrap_or(0);
        copy_bounded(w, &mut body, max, dl, inbound).await;
        code
    }
}

/// `copyBounded`: streams at most `max` bytes, flushing after each write
/// (SSE). Past `max` the answer is cut after its first `max` bytes: the
/// client sees a cut stream, the line stays the status's (allow for a
/// 2xx). A read error, the deadline or the client going ends it.
async fn copy_bounded(
    w: &mut ResponseWriter<'_>,
    body: &mut goclient::BodyStream,
    max: u64,
    dl: Instant,
    inbound: &Inbound,
) {
    let mut n: u64 = 0;
    loop {
        // Go's body.Read(buf), buf 32 KiB: one write and one flush per
        // read; a cut in the very first read is never flushed (the server
        // then frames the answer with a Content-Length).
        let next = tokio::select! {
            r = body.read(COPY_BUF, Some(dl)) => r,
            () = inbound.client_gone() => return,
        };
        let piece = match next {
            Ok(Some(c)) => c,
            Ok(None) | Err(_) => return,
        };
        let k = u64::try_from(piece.len()).unwrap_or(u64::MAX);
        if n.saturating_add(k) > max {
            let room = usize::try_from(max.saturating_sub(n)).unwrap_or(0);
            let _ = w.write(piece.get(..room).unwrap_or_default()).await;
            return;
        }
        n = n.saturating_add(k);
        if w.write(&piece).await.is_err() {
            return;
        }
        let _ = w.flush().await;
    }
}

/// The aggregate's people sessions' transport (`headerRT`, Task 18): the
/// endpoint, the secret, the shared client and the bounds. `Debug` never
/// shows the secret.
#[derive(Clone)]
pub struct PeopleClient {
    endpoint: Url,
    secret: Secret,
    http: goclient::Client,
    max_result: i64,
    timeout: Duration,
}

impl fmt::Debug for PeopleClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeopleClient")
            .field(
                "endpoint",
                &String::from_utf8_lossy(&self.endpoint.string()),
            )
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

impl PeopleClient {
    /// `u.String()` of the base with `/mcp/people`.
    pub fn endpoint(&self) -> Vec<u8> {
        self.endpoint.string()
    }

    /// The answer bound (16 MiB) and the request bound (120 s).
    pub fn bounds(&self) -> (i64, Duration) {
        (self.max_result, self.timeout)
    }

    /// The transport shared with [`Hub::serve`] (one idle pool, as Go's).
    pub fn http(&self) -> &goclient::Client {
        &self.http
    }

    /// The Hub secret (for the one header that carries it).
    pub fn secret(&self) -> &Secret {
        &self.secret
    }
}

// ---- the aggregate's people sessions (proxy.go People, Task 18)

/// `idleTimeout`: pooled people sessions nobody used for this long close.
pub const PEOPLE_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// The refusals of [`People::people`] (Go's errors: their texts, and the
/// log text of a connect's error, E10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeopleError {
    pub text: String,
    pub log: String,
}

impl PeopleError {
    fn fixed(t: &str) -> PeopleError {
        PeopleError {
            text: t.to_string(),
            log: t.to_string(),
        }
    }
}

impl fmt::Display for PeopleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// `skey`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct SKey {
    user: String,
    client: String,
    resource: String,
}

struct PeopleSession {
    cs: ClientSession,
    last_use: std::time::Instant,
}

#[derive(Default)]
struct PeopleSt {
    sessions: std::collections::BTreeMap<SKey, PeopleSession>,
    closed: bool,
}

/// The aggregate's SDK client sessions to the Hub's `/mcp/people`
/// (`Hub.People`, `Broken`, `DropClient`, `DropUser`, `Close`), pooled per
/// (person, AI client, resource). The client declares no capability (no
/// sampling, roots or elicitation) and speaks 2026-07-28 (sessionless):
/// the Hub answers its text forms, and nothing the Hub sends can drive
/// the person's model. I3: every answer is charged to the gate-wide pool
/// as the person's (`pool`, as a companion's; None = no charge).
pub struct People {
    client: PeopleClient,
    pool: Option<crate::limits::Pool>,
    st: std::sync::Mutex<PeopleSt>,
    /// C2: the gate's shutdown (None = never stopped).
    drain: Option<Arc<crate::drain::Drain>>,
}

impl fmt::Debug for People {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("People")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

fn plock(m: &std::sync::Mutex<PeopleSt>) -> std::sync::MutexGuard<'_, PeopleSt> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The one close of a people session (clippy.toml's `ClientSession::close`
/// rule; tests/bridge_drop_source.rs holds the reviewed list). A people
/// session is the gate's own sessionless client to the Hub: its close
/// sends nothing (2026-07-28), so nothing here can reach a companion.
fn close_people(cs: ClientSession) {
    tokio::spawn(async move {
        #[allow(clippy::disallowed_methods)]
        let _ = cs.close().await;
    });
}

impl People {
    /// The pool over `Hub::people()`'s transport.
    pub fn new(client: PeopleClient, pool: Option<crate::limits::Pool>) -> People {
        People {
            client,
            pool,
            st: std::sync::Mutex::new(PeopleSt::default()),
            drain: None,
        }
    }

    /// C2: every request to the Hub goes through `d`'s send point.
    pub fn with_drain(mut self, d: Arc<crate::drain::Drain>) -> People {
        self.drain = Some(d);
        self
    }

    /// `People`: the person's session to `/mcp/people`. `resource` must be
    /// a people resource URL (`https://people.<d>/mcp`).
    pub async fn people(
        &self,
        ctx: &crate::mcpsdk::client::Ctx,
        user: &str,
        client: &str,
        resource: &str,
    ) -> Result<ClientSession, PeopleError> {
        let ok = url::parse(resource.as_bytes()).is_ok_and(|u| {
            u.scheme == b"https" && u.host.starts_with(b"people.") && u.path == b"/mcp"
        });
        if !ok {
            return Err(PeopleError::fixed("portcullis: not a people resource"));
        }
        if user.is_empty() {
            return Err(PeopleError::fixed("portcullis: no person"));
        }
        let k = SKey {
            user: user.to_string(),
            client: client.to_string(),
            resource: resource.to_string(),
        };
        {
            let mut st = plock(&self.st);
            if st.closed {
                return Err(PeopleError::fixed("portcullis: closed"));
            }
            if let Some(s) = st.sessions.get_mut(&k) {
                s.last_use = std::time::Instant::now();
                return Ok(s.cs.clone());
            }
            sweep_locked(&mut st);
        }
        let rt = Arc::new(PeopleRt {
            endpoint: self.client.endpoint.clone(),
            secret: self.client.secret.clone(),
            http: self.client.http.clone(),
            max_result: self.client.max_result,
            user: user.to_string(),
            client: client.to_string(),
            resource: resource.to_string(),
            pool: self.pool.clone(),
            drain: self.drain.clone(),
        });
        let endpoint = String::from_utf8_lossy(&self.client.endpoint.string()).into_owned();
        let max_event = usize::try_from(self.client.max_result)
            .unwrap_or(0)
            .saturating_add(1 << 20);
        let tr =
            crate::mcpsdk::streamable_client::Transport::with_round_trip(&endpoint, rt, max_event)
                .max_retries(-1);
        let c = crate::mcpsdk::client::Client::new(
            crate::mcpsdk::protocol::Implementation {
                name: "portcullis-mcp-gate".to_string(),
                version: "1".to_string(),
                ..crate::mcpsdk::protocol::Implementation::default()
            },
            crate::mcpsdk::client::ClientOptions::default(),
        );
        let cctx = ctx.clone().with_timeout(self.client.timeout);
        let cs = c
            .connect(&cctx, &tr, crate::mcpsdk::server::V20260728)
            .await
            .map_err(|e| PeopleError {
                text: e.text(),
                log: e.log_text(),
            })?;
        let mut st = plock(&self.st);
        if st.closed {
            drop(st);
            close_people(cs);
            return Err(PeopleError::fixed("portcullis: closed"));
        }
        if let Some(s) = st.sessions.get(&k) {
            // A concurrent connect won.
            let won = s.cs.clone();
            drop(st);
            close_people(cs);
            return Ok(won);
        }
        st.sessions.insert(
            k,
            PeopleSession {
                cs: cs.clone(),
                last_use: std::time::Instant::now(),
            },
        );
        Ok(cs)
    }

    /// `Broken`: forgets a session that failed, so the next `people`
    /// reconnects.
    pub fn broken(&self, user: &str, cs: &ClientSession) {
        let mut st = plock(&self.st);
        st.sessions
            .retain(|k, s| !(k.user == user && s.cs.same(cs)));
        drop(st);
        close_people(cs.clone());
    }

    /// `DropClient`: closes the person's people sessions of one AI client.
    pub fn drop_client(&self, user: &str, client: &str) {
        self.drop_matching(|k| k.user == user && k.client == client);
    }

    /// `DropUser`: closes the person's people sessions.
    pub fn drop_user(&self, user: &str) {
        self.drop_matching(|k| k.user == user);
    }

    fn drop_matching(&self, f: impl Fn(&SKey) -> bool) {
        let mut gone = Vec::new();
        {
            let mut st = plock(&self.st);
            let keys: Vec<SKey> = st.sessions.keys().filter(|k| f(k)).cloned().collect();
            for k in keys {
                if let Some(s) = st.sessions.remove(&k) {
                    gone.push(s.cs);
                }
            }
        }
        gone.into_iter().for_each(close_people);
    }

    /// `Close`: closes every session; `people` refuses from then on.
    pub fn close(&self) {
        let gone: Vec<ClientSession> = {
            let mut st = plock(&self.st);
            st.closed = true;
            std::iter::from_fn(|| st.sessions.pop_first().map(|(_, s)| s.cs)).collect()
        };
        gone.into_iter().for_each(close_people);
    }

    /// The pooled sessions (tests).
    pub fn pooled(&self) -> usize {
        plock(&self.st).sessions.len()
    }
}

/// `sweepLocked`.
fn sweep_locked(st: &mut PeopleSt) {
    let now = std::time::Instant::now();
    let old: Vec<SKey> = st
        .sessions
        .iter()
        .filter(|(_, s)| now.saturating_duration_since(s.last_use) > PEOPLE_IDLE_TIMEOUT)
        .map(|(k, _)| k.clone())
        .collect();
    for k in old {
        if let Some(s) = st.sessions.remove(&k) {
            close_people(s.cs);
        }
    }
}

/// `headerRT`: the people client's requests, with only the MCP headers
/// the SDK set (the six, `Last-Event-Id`, `Mcp-Param-*`) plus User-Agent
/// and the four identity headers; Set-Cookie dropped; answers bounded to
/// 16 MiB in total (`limitedBody`).
struct PeopleRt {
    endpoint: Url,
    secret: Secret,
    http: goclient::Client,
    max_result: i64,
    user: String,
    client: String,
    resource: String,
    pool: Option<crate::limits::Pool>,
    drain: Option<Arc<crate::drain::Drain>>,
}

use crate::mcpsdk::client::ClientSession;
use crate::mcpsdk::streamable_client::{
    BoxFuture as RtFuture, RoundTrip, RtBody, RtError, RtResponse,
};

fn rt_text(t: &str) -> RtError {
    RtError::Http(ClientError::Text(t.as_bytes().to_vec()))
}

impl RoundTrip for PeopleRt {
    fn round_trip(
        &self,
        _method: &'static str,
        req: Request,
        deadline: Option<Instant>,
    ) -> RtFuture<'static, Result<RtResponse, RtError>> {
        let ok = req.url.string() == self.endpoint.string();
        let mut header = Header::new();
        for k in REQUEST_HEADERS
            .iter()
            .copied()
            .chain([b"Last-Event-Id".as_slice()])
        {
            let v = req.header.values(k);
            if !v.is_empty() {
                header.insert_raw(k.to_vec(), v.to_vec());
            }
        }
        for (k, v) in req.header.iter() {
            let ck = gocompat::http::canonical_mime_header_key(k);
            if ck.starts_with(b"Mcp-Param-") {
                header.insert_raw(ck, v.clone());
            }
        }
        header.set(b"User-Agent", b"portcullis-mcp-gate");
        header.set(HEADER_USER, self.user.as_bytes());
        header.set(HEADER_CLIENT, self.client.as_bytes());
        header.set(HEADER_RESOURCE, self.resource.as_bytes());
        let out = Request {
            method: req.method,
            url: req.url.clone(),
            host: Vec::new(),
            header,
            secret_header: vec![goclient::SecretHeader::new(
                HEADER_SECRET,
                self.secret.expose().as_bytes(),
            )],
            body: req.body.clone(),
        };
        drop(req);
        let (http, max, pool, user, drain) = (
            self.http.clone(),
            self.max_result,
            self.pool.clone(),
            self.user.clone(),
            self.drain.clone(),
        );
        Box::pin(async move {
            if !ok {
                return Err(rt_text("portcullis: unexpected Hub URL"));
            }
            // C2: the send point (nothing new after SIGTERM but a session's
            // closing DELETE, as Go's Close).
            match crate::drain::at_send(drain.as_deref(), out.method) {
                crate::drain::At::Send => {}
                crate::drain::At::Hold => return std::future::pending().await,
                crate::drain::At::Refuse => return Err(crate::drain::refused()),
            }
            let mut resp = http.send(out, deadline).await?;
            resp.header.del(b"Set-Cookie");
            resp.header.del(b"Set-Cookie2");
            if resp.content_length > max {
                return Err(rt_text("result too large"));
            }
            let sse = gocompat::strings::trim_space(&gocompat::strings::to_lower(
                resp.header.get(b"Content-Type"),
            ))
            .starts_with(b"text/event-stream");
            let mut body: Box<dyn RtBody> = Box::new(LimitedBody {
                body: Box::new(resp.body),
                left: u64::try_from(max).unwrap_or(0),
                cut: false,
            });
            if let Some(p) = &pool {
                body = crate::bridge::identity::pool_charge(body, p, sse, &user);
            }
            Ok(RtResponse {
                status: resp.status,
                header: resp.header,
                body,
            })
        })
    }
}

/// `limitedBody`: at most `left` bytes in total; once they are used up
/// (even at exactly the bound) the next read errors with "result too
/// large". Go's `Read` shortens the buffer to what is left, so the bytes
/// up to the bound are handed on first (`cut`: a chunk's tail past them
/// was dropped, never returned).
struct LimitedBody {
    body: Box<dyn RtBody>,
    left: u64,
    cut: bool,
}

impl RtBody for LimitedBody {
    fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> RtFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, ClientError>> {
        Box::pin(async move {
            if self.left == 0 || self.cut {
                return Err(ClientError::Text(b"result too large".to_vec()));
            }
            let Some(mut c) = self.body.next_chunk(deadline).await? else {
                return Ok(None);
            };
            let n = u64::try_from(c.len()).unwrap_or(u64::MAX);
            if n > self.left {
                c.truncate(usize::try_from(self.left).unwrap_or(0));
                self.cut = true;
            }
            self.left = self
                .left
                .saturating_sub(u64::try_from(c.len()).unwrap_or(u64::MAX));
            Ok(Some(c))
        })
    }
}
