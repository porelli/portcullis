//! gate_test.go's `newEnv`: the gate's real handler (`server::Gate`)
//! with real tokens (the ES256 fixture JWKS), the real Hub client
//! against a fake Hub (mint, confirmations, /mcp/admin, /mcp/people), a
//! fake companion routed by its Docker name, the limits on a frozen
//! clock and the access log in a scratch dir; plus the handler-only
//! deps (`testDeps`) and an in-process exchange for a chosen client
//! address (`httptest.NewRecorder` with `RemoteAddr`).

#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;
use zeroize::Zeroizing;

use gocompat::http::client::{self as goclient, Client as HttpClient, ClientConfig, SecretHeader};
use gocompat::http::server::{
    self as http_server, read_all, Body, Handler as HttpHandler, HandlerFuture, Request,
};
use gocompat::http::{Answer, Header};
use mcp_gate::accesslog::{self, Log};
use mcp_gate::authz::Admitted;
use mcp_gate::bridge::identity::SnapshotSource;
use mcp_gate::config::Snapshot;
use mcp_gate::hubapi;
use mcp_gate::limits::{InFlight, Limits};
use mcp_gate::mcpsdk::client::{
    CallToolParams, Client, ClientError, ClientOptions, ClientSession, ListParams,
};
use mcp_gate::mcpsdk::protocol::{CallToolResult, Implementation, Tool};
use mcp_gate::mcpsdk::server::{self, Server, ServerOptions, ToolHandler};
use mcp_gate::mcpsdk::streamable_client::{BoxFuture, RoundTrip, RtError, RtResponse, Transport};
use mcp_gate::mcpsdk::streamable_server::{Handler as McpHandler, HandlerOptions};
use mcp_gate::secret::Secret;
use mcp_gate::server::{
    self as gate_server, Activity, Forward, Gate, GateHandler, GateOptions, HandlerDeps, Hooks,
    Secrets,
};

use crate::common::Scratch;
use crate::support::fake_companion::{self, any, text_result, Companion};
use crate::support::jwks::Jwks;
use crate::support::{self, ctx10, Routes, GITEA_UP};

/// The gate's Hub secret here (RDSECRET: the secret scans look for it).
pub const HUB_SECRET: &str = "RDSECRET51-test-hub-secret-0123456789abcdefghijkl";
/// An argument value the access log must never carry.
pub const ARG_MARKER: &str = "RDSECRET52-argument-value";
pub const CONFIRM_ID: &str = "7Q2M-K7WX-ABCD-EFGH-IJKL-MNOP-QR";
pub const GITEA_URL: &str = "https://gitea.example.com/mcp";
pub const HUB_URL: &str = "https://hub.example.com/mcp";
pub const PEOPLE_URL: &str = "https://people.example.com/mcp";
pub const MCP_URL: &str = "https://mcp.example.com/mcp";
pub const ISSUER: &str = "https://auth.example.com/realms/portcullis";
/// The Go test client's version when none is asked for (go-sdk v1.9.1).
pub const GO_SDK_DEFAULT_VERSION: &str = "2026-07-28";

pub fn people_conf() -> String {
    format!("https://people.example.com/confirm/{CONFIRM_ID}")
}

/// `frozen`: 2026-11-05T10:00:00Z, the limiter's clock.
pub const FROZEN_NS: i128 = 1_793_872_800 * 1_000_000_000;

pub type Mutate = Arc<dyn Fn(&mut Value) + Send + Sync>;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `signer.tokenFor`: a real token for `user` (case kept: the gate
/// lowercases it).
pub fn token_for(jwks: &Jwks, user: &str, aud: &str, scope: &str, azp: &str) -> String {
    let n = unix_now();
    let claims = serde_json::json!({
        "iss": ISSUER, "aud": aud, "azp": azp, "typ": "Bearer", "scope": scope,
        "amr": ["hwk"], "preferred_username": user, "exp": n + 300, "iat": n,
    });
    jwks.token(&claims.to_string())
}

pub fn token(jwks: &Jwks, user: &str, aud: &str, scope: &str) -> String {
    token_for(jwks, user, aud, scope, "portcullis-ai-claude")
}

// ------------------------------------------------------------ the Hub

#[derive(Default)]
pub struct HubSt {
    pub mints: Vec<Value>,
    pub creates: Vec<Value>,
    pub consumes: Vec<Value>,
    pub approved: bool,
    /// "pending" / "declined": the consume answer when not approved.
    pub state: String,
    pub bad_secret: usize,
    pub mcp_paths: Vec<String>,
    pub mcp_headers: Vec<Header>,
    /// The secret the Hub expects (Go's "wrong secret" swaps the gate's
    /// client; here the Hub stops accepting the gate's).
    pub expect: String,
    /// A mint is answered but its entry never published (the call waits
    /// on the mint).
    pub hold_publish: bool,
    /// /mcp/admin and /mcp/people tools/calls wait while it is set
    /// (`held` counts them).
    pub hold_calls: bool,
    pub held: usize,
    /// Every /mcp/admin and /mcp/people request: (HTTP method, path,
    /// JSON-RPC method or "").
    pub mcp_reqs: Vec<(String, String, String)>,
    /// The answer to a /mcp/people request of this JSON-RPC method is held
    /// while it is set (`held` counts them).
    pub hold_people_rpc: Option<String>,
}

pub struct FakeHub {
    pub port: u16,
    pub st: Arc<Mutex<HubSt>>,
    task: tokio::task::JoinHandle<()>,
    pub admin: Server,
    pub people: Server,
}

impl Drop for FakeHub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeHub {
    /// `e.hub.srv.Close()`: no more connections.
    pub fn down(&self) {
        self.task.abort();
    }

    pub fn seen_mcp(&self) -> (Vec<String>, Vec<Header>) {
        let s = self.st.lock().unwrap();
        (s.mcp_paths.clone(), s.mcp_headers.clone())
    }

    pub fn counts(&self) -> (usize, usize) {
        let s = self.st.lock().unwrap();
        (s.creates.len(), s.consumes.len())
    }
}

fn name_of(params: Option<&Arc<Vec<u8>>>) -> String {
    params
        .and_then(|p| serde_json::from_slice::<Value>(p).ok())
        .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_string))
        .unwrap_or_default()
}

/// `portcullisMCP`: a stateless SDK server with `tools`, each answering
/// "hub <name>".
fn portcullis_mcp(tools: &[&str]) -> (Server, McpHandler) {
    let s = Server::new(
        Implementation {
            name: "portcullis".to_string(),
            version: "1".to_string(),
            ..Implementation::default()
        },
        ServerOptions::default(),
    );
    for n in tools {
        let h: ToolHandler = Arc::new(move |_ctx, req| -> server::BoxFuture<_> {
            let name = name_of(req.params.as_ref());
            Box::pin(async move { Ok(text_result(&format!("hub {name}"))) })
        });
        s.add_tool(
            Tool {
                name: (*n).to_string(),
                description: format!("does {n}"),
                input_schema: any(r#"{"type":"object"}"#),
                ..Tool::default()
            },
            Some(h),
        )
        .unwrap();
    }
    let s2 = s.clone();
    let h = McpHandler::new(
        Arc::new(move |_| Some(s2.clone())),
        HandlerOptions {
            stateless: true,
            session_timeout: None,
            max_body: 8 << 20,
            ..HandlerOptions::default()
        },
    );
    (s, h)
}

type Publish = Arc<dyn Fn() + Send + Sync>;

struct HubServe {
    st: Arc<Mutex<HubSt>>,
    admin: McpHandler,
    people: McpHandler,
    /// The Hub writes the minted entry to the file, then answers.
    publish: Publish,
}

fn json_answer(status: u16, body: &str) -> http_server::Reply {
    let mut a = Answer {
        status,
        ..Answer::default()
    };
    a.body.write(body.as_bytes());
    a.into()
}

impl HttpHandler for HubServe {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let expect = self.st.lock().unwrap().expect.clone();
            if req.header.get(b"X-Portcullis-Mcp-Secret") != expect.as_bytes() {
                self.st.lock().unwrap().bad_secret += 1;
                return json_answer(401, "");
            }
            let path = String::from_utf8_lossy(&req.url.path).into_owned();
            if path == "/mcp/admin" || path == "/mcp/people" {
                {
                    let mut s = self.st.lock().unwrap();
                    s.mcp_paths.push(path.clone());
                    s.mcp_headers.push(req.header.clone());
                }
                let h = if path == "/mcp/admin" {
                    &self.admin
                } else {
                    &self.people
                };
                let (b, _) = read_all(&mut *body).await;
                let rpc = serde_json::from_slice::<Value>(&b)
                    .ok()
                    .and_then(|v| v["method"].as_str().map(str::to_string))
                    .unwrap_or_default();
                body.set_body(Zeroizing::new(b.to_vec()));
                let hold = {
                    let mut s = self.st.lock().unwrap();
                    s.mcp_reqs.push((
                        String::from_utf8_lossy(&req.method).into_owned(),
                        path.clone(),
                        rpc.clone(),
                    ));
                    let hold =
                        path == "/mcp/people" && s.hold_people_rpc.as_deref() == Some(rpc.as_str());
                    if hold {
                        s.held += 1;
                    }
                    hold
                };
                if hold {
                    let r = h.serve(req, body, None).await;
                    while self.st.lock().unwrap().hold_people_rpc.is_some() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    return r;
                }
                if self.st.lock().unwrap().hold_calls {
                    // A tools/call is held until hold_calls is cleared.
                    let (b, _) = read_all(&mut *body).await;
                    if b.windows(10).any(|w| w == b"tools/call") {
                        self.st.lock().unwrap().held += 1;
                        while self.st.lock().unwrap().hold_calls {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                    body.set_body(Zeroizing::new(b.to_vec()));
                }
                return h.serve(req, body, None).await;
            }
            let (b, _) = read_all(body).await;
            let Ok(v) = serde_json::from_slice::<Value>(&b) else {
                return json_answer(400, "");
            };
            match path.as_str() {
                "/internal/credentials" => {
                    let hold = {
                        let mut s = self.st.lock().unwrap();
                        s.mints.push(v);
                        s.hold_publish
                    };
                    if !hold {
                        (self.publish)();
                    }
                    json_answer(200, r#"{"id":"8"}"#)
                }
                "/internal/confirmations" => {
                    self.st.lock().unwrap().creates.push(v);
                    json_answer(
                        201,
                        &format!(
                            r#"{{"id":"{CONFIRM_ID}","url":"{}","expires_at":"2099-01-01T00:00:00Z"}}"#,
                            people_conf()
                        ),
                    )
                }
                "/internal/confirmations/consume" => {
                    let mut s = self.st.lock().unwrap();
                    s.consumes.push(v);
                    if s.approved {
                        s.approved = false; // single use
                        return json_answer(200, &format!(r#"{{"id":"{CONFIRM_ID}"}}"#));
                    }
                    if !s.state.is_empty() && (s.state != "pending" || !s.creates.is_empty()) {
                        return json_answer(409, &format!(r#"{{"state":"{}"}}"#, s.state));
                    }
                    json_answer(404, "")
                }
                _ => json_answer(404, ""),
            }
        })
    }
}

async fn start_hub(publish: Publish) -> FakeHub {
    let st = Arc::new(Mutex::new(HubSt {
        expect: HUB_SECRET.to_string(),
        ..HubSt::default()
    }));
    let (sa, admin) = portcullis_mcp(&["delete_instance", "list_instances"]);
    let (sp, people) = portcullis_mcp(&["my_apps", "invite_person"]);
    let serve = HubServe {
        st: st.clone(),
        admin,
        people,
        publish,
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let _ =
            http_server::serve(ln, Arc::new(serve), http_server::ServerOptions::default()).await;
    });
    FakeHub {
        port,
        st,
        task,
        admin: sa,
        people: sp,
    }
}

// ------------------------------------------------------------ the env

/// Counts requests (other than GET) whose handler hasn't returned.
struct Busy {
    h: Arc<GateHandler>,
    n: Arc<AtomicI64>,
    gets: Arc<AtomicI64>,
}

struct Dec(Arc<AtomicI64>);

impl Drop for Dec {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl HttpHandler for Busy {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let n = if req.method.as_slice() != b"GET" {
                &self.n
            } else {
                &self.gets
            };
            n.fetch_add(1, Ordering::SeqCst);
            let _d = Dec(n.clone());
            HttpHandler::serve(&*self.h, req, body).await
        })
    }
}

pub struct Env {
    pub sn: Arc<Mutex<Arc<Snapshot>>>,
    pub jwks: Jwks,
    pub hub: FakeHub,
    pub comp: Companion,
    pub routes: Arc<Routes>,
    pub gate: Arc<Gate>,
    pub addr: SocketAddr,
    pub log_path: PathBuf,
    pub busy: Arc<AtomicI64>,
    /// GET requests in the gate's handler (the streams).
    pub gets: Arc<AtomicI64>,
    /// The gate's server (its accept loop): [`Env::sigterm`] takes it.
    pub server: Option<tokio::task::JoinHandle<()>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _dir: Scratch,
}

impl Drop for Env {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        if let Some(t) = &self.server {
            t.abort();
        }
        let g = self.gate.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move { g.close().await });
        }
    }
}

/// The companion of Go's fakeCompanion: list_issues and delete_repo only.
pub async fn companion() -> Companion {
    fake_companion::start(&[], |_, s| {
        s.remove_tools(&[
            "create_issue",
            "repo_write",
            "drop_db",
            "wipe",
            "update_write",
        ]);
    })
    .await
}

impl Env {
    /// `newEnv(t, mut)`: `mutate` edits the vector file's JSON.
    pub async fn new(mutate: impl Fn(&mut Value) + Send + Sync + 'static) -> Env {
        Env::with_hooks(mutate, |_| {}).await
    }

    pub async fn with_hooks(
        mutate: impl Fn(&mut Value) + Send + Sync + 'static,
        tweak: impl FnOnce(&mut Hooks),
    ) -> Env {
        Env::with_server(mutate, tweak, |_| {}).await
    }

    /// [`Env::with_hooks`] with the main listener's settings edited
    /// (`server::server_options()` first).
    pub async fn with_server(
        mutate: impl Fn(&mut Value) + Send + Sync + 'static,
        tweak: impl FnOnce(&mut Hooks),
        server: impl FnOnce(&mut http_server::ServerOptions),
    ) -> Env {
        let mutate: Mutate = Arc::new(mutate);
        let m1 = mutate.clone();
        let sn = Arc::new(Mutex::new(Arc::new(support::snapshot(|v| m1(v), false))));
        let jwks = Jwks::start().await;
        let (s2, m2) = (sn.clone(), mutate.clone());
        let hub = start_hub(Arc::new(move || {
            *s2.lock().unwrap() = Arc::new(support::snapshot(|v| m2(v), true));
        }))
        .await;
        let comp = companion().await;
        let routes = Routes::new();
        routes.add(GITEA_UP, comp.port);
        let dir = Scratch::new("gate-env");
        let log_path = dir.path().join("data").join("access.jsonl");
        let hub_url = format!("http://127.0.0.1:{}", hub.port);
        let secret = Secret::new(Zeroizing::new(HUB_SECRET.to_string()));
        let client = Arc::new(hubapi::Client::new(&hub_url, &secret).unwrap());
        let s3 = sn.clone();
        let snapshot: SnapshotSource = Arc::new(move || Some(s3.lock().unwrap().clone()));
        let frozen: mcp_gate::limits::ClockFn = Arc::new(|| FROZEN_NS);
        let mut hooks = Hooks {
            base: Some(routes.clone()),
            now: Some(frozen),
            mint_wait: Duration::from_secs(3),
            mint_poll: Duration::from_millis(20),
            ..Hooks::default()
        };
        tweak(&mut hooks);
        let gate = Gate::new(GateOptions {
            snapshot,
            keys: gate_server::keyset_for(&jwks.url()),
            hub: client,
            hub_secret: secret,
            hub_url,
            log_path: log_path.clone(),
            log_group: -1,
            log_generation: false,
            hooks,
        })
        .await
        .unwrap_or_else(|e| panic!("newGate: {e}"));
        let gate = Arc::new(gate);
        let tasks = gate.run();
        let busy = Arc::new(AtomicI64::new(0));
        let gets = Arc::new(AtomicI64::new(0));
        let h = Arc::new(Busy {
            h: gate.handler.clone(),
            n: busy.clone(),
            gets: gets.clone(),
        });
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        // serve_with's settings: the gate's shutdown context too (C1).
        let mut opts = gate_server::server_options();
        opts.shutdown = Some(gate.drain.shutdown_ctx());
        server(&mut opts);
        let server = Some(tokio::spawn(async move {
            let _ = http_server::serve(ln, h, opts).await;
        }));
        Env {
            sn,
            jwks,
            hub,
            comp,
            routes,
            gate,
            addr,
            log_path,
            busy,
            gets,
            server,
            tasks,
            _dir: dir,
        }
    }

    /// SIGTERM: `server::shutdown` on its own task (the drain, then the
    /// gate closed); the handle ends with it.
    pub fn sigterm(&mut self) -> tokio::task::JoinHandle<()> {
        let srv = self.server.take().expect("served");
        let g = self.gate.clone();
        tokio::spawn(async move { gate_server::shutdown(&g, srv).await })
    }

    /// The gate's handler as the listener serves it (counted in
    /// [`Env::busy`] / [`Env::gets`]), for a connection served by hand
    /// (`http_server::serve_conn`).
    pub fn counted(&self) -> Arc<dyn HttpHandler> {
        Arc::new(Busy {
            h: self.gate.handler.clone(),
            n: self.busy.clone(),
            gets: self.gets.clone(),
        })
    }

    /// Publishes the vector with `mutate` (no minted credential).
    pub fn republish(&self, mutate: impl FnOnce(&mut Value)) {
        *self.sn.lock().unwrap() = Arc::new(support::snapshot(mutate, false));
    }

    pub fn token(&self, user: &str, aud: &str, scope: &str) -> String {
        token(&self.jwks, user, aud, scope)
    }

    pub fn token_for(&self, user: &str, aud: &str, scope: &str, azp: &str) -> String {
        token_for(&self.jwks, user, aud, scope, azp)
    }

    /// `connectTo(host, tok, version)` with `opts`.
    pub async fn connect_to(
        &self,
        host: &str,
        tok: &str,
        version: &str,
        opts: Option<ClientOptions>,
    ) -> Result<(ClientSession, Arc<PersonRt>), ClientError> {
        let rt = PersonRt::new(host, tok);
        let tr = Transport::with_round_trip(&format!("http://{}/mcp", self.addr), rt.clone(), 0)
            .max_retries(-1);
        let c = Client::new(
            Implementation {
                name: "person".to_string(),
                version: "1".to_string(),
                ..Implementation::default()
            },
            opts.unwrap_or_default(),
        );
        // go-sdk v1.9.1's client starts at 2026-07-28 (server/discover)
        // when no version is asked for; the Rust client's "" is
        // 2025-11-25 (initialize + notifications/initialized).
        let version = if version.is_empty() {
            GO_SDK_DEFAULT_VERSION
        } else {
            version
        };
        let cs = c.connect(&ctx10(), &tr, version).await?;
        Ok((cs, rt))
    }

    /// `connect(user)`: the person on gitea.example.com.
    pub async fn connect(&self, user: &str) -> ClientSession {
        let tok = self.token(user, GITEA_URL, "mcp:gitea.gitea");
        self.connect_to("gitea.example.com", &tok, "", None)
            .await
            .unwrap_or_else(|e| panic!("connect {user}: {}", e.text()))
            .0
    }

    /// `connectWith(user, version, opts)`.
    pub async fn connect_with(
        &self,
        user: &str,
        version: &str,
        opts: Option<ClientOptions>,
    ) -> (ClientSession, Arc<PersonRt>) {
        let tok = self.token(user, GITEA_URL, "mcp:gitea.gitea");
        self.connect_to("gitea.example.com", &tok, version, opts)
            .await
            .unwrap_or_else(|e| panic!("connect {user}: {}", e.text()))
    }

    /// `lines()`: every line of the requests answered so far.
    pub async fn lines(&self) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.busy.load(Ordering::SeqCst) > 0 {
            assert!(
                Instant::now() < deadline,
                "{} requests still being handled",
                self.busy.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(
            self.gate.log.flush(Duration::from_secs(5)).await,
            "the access log didn't flush"
        );
        read_lines(&self.log_path)
    }

    /// `raw(method, host, tok, body, hdr)`.
    pub async fn raw(
        &self,
        method: &'static str,
        host: &str,
        tok: &str,
        body: &str,
        hdr: &[(&str, &str)],
    ) -> Resp {
        raw_to(self.addr, method, host, tok, body, hdr, true).await
    }

    pub fn calls(&self) -> Vec<String> {
        self.comp.rec.called()
    }
}

pub fn read_lines(path: &Path) -> Vec<Value> {
    let b = std::fs::read(path).unwrap_or_default();
    String::from_utf8(b)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|_| panic!("bad line {l:?}")))
        .collect()
}

/// An HTTP answer.
pub struct Resp {
    pub status: u16,
    pub header: Header,
    pub body: String,
}

impl Resp {
    pub fn h(&self, k: &str) -> String {
        String::from_utf8_lossy(self.header.get(k.as_bytes())).into_owned()
    }
}

/// A raw request to `addr` (`std` = the MCP headers of Go's `raw`).
pub async fn raw_to(
    addr: SocketAddr,
    method: &'static str,
    host: &str,
    tok: &str,
    body: &str,
    hdr: &[(&str, &str)],
    std: bool,
) -> Resp {
    raw_try(addr, method, host, tok, body, hdr, std)
        .await
        .unwrap_or_else(|| panic!("raw {method}: no answer"))
}

/// [`raw_to`]; None when no answer was read (the gate closed the
/// connection while the body was still being sent).
pub async fn raw_try(
    addr: SocketAddr,
    method: &'static str,
    host: &str,
    tok: &str,
    body: &str,
    hdr: &[(&str, &str)],
    std: bool,
) -> Option<Resp> {
    let http = HttpClient::new(ClientConfig::default());
    let url = gocompat::url::parse(format!("http://{addr}/mcp").as_bytes()).unwrap();
    let mut header = Header::new();
    if std {
        header.set(b"Content-Type", b"application/json");
        header.set(b"Accept", b"application/json, text/event-stream");
    }
    header.set(b"Mcp-Protocol-Version", b"2025-11-25");
    // The client sends the secret header fields only from its secret
    // slots.
    let mut secret_header = Vec::new();
    for (k, v) in hdr {
        if *k == "Cookie" {
            secret_header.push(SecretHeader::new(b"Cookie", v.as_bytes()));
        } else if *k == "Proxy-Authorization" {
            secret_header.push(SecretHeader::new(b"Proxy-Authorization", v.as_bytes()));
        } else {
            header.set(k.as_bytes(), v.as_bytes());
        }
    }
    if !tok.is_empty() {
        secret_header.push(SecretHeader::new(
            b"Authorization",
            format!("Bearer {tok}").as_bytes(),
        ));
    }
    let req = goclient::Request {
        method,
        url,
        host: host.as_bytes().to_vec(),
        header,
        secret_header,
        body: if body.is_empty() {
            goclient::Body::None
        } else {
            goclient::Body::InMemory(Zeroizing::new(body.as_bytes().to_vec()))
        },
    };
    let mut resp = RoundTrip::round_trip(&http, method, req, None).await.ok()?;
    let mut out = Vec::new();
    while let Ok(Some(c)) = resp.body.next_chunk(None).await {
        out.extend_from_slice(&c);
    }
    Some(Resp {
        status: resp.status,
        header: resp.header,
        body: String::from_utf8_lossy(&out).into_owned(),
    })
}

// ------------------------------------------------------- the client

/// `personRT` + `statusRT`: the resource's Host, a real token, every
/// answer's status recorded.
pub struct PersonRt {
    http: HttpClient,
    host: String,
    token: String,
    pub statuses: Arc<Mutex<Vec<u16>>>,
}

impl PersonRt {
    pub fn new(host: &str, token: &str) -> Arc<PersonRt> {
        Arc::new(PersonRt {
            http: HttpClient::new(ClientConfig::default()),
            host: host.to_string(),
            token: token.to_string(),
            statuses: Arc::default(),
        })
    }
}

impl RoundTrip for PersonRt {
    fn round_trip(
        &self,
        method: &'static str,
        mut req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        req.host = self.host.clone().into_bytes();
        req.secret_header.push(SecretHeader::new(
            b"Authorization",
            format!("Bearer {}", self.token).as_bytes(),
        ));
        let fut = RoundTrip::round_trip(&self.http, method, req, deadline);
        let st = self.statuses.clone();
        Box::pin(async move {
            let r = fut.await;
            if let Ok(resp) = &r {
                st.lock().unwrap().push(resp.status);
            }
            r
        })
    }
}

pub async fn call(cs: &ClientSession, name: &str, args: Option<&str>) -> CallToolResult {
    call_res(cs, name, args)
        .await
        .unwrap_or_else(|e| panic!("{name}: {}", e.text()))
}

pub async fn call_res(
    cs: &ClientSession,
    name: &str,
    args: Option<&str>,
) -> Result<CallToolResult, ClientError> {
    cs.call_tool(
        &ctx10(),
        &CallToolParams {
            name: name.to_string(),
            arguments: args.map(|a| a.as_bytes().to_vec()),
            ..CallToolParams::default()
        },
    )
    .await
}

pub fn text(r: &CallToolResult) -> String {
    support::result_text(r)
}

/// `toolNames`: every page, sorted.
pub async fn tool_names(cs: &ClientSession) -> Vec<String> {
    let mut out = Vec::new();
    let mut p = ListParams::default();
    loop {
        let r = cs.list_tools(&ctx10(), &p).await.unwrap();
        out.extend(r.tools.as_slice().iter().flatten().map(|t| t.name.clone()));
        if r.next_cursor.is_empty() {
            break;
        }
        p.cursor = r.next_cursor.clone();
    }
    out.sort();
    out
}

// -------------------------------------------------- handler-only deps

/// `testDeps`: the handler's limits and access log, no forwarder.
pub struct Deps {
    pub act: Arc<Activity>,
    pub log: Arc<Log>,
    pub path: PathBuf,
    _dir: Scratch,
}

pub fn snap_source(sn: Snapshot) -> SnapshotSource {
    let sn = Arc::new(sn);
    Arc::new(move || Some(sn.clone()))
}

pub async fn deps_with(snap: &SnapshotSource, o: accesslog::Options) -> Deps {
    let dir = Scratch::new("gate-deps");
    let path = dir.path().join("access.jsonl");
    let secrets = Arc::new(Secrets::new(
        snap.clone(),
        Secret::new(Zeroizing::new(HUB_SECRET.to_string())),
    ));
    let s2 = secrets.clone();
    let log = Log::open_with(
        &path,
        accesslog::Options {
            retention: accesslog::log::DEFAULT_RETENTION,
            group: -1,
            secrets: Some(Arc::new(move || s2.get())),
            ..o
        },
    )
    .await
    .unwrap();
    let log = Arc::new(log);
    let act = Arc::new(Activity::new(log.clone(), secrets, None));
    Deps {
        act,
        log,
        path,
        _dir: dir,
    }
}

/// `newHandler(snap, verifier, fw, deps)`.
pub fn handler(
    snap: &SnapshotSource,
    jwks: &Jwks,
    fw: Option<Arc<dyn Forward>>,
    d: &Deps,
    inflight: Option<InFlight>,
    body_read_timeout: Duration,
) -> Arc<GateHandler> {
    Arc::new(GateHandler::new(HandlerDeps {
        snapshot: snap.clone(),
        keys: gate_server::keyset_for(&jwks.url()),
        lim: Arc::new(Limits::new(None, None)),
        inflight,
        act: d.act.clone(),
        companion: fw,
        agg: None,
        hub: None,
        body_read_timeout: if body_read_timeout.is_zero() {
            gate_server::BODY_READ_TIMEOUT
        } else {
            body_read_timeout
        },
        drain: None,
    }))
}

/// Serves `h` on loopback.
pub async fn serve(h: Arc<dyn HttpHandler>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let t = tokio::spawn(async move {
        let _ = http_server::serve(ln, h, gate_server::server_options()).await;
    });
    (addr, t)
}

/// One request on an in-process connection from `remote`
/// (`httptest.NewRequest` + `RemoteAddr`): the status line's code.
pub async fn exchange_from(h: Arc<dyn HttpHandler>, remote: &str, raw: &[u8]) -> u16 {
    let (mut c, s) = tokio::io::duplex(1 << 16);
    let remote: SocketAddr = remote.parse().unwrap();
    let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let opts = gate_server::server_options();
    let srv = tokio::spawn(async move {
        http_server::serve_conn(s, remote, local, h, &opts, http_server::Ctx::new()).await;
    });
    c.write_all(raw).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut out)).await;
    srv.abort();
    status_of(&out)
}

/// `httptest.NewRecorder` for a request whose body the handler may never
/// read: the request is written while the answer is read (a refusal
/// that leaves the body unread ends the write early), from loopback.
pub async fn exchange(h: Arc<dyn HttpHandler>, raw: Vec<u8>) -> u16 {
    let (c, s) = tokio::io::duplex(1 << 16);
    let remote: SocketAddr = "127.0.0.1:5555".parse().unwrap();
    let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let opts = gate_server::server_options();
    let srv = tokio::spawn(async move {
        http_server::serve_conn(s, remote, local, h, &opts, http_server::Ctx::new()).await;
    });
    let (mut rd, mut wr) = tokio::io::split(c);
    let w = tokio::spawn(async move {
        let _ = wr.write_all(&raw).await;
        wr
    });
    let mut out = Vec::new();
    let mut buf = vec![0u8; 4096];
    // The status line is enough: stop at the end of the head.
    let _ = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
    })
    .await;
    w.abort();
    srv.abort();
    status_of(&out)
}

/// A POST of `body` to /mcp on `host` with a bearer token.
pub fn post_bytes(host: &str, tok: &str, body: &str) -> Vec<u8> {
    let mut b = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {tok}\r\nMcp-Protocol-Version: 2025-11-25\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    b.extend_from_slice(body.as_bytes());
    b
}

pub fn status_of(b: &[u8]) -> u16 {
    let s = String::from_utf8_lossy(b);
    s.split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

// --------------------------------------------------------- forwarders

/// `recordingForwarder`: answers 299 after reading the body.
#[derive(Default)]
pub struct Recording {
    pub n: AtomicI64,
    pub seen: Mutex<Option<(String, String, String, String)>>,
}

impl Forward for Recording {
    fn serve<'a, 'c: 'a>(
        &'a self,
        _req: &'a Request,
        body: &'a mut Body<'c>,
        d: &'a Admitted,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.n.fetch_add(1, Ordering::SeqCst);
            let (b, _) = read_all(body).await;
            *self.seen.lock().unwrap() = Some((
                d.user().to_string(),
                d.client().to_string(),
                d.resource().instance.clone(),
                String::from_utf8_lossy(&b).into_owned(),
            ));
            json_answer(299, "")
        })
    }
}

/// The access log's stalled writer (`<-release` in Go's WriteHook).
#[derive(Clone, Default)]
pub struct Stall(Arc<(Mutex<bool>, Condvar)>);

impl Stall {
    pub fn hook(&self) -> accesslog::log::WriteHook {
        let g = self.clone();
        Arc::new(move || {
            let (m, c) = &*g.0;
            let mut open = m.lock().unwrap();
            while !*open {
                open = c.wait(open).unwrap();
            }
            Ok(())
        })
    }

    pub fn release(&self) {
        let (m, c) = &*self.0;
        *m.lock().unwrap() = true;
        c.notify_all();
    }
}

/// Opens the stall when dropped (a failing test never hangs the writer).
pub struct ReleaseOnDrop(pub Stall);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}
