//! bridge_test.go's harness: the gate under test (simulated authz: the
//! `X-Test-User` header is the token's person), the routing base (the
//! companions' Docker names dialled on loopback), the person's client
//! (adding everything a hostile client could send) and the snapshot
//! builders.

#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

pub mod cut_companion;
pub mod fake_companion;
pub mod fake_hub;
pub mod jwks;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::time::Instant;
use zeroize::Zeroizing;

use gocompat::gotime::Time;
use gocompat::http::client::{self as goclient, Client as HttpClient, ClientConfig, SecretHeader};
use gocompat::http::server::{
    self as http_server, Body, Handler as HttpHandler, HandlerFuture, Request,
    ServerOptions as HttpOptions,
};
use gocompat::http::{self, Header};
use mcp_gate::authz::Admitted;
use mcp_gate::bridge::{Bridge, Config, Event, REQUEST_ID_HEADER};
use mcp_gate::config::{self, Cred, CredKey, GateFile, Snapshot};
use mcp_gate::mcpsdk::client::{
    self as mcpclient, CallToolParams, Client, ClientError, ClientOptions, ClientSession,
};
use mcp_gate::mcpsdk::protocol::{CallToolResult, Content, Implementation};
use mcp_gate::mcpsdk::streamable_client::{BoxFuture, RoundTrip, RtError, RtResponse, Transport};
use mcp_gate::secret::Secret;

pub const GITEA_UP: &str = "portcullis-mcp-gitea--gitea:8080";
pub const GRAFANA_UP: &str = "portcullis-mcp-grafana--grafana:8000";
pub const GITEA_URL: &str = "https://gitea.example.com/mcp";

/// The fixture secrets (RDSECRET<n>: the secret scans look for them).
pub const ALICE_TOKEN: &str = "RDSECRET1-alice-gitea";
pub const BOB_TOKEN: &str = "RDSECRET2-bob-gitea";
pub const CALLER_SECRET: &str = "RDSECRET3-caller";

fn vector_json() -> serde_json::Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/internal/config/testdata/mcp-gate.json"
    );
    let mut v = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    expiring_from_now(&mut v);
    v
}

/// The vector's expiring times are fixed dates (bob: 2027-03-31) and the
/// gate judges them on the real clock: each moves to a year from now, so
/// bob stays in (main's Go loaders do the same, 52c79cbb). The vector
/// file itself is byte-equal with the Hub's and never changes.
pub fn expiring_from_now(v: &mut serde_json::Value) {
    let at = std::time::SystemTime::now() + Duration::from_secs(365 * 86_400);
    let at = gocompat::gotime::format_rfc3339(Time::from_system_time(at));
    for r in v["resources"].as_array_mut().into_iter().flatten() {
        if let Some(m) = r
            .get_mut("expiring")
            .and_then(serde_json::Value::as_object_mut)
        {
            for t in m.values_mut() {
                *t = serde_json::Value::String(at.clone());
            }
        }
    }
}

/// `vectorFile`: the contract vector with `mutate` applied, validated.
pub fn vector_file(mutate: impl FnOnce(&mut serde_json::Value)) -> GateFile {
    let mut v = vector_json();
    mutate(&mut v);
    config::parse_gate(&serde_json::to_vec(&v).unwrap()).expect("mutated vector refused")
}

/// The resource of `instance` in a mutable vector.
pub fn res_mut<'a>(f: &'a mut serde_json::Value, instance: &str) -> &'a mut serde_json::Value {
    f["resources"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["instance"] == instance)
        .unwrap()
}

fn cred(id: &str, secret: &str) -> Cred {
    Cred {
        id: id.to_string(),
        minted_at: Time::from_unix(0, 0),
        secret: Secret::new(Zeroizing::new(secret.to_string())),
    }
}

pub fn key(user: &str) -> CredKey {
    CredKey {
        instance: "gitea".to_string(),
        companion: "gitea".to_string(),
        user: user.to_string(),
    }
}

/// `baseSnapshot`, plus bob's credential when `bob` is set.
pub fn snapshot(mutate: impl FnOnce(&mut serde_json::Value), bob: bool) -> Snapshot {
    let mut sn = Snapshot {
        file: Some(vector_file(mutate)),
        ..Snapshot::default()
    };
    sn.creds.insert(key("alice"), cred("7", ALICE_TOKEN));
    if bob {
        sn.creds.insert(key("bob"), cred("8", BOB_TOKEN));
    }
    sn.secrets.insert(
        "grafana/grafana".to_string(),
        Secret::new(Zeroizing::new(CALLER_SECRET.to_string())),
    );
    let attrs = br#"{"version":2,"fields":{"team":"Team"},"users":{"alice":{"team":["Design"]}},"hosts":{"grafana.example.com":{"Grafana-Role":{"alice":"Editor"}}}}"#;
    let log: config::Log = Arc::new(|_: &str| {});
    sn.attrs = Some(config::parse_attributes(attrs, &log).unwrap());
    sn
}

/// The routing base: a companion's Docker name dialled on its loopback
/// port; the bytes on the wire are those of a dial to the name.
pub struct Routes {
    http: HttpClient,
    pub map: Mutex<BTreeMap<String, u16>>,
}

impl Routes {
    pub fn new() -> Arc<Routes> {
        Arc::new(Routes {
            http: HttpClient::new(ClientConfig {
                name: "mcp-gate",
                service: "MCP",
                dial_timeout: Duration::from_secs(2),
                disable_compression: true,
                ..ClientConfig::default()
            }),
            map: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn add(&self, hostport: &str, port: u16) {
        self.map.lock().unwrap().insert(hostport.to_string(), port);
    }
}

impl RoundTrip for Routes {
    fn round_trip(
        &self,
        method: &'static str,
        mut req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        let host = String::from_utf8_lossy(&req.url.host).into_owned();
        let Some(port) = self.map.lock().unwrap().get(&host).copied() else {
            return Box::pin(async move {
                Err(RtError::Refused {
                    text: format!("dial tcp: no route to {host}"),
                    cause: Arc::new(()),
                })
            });
        };
        if req.host.is_empty() {
            req.host = req.url.host.clone();
        }
        req.url.host = format!("127.0.0.1:{port}").into_bytes();
        RoundTrip::round_trip(&self.http, method, req, deadline)
    }
}

pub struct Harness {
    pub bridge: Bridge,
    pub sn: Arc<Mutex<Option<Arc<Snapshot>>>>,
    pub routes: Arc<Routes>,
    pub events: Arc<Mutex<Vec<Event>>>,
    pub logs: Arc<Mutex<Vec<String>>>,
    pub addr: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.task.abort();
        let b = self.bridge.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move { b.close().await });
        }
    }
}

struct Gate {
    bridge: Bridge,
    sn: Arc<Mutex<Option<Arc<Snapshot>>>>,
    n: AtomicI64,
}

impl HttpHandler for Gate {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let sn = self.sn.lock().unwrap().clone();
            let path = String::from_utf8_lossy(&req.url.path).into_owned();
            let res = sn
                .as_ref()
                .and_then(|s| s.resource(&req.host, &path).map(|r| r.r.clone()));
            let Some(res) = res else {
                return http::error(Header::new(), b"unknown resource", 404).into();
            };
            let n = self.n.fetch_add(1, Ordering::SeqCst) + 1;
            let mut r2 = req.clone();
            r2.header
                .set(REQUEST_ID_HEADER.as_bytes(), format!("req-{n}").as_bytes());
            let user = String::from_utf8_lossy(req.header.get(b"X-Test-User")).into_owned();
            let d = Admitted::for_tests(res, &user, "portcullis-ai-claude");
            self.bridge.serve_resource(&r2, body, &d).await
        })
    }
}

impl Harness {
    /// `newHarness(t, sn, ups, tweak)`.
    pub async fn new(
        sn: Snapshot,
        ups: &[(&str, u16)],
        tweak: impl FnOnce(&mut Config),
    ) -> Harness {
        let cur = Arc::new(Mutex::new(Some(Arc::new(sn))));
        let routes = Routes::new();
        for (h, p) in ups {
            routes.add(h, *p);
        }
        let events: Arc<Mutex<Vec<Event>>> = Arc::default();
        let logs: Arc<Mutex<Vec<String>>> = Arc::default();
        let (c2, e2, l2) = (cur.clone(), events.clone(), logs.clone());
        let mut cfg = Config {
            snapshot: Arc::new(move || c2.lock().unwrap().clone()),
            base: Some(routes.clone()),
            on_event: Some(Arc::new(move |e| e2.lock().unwrap().push(e))),
            log: Some(Arc::new(move |l: &str| {
                l2.lock().unwrap().push(l.to_string())
            })),
            mint_wait: Duration::from_secs(3),
            mint_poll: Duration::from_millis(20),
            ..Config::default()
        };
        tweak(&mut cfg);
        let bridge = Bridge::new(cfg);
        let gate = Gate {
            bridge: bridge.clone(),
            sn: cur.clone(),
            n: AtomicI64::new(0),
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = http_server::serve(ln, Arc::new(gate), HttpOptions::default()).await;
        });
        Harness {
            bridge,
            sn: cur,
            routes,
            events,
            logs,
            addr,
            task,
        }
    }

    pub fn store(&self, sn: Snapshot) {
        *self.sn.lock().unwrap() = Some(Arc::new(sn));
    }

    pub fn event_list(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    /// `decisions(method)` ("" = every method).
    pub fn decisions(&self, method: &str) -> Vec<String> {
        self.event_list()
            .into_iter()
            .filter(|e| method.is_empty() || e.method == method)
            .map(|e| e.decision)
            .collect()
    }

    pub fn log_lines(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }

    /// `connect(user, opts)`.
    pub async fn connect(&self, user: &str, o: ClientOpts) -> (ClientSession, Arc<ClientRt>) {
        let rt = Arc::new(ClientRt {
            http: HttpClient::new(ClientConfig::default()),
            host: if o.host.is_empty() {
                "gitea.example.com".to_string()
            } else {
                o.host.clone()
            },
            user: user.to_string(),
            extra: o.extra.clone(),
            set_cookies: Arc::default(),
            session_ids: Arc::default(),
            statuses: Arc::default(),
            exchanges: Arc::default(),
            hold_get_end: Arc::default(),
            get_ends: Arc::default(),
        });
        let tr = Transport::with_round_trip(&format!("http://{}/mcp", self.addr), rt.clone(), 0)
            .max_retries(-1);
        let c = Client::new(
            Implementation {
                name: "person".to_string(),
                version: "1".to_string(),
                ..Implementation::default()
            },
            o.opts.unwrap_or_default(),
        );
        let cs = c
            .connect(&ctx10(), &tr, &o.version)
            .await
            .unwrap_or_else(|e| panic!("connect as {user}: {}", e.text()));
        (cs, rt)
    }
}

#[derive(Default, Clone)]
pub struct ClientOpts {
    pub version: String,
    pub extra: Vec<(String, String)>,
    pub opts: Option<ClientOptions>,
    pub host: String,
}

pub fn v(version: &str) -> ClientOpts {
    ClientOpts {
        version: version.to_string(),
        ..ClientOpts::default()
    }
}

/// `clientRT`: the person's client, on the resource's Host, with
/// everything a hostile client could send.
pub struct ClientRt {
    http: HttpClient,
    host: String,
    user: String,
    extra: Vec<(String, String)>,
    pub set_cookies: Arc<Mutex<Vec<String>>>,
    pub session_ids: Arc<Mutex<Vec<String>>>,
    /// Every answer's (HTTP method, status), in order.
    pub statuses: Arc<Mutex<Vec<(String, u16)>>>,
    /// Every exchange: the request body and the answer's bytes the client
    /// read (oracle_transcript_test.go's `otTee`).
    pub exchanges: Arc<Mutex<Vec<Arc<Exchange>>>>,
    /// Fix round 6: while `Some(released)` and `released` is false, the
    /// end of a GET stream (EOF or error) is held from the client.
    pub hold_get_end: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    /// How many GET streams the client saw end (EOF or error).
    pub get_ends: Arc<std::sync::atomic::AtomicUsize>,
}

pub struct Exchange {
    pub req: String,
    pub ct: String,
    pub resp: Mutex<Vec<u8>>,
}

struct NoBody;

impl mcp_gate::mcpsdk::streamable_client::RtBody for NoBody {
    fn next_chunk(
        &mut self,
        _deadline: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, goclient::ClientError>> {
        Box::pin(async { Ok(None) })
    }
}

struct TeeBody {
    inner: Box<dyn mcp_gate::mcpsdk::streamable_client::RtBody>,
    x: Arc<Exchange>,
    /// A GET's: `ClientRt::hold_get_end`.
    hold_end: Option<Arc<Mutex<Option<Arc<AtomicBool>>>>>,
    /// A GET's: `ClientRt::get_ends`, counted once per stream.
    ends: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

impl mcp_gate::mcpsdk::streamable_client::RtBody for TeeBody {
    fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, goclient::ClientError>> {
        Box::pin(async move {
            let r = self.inner.next_chunk(deadline).await;
            if let Ok(Some(b)) = &r {
                self.x.resp.lock().unwrap().extend_from_slice(b);
            } else if let Some(h) = &self.hold_end {
                loop {
                    let held = h.lock().unwrap().clone();
                    match held {
                        Some(released) if !released.load(Ordering::SeqCst) => {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        _ => break,
                    }
                }
            }
            if !matches!(&r, Ok(Some(_))) {
                if let Some(n) = self.ends.take() {
                    n.fetch_add(1, Ordering::SeqCst);
                }
            }
            r
        })
    }

    fn take_lease(&mut self) -> Option<mcp_gate::mcpsdk::streamable_client::Lease> {
        self.inner.take_lease()
    }

    fn set_budget(&mut self, b: Option<mcp_gate::mcpsdk::streamable_client::Budget>) {
        self.inner.set_budget(b);
    }
}

impl ClientRt {
    /// `otTee.calls`: the answers to the tools/call POSTs, as messages (an
    /// SSE answer's data payloads, a JSON answer's body).
    pub fn tool_calls(&self) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        for x in self.exchanges.lock().unwrap().iter() {
            if !x.req.contains(r#""method":"tools/call""#) {
                continue;
            }
            let body = String::from_utf8_lossy(&x.resp.lock().unwrap()).into_owned();
            let msgs = if x.ct.starts_with("text/event-stream") {
                body.lines()
                    .filter_map(|l| l.strip_prefix("data: ").map(str::to_string))
                    .collect()
            } else {
                vec![body.strip_suffix('\n').unwrap_or(&body).to_string()]
            };
            out.push(msgs);
        }
        out
    }
}

impl RoundTrip for ClientRt {
    fn round_trip(
        &self,
        method: &'static str,
        mut req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        req.host = self.host.clone().into_bytes();
        req.secret_header.push(SecretHeader::new(
            b"Authorization",
            b"Bearer the-persons-access-token",
        ));
        req.header.set(b"X-Test-User", self.user.as_bytes());
        for (k, v) in &self.extra {
            // The transport keeps credentials in its secret slots.
            if gocompat::strings::equal_fold(k.as_bytes(), b"Proxy-Authorization") {
                req.secret_header
                    .push(SecretHeader::new(b"Proxy-Authorization", v.as_bytes()));
                continue;
            }
            req.header.add(k.as_bytes(), v.as_bytes());
        }
        let req_body = match &req.body {
            goclient::Body::InMemory(b)
            | goclient::Body::Opaque(b)
            | goclient::Body::Unknown(b) => String::from_utf8_lossy(b).into_owned(),
            goclient::Body::None => String::new(),
        };
        let fut = RoundTrip::round_trip(&self.http, method, req, deadline);
        let (c2, s2) = (self.set_cookies.clone(), self.session_ids.clone());
        let st2 = self.statuses.clone();
        let ex2 = self.exchanges.clone();
        let hold_end = (method == "GET").then(|| self.hold_get_end.clone());
        let ends = (method == "GET").then(|| self.get_ends.clone());
        Box::pin(async move {
            let mut r = fut.await;
            if let Ok(resp) = &mut r {
                let x = Arc::new(Exchange {
                    req: req_body,
                    ct: String::from_utf8_lossy(resp.header.get(b"Content-Type")).into_owned(),
                    resp: Mutex::default(),
                });
                ex2.lock().unwrap().push(x.clone());
                let inner = std::mem::replace(&mut resp.body, Box::new(NoBody));
                resp.body = Box::new(TeeBody {
                    inner,
                    x,
                    hold_end,
                    ends,
                });
                st2.lock().unwrap().push((method.to_string(), resp.status));
                for v in resp.header.values(b"Set-Cookie") {
                    c2.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(v).into_owned());
                }
                let sid = resp.header.get(b"Mcp-Session-Id");
                if !sid.is_empty() {
                    s2.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(sid).into_owned());
                }
            }
            r
        })
    }
}

pub fn ctx10() -> mcpclient::Ctx {
    mcpclient::Ctx::background().with_timeout(Duration::from_secs(10))
}

/// `call(t, cs, name, args)`: args = raw JSON (None = `{}`).
pub async fn call(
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

/// `resultText`.
pub fn result_text(r: &CallToolResult) -> String {
    r.content
        .iter()
        .filter_map(|c| match c {
            Content::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

/// Headers the upstream may see at all (§15.5).
pub const TRANSPORT_HEADERS: [&str; 9] = [
    "Accept",
    "Content-Type",
    "Content-Length",
    "User-Agent",
    "Mcp-Protocol-Version",
    "Mcp-Method",
    "Mcp-Name",
    "Mcp-Session-Id",
    "Last-Event-Id",
];

/// `checkOnlyHeaders`.
pub fn check_only_headers(hs: &[(String, Header)], identity: &[&str]) {
    for (i, (_, h)) in hs.iter().enumerate() {
        for (k, vs) in h.iter() {
            let k = String::from_utf8_lossy(k).into_owned();
            let ok = TRANSPORT_HEADERS
                .iter()
                .chain(identity.iter())
                .any(|a| gocompat::strings::equal_fold(a.as_bytes(), k.as_bytes()))
                || k.to_ascii_lowercase().starts_with("mcp-param-");
            assert!(ok, "upstream request {i} carried {k}: {vs:?}");
        }
    }
}

/// A raw POST to the gate (`rawPost`): status, header, body.
pub async fn raw_post(
    h: &Harness,
    host: &str,
    user: &str,
    sid: &str,
    version: &str,
    body: &str,
) -> (u16, Header, String) {
    let http = HttpClient::new(ClientConfig::default());
    let url = gocompat::url::parse(format!("http://{}/mcp", h.addr).as_bytes()).unwrap();
    let mut header = Header::new();
    header.set(b"Content-Type", b"application/json");
    header.set(b"Accept", b"application/json, text/event-stream");
    header.set(b"X-Test-User", user.as_bytes());
    if !version.is_empty() {
        header.set(b"Mcp-Protocol-Version", version.as_bytes());
    }
    if !sid.is_empty() {
        header.set(b"Mcp-Session-Id", sid.as_bytes());
    }
    let req = goclient::Request {
        method: "POST",
        url,
        host: host.as_bytes().to_vec(),
        header,
        secret_header: vec![SecretHeader::new(b"Authorization", b"Bearer tok")],
        body: goclient::Body::InMemory(Zeroizing::new(body.as_bytes().to_vec())),
    };
    let mut resp = RoundTrip::round_trip(&http, "POST", req, None)
        .await
        .unwrap_or_else(|_| panic!("raw post"));
    let mut out = Vec::new();
    while let Ok(Some(c)) = resp.body.next_chunk(None).await {
        out.extend_from_slice(&c);
    }
    (
        resp.status,
        resp.header,
        String::from_utf8_lossy(&out).into_owned(),
    )
}

/// Polls `f` every 20 ms for up to `secs` seconds.
pub async fn eventually(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if f() {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
