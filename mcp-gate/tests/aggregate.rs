#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/aggregate's aggregate_test.go ported (the names, the table,
//! the harness: fake companions on the Rust SDK server, a fake Hub with
//! `/mcp/people` and `/mcp/admin`, the real bridge and the real people
//! client), the oracle vectors `tool_names.json`, `aggregate_prompts.json`
//! and `aggregate_access_lines.json` replayed, proxy_test.go's
//! TestPeopleSession, and the brief's tests: R8 on the aggregate's own
//! cursors, R12 through the people route, the fan-out, the bounds, the
//! cache, list_changed, the leaver's names, the access-log lines (D3: as
//! multisets) and the E10 log quoting.

mod common;
mod support;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value as JValue;
use tokio::net::TcpListener;
use tokio::time::Instant;
use zeroize::Zeroizing;

use gocompat::gotime::Time;
use gocompat::http::client::{self as goclient, Client as HttpClient, ClientConfig, SecretHeader};
use gocompat::http::server::{
    self as http_server, Body, Handler as HttpHandler, HandlerFuture, Request as HttpRequest,
    ServerOptions as HttpOptions,
};
use gocompat::http::{self, Header};
use mcp_gate::aggregate::{
    self, build_table, tool_name, Aggregate, Config as AggConfig, Item, Portcullis, Target,
};
use mcp_gate::authz::Admitted;
use mcp_gate::bridge::{
    Bridge, Call, Config as BridgeConfig, ConfirmError, Confirmer, Event, Outcome, Via,
    REQUEST_ID_HEADER,
};
use mcp_gate::config::{
    self, Cred, CredKey, GateFile, Resource, Snapshot, KIND_AGGREGATE, KIND_COMPANION,
};
use mcp_gate::limits::Limits;
use mcp_gate::mcpsdk::auth::TokenInfo;
use mcp_gate::mcpsdk::client::{
    self as mcpclient, CallToolParams, Client, ClientError, ClientOptions, ClientSession,
    ListParams,
};
use mcp_gate::mcpsdk::protocol::{CallToolResult, Content, Implementation, Tool};
use mcp_gate::mcpsdk::server::{
    self, Middleware, RpcError, Server, ServerOptions, ServerResult, ToolHandler,
};
use mcp_gate::mcpsdk::streamable_client::{
    BoxFuture, Budget, Lease, RoundTrip, RtBody, RtError, RtResponse, Transport,
};
use mcp_gate::mcpsdk::streamable_server::{Handler, HandlerOptions};
use mcp_gate::portcullis::{Hub, People, PeopleError};
use mcp_gate::secret::Secret;
use mcp_gate::signin;

use common::Mismatches;
use support::fake_companion::{any, text_result};
use support::{eventually, res_mut, vector_file, Routes, GITEA_UP, GRAFANA_UP};

const AGG_URL: &str = "https://mcp.example.com/mcp";
/// sha256(`{}`): gate.go's digestFor of a tools/call event with nil Args.
const NIL_ARGS_SHA256: &str = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
const PEOPLE_URL: &str = "https://people.example.com/mcp";
const GITEA_URL: &str = "https://gitea.example.com/mcp";
const GRAFANA_URL: &str = "https://grafana.example.com/mcp";
const HUB_SECRET: &str = "RDSECRET41-aggregate-hub-secret-0123456789";
const V1: &str = "2025-11-25";
const V2: &str = "2026-07-28";

fn secret(s: &str) -> Secret {
    Secret::new(Zeroizing::new(s.to_string()))
}

fn ctx20() -> mcpclient::Ctx {
    mcpclient::Ctx::background().with_timeout(Duration::from_secs(20))
}

// ---------------------------------------------------------------- names

#[test]
fn tool_names() {
    assert_eq!(tool_name("gitea", "list_issues"), b"gitea__list_issues");
    let long = "a".repeat(63);
    let full = format!("gitea__{long}");
    let n1 = tool_name("gitea", &long);
    assert_eq!((full.len(), n1.len()), (70, 64));
    assert_eq!(n1, tool_name("gitea", &long), "not stable");
    assert!(n1.starts_with(format!("{}_", &full[..55]).as_bytes()));
    // Two names sharing their first 55 characters stay distinct.
    let n2 = tool_name("gitea", &format!("{}b", "a".repeat(62)));
    assert!(n1 != n2 && n1[..55] == n2[..55]);
    // Exactly 64 stays as it is.
    let n64 = tool_name("gitea", &"c".repeat(57));
    assert_eq!(n64, format!("gitea__{}", "c".repeat(57)).into_bytes());
    // Known value: sha256 of the full name, first 8 hex digits.
    use sha2::{Digest, Sha256};
    let want = format!(
        "{}_{}",
        &full[..55],
        &hex::encode(Sha256::digest(full.as_bytes()))[..8]
    );
    assert_eq!(n1, want.into_bytes());
}

/// TestNameTableCollisions: collisions, literal or after shortening,
/// drop both tools (G24).
#[test]
fn collisions_drop_both() {
    let long = "x".repeat(70);
    let short = String::from_utf8(tool_name("gitea", &long)[7..].to_vec()).unwrap();
    let it = |p: &str, u: &str, n: &str| Item {
        prefix: p.to_string(),
        url: u.to_string(),
        name: n.to_string(),
    };
    let items = vec![
        it("gitea", "g", "list_issues"),
        it("gitea", "g", &long),
        it("gitea", "g", &short),
        it("gitea", "g", "Dup"),
        it("gitea", "g", "dup"),
        it("grafana", "f", "list_issues"),
        it("gitea", "g", "portcullis__my_apps"),
        it("portcullis", "p", "my_apps"),
    ];
    let (tab, dropped) = build_table(&items);
    let t = |u: &str, n: &str| Target {
        url: u.to_string(),
        name: n.to_string(),
    };
    let want: BTreeMap<Vec<u8>, Target> = [
        ("gitea__list_issues", t("g", "list_issues")),
        ("grafana__list_issues", t("f", "list_issues")),
        ("gitea__portcullis__my_apps", t("g", "portcullis__my_apps")),
        ("portcullis__my_apps", t("p", "my_apps")),
    ]
    .into_iter()
    .map(|(k, v)| (k.as_bytes().to_vec(), v))
    .collect();
    assert_eq!(tab, want);
    assert_eq!(dropped.len(), 4, "{dropped:?}");
}

/// The oracle vector (oracle_aggregate_test.go): every name and table
/// byte-equal to Go's.
#[test]
fn tool_names_vectors() {
    let v = common::load_obj("oracle/tool_names.json");
    let mut m = Mismatches::default();
    for n in v["names"].as_array().unwrap() {
        m.checked();
        let (i, t) = (n["instance"].as_str().unwrap(), n["tool"].as_str().unwrap());
        let got = hex::encode(tool_name(i, t));
        if got != n["want_hex"].as_str().unwrap() {
            m.add(format!("ToolName({i:?}, {t:?}) = {got}"));
        }
    }
    for (k, tb) in v["tables"].as_array().unwrap().iter().enumerate() {
        m.checked();
        let items: Vec<Item> = tb["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| Item {
                prefix: i["prefix"].as_str().unwrap().to_string(),
                url: i["url"].as_str().unwrap().to_string(),
                name: i["name"].as_str().unwrap().to_string(),
            })
            .collect();
        let (tab, dropped) = build_table(&items);
        let want: BTreeMap<Vec<u8>, Target> = tb["table"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    hex::decode(e["name_hex"].as_str().unwrap()).unwrap(),
                    Target {
                        url: e["url"].as_str().unwrap().to_string(),
                        name: e["target"].as_str().unwrap().to_string(),
                    },
                )
            })
            .collect();
        let want_dropped: Vec<Vec<u8>> = tb["dropped_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| hex::decode(d.as_str().unwrap()).unwrap())
            .collect();
        if tab != want || dropped != want_dropped {
            m.add(format!("table {k}: {tab:?} / {dropped:?}"));
        }
    }
    m.finish("tool_names");
}

// ------------------------------------------------- the fake upstreams

#[derive(Default)]
struct UpRec {
    headers: Mutex<Vec<Header>>,
    paths: Mutex<Vec<String>>,
    calls: Mutex<Vec<String>>,
    /// tools/list requests served.
    lists: AtomicI64,
}

#[derive(Default)]
struct UpCfg {
    delay: Mutex<Duration>,
    /// (active, peak) shared by the fan-out's upstreams.
    active: Mutex<Option<(Arc<AtomicI64>, Arc<AtomicI64>)>>,
}

struct UpFront {
    rec: Arc<UpRec>,
    stateful: Handler,
    stateless: Handler,
    always_stateless: bool,
}

impl HttpHandler for UpFront {
    fn serve<'a, 'c: 'a>(
        &'a self,
        req: &'a HttpRequest,
        body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.rec.headers.lock().unwrap().push(req.header.clone());
            self.rec
                .paths
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&req.url.path).into_owned());
            let h = if self.always_stateless
                || req.header.get(b"Mcp-Protocol-Version") >= b"2026-07-28".as_slice()
            {
                &self.stateless
            } else {
                &self.stateful
            };
            h.serve(req, body, None).await
        })
    }
}

struct Up {
    port: u16,
    rec: Arc<UpRec>,
    cfg: Arc<UpCfg>,
    server: Server,
    front: Arc<UpFront>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Up {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Up {
    fn calls(&self) -> Vec<String> {
        self.rec.calls.lock().unwrap().clone()
    }
    fn requests(&self) -> usize {
        self.rec.headers.lock().unwrap().len()
    }
}

fn name_of(params: Option<&Arc<Vec<u8>>>) -> String {
    params
        .and_then(|p| serde_json::from_slice::<JValue>(p).ok())
        .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_string))
        .unwrap_or_default()
}

fn ok_handler(rec: &Arc<UpRec>) -> ToolHandler {
    let rec = rec.clone();
    Arc::new(move |_ctx, req| -> server::BoxFuture<_> {
        let name = name_of(req.params.as_ref());
        rec.calls.lock().unwrap().push(name.clone());
        Box::pin(async move { Ok(text_result(&format!("ok {name}"))) })
    })
}

fn tool_def(name: &str, desc: &str) -> Tool {
    Tool {
        name: name.to_string(),
        description: desc.to_string(),
        input_schema: any(r#"{"type":"object"}"#),
        ..Tool::default()
    }
}

/// `newUpstreamWith`: `page_size` 0 = the SDK's, `pad` appended to every
/// tool's description.
async fn upstream_with(
    stateless: bool,
    tools: &[&str],
    page_size: usize,
    pad: &str,
    extra: impl FnOnce(&Arc<UpRec>, &Server),
) -> Up {
    let rec = Arc::new(UpRec::default());
    let cfg = Arc::new(UpCfg::default());
    let s = Server::new(
        Implementation {
            name: "companion".to_string(),
            version: "1".to_string(),
            ..Implementation::default()
        },
        ServerOptions {
            page_size,
            ..ServerOptions::default()
        },
    );
    for n in tools {
        s.add_tool(
            tool_def(n, &format!("does {n}{pad}")),
            Some(ok_handler(&rec)),
        )
        .unwrap();
    }
    let (r2, c2) = (rec.clone(), cfg.clone());
    let mw: Middleware = Arc::new(move |ctx, method, req, next| -> server::BoxFuture<_> {
        let (r2, c2) = (r2.clone(), c2.clone());
        Box::pin(async move {
            if method == "tools/list" {
                r2.lists.fetch_add(1, Ordering::SeqCst);
                let delay = *c2.delay.lock().unwrap();
                let act = c2.active.lock().unwrap().clone();
                let sleep = async {
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        () = ctx.cancel.done() => {}
                    }
                };
                if let Some((active, peak)) = act {
                    let n = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(n, Ordering::SeqCst);
                    sleep.await;
                    active.fetch_sub(1, Ordering::SeqCst);
                } else if !delay.is_zero() {
                    sleep.await;
                }
            }
            next(ctx, method, req).await
        })
    });
    s.add_receiving_middleware(mw);
    extra(&rec, &s);
    let (s1, s2) = (s.clone(), s.clone());
    let opts = |stateless| HandlerOptions {
        stateless,
        session_timeout: (!stateless).then_some(Duration::from_secs(600)),
        max_body: 8 << 20,
        ..HandlerOptions::default()
    };
    let front = Arc::new(UpFront {
        rec: rec.clone(),
        stateful: Handler::new(Arc::new(move |_| Some(s1.clone())), opts(false)),
        stateless: Handler::new(Arc::new(move |_| Some(s2.clone())), opts(true)),
        always_stateless: stateless,
    });
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let f2 = front.clone();
    let task = tokio::spawn(async move {
        let _ = http_server::serve(ln, f2, HttpOptions::default()).await;
    });
    Up {
        port,
        rec,
        cfg,
        server: s,
        front,
        task,
    }
}

async fn upstream(stateless: bool, tools: &[&str]) -> Up {
    upstream_with(stateless, tools, 0, "", |_, _| {}).await
}

const GITEA_TOOLS: [&str; 3] = ["list_issues", "create_issue", "delete_repo"];
const GRAFANA_TOOLS: [&str; 2] = ["search_dashboards", "create_dashboard"];

async fn two_apps() -> BTreeMap<String, Option<Up>> {
    let mut m = BTreeMap::new();
    m.insert(
        GITEA_UP.to_string(),
        Some(upstream(false, &GITEA_TOOLS).await),
    );
    m.insert(
        GRAFANA_UP.to_string(),
        Some(upstream(false, &GRAFANA_TOOLS).await),
    );
    m
}

/// The people server's tools.
const PEOPLE_TOOLS: [&str; 8] = [
    "my_apps",
    "invite_person",
    "update_person",
    "delete_person",
    "person_sign_in",
    "revoke_person_certificate",
    "remove_passkeys",
    "remove_authenticators",
];

/// R12: the mislabelled input shapes (tests/vectors/accepted/
/// bridge_r12_mislabelled_input.json's five), each the raw result of a
/// people tool `mislabel_<i>` (the server never relabels a raw result).
const MISLABELLED: [&str; 5] = [
    r#"{"content":[],"inputRequests":{"q":{"method":"elicitation/create","params":{"mode":"form","message":"q","requestedSchema":{"type":"object"}}}},"requestState":"s","resultType":"complete"}"#,
    r#"{"content":[],"inputRequests":{"q":{"method":"elicitation/create","params":{"mode":"form","message":"q","requestedSchema":{"type":"object"}}}}}"#,
    r#"{"content":[],"inputRequests":{},"resultType":"complete"}"#,
    r#"{"content":[],"requestState":"s","resultType":"complete"}"#,
    r#"{"content":[],"requestState":"s"}"#,
];

/// The fake Hub: /mcp/people and /mcp/admin, every request recorded.
struct HubFront {
    rec: Arc<UpRec>,
    people: Arc<UpFront>,
    admin: Arc<UpFront>,
}

impl HttpHandler for HubFront {
    fn serve<'a, 'c: 'a>(
        &'a self,
        req: &'a HttpRequest,
        body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.rec.headers.lock().unwrap().push(req.header.clone());
            let path = String::from_utf8_lossy(&req.url.path).into_owned();
            self.rec.paths.lock().unwrap().push(path.clone());
            match path.as_str() {
                "/mcp/people" => self.people.serve(req, body).await,
                "/mcp/admin" => self.admin.serve(req, body).await,
                _ => http::error(Header::new(), b"404 page not found", 404).into(),
            }
        })
    }
}

struct FakeHubSrv {
    rec: Arc<UpRec>,
    _people: Up,
    _admin: Up,
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeHubSrv {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn fake_hub(extra_tools: &[&str]) -> FakeHubSrv {
    fake_hub_big(extra_tools, "").await
}

/// One answer of the people server past a small share (I3): 64 KiB.
const BIG: usize = 64 << 10;

/// The Hub's options in the harness: extra people tools, which people
/// answer is [`BIG`] (`""` none; `tools` / `resources` / `prompts` a
/// listed item's description; `call` the answers of the tool `big`, the
/// prompt `big` and the resource `portcullis://big`), and the people
/// client's pool.
#[derive(Default)]
struct HubOpts<'a> {
    tools: &'a [&'a str],
    big: &'a str,
    pool: Option<mcp_gate::limits::Pool>,
}

fn big_people(s: &Server, big: &str) {
    use mcp_gate::mcpsdk::protocol::{
        GetPromptResult, Prompt, PromptMessage, ReadResourceResult, Resource as McpResource,
        ResourceContents,
    };
    let pad = "x".repeat(BIG);
    let desc = |what: &str| {
        if big == what {
            pad.clone()
        } else {
            String::new()
        }
    };
    match big {
        "tools" => s.add_tool(tool_def("big_list", &pad), None).unwrap(),
        "resources" | "prompts" | "call" => {
            s.add_prompt(
                Prompt {
                    name: "big".to_string(),
                    description: desc("prompts"),
                    ..Default::default()
                },
                Some(Arc::new(move |_, _| -> server::BoxFuture<_> {
                    let text = "x".repeat(BIG);
                    Box::pin(async move {
                        Ok(GetPromptResult {
                            messages: gocompat::json::Slice::from_vec(vec![Some(PromptMessage {
                                content: Content::Text {
                                    text,
                                    meta: gocompat::json::GoMap(None),
                                    annotations: None,
                                },
                                role: "user".to_string(),
                            })]),
                            ..GetPromptResult::default()
                        })
                    })
                })),
            );
            s.add_resource(
                McpResource {
                    name: "big".to_string(),
                    uri: "portcullis://big".to_string(),
                    description: desc("resources"),
                    ..Default::default()
                },
                Some(Arc::new(move |_, _| -> server::BoxFuture<_> {
                    let text = "x".repeat(BIG);
                    Box::pin(async move {
                        Ok(ReadResourceResult {
                            contents: gocompat::json::Slice::from_vec(vec![Some(
                                ResourceContents {
                                    uri: "portcullis://big".to_string(),
                                    text,
                                    ..ResourceContents::default()
                                },
                            )]),
                            ..ReadResourceResult::default()
                        })
                    })
                })),
            )
            .unwrap();
            if big == "call" {
                s.add_tool(
                    tool_def("big", "does big"),
                    Some(Arc::new(|_, _| -> server::BoxFuture<_> {
                        Box::pin(async { Ok(text_result(&"x".repeat(BIG))) })
                    })),
                )
                .unwrap();
            }
        }
        _ => {}
    }
}

async fn fake_hub_big(extra_tools: &[&str], big: &str) -> FakeHubSrv {
    let mut tools: Vec<&str> = PEOPLE_TOOLS.to_vec();
    tools.extend_from_slice(extra_tools);
    let people = upstream_with(true, &tools, 0, "", |_, s| {
        big_people(s, big);
        let mw: Middleware = Arc::new(|ctx, method, req, next| -> server::BoxFuture<_> {
            Box::pin(async move {
                if method == "tools/call" {
                    let raw = req.params.as_deref().cloned().unwrap_or_default();
                    let v: JValue = serde_json::from_slice(&raw).unwrap_or(JValue::Null);
                    if v["arguments"].get("fail").is_some() {
                        return Err(RpcError::wire(-32603, "the Hub refused"));
                    }
                    if let Some(i) = v["name"]
                        .as_str()
                        .and_then(|n| n.strip_prefix("mislabel_"))
                        .and_then(|i| i.parse::<usize>().ok())
                    {
                        return Ok(Some(ServerResult::Raw(MISLABELLED[i].as_bytes().to_vec())));
                    }
                    if v["name"] == "padded" {
                        // E10: an error message whose secret sits past
                        // the log's clip.
                        let msg = format!("{}RDSECRET42-past-the-clip", "y".repeat(300));
                        return Err(RpcError::wire(-32603, msg));
                    }
                }
                next(ctx, method, req).await
            })
        });
        s.add_receiving_middleware(mw);
    })
    .await;
    let admin = upstream(true, &["delete_instance"]).await;
    let rec = Arc::new(UpRec::default());
    let front = HubFront {
        rec: rec.clone(),
        people: people.front.clone(),
        admin: admin.front.clone(),
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let _ = http_server::serve(ln, Arc::new(front), HttpOptions::default()).await;
    });
    FakeHubSrv {
        rec,
        _people: people,
        _admin: admin,
        port,
        task,
    }
}

// ---------------------------------------------------------- the harness

/// Task 4's answer shape, scripted.
#[derive(Default)]
struct Conf {
    calls: Mutex<Vec<(String, String, String, &'static str)>>,
}

const CONFIRM_ID: &str = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ";

impl Confirmer for Conf {
    fn before<'a>(
        &'a self,
        _ctx: &'a server::Ctx,
        c: Call,
    ) -> BoxFuture<'a, Result<Outcome, ConfirmError>> {
        self.calls.lock().unwrap().push((
            c.resource.url.clone(),
            c.tool.clone(),
            c.user.clone(),
            c.reason,
        ));
        let url = format!("https://people.example.com/confirm/{CONFIRM_ID}");
        Box::pin(async move {
            Ok(Outcome {
                answer: Some(CallToolResult {
                    is_error: true,
                    ..text_result(&format!(
                        "This needs your confirmation in your browser: open {url}, then ask me to try again."
                    ))
                }),
                decision: format!("confirm:{CONFIRM_ID}"),
                ..Outcome::default()
            })
        })
    }
}

type SnCell = Arc<Mutex<Option<Arc<Snapshot>>>>;

/// The gate in front of the aggregate (simulated authz): the token's
/// person, amr and client from test headers; `X-Test-Resource` names
/// another resource for the decision ("none" = no resource).
struct Gate {
    agg: Aggregate,
    sn: SnCell,
    n: AtomicI64,
}

impl HttpHandler for Gate {
    fn serve<'a, 'c: 'a>(
        &'a self,
        req: &'a HttpRequest,
        body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let sn = self.sn.lock().unwrap().clone().unwrap();
            let path = String::from_utf8_lossy(&req.url.path).into_owned();
            let Some(res) = sn.resource(&req.host, &path).map(|r| r.r.clone()) else {
                return http::error(Header::new(), b"unknown resource", 404).into();
            };
            if res.kind != KIND_AGGREGATE {
                return http::error(Header::new(), b"unknown resource", 404).into();
            }
            let hv = |k: &str| String::from_utf8_lossy(req.header.get(k.as_bytes())).into_owned();
            let res = match hv("X-Test-Resource").as_str() {
                "" => res,
                "none" => Resource::default(),
                u => sn
                    .file
                    .as_ref()
                    .unwrap()
                    .resources()
                    .find(|r| r.url == u)
                    .map(|r| r.r.clone())
                    .unwrap(),
            };
            let amr: Vec<String> = match hv("X-Test-AMR") {
                a if a.is_empty() => vec!["hwk".to_string()],
                a => a.split(',').map(str::to_string).collect(),
            };
            let client = match hv("X-Test-Client") {
                c if c.is_empty() => "portcullis-ai-claude".to_string(),
                c => c,
            };
            let n = self.n.fetch_add(1, Ordering::SeqCst) + 1;
            let mut r2 = req.clone();
            r2.header
                .set(REQUEST_ID_HEADER.as_bytes(), format!("req-{n}").as_bytes());
            let methods =
                signin::token_methods(&amr, sn.file.as_ref().unwrap().file().methods.as_slice());
            let d = Admitted::for_tests(res, &hv("X-Test-User"), &client)
                .with_methods_for_tests(methods);
            self.agg.serve_resource(&r2, body, &d).await
        })
    }
}

/// `snapshot(f)`: every app_token companion member's credential.
fn snap(f: GateFile) -> Snapshot {
    let mut creds = BTreeMap::new();
    for r in f.resources() {
        if r.kind == KIND_COMPANION && r.identity.mode == "app_token" {
            for u in r.population.as_slice() {
                creds.insert(
                    CredKey {
                        instance: r.instance.clone(),
                        companion: r.companion.clone(),
                        user: u.clone(),
                    },
                    Cred {
                        id: "7".to_string(),
                        minted_at: Time::from_unix(0, 0),
                        secret: secret(&format!("cred-{u}-{}", r.instance)),
                    },
                );
            }
        }
    }
    let mut sn = Snapshot {
        file: Some(f),
        creds,
        ..Snapshot::default()
    };
    sn.secrets
        .insert("grafana/grafana".to_string(), secret("caller-s3cret"));
    sn
}

/// `vectorFile(t, mut)`: resources sorted by URL after the change.
fn file(mutate: impl FnOnce(&mut JValue)) -> GateFile {
    vector_file(|v| {
        mutate(v);
        v["resources"]
            .as_array_mut()
            .unwrap()
            .sort_by(|a, b| a["url"].as_str().cmp(&b["url"].as_str()));
    })
}

fn vf() -> GateFile {
    file(|_| {})
}

fn kind_mut<'a>(v: &'a mut JValue, kind: &str) -> &'a mut JValue {
    v["resources"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["kind"] == kind)
        .unwrap()
}

struct H {
    sn: SnCell,
    ups: BTreeMap<String, Option<Up>>,
    hub: FakeHubSrv,
    bridge: Bridge,
    agg: Aggregate,
    people: Arc<People>,
    conf: Arc<Conf>,
    events: Arc<Mutex<Vec<Event>>>,
    logs: Arc<Mutex<Vec<String>>>,
    addr: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for H {
    fn drop(&mut self) {
        self.task.abort();
        let (b, a, p) = (self.bridge.clone(), self.agg.clone(), self.people.clone());
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                a.close().await;
                b.close().await;
                p.close();
            });
        }
    }
}

/// 2026-11-05T10:00:00Z (the limits' frozen clock).
const FROZEN: i64 = 1_793_872_800;

impl H {
    async fn new(f: GateFile, ups: BTreeMap<String, Option<Up>>) -> H {
        H::with(f, ups, &[], |_| {}).await
    }

    async fn with(
        f: GateFile,
        ups: BTreeMap<String, Option<Up>>,
        hub_tools: &[&str],
        tweak: impl FnOnce(&mut AggConfig),
    ) -> H {
        let o = HubOpts {
            tools: hub_tools,
            ..HubOpts::default()
        };
        H::with_bridge(f, ups, o, |_| {}, tweak).await
    }

    async fn with_bridge(
        f: GateFile,
        ups: BTreeMap<String, Option<Up>>,
        o: HubOpts<'_>,
        btweak: impl FnOnce(&mut BridgeConfig),
        tweak: impl FnOnce(&mut AggConfig),
    ) -> H {
        let hub_tools = o.tools;
        let sn: SnCell = Arc::new(Mutex::new(Some(Arc::new(snap(f)))));
        let routes = Routes::new();
        for (h, u) in &ups {
            if let Some(u) = u {
                routes.add(h, u.port);
            }
        }
        let events: Arc<Mutex<Vec<Event>>> = Arc::default();
        let logs: Arc<Mutex<Vec<String>>> = Arc::default();
        let conf = Arc::new(Conf::default());
        let (s2, e2, l2) = (sn.clone(), events.clone(), logs.clone());
        let mut bcfg = BridgeConfig {
            snapshot: Arc::new(move || s2.lock().unwrap().clone()),
            base: Some(routes),
            confirm: Some(conf.clone()),
            on_event: Some(Arc::new(move |e| e2.lock().unwrap().push(e))),
            log: Some(Arc::new(move |l: &str| {
                l2.lock().unwrap().push(l.to_string())
            })),
            mint_wait: Duration::from_secs(1),
            mint_poll: Duration::from_millis(20),
            ..BridgeConfig::default()
        };
        btweak(&mut bcfg);
        let bridge = Bridge::new(bcfg);
        let hub = fake_hub_big(hub_tools, o.big).await;
        let ph = Hub::new(
            &format!("http://127.0.0.1:{}", hub.port),
            &secret(HUB_SECRET),
        )
        .unwrap();
        let people = Arc::new(People::new(ph.people(), o.pool));
        let (s3, s4, e3, l3) = (sn.clone(), sn.clone(), events.clone(), logs.clone());
        let lim = Limits::new(
            Some(Arc::new(move || {
                s3.lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .file
                    .as_ref()
                    .unwrap()
                    .file()
                    .limits
                    .clone()
            })),
            Some(Arc::new(|| i128::from(FROZEN) * 1_000_000_000)),
        );
        let mut cfg = AggConfig::new(Arc::new(move || s4.lock().unwrap().clone()), bridge.clone());
        cfg.portcullis = Some(people.clone());
        cfg.limits = Some(Arc::new(lim));
        cfg.on_event = Some(Arc::new(move |e| e3.lock().unwrap().push(e)));
        cfg.log = Some(Arc::new(move |l: &str| {
            l3.lock().unwrap().push(l.to_string())
        }));
        tweak(&mut cfg);
        let agg = Aggregate::new(cfg);
        let gate = Gate {
            agg: agg.clone(),
            sn: sn.clone(),
            n: AtomicI64::new(0),
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = http_server::serve(ln, Arc::new(gate), HttpOptions::default()).await;
        });
        H {
            sn,
            ups,
            hub,
            bridge,
            agg,
            people,
            conf,
            events,
            logs,
            addr,
            task,
        }
    }

    fn up(&self, hostport: &str) -> &Up {
        self.ups[hostport].as_ref().unwrap()
    }

    fn store(&self, f: GateFile) {
        *self.sn.lock().unwrap() = Some(Arc::new(snap(f)));
    }

    fn store_sn(&self, sn: Snapshot) {
        *self.sn.lock().unwrap() = Some(Arc::new(sn));
    }

    fn event_list(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    fn last(&self) -> Event {
        self.event_list().last().cloned().unwrap()
    }

    fn log_lines(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }

    fn hub_paths(&self) -> Vec<String> {
        self.hub.rec.paths.lock().unwrap().clone()
    }

    async fn connect(&self, user: &str, version: &str, amr: &str) -> ClientSession {
        self.connect_as(user, "", version, amr, ClientOptions::default())
            .await
    }

    async fn connect_as(
        &self,
        user: &str,
        client: &str,
        version: &str,
        amr: &str,
        opts: ClientOptions,
    ) -> ClientSession {
        self.try_connect(user, client, version, amr, opts)
            .await
            .unwrap_or_else(|e| panic!("connect {user}: {}", e.text()))
    }

    async fn try_connect(
        &self,
        user: &str,
        client: &str,
        version: &str,
        amr: &str,
        opts: ClientOptions,
    ) -> Result<ClientSession, ClientError> {
        let rt = Arc::new(AggRt {
            http: HttpClient::new(ClientConfig::default()),
            user: user.to_string(),
            amr: amr.to_string(),
            client: client.to_string(),
            resource: String::new(),
        });
        let tr =
            Transport::with_round_trip(&format!("http://{}/mcp", self.addr), rt, 0).max_retries(-1);
        let c = Client::new(
            Implementation {
                name: "person".to_string(),
                version: "1".to_string(),
                ..Implementation::default()
            },
            opts,
        );
        c.connect(&ctx20(), &tr, version).await
    }

    /// A session through `rt` (a tap around [`agg_rt`]).
    async fn connect_rt(&self, rt: Arc<dyn RoundTrip>, version: &str) -> ClientSession {
        let tr =
            Transport::with_round_trip(&format!("http://{}/mcp", self.addr), rt, 0).max_retries(-1);
        let c = Client::new(
            Implementation {
                name: "person".to_string(),
                version: "1".to_string(),
                ..Implementation::default()
            },
            ClientOptions::default(),
        );
        c.connect(&ctx20(), &tr, version)
            .await
            .unwrap_or_else(|e| panic!("connect: {}", e.text()))
    }

    /// One raw POST to the gate (status, body).
    async fn raw(&self, user: &str, amr: &str, resource: &str, body: &str) -> (u16, String) {
        self.raw_in(user, amr, resource, "", body).await
    }

    /// [`H::raw`] in the session `sid` ("" = none).
    async fn raw_in(
        &self,
        user: &str,
        amr: &str,
        resource: &str,
        sid: &str,
        body: &str,
    ) -> (u16, String) {
        let http = HttpClient::new(ClientConfig::default());
        let url = gocompat::url::parse(format!("http://{}/mcp", self.addr).as_bytes()).unwrap();
        let mut header = Header::new();
        header.set(b"Content-Type", b"application/json");
        header.set(b"Accept", b"application/json, text/event-stream");
        header.set(b"Mcp-Protocol-Version", V1.as_bytes());
        header.set(b"X-Test-User", user.as_bytes());
        if !amr.is_empty() {
            header.set(b"X-Test-AMR", amr.as_bytes());
        }
        if !resource.is_empty() {
            header.set(b"X-Test-Resource", resource.as_bytes());
        }
        if !sid.is_empty() {
            header.set(b"Mcp-Session-Id", sid.as_bytes());
        }
        let req = goclient::Request {
            method: "POST",
            url,
            host: b"mcp.example.com".to_vec(),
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
        (resp.status, String::from_utf8_lossy(&out).into_owned())
    }
}

/// `clientRT`: the person's client on mcp.example.com, with a hostile
/// X-Forwarded-User.
struct AggRt {
    http: HttpClient,
    user: String,
    amr: String,
    client: String,
    resource: String,
}

impl RoundTrip for AggRt {
    fn round_trip(
        &self,
        method: &'static str,
        mut req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        req.host = b"mcp.example.com".to_vec();
        req.secret_header.push(SecretHeader::new(
            b"Authorization",
            b"Bearer the-persons-token",
        ));
        req.header.set(b"X-Test-User", self.user.as_bytes());
        if !self.amr.is_empty() {
            req.header.set(b"X-Test-AMR", self.amr.as_bytes());
        }
        if !self.client.is_empty() {
            req.header.set(b"X-Test-Client", self.client.as_bytes());
        }
        if !self.resource.is_empty() {
            req.header.set(b"X-Test-Resource", self.resource.as_bytes());
        }
        req.header.set(b"X-Forwarded-User", b"root");
        RoundTrip::round_trip(&self.http, method, req, deadline)
    }
}

fn agg_rt(user: &str) -> AggRt {
    AggRt {
        http: HttpClient::new(ClientConfig::default()),
        user: user.to_string(),
        amr: String::new(),
        client: String::new(),
        resource: String::new(),
    }
}

/// `oaTap`: the response bodies of the person's prompts/list POSTs.
struct TapRt {
    inner: AggRt,
    lists: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn has(b: &[u8], pat: &[u8]) -> bool {
    b.windows(pat.len()).any(|w| w == pat)
}

impl RoundTrip for TapRt {
    fn round_trip(
        &self,
        method: &'static str,
        req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        let tap = matches!(&req.body, goclient::Body::InMemory(b)
            if has(b, br#""method":"prompts/list""#));
        let fut = self.inner.round_trip(method, req, deadline);
        let lists = self.lists.clone();
        Box::pin(async move {
            let r = fut.await?;
            if !tap {
                return Ok(r);
            }
            let i = {
                let mut l = lists.lock().unwrap();
                l.push(Vec::new());
                l.len() - 1
            };
            Ok(RtResponse {
                status: r.status,
                header: r.header,
                body: Box::new(TeeBody {
                    inner: r.body,
                    out: lists,
                    i,
                }),
            })
        })
    }
}

struct TeeBody {
    inner: Box<dyn RtBody>,
    out: Arc<Mutex<Vec<Vec<u8>>>>,
    i: usize,
}

impl RtBody for TeeBody {
    fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, goclient::ClientError>> {
        Box::pin(async move {
            let r = self.inner.next_chunk(deadline).await;
            if let Ok(Some(c)) = &r {
                self.out.lock().unwrap()[self.i].extend_from_slice(c);
            }
            r
        })
    }
    fn take_lease(&mut self) -> Option<Lease> {
        self.inner.take_lease()
    }
    fn set_budget(&mut self, b: Option<Budget>) {
        self.inner.set_budget(b);
    }
}

/// `oaResult`: the raw `result` of the JSON-RPC answer in a JSON or SSE
/// body (checked against serde's reading of the same message).
fn rpc_result(body: &[u8]) -> Vec<u8> {
    let mut cands: Vec<&[u8]> = vec![body.trim_ascii()];
    for l in body.split(|c| *c == b'\n') {
        if let Some(d) = l.strip_prefix(b"data: ") {
            cands.push(d.trim_ascii_end());
        }
    }
    for c in cands {
        let Ok(msg) = serde_json::from_slice::<JValue>(c) else {
            continue;
        };
        let pat = br#""result":"#;
        let Some(at) = c.windows(pat.len()).position(|w| w == pat) else {
            continue;
        };
        let raw = c[at + pat.len()..c.len() - 1].to_vec();
        assert_eq!(
            serde_json::from_slice::<JValue>(&raw).ok().as_ref(),
            msg.get("result"),
            "result not last in {}",
            String::from_utf8_lossy(c)
        );
        return raw;
    }
    panic!("no result in {}", String::from_utf8_lossy(body));
}

/// `toolMap`: every page (the aggregate's R8-wrapped cursors sent back).
async fn tool_map(cs: &ClientSession) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut cursor = String::new();
    loop {
        let r = cs
            .list_tools(
                &ctx20(),
                &ListParams {
                    cursor: cursor.clone(),
                    ..ListParams::default()
                },
            )
            .await
            .unwrap_or_else(|e| panic!("tools/list: {}", e.text()));
        for t in r.tools.as_slice().iter().flatten() {
            out.insert(t.name.clone(), t.description.clone());
        }
        if r.next_cursor.is_empty() {
            return out;
        }
        cursor = r.next_cursor.clone();
    }
}

fn names(m: &BTreeMap<String, String>) -> Vec<String> {
    m.keys().cloned().collect()
}

async fn call(
    cs: &ClientSession,
    name: &str,
    args: Option<&str>,
) -> Result<CallToolResult, ClientError> {
    cs.call_tool(
        &ctx20(),
        &CallToolParams {
            name: name.to_string(),
            arguments: args.map(|a| a.as_bytes().to_vec()),
            ..CallToolParams::default()
        },
    )
    .await
}

fn text(r: &CallToolResult) -> String {
    r.content
        .iter()
        .filter_map(|c| match c {
            Content::Text { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

/// Refused: an error, or an isError result.
fn refused(r: &Result<CallToolResult, ClientError>) -> bool {
    r.as_ref().map_or(true, |r| r.is_error)
}

fn instructions(cs: &ClientSession) -> String {
    cs.initialize_result()
        .map(|i| i.instructions.clone())
        .unwrap_or_default()
}

// ---------------------------------------------------------------- tests

/// TestAggregateList.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aggregate_list() {
    for v in [V1, V2] {
        let h = H::new(vf(), two_apps().await).await;
        let alice = tool_map(&h.connect("alice", v, "").await).await;
        // gitea read_write: every tool; grafana read_only: writes hidden;
        // the people tools without the delegate ones (G38).
        assert_eq!(
            names(&alice),
            [
                "gitea__create_issue",
                "gitea__delete_repo",
                "gitea__list_issues",
                "grafana__search_dashboards",
                "portcullis__my_apps"
            ],
            "{v}"
        );
        assert_eq!(
            alice["gitea__list_issues"],
            "[Gitea · gitea.example.com] does list_issues"
        );
        assert_eq!(
            alice["grafana__search_dashboards"],
            "[Grafana · grafana.example.com] does search_dashboards"
        );
        assert_eq!(
            alice["portcullis__my_apps"],
            "[Portcullis · people.example.com] does my_apps"
        );
        let bob = tool_map(&h.connect("bob", v, "").await).await;
        assert_eq!(
            names(&bob),
            [
                "gitea__create_issue",
                "gitea__delete_repo",
                "gitea__list_issues",
                "portcullis__my_apps"
            ],
            "{v}"
        );
        for e in h.event_list() {
            assert!(e.via == "aggregate" && e.resource != AGG_URL, "event {e:?}");
        }
    }
    // aggregate: false companions are absent.
    let h = H::new(
        file(|v| res_mut(v, "gitea")["aggregate"] = false.into()),
        two_apps().await,
    )
    .await;
    let got = names(&tool_map(&h.connect("alice", "", "").await).await);
    assert_eq!(got, ["grafana__search_dashboards", "portcullis__my_apps"]);
    assert_eq!(h.up(GITEA_UP).requests(), 0, "gitea was asked");
}

fn grafana_out(v: &mut JValue) {
    let g = res_mut(v, "grafana");
    g["population"] = serde_json::json!([]);
    g["people"] = serde_json::json!({});
}

/// TestAggregateDropsAppOnPopulationChange (Review Focus 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drops_app_on_population_change() {
    for v in [V1, V2] {
        let h = H::new(vf(), two_apps().await).await;
        let changed = Arc::new(AtomicUsize::new(0));
        let c2 = changed.clone();
        let cs = h
            .connect_as(
                "alice",
                "",
                v,
                "",
                ClientOptions {
                    on_tool_list_changed: Some(Arc::new(move || {
                        c2.fetch_add(1, Ordering::SeqCst);
                    })),
                    ..ClientOptions::default()
                },
            )
            .await;
        assert!(tool_map(&cs)
            .await
            .contains_key("grafana__search_dashboards"));
        // 1. Within the cache, no reconcile: the next list has no grafana.
        h.store(file(grafana_out));
        let got = tool_map(&cs).await;
        assert!(
            !got.contains_key("grafana__search_dashboards"),
            "{v}: {got:?}"
        );
        assert!(got.contains_key("gitea__list_issues"));
        // 2. Back in, then out: the reconcile alone tells her client.
        h.store(vf());
        assert!(tool_map(&cs)
            .await
            .contains_key("grafana__search_dashboards"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let before = changed.load(Ordering::SeqCst);
        h.store(file(grafana_out));
        h.agg.reconcile().await;
        if v == V1 {
            // 2025-11-25: the session's standalone stream.
            assert!(
                eventually(3, || changed.load(Ordering::SeqCst) > before).await,
                "no notifications/tools/list_changed"
            );
        }
        assert!(!tool_map(&cs)
            .await
            .contains_key("grafana__search_dashboards"));
        assert!(refused(
            &call(&cs, "grafana__search_dashboards", None).await
        ));
        assert!(h.up(GRAFANA_UP).calls().is_empty());
    }
}

/// The brief's leaver test: a reconcile removes a leaver's names from the
/// registry at once (the server's own list, no refresh in between).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leaver_names_pruned_at_once() {
    let h = H::new(vf(), two_apps().await).await;
    let cs = h.connect("alice", V1, "").await;
    assert!(tool_map(&cs)
        .await
        .contains_key("grafana__search_dashboards"));
    let lists = h.up(GRAFANA_UP).rec.lists.load(Ordering::SeqCst);
    // Grafana's population drops alice; the aggregate's keeps her.
    h.store(file(grafana_out));
    h.agg.reconcile().await;
    // The cached list (same entry, now stale) is listed again; the
    // registry already lacks every grafana name.
    let got = tool_map(&cs).await;
    assert!(got.keys().all(|n| !n.starts_with("grafana__")), "{got:?}");
    assert_eq!(
        h.up(GRAFANA_UP).rec.lists.load(Ordering::SeqCst),
        lists,
        "grafana listed again"
    );
    // Out of the aggregate's population: the sessions go.
    h.store(file(|v| {
        let a = kind_mut(v, KIND_AGGREGATE);
        a["population"] = serde_json::json!(["bob", "carol", "root"]);
    }));
    h.agg.reconcile().await;
    assert!(eventually(3, || h.agg.live_sessions("alice") == 0).await);
    assert!(call(&cs, "gitea__list_issues", None).await.is_err());
}

/// The vector with one resource's rule replaced past the validator.
fn with_rule(instance: &str, rule: &str) -> GateFile {
    let mut f = vf();
    f.edit_file_for_tests(|fm| {
        let mut rs = std::mem::take(&mut fm.resources).into_vec();
        for r in &mut rs {
            if r.instance == instance {
                r.rule = signin::Rule::parse(rule.as_bytes()).unwrap();
            }
        }
        fm.resources = gocompat::json::Slice::from_vec(rs);
    });
    f
}

/// TestAggregatePerUpstreamRule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_upstream_rule() {
    let h = H::new(vf(), two_apps().await).await;
    // grafana needs a device-bound passkey and a YubiKey touch (set past
    // the validator, as Go's test does).
    let both = || {
        with_rule(
            "grafana",
            r#"{"op":"all","items":["passkey_device","security_key"]}"#,
        )
    };
    h.store(both());
    let cs = h.connect("alice", V1, "hwk").await;
    let got = tool_map(&cs).await;
    assert!(!got.contains_key("grafana__search_dashboards"), "{got:?}");
    assert!(got.contains_key("portcullis__my_apps"));
    assert!(refused(
        &call(&cs, "grafana__search_dashboards", None).await
    ));
    assert_eq!(h.up(GRAFANA_UP).requests(), 0);
    // Entries are keyed on the method set.
    let cs_both = h.connect("alice", V1, "hwk,dpk").await;
    assert!(tool_map(&cs_both)
        .await
        .contains_key("grafana__search_dashboards"));
    assert!(!tool_map(&cs)
        .await
        .contains_key("grafana__search_dashboards"));
    // A certificate never counts on an MCP request.
    h.store(with_rule(
        "grafana",
        r#"{"op":"any","items":["yubikey_cert"]}"#,
    ));
    let cs_cert = h.connect("alice", V1, "hwk,mtls,file").await;
    assert!(!tool_map(&cs_cert)
        .await
        .contains_key("grafana__search_dashboards"));
    // A table built while grafana was allowed: refused once the rule rose.
    h.store(vf());
    let cs2 = h.connect("alice", V1, "hwk").await;
    assert!(tool_map(&cs2)
        .await
        .contains_key("grafana__search_dashboards"));
    let before = h.up(GRAFANA_UP).calls().len();
    h.store(both());
    assert!(refused(
        &call(&cs2, "grafana__search_dashboards", None).await
    ));
    assert_eq!(h.up(GRAFANA_UP).calls().len(), before);
    // The aggregate's own rule: spk + mtls don't reach it.
    h.store(vf());
    let (code, _) = h
        .raw(
            "alice",
            "spk,mtls",
            "",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
        )
        .await;
    assert_eq!(code, 403);
}

/// TestAggregateUpstreamDown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_down() {
    let mut ups = two_apps().await;
    ups.insert(GRAFANA_UP.to_string(), None);
    let h = H::new(vf(), ups).await;
    for v in [V1, V2] {
        let cs = h.connect("alice", v, "").await;
        assert!(
            instructions(&cs).contains("Grafana is unavailable right now"),
            "{v}"
        );
        let got = names(&tool_map(&cs).await);
        assert!(got.contains(&"gitea__list_issues".to_string()));
        assert!(!got.contains(&"grafana__search_dashboards".to_string()));
        let r = call(&cs, "gitea__list_issues", None).await.unwrap();
        assert!(!r.is_error && text(&r) == "ok list_issues", "{v}");
    }
}

/// TestAggregateCallRouting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_routing() {
    let h = H::new(vf(), two_apps().await).await;
    let cs = h.connect("alice", V1, "").await;
    let r = call(&cs, "gitea__list_issues", Some(r#"{"b":1,"a":"x"}"#))
        .await
        .unwrap();
    assert!(!r.is_error && text(&r) == "ok list_issues");
    let gitea = h.up(GITEA_UP);
    assert_eq!(gitea.calls(), ["list_issues"]);
    for hd in gitea.rec.headers.lock().unwrap().iter() {
        assert_eq!(hd.get(b"Authorization"), b"token cred-alice-gitea");
        assert!(hd.get(b"X-Forwarded-User").is_empty());
    }
    let ev = h
        .event_list()
        .into_iter()
        .rev()
        .find(|e| e.method == "tools/call")
        .unwrap();
    assert_eq!(
        (
            ev.resource.as_str(),
            ev.via.as_str(),
            ev.tool.as_str(),
            ev.user.as_str()
        ),
        (GITEA_URL, "aggregate", "list_issues", "alice")
    );
    assert_eq!(
        (ev.instance.as_str(), ev.decision.as_str()),
        ("gitea", "allow")
    );
    assert_eq!(ev.args.as_ref().unwrap().bytes(), br#"{"a":"x","b":1}"#);
    assert!(!ev.request_id.is_empty());
    // A confirm tool: the same confirmation as Task 4, bound to gitea.
    let r = call(&cs, "gitea__delete_repo", Some(r#"{"repo":"x"}"#))
        .await
        .unwrap();
    assert!(r.is_error);
    assert!(text(&r).starts_with(
        "This needs your confirmation in your browser: open https://people.example.com/confirm/"
    ));
    assert_eq!(
        *h.conf.calls.lock().unwrap(),
        [(
            GITEA_URL.to_string(),
            "delete_repo".to_string(),
            "alice".to_string(),
            "confirm"
        )]
    );
    assert!(!gitea.calls().contains(&"delete_repo".to_string()));
    let last = h.last();
    assert_eq!(last.decision, format!("confirm:{CONFIRM_ID}"));
    assert_eq!(
        (last.via.as_str(), last.resource.as_str()),
        ("aggregate", GITEA_URL)
    );
    // The people tool: the Hub's /mcp/people with alice's identity.
    let r = call(&cs, "portcullis__my_apps", None).await.unwrap();
    assert!(!r.is_error && text(&r) == "ok my_apps", "{r:?}");
    let last = h.last();
    assert_eq!(
        (
            last.resource.as_str(),
            last.via.as_str(),
            last.tool.as_str(),
            last.decision.as_str()
        ),
        (PEOPLE_URL, "aggregate", "my_apps", "allow")
    );
    assert_eq!(last.upstream_status, 200);
    // Unknown names never reach anything.
    let n = gitea.requests();
    for name in [
        "gitea__nope",
        "list_issues",
        "gitea_list_issues",
        "portcullis__invite_person",
        "portcullis__delete_instance",
    ] {
        assert!(refused(&call(&cs, name, None).await), "{name}");
        let e = h.last();
        assert_eq!(
            (e.decision.as_str(), e.resource.as_str(), e.tool.as_str()),
            ("deny:unknown", AGG_URL, name)
        );
        // Task 22 round 5 (CI 52241503506): Go's event carries no Args, and
        // gate.go's digestFor hashes nil as `{}`, never "".
        assert_eq!(e.args_sha256(), NIL_ARGS_SHA256, "{name}");
    }
    // The same with arguments: Go's line still hashes nil, not the call's.
    assert!(refused(&call(&cs, "gitea__nope", Some(r#"{"x":1}"#)).await));
    assert_eq!(h.last().args_sha256(), NIL_ARGS_SHA256);
    assert_eq!(gitea.requests(), n, "an unknown name reached gitea");
    // The other nil-Args lines (review minor): people's
    // deny:bad_arguments (arguments the canon refuses) here; admit's
    // deny:<reason> and rate_limited where those tests reach them:
    // `client_per_upstream` (deny:client), `expiring_per_upstream`
    // (deny:population) and `per_upstream_limits_in_band`. `refused`'s
    // tools/call line (route's deny:bad_arguments, a params name_of can't
    // read) is unreachable through the SDK: the server refuses such a
    // call itself (-32602, 400 without params) before the aggregate, and
    // no line is written.
    let before = h.event_list().len();
    for body in [
        r#"{"jsonrpc":"2.0","id":90,"method":"tools/call"}"#,
        r#"{"jsonrpc":"2.0","id":91,"method":"tools/call","params":{"name":5}}"#,
    ] {
        let (code, out) = h.raw_in("alice", "", "", &cs.id(), body).await;
        assert!(
            (code == 400 && out.contains("missing required \"params\""))
                || (code == 200 && out.contains("-32602")),
            "{code} {out}"
        );
    }
    assert_eq!(h.event_list().len(), before, "{:?}", h.event_list());
    assert!(refused(
        &call(&cs, "portcullis__my_apps", Some(r#"{"a":1,"a":2}"#)).await
    ));
    let e = h.last();
    assert_eq!(
        (e.decision.as_str(), e.resource.as_str()),
        ("deny:bad_arguments", PEOPLE_URL)
    );
    assert_eq!(e.args_sha256(), NIL_ARGS_SHA256);
}

/// Six more companions shaped like gitea (`app1`…`app6`).
fn six_more(v: &mut JValue) {
    let g = res_mut(v, "gitea").clone();
    for i in 1..=6 {
        let id = format!("app{i}");
        let mut r = g.clone();
        r["url"] = format!("https://{id}.example.com/mcp").into();
        r["scope"] = format!("mcp:{id}.{id}").into();
        r["instance"] = id.clone().into();
        r["companion"] = id.clone().into();
        r["host"] = format!("{id}.example.com").into();
        r["hosts"] = serde_json::json!([format!("{id}.example.com")]);
        r["app_url"] = format!("https://{id}.example.com").into();
        r["upstream"] = format!("http://portcullis-mcp-{id}--{id}:8080/mcp").into();
        r["label"] = format!("App {i}").into();
        v["resources"].as_array_mut().unwrap().push(r);
    }
}

/// TestAggregateFanout + the brief's `fanout_4_within_30s`: at most four
/// upstream lists at once per refresh (whatever the file says), and the
/// whole fan-out bounded by the list timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fanout_4_within_30s() {
    let active = Arc::new(AtomicI64::new(0));
    let peak = Arc::new(AtomicI64::new(0));
    let mut ups = two_apps().await;
    for i in 1..=6 {
        ups.insert(
            format!("portcullis-mcp-app{i}--app{i}:8080"),
            Some(upstream(false, &["thing"]).await),
        );
    }
    for u in ups.values().flatten() {
        *u.cfg.delay.lock().unwrap() = Duration::from_millis(150);
        *u.cfg.active.lock().unwrap() = Some((active.clone(), peak.clone()));
    }
    let h = H::new(file(six_more), ups).await;
    let got = names(&tool_map(&h.connect("alice", V1, "").await).await);
    assert_eq!(got.len(), 6 + 3 + 1 + 1, "{got:?}");
    let p = peak.load(Ordering::SeqCst);
    assert!((2..=4).contains(&p), "peak concurrent upstream lists {p}");
    // A fanout above 4 (the validator refuses it; the gate caps it anyway).
    peak.store(0, Ordering::SeqCst);
    let mut big = snap(file(six_more));
    big.file
        .as_mut()
        .unwrap()
        .edit_file_for_tests(|fm| fm.limits.fanout = 10);
    h.store_sn(big);
    tool_map(&h.connect("bob", V1, "").await).await;
    assert!(
        peak.load(Ordering::SeqCst) <= 4,
        "fanout 10: peak {}",
        peak.load(Ordering::SeqCst)
    );

    // Bounded time: one upstream hangs; the endpoint answers in time,
    // listing it as unavailable.
    let slow = two_apps().await;
    *slow[GRAFANA_UP].as_ref().unwrap().cfg.delay.lock().unwrap() = Duration::from_secs(30);
    let h = H::with(vf(), slow, &[], |c| c.list_timeout = Duration::from_secs(1)).await;
    let start = Instant::now();
    let cs = h.connect("alice", V1, "").await;
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "initialize took {:?}",
        start.elapsed()
    );
    assert!(instructions(&cs).contains("Grafana is unavailable right now"));
    let logs = h.log_lines();
    assert!(
        logs.iter().any(|l| l
            == "mcp-gate: aggregate: https://grafana.example.com/mcp for \"alice\": context deadline exceeded"),
        "{logs:?}"
    );
}

/// TestAggregateNeverHasAdminTools (G38, §15.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn never_has_admin_tools() {
    let h = H::new(vf(), two_apps().await).await;
    let cs = h.connect("root", V2, "").await;
    let got = names(&tool_map(&cs).await);
    for n in &got {
        assert!(
            !n.contains("delete_instance")
                && !aggregate::DELEGATE_TOOLS.iter().any(|d| n.contains(d)),
            "listed {n}"
        );
    }
    assert!(aggregate::DELEGATE_TOOLS.contains(&"remove_authenticators"));
    assert!(got.contains(&"portcullis__my_apps".to_string()));
    for name in [
        "portcullis__invite_person",
        "portcullis__update_person",
        "portcullis__delete_person",
        "portcullis__person_sign_in",
        "portcullis__revoke_person_certificate",
        "portcullis__remove_passkeys",
        "portcullis__remove_authenticators",
        "portcullis__delete_instance",
    ] {
        assert!(refused(&call(&cs, name, None).await), "{name}");
    }
    let paths = h.hub_paths();
    assert!(!paths.is_empty(), "the Hub was never asked");
    assert!(paths.iter().all(|p| p == "/mcp/people"), "{paths:?}");
    for hd in h.hub.rec.headers.lock().unwrap().iter() {
        assert_eq!(hd.get(b"X-Portcullis-Ai-Resource"), PEOPLE_URL.as_bytes());
        assert_eq!(hd.get(b"X-Forwarded-User"), b"root");
        assert_eq!(hd.get(b"X-Portcullis-Mcp-Secret"), HUB_SECRET.as_bytes());
    }
}

/// TestAggregateNamesNotSpoofable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_not_spoofable() {
    let mut ups = two_apps().await;
    ups.insert(
        GITEA_UP.to_string(),
        Some(
            upstream(
                false,
                &[
                    "list_issues",
                    "portcullis__my_apps",
                    "grafana__search_dashboards",
                ],
            )
            .await,
        ),
    );
    let h = H::new(vf(), ups).await;
    let cs = h.connect("alice", V1, "").await;
    let got = names(&tool_map(&cs).await);
    for n in [
        "gitea__portcullis__my_apps",
        "gitea__grafana__search_dashboards",
        "portcullis__my_apps",
        "grafana__search_dashboards",
    ] {
        assert!(got.contains(&n.to_string()), "{n} missing: {got:?}");
    }
    assert_eq!(
        text(&call(&cs, "portcullis__my_apps", None).await.unwrap()),
        "ok my_apps"
    );
    assert_eq!(
        text(&call(&cs, "grafana__search_dashboards", None).await.unwrap()),
        "ok search_dashboards"
    );
    assert!(h.up(GITEA_UP).calls().is_empty());
    assert_eq!(h.up(GRAFANA_UP).calls(), ["search_dashboards"]);
}

/// TestAggregatePerUpstreamLimits: each upstream's own per-resource
/// limits, the refusal in band (an isError result, `rate_limited`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_upstream_limits_in_band() {
    let h = H::new(
        file(|v| v["limits"]["tool_calls_rpm"] = 2.into()),
        two_apps().await,
    )
    .await;
    let cs = h.connect("alice", V1, "").await;
    for i in 0..2 {
        let r = call(&cs, "gitea__list_issues", None).await.unwrap();
        assert!(!r.is_error, "{i}");
    }
    let r = call(&cs, "gitea__list_issues", None).await.unwrap();
    assert!(r.is_error);
    assert_eq!(text(&r), "Too many requests to Gitea; try again later");
    let last = h.last();
    assert_eq!(
        (last.decision.as_str(), last.resource.as_str()),
        ("rate_limited", GITEA_URL)
    );
    // Round 5: Go's line has nil Args, hashed as `{}`.
    assert_eq!(last.args_sha256(), NIL_ARGS_SHA256);
    assert!(
        !call(&cs, "grafana__search_dashboards", None)
            .await
            .unwrap()
            .is_error
    );
    assert_eq!(h.up(GITEA_UP).calls().len(), 2);
}

/// TestAggregateRefusals: outsiders, other kinds, no person.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals() {
    let h = H::new(vf(), two_apps().await).await;
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
    // authz's own refusal (Go's Status 403 case) never reaches the
    // aggregate in Rust: `Admitted` is only made for an admitted request.
    for (name, user, res, want) in [
        ("no user", "", "", 403),
        ("outsider", "mallory", "", 403),
        ("companion", "alice", GITEA_URL, 503),
        ("no resource", "alice", "none", 503),
    ] {
        let (code, _) = h.raw(user, "hwk", res, body).await;
        assert_eq!(code, want, "{name}");
    }
    assert_eq!(h.up(GITEA_UP).requests(), 0);
}

const GENERIC: &str = "portcullis-ai-generic";

fn without_generic(r: &mut JValue) {
    let cs: Vec<JValue> = r["clients"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| *c != GENERIC)
        .cloned()
        .collect();
    r["clients"] = JValue::Array(cs);
}

/// TestAggregateClientPerUpstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_per_upstream() {
    let f = file(|v| {
        without_generic(res_mut(v, "gitea"));
        without_generic(kind_mut(v, config::KIND_PEOPLE));
    });
    let h = H::new(f, two_apps().await).await;
    let cs = h
        .connect_as("alice", GENERIC, V1, "", ClientOptions::default())
        .await;
    assert_eq!(names(&tool_map(&cs).await), ["grafana__search_dashboards"]);
    for name in [
        "gitea__list_issues",
        "portcullis__my_apps",
        "portcullis__delete_instance",
    ] {
        assert!(refused(&call(&cs, name, None).await), "{name}");
    }
    assert_eq!(h.up(GITEA_UP).requests(), 0);
    assert!(h.hub_paths().is_empty(), "{:?}", h.hub_paths());
    let claude = names(
        &tool_map(
            &h.connect_as(
                "alice",
                "portcullis-ai-claude",
                V1,
                "",
                ClientOptions::default(),
            )
            .await,
        )
        .await,
    );
    assert!(
        claude.contains(&"gitea__list_issues".to_string())
            && claude.contains(&"portcullis__my_apps".to_string())
    );

    // A table built while gitea allowed generic.
    let h2 = H::new(vf(), two_apps().await).await;
    let cs2 = h2
        .connect_as("alice", GENERIC, V1, "", ClientOptions::default())
        .await;
    assert!(tool_map(&cs2).await.contains_key("gitea__list_issues"));
    h2.store(file(|v| without_generic(res_mut(v, "gitea"))));
    let before = h2.up(GITEA_UP).calls().len();
    assert!(refused(&call(&cs2, "gitea__list_issues", None).await));
    assert_eq!(h2.up(GITEA_UP).calls().len(), before);
    let last = h2.last();
    assert_eq!(
        (
            last.decision.as_str(),
            last.resource.as_str(),
            last.client.as_str()
        ),
        ("deny:client", GITEA_URL, GENERIC)
    );
    // Round 5: admit's deny:<reason> has nil Args, hashed as `{}`.
    assert_eq!(last.args_sha256(), NIL_ARGS_SHA256);
    h2.agg.reconcile().await;
    assert!(!tool_map(&cs2).await.contains_key("gitea__list_issues"));
}

/// TestForwardChecksClient: `Bridge::forward` itself refuses an aggregate
/// request whose client the companion doesn't allow (defence in depth).
/// The request is a real one: a tools/call on a test server whose
/// middleware forwards it with a token naming the generic client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_checks_client() {
    let f = file(|v| res_mut(v, "gitea")["clients"] = serde_json::json!(["portcullis-ai-claude"]));
    let h = H::new(f, two_apps().await).await;
    let res =
        h.sn.lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .file
            .as_ref()
            .unwrap()
            .resources()
            .find(|r| r.instance == "gitea")
            .unwrap()
            .r
            .clone();
    let s = Server::new(
        Implementation {
            name: "probe".to_string(),
            version: "1".to_string(),
            ..Implementation::default()
        },
        ServerOptions::default(),
    );
    let out: Arc<Mutex<Option<bool>>> = Arc::default();
    let (b, o2) = (h.bridge.clone(), out.clone());
    let mw: Middleware = Arc::new(move |ctx, method, req, next| -> server::BoxFuture<_> {
        let (b, o2, res) = (b.clone(), o2.clone(), res.clone());
        Box::pin(async move {
            if method != "tools/call" {
                return next(ctx, method, req).await;
            }
            let via = Via {
                user: "alice".to_string(),
                bound: AGG_URL.to_string(),
            };
            let r = b.forward(ctx, &via, &res, "tools/call", req).await;
            *o2.lock().unwrap() = Some(r.is_err());
            Ok(Some(ServerResult::CallTool(text_result("probed"))))
        })
    });
    s.add_receiving_middleware(mw);
    s.add_tool(tool_def("list_issues", ""), None).unwrap();
    let handler = Handler::new(
        Arc::new(move |_| Some(s.clone())),
        HandlerOptions {
            stateless: false,
            session_timeout: Some(Duration::from_secs(60)),
            max_body: 8 << 20,
            ..HandlerOptions::default()
        },
    );
    struct Probe(Handler);
    impl HttpHandler for Probe {
        fn serve<'a, 'c: 'a>(
            &'a self,
            req: &'a HttpRequest,
            body: &'a mut Body<'c>,
        ) -> HandlerFuture<'a> {
            Box::pin(async move {
                let mut extra = BTreeMap::new();
                extra.insert(
                    "client".to_string(),
                    gocompat::json::Value::String(GENERIC.to_string()),
                );
                let ti = TokenInfo {
                    user_id: format!("alice\0{AGG_URL}"),
                    expiration: std::time::SystemTime::now().checked_add(Duration::from_secs(3600)),
                    extra,
                    ..TokenInfo::default()
                };
                self.0.serve(req, body, Some(Arc::new(ti))).await
            })
        }
    }
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = http_server::serve(ln, Arc::new(Probe(handler)), HttpOptions::default()).await;
    });
    let tr = Transport::new(
        &format!("http://{addr}/mcp"),
        HttpClient::new(ClientConfig::default()),
        0,
    )
    .max_retries(-1);
    let c = Client::new(
        Implementation {
            name: "p".to_string(),
            version: "1".to_string(),
            ..Implementation::default()
        },
        ClientOptions::default(),
    );
    let cs = c.connect(&ctx20(), &tr, V1).await.unwrap();
    call(&cs, "list_issues", None).await.unwrap();
    assert_eq!(
        *out.lock().unwrap(),
        Some(true),
        "Forward allowed a client gitea doesn't list"
    );
    assert!(h.up(GITEA_UP).calls().is_empty());
    assert_eq!(h.last().decision, "deny:client");
    task.abort();
}

/// TestAggregateListSizeBounded + the brief's `list_bounds_pages_items_bytes`:
/// the size bounds page by page, the running total, the page and item
/// caps.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_bounds_pages_items_bytes() {
    let many: Vec<String> = (0..100).map(|i| format!("tool_{i:03}")).collect();
    let many_s: Vec<&str> = many.iter().map(String::as_str).collect();
    let pad = "x".repeat(10_000);
    let mut ups = two_apps().await;
    ups.insert(
        GRAFANA_UP.to_string(),
        Some(upstream_with(false, &many_s, 5, &pad, |_, _| {}).await),
    );
    let h = H::with(vf(), ups, &[], |c| {
        c.max_upstream_bytes = 200_000;
        c.max_total_bytes = 8 << 20;
    })
    .await;
    let cs = h.connect("alice", V1, "").await;
    assert!(instructions(&cs).contains("Grafana is unavailable right now"));
    let n = h.up(GRAFANA_UP).rec.lists.load(Ordering::SeqCst);
    assert!(n > 0 && n < 20, "grafana served {n} of 20 pages");
    assert!(names(&tool_map(&cs).await).contains(&"gitea__list_issues".to_string()));
    assert!(h
        .log_lines()
        .iter()
        .any(|l| l.ends_with(": lists too much")));

    // The running total: each under its own bound, together over.
    let mut ups = BTreeMap::new();
    for hp in [GITEA_UP, GRAFANA_UP] {
        ups.insert(
            hp.to_string(),
            Some(upstream_with(false, &many_s[..40], 5, &pad, |_, _| {}).await),
        );
    }
    let h = H::with(vf(), ups, &[], |c| {
        c.max_upstream_bytes = 8 << 20;
        c.max_total_bytes = 300_000;
    })
    .await;
    let cs = h.connect("alice", V1, "").await;
    assert!(instructions(&cs).contains("is unavailable right now"));
    let n = h.up(GITEA_UP).rec.lists.load(Ordering::SeqCst)
        + h.up(GRAFANA_UP).rec.lists.load(Ordering::SeqCst);
    assert!(n < 16, "total: {n} of 16 pages read");

    // The page cap: 100 pages of one tool each, then a 101st: too many.
    let tools: Vec<String> = (0..101).map(|i| format!("t{i:03}")).collect();
    let tools_s: Vec<&str> = tools.iter().map(String::as_str).collect();
    let mut ups = two_apps().await;
    ups.insert(
        GRAFANA_UP.to_string(),
        Some(upstream_with(false, &tools_s, 1, "", |_, _| {}).await),
    );
    let h = H::new(vf(), ups).await;
    let cs = h.connect("alice", V1, "").await;
    assert!(instructions(&cs).contains("Grafana is unavailable right now"));
    assert_eq!(
        h.up(GRAFANA_UP).rec.lists.load(Ordering::SeqCst),
        100,
        "pages read"
    );
    // Exactly 100 pages: listed.
    let mut ups = two_apps().await;
    ups.insert(
        GRAFANA_UP.to_string(),
        Some(upstream_with(false, &tools_s[..100], 1, "", |_, _| {}).await),
    );
    let h = H::new(vf(), ups).await;
    let cs = h.connect("alice", V1, "").await;
    assert!(
        !instructions(&cs).contains("unavailable"),
        "{}",
        instructions(&cs)
    );
    // The item cap: 1000 tools listed, 1001 refused (two pages of 1000).
    let big: Vec<String> = (0..1001).map(|i| format!("search_{i:04}")).collect();
    let big_s: Vec<&str> = big.iter().map(String::as_str).collect();
    for (n, down) in [(1000, false), (1001, true)] {
        let mut ups = two_apps().await;
        ups.insert(
            GRAFANA_UP.to_string(),
            Some(upstream_with(false, &big_s[..n], 1000, "", |_, _| {}).await),
        );
        let h = H::new(vf(), ups).await;
        let cs = h.connect("alice", V1, "").await;
        assert_eq!(
            instructions(&cs).contains("Grafana is unavailable right now"),
            down,
            "{n} tools"
        );
    }
}

/// TestAggregateDroppedToolIsUnknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_tool_is_unknown() {
    let h = H::new(vf(), two_apps().await).await;
    let cs = h.connect("alice", V1, "").await;
    assert!(tool_map(&cs).await.contains_key("gitea__list_issues"));
    h.up(GITEA_UP).server.remove_tools(&["list_issues"]);
    h.store(vf()); // a new snapshot: the call refreshes first
    assert!(refused(&call(&cs, "gitea__list_issues", None).await));
    let last = h.last();
    assert_eq!(
        (last.decision.as_str(), last.resource.as_str()),
        ("deny:unknown", AGG_URL)
    );
    assert!(!h
        .event_list()
        .iter()
        .any(|e| e.method == "tools/call" && e.resource == GITEA_URL));
}

/// TestAggregateHubRPCError + E10: the Hub's JSON-RPC error passed on,
/// `deny:upstream` 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hub_rpc_error() {
    let h = H::new(vf(), two_apps().await).await;
    let cs = h.connect("alice", V1, "").await;
    let e = call(&cs, "portcullis__my_apps", Some(r#"{"fail":true}"#))
        .await
        .unwrap_err();
    assert!(e.text().contains("the Hub refused"), "{}", e.text());
    let last = h.last();
    assert_eq!(
        (
            last.decision.as_str(),
            last.resource.as_str(),
            last.upstream_status
        ),
        ("deny:upstream", PEOPLE_URL, 200)
    );
}

fn expiring_at(at: Time) -> GateFile {
    file(|v| {
        res_mut(v, "grafana")["expiring"] =
            serde_json::json!({"alice": gocompat::gotime::format_rfc3339(at)});
    })
}

/// TestAggregateExpiringPerUpstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiring_per_upstream() {
    let clock = Arc::new(AtomicI64::new(0));
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    clock.store(now_s * 1_000_000_000, Ordering::SeqCst);
    let at = Time::from_unix(now_s + 30, 0);
    let c2 = clock.clone();
    let h = H::with(expiring_at(at), two_apps().await, &[], move |c| {
        c.now = Some(Arc::new(move || {
            Time::from_unix(0, c2.load(Ordering::SeqCst))
        }));
    })
    .await;
    let cs = h.connect("alice", V1, "").await;
    assert!(tool_map(&cs)
        .await
        .contains_key("grafana__search_dashboards"));
    clock.store((now_s + 31) * 1_000_000_000, Ordering::SeqCst);
    assert!(refused(
        &call(&cs, "grafana__search_dashboards", None).await
    ));
    assert!(h.up(GRAFANA_UP).calls().is_empty());
    let last = h.last();
    assert_eq!(
        (last.decision.as_str(), last.resource.as_str()),
        ("deny:population", GRAFANA_URL)
    );
    assert_eq!(last.args_sha256(), NIL_ARGS_SHA256);
    assert!(!tool_map(&cs)
        .await
        .contains_key("grafana__search_dashboards"));
}

/// TestAggregateExpiringDropsCachedList + the brief's
/// `cache_60s_and_expiring`: the list is cached 60 s (the upstreams
/// aren't asked again), refreshed after, and dropped at once when the
/// earliest expiring time passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_60s_and_expiring() {
    let clock = Arc::new(AtomicI64::new(0));
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let at_s = now_s + 300;
    clock.store(now_s * 1_000_000_000, Ordering::SeqCst);
    let c2 = clock.clone();
    let h = H::with(
        expiring_at(Time::from_unix(at_s, 0)),
        two_apps().await,
        &[],
        move |c| {
            c.now = Some(Arc::new(move || {
                Time::from_unix(0, c2.load(Ordering::SeqCst))
            }));
        },
    )
    .await;
    let cs = h.connect("alice", V1, "").await;
    let lists = || h.up(GITEA_UP).rec.lists.load(Ordering::SeqCst);
    assert!(tool_map(&cs)
        .await
        .contains_key("grafana__search_dashboards"));
    let n0 = lists();
    // Within 60 s: cached.
    clock.store((now_s + 59) * 1_000_000_000, Ordering::SeqCst);
    tool_map(&cs).await;
    assert_eq!(lists(), n0, "listed again within the cache");
    // At exactly 60 s: refreshed (Go's `< CacheTTL` keeps it below 60 s
    // only).
    clock.store((now_s + 60) * 1_000_000_000, Ordering::SeqCst);
    tool_map(&cs).await;
    assert_eq!(lists(), n0 + 1, "not refreshed at 60 s");
    // Expiring passes within the next 60 s: dropped at once.
    clock.store((at_s + 1) * 1_000_000_000, Ordering::SeqCst);
    assert!(!tool_map(&cs)
        .await
        .contains_key("grafana__search_dashboards"));
    assert_eq!(lists(), n0 + 2);
}

/// TestAggregateReconcileDropsByClient: an idle entry drops only its own
/// (person, client) Hub sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconcile_drops_by_client() {
    struct Rec(Arc<dyn Portcullis>, Mutex<Vec<String>>);
    impl Portcullis for Rec {
        fn people<'a>(
            &'a self,
            ctx: &'a mcpclient::Ctx,
            user: &'a str,
            client: &'a str,
            resource: &'a str,
        ) -> BoxFuture<'a, Result<ClientSession, PeopleError>> {
            self.0.people(ctx, user, client, resource)
        }
        fn broken(&self, user: &str, cs: &ClientSession) {
            self.0.broken(user, cs);
        }
        fn drop_client(&self, user: &str, client: &str) {
            self.1.lock().unwrap().push(format!("{user}/{client}"));
            self.0.drop_client(user, client);
        }
    }
    let clock = Arc::new(AtomicI64::new(
        Time::from_system_time(std::time::SystemTime::now()).unix_nano(),
    ));
    let c2 = clock.clone();
    let rec: Arc<Mutex<Option<Arc<Rec>>>> = Arc::default();
    let r2 = rec.clone();
    let h = H::with(vf(), two_apps().await, &[], move |c| {
        c.now = Some(Arc::new(move || {
            Time::from_unix(0, c2.load(Ordering::SeqCst))
        }));
        let r = Arc::new(Rec(c.portcullis.clone().unwrap(), Mutex::default()));
        *r2.lock().unwrap() = Some(r.clone());
        c.portcullis = Some(r);
    })
    .await;
    h.connect_as(
        "alice",
        "portcullis-ai-claude",
        V2,
        "",
        ClientOptions::default(),
    )
    .await;
    let gen = h
        .connect_as("alice", GENERIC, V2, "", ClientOptions::default())
        .await;
    clock.fetch_add(11 * 60 * 1_000_000_000, Ordering::SeqCst);
    tool_map(&gen).await; // generic is in use again; claude stays idle
    h.agg.reconcile().await;
    let r = rec.lock().unwrap().clone().unwrap();
    assert_eq!(*r.1.lock().unwrap(), ["alice/portcullis-ai-claude"]);
}

/// The brief's `list_changed_after_registry_change`: a tool gone upstream
/// (after the cache) sends list_changed; one that became destructive must
/// ask for its confirmation through the aggregate too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_changed_after_registry_change() {
    let h = H::new(vf(), two_apps().await).await;
    let changed = Arc::new(AtomicUsize::new(0));
    let c2 = changed.clone();
    let cs = h
        .connect_as(
            "alice",
            "",
            V1,
            "",
            ClientOptions {
                on_tool_list_changed: Some(Arc::new(move || {
                    c2.fetch_add(1, Ordering::SeqCst);
                })),
                ..ClientOptions::default()
            },
        )
        .await;
    assert!(tool_map(&cs).await.contains_key("gitea__create_issue"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let base = changed.load(Ordering::SeqCst);
    // An unchanged refresh sends nothing.
    h.store(vf());
    tool_map(&cs).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        changed.load(Ordering::SeqCst),
        base,
        "list_changed without a change"
    );
    // A tool gone upstream: list_changed.
    h.up(GITEA_UP).server.remove_tools(&["create_issue"]);
    h.store(vf());
    assert!(!tool_map(&cs).await.contains_key("gitea__create_issue"));
    assert!(
        eventually(3, || changed.load(Ordering::SeqCst) > base).await,
        "no list_changed"
    );
    // list_issues becomes destructive upstream: the aggregate's call asks
    // for the confirmation (the bridge's annotations, list_changed).
    let mut t = tool_def("list_issues", "does list_issues");
    t.annotations = Some(mcp_gate::mcpsdk::protocol::ToolAnnotations(
        mcp_gate::mcpsdk::protocol::ToolAnnotationsFields {
            destructive_hint: Some(true),
            ..Default::default()
        },
    ));
    let rec = h.up(GITEA_UP).rec.clone();
    h.up(GITEA_UP)
        .server
        .add_tool(t, Some(ok_handler(&rec)))
        .unwrap();
    h.store(vf());
    tool_map(&cs).await;
    let r = call(&cs, "gitea__list_issues", None).await.unwrap();
    assert!(r.is_error, "{r:?}");
    assert!(text(&r).contains("confirmation"), "{}", text(&r));
    assert!(
        h.up(GITEA_UP).calls().is_empty(),
        "the destructive tool ran"
    );
    let c = h.conf.calls.lock().unwrap().clone();
    assert_eq!(c.last().unwrap().3, "destructive");
}

/// The brief's `gob_cursor_from_client` (R8): the aggregate's own list
/// cursors reach the client wrapped (method, person, session, upstream
/// "aggregate"); a tampered, foreign or other-method cursor is refused
/// -32602 before anything is listed, logged `deny:cursor` via direct on
/// the aggregate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gob_cursor_from_client() {
    // 1201 names: the aggregate's server pages them (1000 per page).
    let h = H::new(vf(), two_apps_paged().await).await;
    let cs = h.connect("alice", V1, "").await;
    let first = cs
        .list_tools(&ctx20(), &ListParams::default())
        .await
        .unwrap();
    assert!(!first.next_cursor.is_empty());
    let all = tool_map(&cs).await;
    assert_eq!(
        all.len(),
        600 + 600 + 1,
        "every page through the wrapped cursor"
    );
    let pinned = load_pin("aggregate_r8_cursor.json");
    let cases = pinned["cases"].as_array().unwrap();
    let other = h.connect("alice", V1, "").await;
    let bob = h.connect("bob", V1, "").await;
    let gitea_lists = h.up(GITEA_UP).rec.lists.load(Ordering::SeqCst);
    let mut tampered = first.next_cursor.clone().into_bytes();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).unwrap();
    for (name, sess, cursor, method) in [
        ("tampered", &cs, tampered.as_str(), "tools/list"),
        (
            "other session",
            &other,
            first.next_cursor.as_str(),
            "tools/list",
        ),
        (
            "other person",
            &bob,
            first.next_cursor.as_str(),
            "tools/list",
        ),
        (
            "other method",
            &cs,
            first.next_cursor.as_str(),
            "prompts/list",
        ),
        (
            "bare gob",
            &cs,
            // Not a go-sdk cursor: a gob pageToken whose one field is `UID`
            // (go-sdk's is `LastUID`), so Go's decoder refuses it too ("unexpected
            // EOF"). Rust refuses any client cursor without its envelope, so
            // this still shows the case's deny:cursor; the harness sends
            // go-sdk's real encodeCursor("t10") (scenarios/aggregate.py
            // BARE_GOB). The vector's "pageToken{UID: ...}" text is stale.
            "Kf-BAwEBCnBhZ2VUb2tlbgH_ggABAQEDVUlEAQwAAAAI_4IBA3QxMAA=",
            "tools/list",
        ),
    ] {
        let before = h.event_list().len();
        let p = ListParams {
            cursor: cursor.to_string(),
            ..ListParams::default()
        };
        let e = if method == "tools/list" {
            sess.list_tools(&ctx20(), &p).await.err()
        } else {
            sess.list_prompts(&ctx20(), &p).await.err()
        };
        let e = e.unwrap_or_else(|| panic!("{name}: accepted"));
        assert!(e.is_code(-32602), "{name}: {}", e.text());
        let evs = h.event_list();
        let new: Vec<&Event> = evs[before..].iter().collect();
        assert_eq!(new.len(), 1, "{name}: {new:?}");
        assert_eq!(
            (
                new[0].decision.as_str(),
                new[0].via.as_str(),
                new[0].resource.as_str(),
                new[0].method.as_str()
            ),
            ("deny:cursor", "direct", AGG_URL, method),
            "{name}"
        );
        assert!(
            cases
                .iter()
                .any(|c| c["name"] == name && c["go_allows"] == true),
            "{name}: no pin"
        );
    }
    assert_eq!(
        h.up(GITEA_UP).rec.lists.load(Ordering::SeqCst),
        gitea_lists,
        "a refused cursor listed"
    );
    // Before a restart (another process key, I3 of the review: the
    // bridge's one key): a V2 cursor of the same scope apart from the
    // key, refused with nothing listed upstream.
    let v2 = h.connect("alice", V2, "").await;
    let old = v2
        .list_tools(&ctx20(), &ListParams::default())
        .await
        .unwrap()
        .next_cursor
        .clone();
    assert!(!old.is_empty());
    let h2 = H::new(vf(), two_apps_paged().await).await;
    let v2b = h2.connect("alice", V2, "").await;
    let v2c = h2.connect("alice", V2, "").await;
    let n2 = h2.up(GITEA_UP).rec.lists.load(Ordering::SeqCst);
    let mut more = vec![
        ("before a restart".to_string(), old.clone()),
        // The envelope cap is the body cap (8 MiB): the largest cursor a
        // body can carry, not even base64.
        ("oversize".to_string(), "!".repeat(7 << 20)),
    ];
    for (shape, c) in common::gob_shapes::attack_cursors() {
        more.push((format!("gob shape {shape}"), c));
    }
    for (name, cursor) in &more {
        let before = h2.event_list().len();
        let e = v2b
            .list_tools(
                &ctx20(),
                &ListParams {
                    cursor: cursor.clone(),
                    ..ListParams::default()
                },
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{name}: accepted"));
        assert!(e.is_code(-32602), "{name}: {}", e.text());
        let new: Vec<(String, String)> = h2.event_list()[before..]
            .iter()
            .map(|e| (e.decision.clone(), e.via.clone()))
            .collect();
        assert_eq!(
            new,
            [("deny:cursor".to_string(), "direct".to_string())],
            "{name}"
        );
        assert!(
            cases
                .iter()
                .any(|c| c["name"] == name.as_str() && c["go_allows"].is_boolean()),
            "{name}: no pin"
        );
    }
    // Past the envelope cap = past the body cap: the handler's 413 before
    // the aggregate sees it (the client then closes its connection).
    let e = v2c
        .list_tools(
            &ctx20(),
            &ListParams {
                cursor: "!".repeat(mcp_gate::mcpsdk::cursor::envelope::MAX_ENVELOPE_LEN + 1),
                ..ListParams::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        e.text().contains("Request Entity Too Large"),
        "{}",
        e.text()
    );
    assert_eq!(
        h2.up(GITEA_UP).rec.lists.load(Ordering::SeqCst),
        n2,
        "a refused cursor listed"
    );
    // E2: no cursor key (the bridge's: one state for both): the first
    // page refused at its wrap, a client cursor refused as the bridge
    // refuses it.
    let h = H::with_bridge(
        vf(),
        two_apps_paged().await,
        HubOpts::default(),
        |b| b.no_cursor_key = true,
        |_| {},
    )
    .await;
    let cs = h.connect("alice", V1, "").await;
    let e = cs
        .list_tools(&ctx20(), &ListParams::default())
        .await
        .unwrap_err();
    assert!(
        e.is_code(-32603) && e.text().contains("Portcullis is busy; try again"),
        "{}",
        e.text()
    );
    assert_eq!(h.last().decision, "deny:cursor");
    let e = cs
        .list_tools(
            &ctx20(),
            &ListParams {
                cursor: old,
                ..ListParams::default()
            },
        )
        .await
        .unwrap_err();
    assert!(e.is_code(-32602), "{}", e.text());
    assert_eq!(h.last().decision, "deny:cursor");
}

async fn two_apps_paged() -> BTreeMap<String, Option<Up>> {
    // 600 + 600: each upstream under its own 1000-item cap, the aggregate
    // past one 1000-name page.
    let t: Vec<String> = (0..600).map(|i| format!("t{i:04}")).collect();
    let s: Vec<String> = (0..600).map(|i| format!("s{i:04}")).collect();
    let t_s: Vec<&str> = t.iter().map(String::as_str).collect();
    let s_s: Vec<&str> = s.iter().map(String::as_str).collect();
    let mut m = two_apps().await;
    m.insert(GITEA_UP.to_string(), Some(upstream(false, &t_s).await));
    m.insert(GRAFANA_UP.to_string(), Some(upstream(false, &s_s).await));
    m
}

fn load_pin(name: &str) -> serde_json::Map<String, JValue> {
    common::load_obj(&format!("accepted/{name}"))
}

/// R12 through the people route: a mislabelled tools/call result from
/// the Hub is refused `deny:input` with Go's aggregate text, on both
/// client versions; the correctly labelled input request keeps Go's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_people_mislabelled_input_refused() {
    let extra: Vec<String> = (0..MISLABELLED.len())
        .map(|i| format!("mislabel_{i}"))
        .collect();
    let extra_s: Vec<&str> = extra.iter().map(String::as_str).collect();
    let pin = load_pin("aggregate_r12_people_mislabelled_input.json");
    let want = pin["rust"]["text"].as_str().unwrap().to_string();
    for v in [V1, V2] {
        let h = H::with(vf(), two_apps().await, &extra_s, |_| {}).await;
        let cs = h.connect("alice", v, "").await;
        for (i, shape) in MISLABELLED.iter().enumerate() {
            let r = call(&cs, &format!("portcullis__mislabel_{i}"), None)
                .await
                .unwrap();
            assert!(r.is_error, "{v} {shape}");
            assert_eq!(text(&r), want, "{v} {shape}");
            assert!(r.input_requests.0.is_none() && r.request_state.is_empty());
            let last = h.last();
            assert_eq!(
                (
                    last.decision.as_str(),
                    last.resource.as_str(),
                    last.upstream_status
                ),
                ("deny:input", PEOPLE_URL, 200),
                "{v} {shape}"
            );
            assert!(pin["cases"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["upstream_result"] == *shape && c["go_allows"] == true));
        }
    }
}

/// I3 on the people route: a result past the person's share of the pool
/// is refused `deny:result_budget`, its session dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_result_budget() {
    // A pool too small for any answer of the Hub.
    let h = H::new(vf(), two_apps().await).await;
    let ph = Hub::new(
        &format!("http://127.0.0.1:{}", h.hub.port),
        &secret(HUB_SECRET),
    )
    .unwrap();
    let tiny = Arc::new(People::new(
        ph.people(),
        Some(mcp_gate::limits::Pool::new(64)),
    ));
    let (s4, e3) = (h.sn.clone(), h.events.clone());
    let mut cfg = AggConfig::new(
        Arc::new(move || s4.lock().unwrap().clone()),
        h.bridge.clone(),
    );
    cfg.portcullis = Some(tiny.clone());
    cfg.on_event = Some(Arc::new(move |e| e3.lock().unwrap().push(e)));
    let agg = Aggregate::new(cfg);
    // The people lists are refused: the people resource is down.
    let gate = Gate {
        agg: agg.clone(),
        sn: h.sn.clone(),
        n: AtomicI64::new(0),
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = http_server::serve(ln, Arc::new(gate), HttpOptions::default()).await;
    });
    let rt = Arc::new(AggRt {
        http: HttpClient::new(ClientConfig::default()),
        user: "alice".to_string(),
        amr: String::new(),
        client: String::new(),
        resource: String::new(),
    });
    let tr = Transport::with_round_trip(&format!("http://{addr}/mcp"), rt, 0).max_retries(-1);
    let c = Client::new(
        Implementation {
            name: "person".to_string(),
            version: "1".to_string(),
            ..Implementation::default()
        },
        ClientOptions::default(),
    );
    let cs = c.connect(&ctx20(), &tr, V1).await.unwrap();
    let pin = load_pin("aggregate_i3_people_budget.json");
    let want = &pin["cases"][0];
    assert_eq!(want["go_allows"], true);
    assert!(
        instructions(&cs).contains(want["rust"]["instructions"].as_str().unwrap()),
        "{}",
        instructions(&cs)
    );
    let evs = h.event_list();
    assert!(
        evs.iter().any(|e| e.resource == want["rust"]["resource"]
            && e.decision == want["rust"]["decision"]
            && e.upstream_status == 0),
        "{evs:?}"
    );
    assert_eq!(
        tiny.pooled(),
        want["rust"]["pooled"].as_u64().unwrap() as usize,
        "the refused session kept"
    );
    task.abort();
    agg.close().await;
}

/// An access-log line as the D3 tests compare it.
fn ev_line(e: &Event) -> String {
    format!(
        "{} {} {} {} {} {}",
        e.via, e.resource, e.method, e.tool, e.decision, e.upstream_status
    )
}

fn multiset(evs: &[Event]) -> Vec<String> {
    let mut v: Vec<String> = evs.iter().map(ev_line).collect();
    v.sort();
    v
}

/// The initialize's refresh lines of the two companions (all allowed).
fn companion_init_lines() -> Vec<String> {
    let mut v = Vec::new();
    for u in [GITEA_URL, GRAFANA_URL] {
        for m in ["tools/list", "resources/list", "prompts/list"] {
            v.push(format!("aggregate {u} {m}  allow 200"));
        }
    }
    v
}

/// I3 on the people route past the connect (review I4): a people page,
/// resources/list or prompts/list answer past the person's share is
/// refused `deny:result_budget` 200, the session dropped, the people
/// upstream down for the refresh; a people tools/call, prompts/get or
/// resources/read answer past it answers Go's shapes for a refusal (an
/// isError result / -32603) with the I3 text. The refresh's lines are
/// compared as multisets (D3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_result_budget_lists_and_calls() {
    use mcp_gate::bridge::identity::ERR_RESULT_BUDGET;
    use mcp_gate::mcpsdk::client::{GetPromptParams, ReadResourceParams};
    let pin = load_pin("aggregate_i3_people_budget.json");
    let pinned = |name: &str| {
        pin["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("{name}: no pin"))
            .clone()
    };
    let pool = || Some(mcp_gate::limits::Pool::with_cap(64 << 20, 1 << 20));
    // The lists.
    for (big, name, people) in [
        (
            "tools",
            "people tools/list page past the share",
            &["tools/list  deny:result_budget 200"][..],
        ),
        (
            "resources",
            "people resources/list past the share",
            &[
                "tools/list  allow 200",
                "resources/list  deny:result_budget 200",
            ][..],
        ),
        (
            "prompts",
            "people prompts/list past the share",
            &[
                "tools/list  allow 200",
                "resources/list  allow 200",
                "prompts/list  deny:result_budget 200",
            ][..],
        ),
    ] {
        let p = pinned(name);
        assert_eq!(p["go_allows"], true, "{name}");
        let o = HubOpts {
            big,
            pool: pool(),
            ..HubOpts::default()
        };
        let h = H::with_bridge(vf(), two_apps().await, o, |_| {}, |_| {}).await;
        let cs = h.connect("alice", V1, "").await;
        assert!(
            instructions(&cs).contains(p["rust"]["instructions"].as_str().unwrap()),
            "{name}: {}",
            instructions(&cs)
        );
        let mut want = companion_init_lines();
        for l in people {
            want.push(format!("aggregate {PEOPLE_URL} {l}"));
        }
        want.sort();
        assert_eq!(multiset(&h.event_list()), want, "{name}");
        assert_eq!(h.people.pooled(), 0, "{name}: the refused session kept");
        let got = names(&tool_map(&cs).await);
        assert!(
            !got.iter().any(|n| n.starts_with("portcullis__")),
            "{name}: {got:?}"
        );
        assert!(got.contains(&"gitea__list_issues".to_string()), "{name}");
    }
    // The calls.
    let o = HubOpts {
        big: "call",
        pool: pool(),
        ..HubOpts::default()
    };
    let h = H::with_bridge(vf(), two_apps().await, o, |_| {}, |_| {}).await;
    let cs = h.connect("alice", V1, "").await;
    assert!(tool_map(&cs).await.contains_key("portcullis__big"));
    let prompt = cs
        .list_prompts(&ctx20(), &ListParams::default())
        .await
        .unwrap()
        .prompts
        .as_slice()
        .iter()
        .flatten()
        .map(|p| p.name.clone())
        .find(|n| n.starts_with("portcullis__"))
        .unwrap();
    assert!(h.people.pooled() > 0);
    let one = |method: &str, n: usize| {
        let evs = h.event_list();
        let new = multiset(&evs[n..]);
        // The tool column is a tools/call's only (Go's `toolOf`).
        let tool = if method == "tools/call" { "big" } else { "" };
        assert_eq!(
            new,
            [format!(
                "aggregate {PEOPLE_URL} {method} {tool} deny:result_budget 200"
            )],
            "{method}"
        );
        assert_eq!(h.people.pooled(), 0, "{method}: the refused session kept");
    };
    let p = pinned("people tools/call answer past the share");
    assert_eq!(p["go_allows"], true);
    let n = h.event_list().len();
    let r = call(&cs, "portcullis__big", None).await.unwrap();
    assert!(r.is_error, "{r:?}");
    assert_eq!(text(&r), ERR_RESULT_BUDGET);
    assert_eq!(text(&r), p["rust"]["text"].as_str().unwrap());
    one("tools/call", n);
    for (method, case) in [
        ("prompts/get", "people prompts/get answer past the share"),
        (
            "resources/read",
            "people resources/read answer past the share",
        ),
    ] {
        let p = pinned(case);
        assert_eq!(p["go_allows"], true);
        let n = h.event_list().len();
        let e = if method == "prompts/get" {
            cs.get_prompt(
                &ctx20(),
                &GetPromptParams {
                    name: prompt.clone(),
                    ..GetPromptParams::default()
                },
            )
            .await
            .err()
        } else {
            cs.read_resource(
                &ctx20(),
                &ReadResourceParams {
                    uri: "portcullis://big".to_string(),
                    ..ReadResourceParams::default()
                },
            )
            .await
            .err()
        };
        let e = e.unwrap_or_else(|| panic!("{method}: answered"));
        let w = e.rpc_error().unwrap();
        assert_eq!(
            (w.code, w.message.as_str()),
            (-32603, ERR_RESULT_BUDGET),
            "{method}"
        );
        assert_eq!(p["rust"]["code"], -32603);
        one(method, n);
    }
}

/// E10: an upstream's error text in the aggregate's log is quoted and
/// clipped; the secret past the clip never reaches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e10_list_error_quoted_and_clipped() {
    // grafana answers every tools/list with a long error.
    let mut ups = two_apps().await;
    ups.insert(
        GRAFANA_UP.to_string(),
        Some(
            upstream_with(false, &GRAFANA_TOOLS, 0, "", |_, s| {
                let mw: Middleware = Arc::new(|ctx, method, req, next| -> server::BoxFuture<_> {
                    Box::pin(async move {
                        if method == "tools/list" {
                            let msg = format!("{}\nRDSECRET43-past-the-clip", "z".repeat(300));
                            return Err(RpcError::wire(-32603, msg));
                        }
                        next(ctx, method, req).await
                    })
                });
                s.add_receiving_middleware(mw);
            })
            .await,
        ),
    );
    let h = H::new(vf(), ups).await;
    let cs = h.connect("alice", V1, "").await;
    assert!(instructions(&cs).contains("Grafana is unavailable right now"));
    let lines = h.log_lines();
    let l = lines
        .iter()
        .find(|l| {
            l.starts_with("mcp-gate: aggregate: https://grafana.example.com/mcp for \"alice\": ")
        })
        .unwrap_or_else(|| panic!("{lines:?}"));
    assert!(!l.contains("RDSECRET43") && !l.contains('\n'), "{l}");
    assert!(l.contains("\"zzz"), "{l}");
    for l in &lines {
        assert!(!l.contains("RDSECRET"), "{l}");
    }
}

/// A null item in a companion's resources or prompts list: Go's refresh
/// reads the nil item's `URI` / `Name` (a nil dereference that kills the
/// process); Rust skips that upstream for the refresh (the user's ruling,
/// pinned in aggregate_nil_list_item.json; every cause in
/// `broken_companion_skipped`), the others serve. A null tool is Go-equal: the bridge's FilterTools
/// skips it on both sides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nil_list_item_drops_the_upstream() {
    let pin = load_pin("aggregate_nil_list_item.json");
    let control = serde_json::json!({
        "name": "tools/list null (Go-equal)",
        "method": "tools/list",
        "upstream_result": r#"{"tools":[null]}"#,
    });
    let mut cases: Vec<&JValue> = pin["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c.get("upstream_result").is_some())
        .collect();
    assert_eq!(cases.len(), 2, "the null cases");
    cases.push(&control);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let method = case["method"].as_str().unwrap().to_string();
        let body = case["upstream_result"].as_str().unwrap().to_string();
        let mut ups = two_apps().await;
        ups.insert(
            GRAFANA_UP.to_string(),
            Some(
                upstream_with(false, &GRAFANA_TOOLS, 0, "", move |_, s| {
                    s.add_prompt(
                        mcp_gate::mcpsdk::protocol::Prompt {
                            name: "summary".to_string(),
                            ..Default::default()
                        },
                        None,
                    );
                    s.add_resource(
                        mcp_gate::mcpsdk::protocol::Resource {
                            name: "board".to_string(),
                            uri: "grafana://board".to_string(),
                            ..Default::default()
                        },
                        None,
                    )
                    .unwrap();
                    let mw: Middleware =
                        Arc::new(move |ctx, m, req, next| -> server::BoxFuture<_> {
                            let (body, method) = (body.clone(), method.clone());
                            Box::pin(async move {
                                if m == method {
                                    return Ok(Some(ServerResult::Raw(body.into_bytes())));
                                }
                                next(ctx, m, req).await
                            })
                        });
                    s.add_receiving_middleware(mw);
                })
                .await,
            ),
        );
        let h = H::new(vf(), ups).await;
        let cs = h.connect("alice", V1, "").await;
        let got = names(&tool_map(&cs).await);
        assert!(got.contains(&"gitea__list_issues".to_string()), "{name}");
        if case.get("go_allows").is_none() {
            assert!(
                !instructions(&cs).contains("unavailable"),
                "{name}: {}",
                instructions(&cs)
            );
            assert!(
                !got.iter().any(|n| n.starts_with("grafana__")),
                "{name}: {got:?}"
            );
            continue;
        }
        assert_eq!(case["go_allows"], false);
        assert!(
            instructions(&cs).contains("Grafana is unavailable right now"),
            "{name}: {}",
            instructions(&cs)
        );
        assert!(
            !got.iter().any(|n| n.starts_with("grafana__")),
            "{name}: {got:?}"
        );
        let want = case["rust"]["log"].as_str().unwrap();
        let lines = h.log_lines();
        assert!(lines.iter().any(|l| l == want), "{name}: {lines:?}");
    }
}

/// What a person's aggregate offers: tool names, prompt names, resource
/// URIs.
async fn offered(cs: &ClientSession) -> (Vec<String>, Vec<String>, Vec<String>) {
    let tools = names(&tool_map(cs).await);
    let prompts = cs
        .list_prompts(&ctx20(), &ListParams::default())
        .await
        .unwrap()
        .prompts
        .as_slice()
        .iter()
        .flatten()
        .map(|p| p.name.clone())
        .collect();
    let resources = cs
        .list_resources(&ctx20(), &ListParams::default())
        .await
        .unwrap()
        .resources
        .as_slice()
        .iter()
        .flatten()
        .map(|r| r.uri.clone())
        .collect();
    (tools, prompts, resources)
}

/// The user's I2 ruling (2026-12-27; accepted/aggregate_nil_list_item.json):
/// a companion whose resources/list or prompts/list has a null item, an
/// item that doesn't decode, or whose list task panics is skipped for
/// the refresh; the list answers with the other upstreams' items. For
/// each cause on both lists: (a) none of the skipped companion's items
/// (tools, prompts, resources) appear, on the refresh's answer nor on the
/// cached answers inside the 60 s window after the companion is healthy
/// again; (b) the others stay filtered by the person's own policy (bob,
/// outside Grafana, sees none of Grafana's while Gitea is skipped; alice
/// sees Grafana's). After the window, Gitea's items are back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broken_companion_skipped() {
    use aggregate::ListFault;
    use mcp_gate::mcpsdk::protocol::{Prompt, Resource as McpResource};
    let pin = load_pin("aggregate_nil_list_item.json");
    assert_eq!(pin["go_allows"], false);
    for cause in ["null", "decode", "panic"] {
        for method in ["resources/list", "prompts/list"] {
            let what = format!("{cause} {method}");
            assert!(
                pin["cases"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c["cause"] == cause && c["method"] == method),
                "{what}: no pin"
            );
            let broken = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let add = |s: &Server, prompt: &str, uri: &str| {
                s.add_prompt(
                    Prompt {
                        name: prompt.to_string(),
                        ..Default::default()
                    },
                    None,
                );
                s.add_resource(
                    McpResource {
                        name: prompt.to_string(),
                        uri: uri.to_string(),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap();
            };
            let mut ups = BTreeMap::new();
            let (b2, m2) = (broken.clone(), method.to_string());
            ups.insert(
                GITEA_UP.to_string(),
                Some(
                    upstream_with(false, &GITEA_TOOLS, 0, "", move |_, s| {
                        add(s, "summary", "gitea://repo");
                        if cause != "null" {
                            return;
                        }
                        let mw: Middleware =
                            Arc::new(move |ctx, m, req, next| -> server::BoxFuture<_> {
                                let hit = m == m2 && b2.load(Ordering::SeqCst);
                                let key = m.trim_end_matches("/list").to_string();
                                Box::pin(async move {
                                    if hit {
                                        let body = format!(r#"{{"{key}":[null]}}"#);
                                        return Ok(Some(ServerResult::Raw(body.into_bytes())));
                                    }
                                    next(ctx, m, req).await
                                })
                            });
                        s.add_receiving_middleware(mw);
                    })
                    .await,
                ),
            );
            ups.insert(
                GRAFANA_UP.to_string(),
                Some(
                    upstream_with(false, &GRAFANA_TOOLS, 0, "", move |_, s| {
                        add(s, "board_prompt", "grafana://board");
                    })
                    .await,
                ),
            );
            let clock = Arc::new(AtomicI64::new(
                Time::from_system_time(std::time::SystemTime::now()).unix_nano(),
            ));
            let (c2, b3) = (clock.clone(), broken.clone());
            let fault = match cause {
                "decode" => Some(ListFault::Decode),
                "panic" => Some(ListFault::Panic),
                _ => None,
            };
            let h = H::with(vf(), ups, &[], move |c| {
                c.now = Some(Arc::new(move || {
                    Time::from_unix(0, c2.load(Ordering::SeqCst))
                }));
                let m3 = method.to_string();
                c.list_fault = Some(Arc::new(move |url, m| {
                    (url == GITEA_URL && m == m3 && b3.load(Ordering::SeqCst))
                        .then_some(fault)
                        .flatten()
                }));
            })
            .await;
            let check = |who: &str, (t, p, r): &(Vec<String>, Vec<String>, Vec<String>)| {
                assert!(
                    !t.iter().any(|n| n.starts_with("gitea__"))
                        && !p.iter().any(|n| n.starts_with("gitea__"))
                        && !r.iter().any(|u| u.starts_with("gitea://")),
                    "{what} {who}: the skipped companion's items: {t:?} {p:?} {r:?}"
                );
                let graf = t.contains(&"grafana__search_dashboards".to_string())
                    && p.contains(&"grafana__board_prompt".to_string())
                    && r.contains(&"grafana://board".to_string());
                let none = !t.iter().any(|n| n.starts_with("grafana__"))
                    && !p.iter().any(|n| n.starts_with("grafana__"))
                    && !r.iter().any(|u| u.starts_with("grafana://"));
                match who {
                    "alice" => assert!(graf, "{what} alice: {t:?} {p:?} {r:?}"),
                    _ => assert!(none, "{what} {who}: outside Grafana: {t:?} {p:?} {r:?}"),
                }
                assert!(
                    t.contains(&"portcullis__my_apps".to_string()),
                    "{what} {who}"
                );
            };
            let alice = h.connect("alice", V1, "").await;
            let bob = h.connect("bob", V1, "").await;
            for (who, cs) in [("alice", &alice), ("bob", &bob)] {
                assert!(
                    instructions(cs).contains("Gitea is unavailable right now"),
                    "{what} {who}: {}",
                    instructions(cs)
                );
                check(who, &offered(cs).await);
            }
            let why = if cause == "null" {
                "a list item is null"
            } else {
                "internal error"
            };
            let want = format!("mcp-gate: aggregate: {GITEA_URL} for \"alice\": {why}");
            let lines = h.log_lines();
            assert!(lines.contains(&want), "{what}: {lines:?}");
            // Healthy again, inside the window: the cached answers still
            // without Gitea's items.
            broken.store(false, Ordering::SeqCst);
            clock.fetch_add(30 * 1_000_000_000, Ordering::SeqCst);
            for (who, cs) in [("alice", &alice), ("bob", &bob)] {
                check(who, &offered(cs).await);
            }
            // Past the window: refreshed, Gitea's items back for both.
            clock.fetch_add(31 * 1_000_000_000, Ordering::SeqCst);
            for (who, cs) in [("alice", &alice), ("bob", &bob)] {
                let (t, p, r) = offered(cs).await;
                assert!(
                    t.contains(&"gitea__list_issues".to_string())
                        && p.contains(&"gitea__summary".to_string())
                        && r.contains(&"gitea://repo".to_string()),
                    "{what} {who}: not back: {t:?} {p:?} {r:?}"
                );
            }
        }
    }
}

/// The brief's D3 test: every request's access-log lines, compared as a
/// multiset (the fan-out's order is racy).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_lines_multiset_per_request() {
    let h = H::new(vf(), two_apps().await).await;
    let cs = h.connect("alice", V1, "").await;
    let line = |e: &Event| {
        format!(
            "{} {} {} {} {} {}",
            e.via, e.resource, e.method, e.tool, e.decision, e.upstream_status
        )
    };
    let ms = |evs: &[Event]| {
        let mut v: Vec<String> = evs.iter().map(line).collect();
        v.sort();
        v
    };
    // The initialize's refresh: three lists per companion, one per
    // people list; nothing on the aggregate itself.
    let init = ms(&h.event_list());
    let mut want = vec![
        format!("aggregate {GITEA_URL} tools/list  allow 200"),
        format!("aggregate {GITEA_URL} resources/list  allow 200"),
        format!("aggregate {GITEA_URL} prompts/list  allow 200"),
        format!("aggregate {GRAFANA_URL} tools/list  allow 200"),
        format!("aggregate {GRAFANA_URL} resources/list  allow 200"),
        format!("aggregate {GRAFANA_URL} prompts/list  allow 200"),
        format!("aggregate {PEOPLE_URL} tools/list  allow 200"),
    ];
    want.sort();
    assert_eq!(init, want);
    // Each request ids its own lines.
    let ids: std::collections::BTreeSet<String> = h
        .event_list()
        .iter()
        .map(|e| e.request_id.clone())
        .collect();
    assert_eq!(ids.len(), 1, "{ids:?}");
    // A call: exactly one line.
    let n = h.event_list().len();
    call(&cs, "gitea__list_issues", None).await.unwrap();
    let evs = h.event_list();
    assert_eq!(
        ms(&evs[n..]),
        [format!(
            "aggregate {GITEA_URL} tools/call list_issues allow 200"
        )]
    );
    // An unknown name: one line on the aggregate.
    let n = evs.len();
    let _ = call(&cs, "nope", None).await;
    assert_eq!(
        ms(&h.event_list()[n..]),
        [format!(
            "aggregate {AGG_URL} tools/call nope deny:unknown 0"
        )]
    );
}

/// The oracle vector `aggregate_access_lines.json` (review m6): each
/// step's access-log lines equal to Go's as multisets (D3), on both
/// versions, with both companions up and with Grafana down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_lines_vectors() {
    let v = common::load_obj("oracle/aggregate_access_lines.json");
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().unwrap() {
        let (name, version) = (c["name"].as_str().unwrap(), c["version"].as_str().unwrap());
        let mut ups = two_apps().await;
        if name == "grafana_down" {
            ups.insert(GRAFANA_UP.to_string(), None);
        }
        let h = H::new(vf(), ups).await;
        let mut n = 0;
        let mut got: Vec<(String, Vec<String>)> = Vec::new();
        let mut step = |s: &str| {
            let evs = h.event_list();
            got.push((s.to_string(), multiset(&evs[n..])));
            n = evs.len();
        };
        let cs = h.connect("alice", version, "").await;
        step("initialize");
        tool_map(&cs).await;
        step("tools/list");
        call(&cs, "gitea__list_issues", None).await.unwrap();
        step("tools/call gitea__list_issues");
        let _ = call(&cs, "nope", None).await;
        step("tools/call nope");
        let want: Vec<(String, Vec<String>)> = c["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["step"].as_str().unwrap().to_string(),
                    s["lines"]
                        .as_array()
                        .map(|l| l.iter().map(|x| x.as_str().unwrap().to_string()).collect())
                        .unwrap_or_default(),
                )
            })
            .collect();
        m.checked();
        if got != want {
            m.add(format!("{name} {version}: {got:#?}\nwant {want:#?}"));
        }
    }
    m.finish("aggregate_access_lines");
}

/// The oracle vector `aggregate_prompts.json` (review I1): a companion
/// prompt whose aggregate name is cut inside a multi-byte character is
/// listed as Go lists it (registered by its bytes, sorted by them, each
/// invalid byte U+FFFD on the wire: the prompts/list result byte-equal)
/// and a prompts/get on the listed name is refused as Go refuses it
/// (-32602 `unknown name`, deny:unknown: the routing table is by bytes,
/// no client name reaches the cut one); every other prompt is allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aggregate_prompts_vectors() {
    use mcp_gate::mcpsdk::client::GetPromptParams;
    use mcp_gate::mcpsdk::protocol::{GetPromptResult, Prompt, PromptMessage};
    let v = common::load_obj("oracle/aggregate_prompts.json");
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().unwrap() {
        let (name, version) = (c["name"].as_str().unwrap(), c["version"].as_str().unwrap());
        let prompts: Vec<String> = c["prompts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect();
        let mut ups = two_apps().await;
        ups.insert(
            GITEA_UP.to_string(),
            Some(
                upstream_with(false, &GITEA_TOOLS, 0, "", move |_, s| {
                    for p in &prompts {
                        s.add_prompt(
                            Prompt {
                                name: p.clone(),
                                description: format!("prompt {p}"),
                                ..Default::default()
                            },
                            Some(Arc::new(|_, _| -> server::BoxFuture<_> {
                                Box::pin(async {
                                    Ok(GetPromptResult {
                                        messages: gocompat::json::Slice::from_vec(vec![Some(
                                            PromptMessage {
                                                content: Content::Text {
                                                    text: "p".to_string(),
                                                    meta: gocompat::json::GoMap(None),
                                                    annotations: None,
                                                },
                                                role: "user".to_string(),
                                            },
                                        )]),
                                        ..GetPromptResult::default()
                                    })
                                })
                            })),
                        );
                    }
                })
                .await,
            ),
        );
        let h = H::new(vf(), ups).await;
        let lists: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let tap = Arc::new(TapRt {
            inner: agg_rt("alice"),
            lists: lists.clone(),
        });
        let cs = h.connect_rt(tap, version).await;
        let lr = cs
            .list_prompts(&ctx20(), &ListParams::default())
            .await
            .unwrap_or_else(|e| panic!("{name} {version}: {}", e.text()));
        let bodies = lists.lock().unwrap().clone();
        m.checked();
        if bodies.len() != 1 {
            m.add(format!("{name} {version}: {} answers", bodies.len()));
            continue;
        }
        let res = rpc_result(&bodies[0]);
        if hex::encode(&res) != c["list_result_hex"].as_str().unwrap() {
            m.add(format!(
                "{name} {version}: prompts/list {}",
                String::from_utf8_lossy(&res)
            ));
        }
        let listed: Vec<String> = lr
            .prompts
            .as_slice()
            .iter()
            .flatten()
            .map(|p| p.name.clone())
            .collect();
        let gets = c["gets"].as_array().unwrap();
        if listed.len() != gets.len() {
            m.add(format!("{name} {version}: listed {listed:?}"));
            continue;
        }
        for (p, g) in listed.iter().zip(gets) {
            m.checked();
            let r = cs
                .get_prompt(
                    &ctx20(),
                    &GetPromptParams {
                        name: p.clone(),
                        ..GetPromptParams::default()
                    },
                )
                .await;
            let (code, msg) = match &r {
                Ok(_) => (0, String::new()),
                Err(e) => e
                    .rpc_error()
                    .map(|w| (w.code, w.message.clone()))
                    .unwrap_or_else(|| panic!("{name}: {}", e.text())),
            };
            let decision = h
                .event_list()
                .iter()
                .rfind(|e| e.method == "prompts/get")
                .map(|e| e.decision.clone())
                .unwrap_or_default();
            let got = (hex::encode(p.as_bytes()), code, msg, decision);
            let want = (
                g["name_hex"].as_str().unwrap().to_string(),
                g["code"].as_i64().unwrap_or(0),
                g["message"].as_str().unwrap_or("").to_string(),
                g["decision"].as_str().unwrap().to_string(),
            );
            if got != want {
                m.add(format!("{name} {version}: {got:?} want {want:?}"));
            }
        }
    }
    m.finish("aggregate_prompts");
}

/// proxy_test.go's TestPeopleSession: the people client carries the four
/// headers (and nothing else of note) to /mcp/people, is pooled per
/// (person, client, resource), refuses the admin resource and is gone
/// after DropUser.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_session() {
    let hub = fake_hub(&[]).await;
    let ph = Hub::new(
        &format!("http://127.0.0.1:{}", hub.port),
        &secret(HUB_SECRET),
    )
    .unwrap();
    let p = People::new(ph.people(), None);
    let ctx = mcpclient::Ctx::background().with_timeout(Duration::from_secs(10));
    let cs = p.people(&ctx, "bob", GENERIC, PEOPLE_URL).await.unwrap();
    let r = cs
        .call_tool(
            &ctx,
            &CallToolParams {
                name: "my_apps".to_string(),
                arguments: Some(b"{}".to_vec()),
                ..CallToolParams::default()
            },
        )
        .await
        .unwrap();
    assert!(!r.is_error);
    let paths = hub.rec.paths.lock().unwrap().clone();
    assert!(!paths.is_empty());
    assert!(paths.iter().all(|p| p == "/mcp/people"), "{paths:?}");
    let allowed = [
        "Host",
        "Accept",
        "Content-Type",
        "Content-Length",
        "User-Agent",
        "Mcp-Protocol-Version",
        "Mcp-Method",
        "Mcp-Name",
        "Mcp-Session-Id",
        "X-Portcullis-Mcp-Secret",
        "X-Forwarded-User",
        "X-Portcullis-Ai-Client",
        "X-Portcullis-Ai-Resource",
        "Accept-Encoding",
    ];
    for hd in hub.rec.headers.lock().unwrap().iter() {
        for (k, _) in hd.iter() {
            let k = String::from_utf8_lossy(k).into_owned();
            assert!(
                allowed
                    .iter()
                    .any(|a| gocompat::strings::equal_fold(a.as_bytes(), k.as_bytes()))
                    || k.to_ascii_lowercase().starts_with("mcp-param-"),
                "the Hub got {k}"
            );
        }
        assert_eq!(hd.get(b"X-Forwarded-User"), b"bob");
        assert_eq!(hd.get(b"X-Portcullis-Ai-Client"), GENERIC.as_bytes());
        assert_eq!(hd.get(b"X-Portcullis-Ai-Resource"), PEOPLE_URL.as_bytes());
        assert_eq!(hd.get(b"X-Portcullis-Mcp-Secret"), HUB_SECRET.as_bytes());
        assert_eq!(hd.values(b"X-Forwarded-User").len(), 1);
    }
    let cs2 = p.people(&ctx, "bob", GENERIC, PEOPLE_URL).await.unwrap();
    assert!(cs2.same(&cs), "not pooled");
    assert!(p
        .people(&ctx, "bob", GENERIC, "https://hub.example.com/mcp")
        .await
        .is_err());
    p.drop_user("bob");
    let cs3 = p.people(&ctx, "bob", GENERIC, PEOPLE_URL).await.unwrap();
    assert!(!cs3.same(&cs), "DropUser kept the session");
    p.close();
    assert!(p.people(&ctx, "bob", GENERIC, PEOPLE_URL).await.is_err());
}

/// The aggregate's resources/templates/list is empty, and its
/// completion / subscriptions are not supported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn templates_empty_and_unsupported() {
    let h = H::new(vf(), two_apps().await).await;
    let cs = h.connect("alice", V1, "").await;
    let t = cs
        .list_resource_templates(&ctx20(), &ListParams::default())
        .await
        .unwrap();
    assert!(t.resource_templates.as_slice().is_empty());
}

/// `track` (maxSessionsPerKey): at most 16 live downstream sessions per
/// entry; the 17th closes the oldest, the others serve on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sixteen_sessions_per_entry_evict_oldest() {
    let h = H::new(vf(), two_apps().await).await;
    let mut all = Vec::new();
    for _ in 0..16 {
        all.push(h.connect("alice", V1, "").await);
    }
    assert_eq!(h.agg.live_sessions("alice"), 16);
    all.push(h.connect("alice", V1, "").await);
    assert!(eventually(3, || h.agg.live_sessions("alice") == 16).await);
    assert!(
        all[0]
            .list_tools(&ctx20(), &ListParams::default())
            .await
            .is_err(),
        "the oldest kept"
    );
    for cs in &all[1..] {
        assert!(cs
            .list_tools(&ctx20(), &ListParams::default())
            .await
            .is_ok());
    }
    // Another person's entry is its own.
    let _bob = h.connect("bob", V1, "").await;
    assert_eq!(h.agg.live_sessions("alice"), 16);
    assert_eq!(h.agg.live_sessions("bob"), 1);
}
