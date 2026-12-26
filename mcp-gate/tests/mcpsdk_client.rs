#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! go-sdk's client side (Task 15) against the oracle
//! (internal/mcpsdk/oracle_client_test.go `TestOracleClient`): each case's
//! scripted HTTP answers replayed by a raw TCP server to the Rust
//! `Client` + `streamable_client::Transport`, configured as the gate's
//! bridge (elicitation form + URL, the decline middleware, the tool
//! list-changed handler) or its people client (no capabilities,
//! `MaxRetries` -1); every request's exact bytes, each operation's result
//! or error (text and wire code), the elicitations the handler saw, the
//! middleware's events, the list-changed count and Close's error must be
//! Go's (`streamable_client_vectors`). The named tests run the cases the
//! brief names on their own. Deny-side differences are pinned in
//! `vectors/accepted/client_*.json` and replaced before comparing.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{load_obj, load_obj_gz, Mismatches};
use serde_json::Value as Json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use gocompat::http::client::{Client as HttpClient, ClientConfig};
use gocompat::json::{self, GoMap};
use mcp_gate::mcpsdk::client::{
    CallToolParams, Client, ClientCapabilities, ClientOptions, Ctx, ElicitationCapabilities,
    GetPromptParams, ListParams, ReadResourceParams,
};
use mcp_gate::mcpsdk::protocol::{ElicitResult, GoAny, Implementation};
use mcp_gate::mcpsdk::server::RpcError;
use mcp_gate::mcpsdk::streamable_client::Transport;

// ------------------------------------------------------------ fake server

#[derive(Default)]
struct Rec {
    posts: Vec<String>,
    gets: Vec<String>,
    fail: String,
}

struct Srv {
    case: Json,
    port: u16,
    rec: Mutex<Rec>,
    changed: Notify,
    stop: Notify,
    stopped: std::sync::atomic::AtomicBool,
}

impl Srv {
    async fn start(case: &Json) -> (Arc<Srv>, tokio::task::JoinHandle<()>) {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let srv = Arc::new(Srv {
            case: case.clone(),
            port,
            rec: Mutex::new(Rec::default()),
            changed: Notify::new(),
            stop: Notify::new(),
            stopped: std::sync::atomic::AtomicBool::new(false),
        });
        let s = srv.clone();
        let h = tokio::spawn(async move {
            let mut conns = Vec::new();
            loop {
                tokio::select! {
                    r = ln.accept() => {
                        let Ok((nc, _)) = r else { break };
                        let s2 = s.clone();
                        conns.push(tokio::spawn(async move { s2.serve(nc).await }));
                    }
                    () = s.stop.notified() => break,
                }
            }
            for c in conns {
                c.abort();
            }
        });
        (srv, h)
    }

    fn stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn serve(self: Arc<Self>, nc: TcpStream) {
        let mut br = BufReader::new(nc);
        loop {
            let Some((method, raw)) = read_request(&mut br).await else {
                return;
            };
            let rec = String::from_utf8_lossy(&raw)
                .replace(&format!("127.0.0.1:{}", self.port), "127.0.0.1:{port}");
            let r = {
                let mut g = self.rec.lock().unwrap();
                let mut r = None;
                if method == "GET" {
                    r = self.case["get"]
                        .as_array()
                        .and_then(|a| a.get(g.gets.len()))
                        .cloned();
                    g.gets.push(rec.clone());
                } else {
                    r = r.or_else(|| {
                        self.case["post"]
                            .as_array()
                            .and_then(|a| a.get(g.posts.len()))
                            .cloned()
                    });
                    g.posts.push(rec.clone());
                }
                if r.is_none() && method == "DELETE" {
                    r = Some(serde_json::json!({"status": 200}));
                }
                if r.is_none() && g.fail.is_empty() {
                    g.fail = format!("unscripted request: {rec}");
                }
                r
            };
            self.changed.notify_waiters();
            let r = r.unwrap_or_else(|| serde_json::json!({"status": 599}));
            if !self.answer(&mut br, &r).await {
                return;
            }
        }
    }

    async fn wait_posts(&self, n: usize) -> bool {
        self.wait(n, true).await
    }

    async fn wait(&self, n: usize, posts: bool) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            {
                let g = self.rec.lock().unwrap();
                let have = if posts { g.posts.len() } else { g.gets.len() };
                if have >= n {
                    return true;
                }
            }
            if self.stopped() || tokio::time::Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn answer(&self, br: &mut BufReader<TcpStream>, r: &Json) -> bool {
        let status = r["status"].as_u64().unwrap() as u16;
        let mut head = format!(
            "HTTP/1.1 {} {}\r\n",
            status,
            gocompat::http::status_text(status)
        );
        if let Some(hs) = r["headers"].as_array() {
            for h in hs {
                head.push_str(&format!(
                    "{}: {}\r\n",
                    h[0].as_str().unwrap(),
                    h[1].as_str().unwrap()
                ));
            }
        }
        let parts: Vec<Json> = r["parts"].as_array().cloned().unwrap_or_default();
        let data_of = |p: &Json| p["data"].as_str().unwrap_or("").to_string();
        let single = parts.is_empty() || (parts.len() == 1 && !data_of(&parts[0]).is_empty());
        let nc = br.get_mut();
        if single {
            let data = parts.first().map(data_of).unwrap_or_default();
            head.push_str(&format!("Content-Length: {}\r\n\r\n{}", data.len(), data));
            return nc.write_all(head.as_bytes()).await.is_ok();
        }
        head.push_str("Transfer-Encoding: chunked\r\n\r\n");
        if nc.write_all(head.as_bytes()).await.is_err() {
            return false;
        }
        for p in &parts {
            let d = data_of(p);
            if !d.is_empty() {
                let c = format!("{:x}\r\n{}\r\n", d.len(), d);
                if br.get_mut().write_all(c.as_bytes()).await.is_err() {
                    return false;
                }
            } else if let Some(n) = p["wait_posts"].as_u64().filter(|n| *n > 0) {
                if !self.wait_posts(n as usize).await {
                    return false;
                }
            } else if let Some(ms) = p["sleep_ms"].as_u64().filter(|n| *n > 0) {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            } else if p["abort"].as_bool() == Some(true) {
                return false;
            } else if p["hang"].as_bool() == Some(true) {
                let mut buf = [0u8; 512];
                loop {
                    tokio::select! {
                        r = br.read(&mut buf) => {
                            if !matches!(r, Ok(n) if n > 0) {
                                return false;
                            }
                        }
                        () = self.stop.notified() => return false,
                    }
                }
            }
        }
        br.get_mut().write_all(b"0\r\n\r\n").await.is_ok()
    }
}

/// One request's exact bytes: the head up to its blank line, then a
/// Content-Length body.
async fn read_request(br: &mut BufReader<TcpStream>) -> Option<(String, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut method = String::new();
    let mut n: Option<usize> = None;
    loop {
        let mut line = String::new();
        if br.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        raw.extend_from_slice(line.as_bytes());
        if line == "\r\n" {
            break;
        }
        if method.is_empty() {
            method = line.split(' ').next().unwrap_or("").to_string();
            n = Some(0);
            continue;
        }
        let t = line.trim_end_matches(['\r', '\n']);
        if let Some((k, v)) = t.split_once(':') {
            if gocompat::strings::equal_fold(k.as_bytes(), b"Content-Length") {
                n = v.trim().parse().ok();
            }
        }
    }
    let mut body = vec![0u8; n.unwrap_or(0)];
    br.read_exact(&mut body).await.ok()?;
    raw.extend_from_slice(&body);
    Some((method, raw))
}

// ------------------------------------------------------------ the client

#[derive(Default)]
struct Run {
    elicits: Vec<String>,
    events: Vec<String>,
    changed: i64,
    elicit_idx: usize,
}

fn op_outcome<T: json::GoEncode + ?Sized>(
    r: Result<&T, &mcp_gate::mcpsdk::client::ClientError>,
) -> Json {
    match r {
        Ok(v) => {
            serde_json::json!({"result": String::from_utf8(json::marshal_no_html(v)).unwrap()})
        }
        Err(e) => {
            let mut o = serde_json::json!({"err": e.text(), "_log": e.log_text()});
            if let Some(w) = e.rpc_error() {
                if w.code != 0 {
                    o["code"] = Json::from(w.code);
                }
            }
            o
        }
    }
}

/// Runs one case; the observed case in the vector's shape.
async fn run_case(c: &Json) -> Json {
    let (srv, accept) = Srv::start(c).await;
    let run = Arc::new(Mutex::new(Run::default()));
    let url = format!("http://127.0.0.1:{}/mcp", srv.port);
    let http = HttpClient::new(ClientConfig {
        name: "mcp-gate",
        service: "MCP",
        disable_compression: true,
        ..ClientConfig::default()
    });
    let max_event = c["max_event"].as_u64().unwrap_or(0) as usize;
    let mut tr = Transport::new(&url, http, max_event);
    let imp = Implementation {
        name: "portcullis-mcp-gate".into(),
        version: "1".into(),
        ..Implementation::default()
    };
    let client = if c["config"] == "people" {
        tr = tr.max_retries(-1);
        Client::new(imp, ClientOptions::default())
    } else {
        let elicit = c["elicit"].as_array().cloned().unwrap_or_default();
        let r1 = run.clone();
        let r2 = run.clone();
        let r3 = run.clone();
        Client::new(
            imp,
            ClientOptions {
                capabilities: ClientCapabilities {
                    elicitation: Some(ElicitationCapabilities {
                        form: true,
                        url: true,
                    }),
                },
                elicitation_handler: Some(Arc::new(move |_ctx, mut p| {
                    let r1 = r1.clone();
                    let elicit = elicit.clone();
                    Box::pin(async move {
                        let mut g = r1.lock().unwrap();
                        p.mode = p.inferred_mode().to_string();
                        g.elicits
                            .push(String::from_utf8(json::marshal_no_html(&p)).unwrap());
                        let Some(a) = elicit.get(g.elicit_idx).cloned() else {
                            return Ok(ElicitResult {
                                action: "decline".into(),
                                ..ElicitResult::default()
                            });
                        };
                        g.elicit_idx += 1;
                        if let Some(e) = a["err"].as_str() {
                            return Err(RpcError::plain(e));
                        }
                        let mut r = ElicitResult {
                            action: a["action"].as_str().unwrap().into(),
                            ..ElicitResult::default()
                        };
                        if let Some(ct) = a["content"].as_str() {
                            let mut m: GoMap<GoAny> = GoMap::default();
                            json::unmarshal_bytes(ct.as_bytes(), &mut m).unwrap();
                            r.content = m;
                        }
                        Ok(r)
                    })
                })),
                on_tool_list_changed: Some(Arc::new(move || r2.lock().unwrap().changed += 1)),
                middleware: Some(Arc::new(move |m: &str| {
                    let ev = match m {
                        "sampling/createMessage" => "deny:sampling",
                        "roots/list" => "deny:roots",
                        _ => return None,
                    };
                    r3.lock().unwrap().events.push(ev.into());
                    Some(RpcError::wire(-32601, "declined by Portcullis"))
                })),
            },
        )
    };
    let mut out = c.clone();
    // Every error's log text (E10), outside the compared fields.
    let mut logs: Vec<String> = Vec::new();
    let cctx = Ctx::background().with_timeout(Duration::from_secs(10));
    let cs = client
        .connect(&cctx, &tr, c["version"].as_str().unwrap_or(""))
        .await;
    let mut closed = false;
    let cs = match cs {
        Ok(cs) => {
            let ir = cs.initialize_result().unwrap();
            out["connect"] = Json::from(String::from_utf8(json::marshal_no_html(&*ir)).unwrap());
            out.as_object_mut().unwrap().remove("connect_err");
            Some(cs)
        }
        Err(e) => {
            out["connect"] = Json::from("");
            out["connect_err"] = Json::from(e.text());
            logs.push(e.log_text());
            closed = true;
            None
        }
    };
    let mut ops = Vec::new();
    let mut close_err = String::new();
    for op in c["ops"].as_array().cloned().unwrap_or_default() {
        let name = op["op"].as_str().unwrap().to_string();
        let mut o = op.clone();
        for k in ["result", "err", "code"] {
            o.as_object_mut().unwrap().remove(k);
        }
        let mut ctx = Ctx::background();
        if let Some(ms) = op["timeout_ms"].as_u64().filter(|n| *n > 0) {
            ctx = ctx.with_timeout(Duration::from_millis(ms));
        }
        let lp = || ListParams {
            cursor: op["cursor"].as_str().unwrap_or("").into(),
            ..ListParams::default()
        };
        let outcome: Option<Json> = match (name.as_str(), cs.as_ref()) {
            ("wait_posts", _) => {
                assert!(srv.wait_posts(op["n"].as_u64().unwrap() as usize).await);
                None
            }
            ("wait_gets", _) => {
                assert!(srv.wait(op["n"].as_u64().unwrap() as usize, false).await);
                None
            }
            ("sleep", _) => {
                tokio::time::sleep(Duration::from_millis(op["n"].as_u64().unwrap())).await;
                None
            }
            (_, None) => panic!("{}: op {name} after close", c["name"]),
            (_, Some(_)) if closed => panic!("{}: op {name} after close", c["name"]),
            ("list_tools", Some(cs)) => {
                let r = cs.list_tools(&ctx, &lp()).await;
                Some(op_outcome(r.as_deref()))
            }
            ("list_resources", Some(cs)) => {
                let r = cs.list_resources(&ctx, &lp()).await;
                Some(op_outcome(r.as_deref()))
            }
            ("list_resource_templates", Some(cs)) => {
                let r = cs.list_resource_templates(&ctx, &lp()).await;
                Some(op_outcome(r.as_deref()))
            }
            ("list_prompts", Some(cs)) => {
                let r = cs.list_prompts(&ctx, &lp()).await;
                Some(op_outcome(r.as_deref()))
            }
            ("read_resource", Some(cs)) => {
                let p = ReadResourceParams {
                    uri: op["uri"].as_str().unwrap_or("").into(),
                    ..ReadResourceParams::default()
                };
                let r = cs.read_resource(&ctx, &p).await;
                Some(op_outcome(r.as_deref()))
            }
            ("call_tool", Some(cs)) => {
                let p = CallToolParams {
                    name: op["name"].as_str().unwrap_or("").into(),
                    arguments: op["args"].as_str().map(|a| a.as_bytes().to_vec()),
                    ..CallToolParams::default()
                };
                let r = cs.call_tool(&ctx, &p).await;
                Some(op_outcome(r.as_ref()))
            }
            ("get_prompt", Some(cs)) => {
                let args = op["prompt_args"].as_object().map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
                        .collect()
                });
                let p = GetPromptParams {
                    name: op["name"].as_str().unwrap_or("").into(),
                    arguments: args,
                    ..GetPromptParams::default()
                };
                let r = cs.get_prompt(&ctx, &p).await;
                Some(op_outcome(r.as_ref()))
            }
            ("close", Some(cs)) => {
                if let Some(e) = cs.close().await {
                    close_err = e.text();
                }
                closed = true;
                None
            }
            (other, _) => panic!("{}: unknown op {other}", c["name"]),
        };
        let failed = outcome.as_ref().is_some_and(|o| o.get("err").is_some());
        if let Some(oc) = outcome {
            for (k, v) in oc.as_object().unwrap() {
                if k == "_log" {
                    logs.push(v.as_str().unwrap().to_string());
                    continue;
                }
                o[k] = v.clone();
            }
        }
        ops.push(o);
        if failed {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    if let (false, Some(cs)) = (closed, cs.as_ref()) {
        if let Some(e) = cs.close().await {
            close_err = e.text();
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    srv.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
    srv.stop.notify_waiters();
    let _ = accept.await;
    let rec = std::mem::take(&mut *srv.rec.lock().unwrap());
    let g = run.lock().unwrap();
    out["ops"] = Json::from(ops);
    out["posts"] = Json::from(rec.posts);
    out["gets"] = Json::from(rec.gets);
    out["elicitations"] = Json::from(g.elicits.clone());
    out["events"] = Json::from(g.events.clone());
    out["list_changed"] = Json::from(g.changed);
    out["close_err"] = Json::from(close_err);
    out["_logs"] = Json::from(logs);
    if !rec.fail.is_empty() {
        out["server_fail"] = Json::from(rec.fail);
    }
    out
}

// ------------------------------------------------------------ comparison

fn cases() -> Vec<Json> {
    let v = load_obj_gz("oracle/streamable_client.json.gz");
    v["cases"].as_array().cloned().unwrap()
}

/// The pin files (PORTING.md "Reviewed exceptions").
const PIN_FILES: [&str; 6] = [
    "accepted/client_elicit_r13_array.json",
    "accepted/client_elicit_r13_go_accepts.json",
    "accepted/client_completion_refused.json",
    "accepted/client_refresh_r15.json",
    "accepted/client_reconnect_r15.json",
    "accepted/client_tools_cache_r15.json",
];

/// The pinned deny-side differences: each case's Go value (one request,
/// `post`, or a whole field) and Rust's in its place.
fn expected(c: &Json) -> Json {
    let mut want = c.clone();
    let name = c["name"].as_str().unwrap();
    for f in PIN_FILES {
        let p = load_obj(f);
        for pin in p["cases"].as_array().unwrap() {
            if pin["name"] != name {
                continue;
            }
            // A Rust outcome with the same jsonrpc2 race (D3): either text.
            if let Some(r) = pin.get("race_closed") {
                if !want["race_closed"].is_array() {
                    want["race_closed"] = Json::Array(Vec::new());
                }
                let races = want["race_closed"].as_array_mut().unwrap();
                races.extend(r.as_array().unwrap().iter().cloned());
            }
            let tail_of = ["posts", "gets", "ops"]
                .into_iter()
                .find_map(|k| pin.get(format!("{k}_from")).map(|i| (k, i)));
            if let Some((k, i)) = tail_of {
                // The tail of the requests from index i (Go sends more).
                let i = i.as_u64().unwrap() as usize;
                let posts = want[k].as_array_mut().unwrap();
                let tail: Vec<Json> = posts.split_off(i);
                assert_eq!(
                    Json::from(tail),
                    pin["go"],
                    "{f}: {name}: the pin's Go value is not the vector's"
                );
                posts.extend(pin["rust"].as_array().unwrap().iter().cloned());
                continue;
            }
            let slot = match (pin.get("post"), pin.get("field")) {
                (Some(i), None) => &mut want["posts"][i.as_u64().unwrap() as usize],
                (None, Some(k)) => &mut want[k.as_str().unwrap()],
                _ => panic!("{f}: a pin names one post, one field or posts_from"),
            };
            assert_eq!(
                *slot, pin["go"],
                "{f}: {name}: the pin's Go value is not the vector's"
            );
            *slot = pin["rust"].clone();
        }
    }
    want
}

/// D3: an outcome the vector marks `race_closed` (jsonrpc2's
/// readIncoming against the writer, conn.go:283 / :344) is Go's either
/// way: the recorded error text, or `connection closed: ` + it.
fn with_races(mut want: Json, got: &Json) -> Json {
    let races: Vec<String> = want["race_closed"]
        .as_array()
        .map(|a| a.iter().map(|v| v.as_str().unwrap().to_string()).collect())
        .unwrap_or_default();
    for r in races {
        let (w, g) = if r == "connect_err" {
            (&mut want["connect_err"], &got["connect_err"])
        } else {
            let i: usize = r.strip_prefix("ops.").unwrap().parse().unwrap();
            (&mut want["ops"][i]["err"], &got["ops"][i]["err"])
        };
        let alt = format!("connection closed: {}", w.as_str().unwrap());
        if g.as_str() == Some(alt.as_str()) {
            *w = Json::from(alt);
        }
    }
    want
}

fn diff(want: &Json, got: &Json) -> Vec<String> {
    let want = &with_races(want.clone(), got);
    let mut out = Vec::new();
    for k in [
        "connect",
        "connect_err",
        "ops",
        "posts",
        "gets",
        "elicitations",
        "events",
        "list_changed",
        "close_err",
        "server_fail",
    ] {
        if want.get(k) != got.get(k) {
            out.push(format!(
                "{}: {k}\n      go:   {}\n      rust: {}",
                want["name"],
                want.get(k).map(Json::to_string).unwrap_or_default(),
                got.get(k).map(Json::to_string).unwrap_or_default()
            ));
        }
    }
    out
}

async fn check_named(name: &str) {
    let c = cases()
        .into_iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"));
    let got = run_case(&c).await;
    let d = diff(&expected(&c), &got);
    assert!(d.is_empty(), "{}", d.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streamable_client_vectors() {
    let mut m = Mismatches::default();
    for c in cases() {
        m.checked();
        let got = run_case(&c).await;
        for d in diff(&expected(&c), &got) {
            m.add(d);
        }
    }
    m.finish("streamable_client_vectors");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_with_last_event_id() {
    check_named("reconnect_with_last_event_id").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_redirect() {
    check_named("no_redirect").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sampling_and_roots_declined_32601() {
    check_named("sampling_and_roots_declined_32601").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_on_close() {
    check_named("delete_on_close").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_event_size_enforced() {
    check_named("max_event_size_enforced").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_over_cap() {
    check_named("v2_refresh_over_cap").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_progress_over_cap() {
    check_named("reconnect_progress_over_cap").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standalone_progress_over_cap() {
    check_named("standalone_progress_over_cap").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_cache_over_cap() {
    check_named("v2_tools_cache_over_cap_call").await;
    check_named("v2_tools_cache_over_cap_list").await;
}

/// R15's deny-side lists (fix round 5): while lost, a list go-sdk sends
/// (a page never fetched, a page without ttlMs) is refused too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_cache_lost_lists() {
    check_named("v2_tools_cache_lost_list_next").await;
    check_named("v2_tools_cache_lost_list_ttl0").await;
}

/// R15's byte cap: one page past `MAX_TOOLS_CACHE_BYTES` isn't kept, so
/// a call to its tool is refused (go-sdk would send it with its
/// `Mcp-Param-*` headers) and nothing more is sent. The lost state stays:
/// the retried call and a list of the dropped page are refused too, with
/// nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_cache_byte_cap_refuses_call() {
    use mcp_gate::mcpsdk::client::{MAX_TOOLS_CACHE_BYTES, TOOLS_CACHE_REFUSED};
    let mut c = case_named("v2_tools_cache_over_cap_call");
    let big = "d".repeat(MAX_TOOLS_CACHE_BYTES);
    c["post"][1]["parts"][0]["data"] = Json::from(format!(
        r#"{{"jsonrpc":"2.0","id":2,"result":{{"ttlMs":60000,"tools":[{{"name":"t0","description":"{big}","inputSchema":{{"type":"object","properties":{{"a":{{"type":"string","x-mcp-header":"A"}}}}}}}}]}}}}"#
    ));
    let call = c["ops"][101].clone();
    let list = serde_json::json!({"op": "list_tools"});
    c["ops"] = Json::from(vec![list.clone(), call.clone(), call, list]);
    let got = run_case(&c).await;
    assert!(got["ops"][0]["result"].is_string(), "{}", got["ops"][0]);
    for i in 1..=3 {
        assert_eq!(got["ops"][i]["err"], TOOLS_CACHE_REFUSED, "op {i}");
    }
    // The discover and the one list; no call and no refetch went out.
    assert_eq!(got["posts"].as_array().unwrap().len(), 2);
}

// ------------------------------------------------------- Rust-only cases

fn case_named(name: &str) -> Json {
    cases()
        .into_iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

/// R15: a cached page (ttlMs > 0) whose nextCursor repeats. go-sdk's
/// refresh would take it from the cache for ever without checking the
/// context (the oracle can't record it); the Rust client stops at the
/// repeated cursor and answers the call's -32020 error. That stop leaves
/// pages unfetched, so the cache is lost again (fix round 5): a second
/// call is refused with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_stops_on_cached_repeating_cursor() {
    let mut c = case_named("v2_refresh_cursor_repeats");
    for (i, id) in [(2usize, 3), (3, 4), (4, 5)] {
        c["post"][i]["parts"][0]["data"] = Json::from(format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"ttlMs":60000,"tools":[],"nextCursor":"a"}}}}"#
        ));
    }
    let call = c["ops"][0].clone();
    c["ops"] = Json::from(vec![call.clone(), call]);
    let got = tokio::time::timeout(Duration::from_secs(20), run_case(&c))
        .await
        .expect("the refresh must end");
    assert_eq!(got["ops"][0]["code"], -32020, "{}", got["ops"]);
    assert_eq!(
        got["ops"][1]["err"],
        mcp_gate::mcpsdk::client::TOOLS_CACHE_REFUSED,
        "{}",
        got["ops"]
    );
    assert_eq!(
        got["posts"].as_array().unwrap().len(),
        4,
        "{}",
        got["posts"]
    );
}

/// R15, fix round 5: a refresh that ends the way go-sdk's ends (an empty
/// cursor) leaves the cache whole, so nothing is marked: after the
/// -32020 retry a second call goes out with its headers, as go-sdk's.
/// And a refresh cut by a failed list (go-sdk stops there too) marks
/// nothing either: the next call is sent, as go-sdk sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_marks_lost_only_when_cut_by_r15() {
    // v2_header_mismatch_retry: list, call → -32020 → refresh (one page,
    // empty cursor) → retry. A second call: the fake answers it.
    let mut c = case_named("v2_header_mismatch_retry");
    let n = c["post"].as_array().unwrap().len();
    c["post"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"status": 200, "headers": [["Content-Type", "application/json"]], "parts": [{"data": format!(r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[]}}}}"#, n + 1)}]}));
    let call = c["ops"][1].clone();
    c["ops"].as_array_mut().unwrap().push(call);
    let got = run_case(&c).await;
    assert!(got["ops"][2]["result"].is_string(), "{}", got["ops"]);
    let last = got["posts"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        last.contains("Mcp-Name: h\r\n") && last.contains("Mcp-Param-B: v\r\n"),
        "{last}"
    );

    // v2_refresh_cursor_repeats with its second page an error: the
    // refresh stops on the failed list, as go-sdk's; a second call is
    // sent (no tool: no headers, as go-sdk).
    let mut c = case_named("v2_refresh_cursor_repeats");
    c["post"][2]["parts"][0]["data"] =
        Json::from(r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32603,"message":"nope"}}"#);
    let call = c["ops"][0].clone();
    c["ops"] = Json::from(vec![call.clone(), call]);
    c["post"][3]["parts"][0]["data"] =
        Json::from(r#"{"jsonrpc":"2.0","id":4,"result":{"content":[]}}"#);
    let got = run_case(&c).await;
    assert_eq!(got["ops"][0]["code"], -32020, "{}", got["ops"]);
    assert!(got["ops"][1]["result"].is_string(), "{}", got["ops"]);
}

/// Runs `c` and checks E10 on every error: Go's text keeps the
/// companion's bytes (`secret` appears in some op's or connect's text),
/// the log text never has them raw (no newline) and clips them at 256.
async fn assert_logs_clipped(c: &Json, secret: &str) {
    let got = run_case(c).await;
    let mut texts: Vec<String> = got["ops"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["err"].as_str().map(str::to_string))
        .collect();
    if let Some(e) = got["connect_err"].as_str() {
        texts.push(e.to_string());
    }
    assert!(
        texts.iter().any(|t| t.contains(secret)),
        "{}: no error text holds the companion's bytes: {texts:?}",
        c["name"]
    );
    let logs = got["_logs"].as_array().unwrap();
    assert!(!logs.is_empty(), "{}: no log text", c["name"]);
    for l in logs {
        let l = l.as_str().unwrap();
        assert!(
            !l.contains(secret),
            "{}: log text not clipped: {l}",
            c["name"]
        );
        assert!(
            !l.contains('\n'),
            "{}: raw newline in the log: {l}",
            c["name"]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_text_rpc_body_message() {
    let mut c = case_named("call_http_400_rpc_body");
    let msg = format!("{}\nRDSECRET1", "x".repeat(300));
    c["post"][2]["parts"][0]["data"] = Json::from(
        serde_json::json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32602, "message": msg}})
            .to_string(),
    );
    assert_logs_clipped(&c, "RDSECRET1").await;
    // A short message is kept, quoted: its newline escaped.
    let mut c = case_named("call_http_400_rpc_body");
    c["post"][2]["parts"][0]["data"] = Json::from(
        r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"bad\nRDSECRET1"}}"#,
    );
    let got = run_case(&c).await;
    let l = got["_logs"][0].as_str().unwrap();
    assert!(l.contains(r#""bad\nRDSECRET1""#), "{l}");
    assert!(!l.contains('\n'), "{l}");
}

/// The companion's own request id in the answer's summary (`sending
/// jsonrpc response #<id>`): the error text keeps it, the log quotes and
/// clips it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_text_response_id() {
    let mut c = case_named("elicit_r13_go_accepts_pattern");
    let id = format!("x\n{}RDSECRET9", "z".repeat(300));
    let data = c["post"][2]["parts"][0]["data"].as_str().unwrap().replace(
        r#""id":"s1""#,
        &format!(r#""id":{}"#, Json::from(id.as_str())),
    );
    c["post"][2]["parts"][0]["data"] = Json::from(data);
    c["post"][3] = serde_json::json!({"status": 400});
    assert_logs_clipped(&c, "RDSECRET9").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_text_session_id_mismatch() {
    let mut c = case_named("session_id_mismatch");
    c["post"][2]["headers"][1][1] = Json::from(format!("{}RDSECRET2", "o".repeat(300)));
    assert_logs_clipped(&c, "RDSECRET2").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_text_content_type() {
    let mut c = case_named("call_content_type");
    c["post"][2]["headers"][0][1] = Json::from(format!("text/{}RDSECRET3", "y".repeat(300)));
    // The media type is lowercased (mime.ParseMediaType) before it is quoted.
    assert_logs_clipped(&c, "rdsecret3").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_text_protocol_version() {
    let mut c = case_named("legacy_basic");
    let data = c["post"][0]["parts"][0]["data"].as_str().unwrap().replace(
        r#""protocolVersion":"2025-11-25""#,
        &format!(r#""protocolVersion":"{}\nRDSECRET4""#, "v".repeat(300)),
    );
    c["post"][0]["parts"][0]["data"] = Json::from(data);
    c["ops"] = Json::from(Vec::<Json>::new());
    assert_logs_clipped(&c, "RDSECRET4").await;
}
