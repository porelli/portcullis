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
// The SDK's own test of Close (clippy.toml's ClientSession::close rule
// guards the bridge, not the SDK).
#[allow(clippy::disallowed_methods)]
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
                on_channel_end: None,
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

/// R15, fix round 6 (C3): after a cut refresh nothing vouches for the
/// tools cache again in that session, not list_changed and not a later
/// -32020 refresh (go-sdk's refresh may still be paging): every later
/// tools/call is refused with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_cut_stays_cut() {
    check_named("v2_refresh_cut_list_changed").await;
    check_named("v2_refresh_cut_second_refresh").await;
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
/// (a page never fetched, a page without ttlMs) is refused too, and so is
/// a cache hit (fix round 6: c100, which both caches still hold).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_cache_lost_lists() {
    check_named("v2_tools_cache_lost_list_next").await;
    check_named("v2_tools_cache_lost_list_ttl0").await;
    check_named("v2_tools_cache_lost_list_hit").await;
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

    // Fix round 6: two -32020 refreshes in a row, each ending as
    // go-sdk's (the tool found with new bindings, the call retried): the
    // second leaves the cache vouched for too, so a third call goes out
    // with the latest headers.
    let mut c = case_named("v2_header_mismatch_retry");
    let tools = |h: &str| {
        format!(
            r#"{{"tools":[{{"name":"h","inputSchema":{{"type":"object","properties":{{"a":{{"type":"string","x-mcp-header":"{h}"}}}}}}}}]}}"#
        )
    };
    let ok = r#"{"content":[]}"#;
    let script = [
        r#"{"jsonrpc":"2.0","id":6,"error":{"code":-32020,"message":"header mismatch"}}"#
            .to_string(),
        format!(r#"{{"jsonrpc":"2.0","id":7,"result":{}}}"#, tools("C")),
        format!(r#"{{"jsonrpc":"2.0","id":8,"result":{ok}}}"#),
        format!(r#"{{"jsonrpc":"2.0","id":9,"result":{ok}}}"#),
    ];
    for data in script {
        c["post"].as_array_mut().unwrap().push(serde_json::json!({"status": 200, "headers": [["Content-Type", "application/json"]], "parts": [{"data": data}]}));
    }
    let call = c["ops"][1].clone();
    c["ops"].as_array_mut().unwrap().push(call.clone());
    c["ops"].as_array_mut().unwrap().push(call);
    let got = run_case(&c).await;
    for i in 1..=3 {
        assert!(got["ops"][i]["result"].is_string(), "{}", got["ops"]);
    }
    let posts = got["posts"].as_array().unwrap();
    assert_eq!(posts.len(), 9, "{}", got["posts"]);
    let last = posts[8].as_str().unwrap();
    assert!(
        last.contains("Mcp-Name: h\r\n") && last.contains("Mcp-Param-C: v\r\n"),
        "{last}"
    );
}

/// R15, fix round 6 (C3), Rust's own transcript: a refresh cut at the
/// page cap, then list_changed (on list_prompts' stream), then the call
/// to h: refused with nothing sent. Before round 6 list_changed cleared
/// the lost state and the call went out without `Mcp-Param-A`, which
/// go-sdk sends when its own refresh, still paging, caches page 101
/// after the notification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cut_state_survives_list_changed() {
    use mcp_gate::mcpsdk::client::TOOLS_CACHE_REFUSED;
    let mut c = case_named("v2_refresh_over_cap");
    let post = c["post"].as_array_mut().unwrap();
    post.truncate(102);
    post.push(serde_json::json!({"status": 200, "headers": [["Content-Type", "text/event-stream"]], "parts": [
        {"data": "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\",\"params\":{}}\n\n"},
        {"data": "data: {\"jsonrpc\":\"2.0\",\"id\":103,\"result\":{\"prompts\":[]}}\n\n"}]}));
    post.push(serde_json::json!({"status": 200, "headers": [["Content-Type", "application/json"]], "parts": [
        {"data": "{\"jsonrpc\":\"2.0\",\"id\":104,\"result\":{\"content\":[]}}"}]}));
    let call = c["ops"][0].clone();
    c["ops"] = Json::from(vec![
        call.clone(),
        serde_json::json!({"op": "list_prompts"}),
        call,
    ]);
    let got = run_case(&c).await;
    assert_eq!(got["ops"][0]["code"], -32020, "{}", got["ops"]);
    assert!(got["ops"][1]["result"].is_string(), "{}", got["ops"]);
    assert_eq!(got["list_changed"], 1);
    assert_eq!(got["ops"][2]["err"], TOOLS_CACHE_REFUSED, "{}", got["ops"]);
    assert_eq!(
        got["posts"].as_array().unwrap().len(),
        103,
        "{}",
        got["posts"]
    );
}

/// R15, fix round 6 (C3), the -32020 path: after the cut, a call to g
/// (cached on page "") answered -32020 refreshes again; that refresh
/// ends as go-sdk's would (g found, same bindings). Before round 6 its
/// invalidation cleared the lost state and the next call to h went out
/// without headers; now both calls are refused with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cut_state_survives_second_refresh() {
    use mcp_gate::mcpsdk::client::TOOLS_CACHE_REFUSED;
    let mut c = case_named("v2_refresh_cut_second_refresh");
    let post = c["post"].as_array_mut().unwrap();
    post.truncate(102);
    for data in [
        r#"{"jsonrpc":"2.0","id":103,"error":{"code":-32020,"message":"header mismatch"}}"#,
        r#"{"jsonrpc":"2.0","id":104,"result":{"tools":[{"name":"g","inputSchema":{"type":"object"}}]}}"#,
        r#"{"jsonrpc":"2.0","id":105,"result":{"content":[]}}"#,
    ] {
        post.push(serde_json::json!({"status": 200, "headers": [["Content-Type", "application/json"]], "parts": [{"data": data}]}));
    }
    let got = run_case(&c).await;
    assert_eq!(got["ops"][0]["code"], -32020, "{}", got["ops"]);
    assert_eq!(got["ops"][1]["err"], TOOLS_CACHE_REFUSED, "{}", got["ops"]);
    assert_eq!(got["ops"][2]["err"], TOOLS_CACHE_REFUSED, "{}", got["ops"]);
    assert_eq!(
        got["posts"].as_array().unwrap().len(),
        102,
        "{}",
        got["posts"]
    );
}

/// Task 17W fix 4 (n-1): a -32020 refresh's tools/list isn't the call's
/// own request, so it never sets the call's `CallStatus`. The call is
/// answered -32020 (HTTP 200: noted), then the refresh's tools/list gets
/// no head before the call's deadline: the status stays the call's 200
/// (with the bug the list's failed send noted 0 over it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_list_never_sets_call_status() {
    use mcp_gate::mcpsdk::client::CallStatus;
    let w = World {
        pages: vec![(
            vec![WTool {
                name: "g".into(),
                header: Some("H".into()),
            }],
            false,
            false,
        )],
        stubborn: Some("g".into()),
        ..World::default()
    };
    let (seq, h) = Seq::new(w).await;
    // The tool cached first (its bindings known).
    seq.cs
        .list_tools(&Ctx::background(), &ListParams::default())
        .await
        .unwrap();
    {
        let mut w = seq.srv.world.lock().unwrap();
        w.lists = 0;
        w.late = Some(0);
    }
    let st = CallStatus::new();
    let ctx = Ctx::background()
        .with_timeout(Duration::from_millis(150))
        .with_call_status(st.clone());
    let p = CallToolParams {
        name: "g".into(),
        arguments: Some(br#"{"a":"v"}"#.to_vec()),
        ..CallToolParams::default()
    };
    let r = seq.cs.call_tool(&ctx, &p).await;
    assert!(r.is_err(), "the call succeeded");
    let reqs: Vec<String> = seq
        .srv
        .reqs
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.method.clone())
        .collect();
    assert_eq!(reqs, ["tools/list", "tools/call", "tools/list"], "{reqs:?}");
    assert_eq!(st.get(), 200, "the refresh's list set the call's status");
    seq.srv.stop.notify_one();
    let _ = h.await;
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
/// clips it. The stream then hangs: the call ends only through the failed
/// answer (with the case's result after it, the result could win the race).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn log_text_response_id() {
    let mut c = case_named("elicit_r13_go_accepts_pattern");
    let id = format!("x\n{}RDSECRET9", "z".repeat(300));
    let data = c["post"][2]["parts"][0]["data"].as_str().unwrap().replace(
        r#""id":"s1""#,
        &format!(r#""id":{}"#, Json::from(id.as_str())),
    );
    c["post"][2]["parts"] = serde_json::json!([{"data": data}, {"hang": true}]);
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

// --------------------------------- the tools cache's one send invariant

/// splitmix64: the invariant test's fixed-seed sequences.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn pct(&mut self, p: usize) -> bool {
        self.below(100) < p
    }
}

#[derive(Clone, Debug)]
struct WTool {
    name: String,
    header: Option<String>,
}

#[derive(Clone, Debug)]
struct WPage {
    tools: Vec<WTool>,
    next: String,
    ttl: bool,
    big: bool,
}

/// The companion's tool pages (page i at cursor `cursor_of(i)`, the last
/// one's next cursor `cycle`'s page or none) and one step's directives.
#[derive(Clone, Debug, Default)]
struct World {
    pages: Vec<(Vec<WTool>, bool, bool)>,
    cycle: Option<usize>,
    /// A tool whose every call is answered -32020.
    stubborn: Option<String>,
    /// The step's next tools/list answers a JSON-RPC error.
    list_err: bool,
    /// The step's tools/list with this index answers after the deadline.
    late: Option<usize>,
    lists: usize,
    /// The step's prompts/list carries notifications/tools/list_changed.
    notify: bool,
}

enum ListAns {
    Page(WPage),
    Err,
    Late,
}

fn cursor_of(i: usize) -> String {
    if i == 0 {
        String::new()
    } else {
        format!("c{i}")
    }
}

fn page_of(c: &str) -> Option<usize> {
    if c.is_empty() {
        return Some(0);
    }
    c.strip_prefix('c')?.parse().ok().filter(|i| *i > 0)
}

/// The `Mcp-Param-*` headers a binding gives the call's `{"a":"v"}`.
fn tool_params(h: &Option<String>) -> Vec<(String, String)> {
    h.iter()
        .map(|h| {
            (
                format!("mcp-param-{}", h.to_ascii_lowercase()),
                "v".to_string(),
            )
        })
        .collect()
}

impl World {
    fn page(&self, i: usize) -> Option<WPage> {
        let (tools, ttl, big) = self.pages.get(i)?.clone();
        let next = if i + 1 < self.pages.len() {
            cursor_of(i + 1)
        } else {
            self.cycle.map(cursor_of).unwrap_or_default()
        };
        Some(WPage {
            tools,
            next,
            ttl,
            big,
        })
    }

    fn find(&self, name: &str) -> Option<&WTool> {
        self.pages
            .iter()
            .flat_map(|p| &p.0)
            .find(|t| t.name == name)
    }

    /// A tools/list's answer, the step's directives consumed (the server
    /// and the model share it).
    fn list(&mut self, cursor: &str) -> ListAns {
        let i = self.lists;
        self.lists += 1;
        if self.late == Some(i) {
            return ListAns::Late;
        }
        if std::mem::take(&mut self.list_err) {
            return ListAns::Err;
        }
        match page_of(cursor).and_then(|i| self.page(i)) {
            Some(p) => ListAns::Page(p),
            None => ListAns::Err,
        }
    }

    /// Whether a tools/call's headers are the tool's bindings (else the
    /// companion answers -32020, as it does for a tool it doesn't have
    /// and for the stubborn one, whatever its headers).
    fn call_ok(&self, name: &str, params: &[(String, String)]) -> bool {
        self.stubborn.as_deref() != Some(name)
            && self
                .find(name)
                .is_some_and(|t| tool_params(&t.header).as_slice() == params)
    }
}

fn page_json(p: &WPage) -> String {
    let tools: Vec<String> = p
        .tools
        .iter()
        .map(|t| match &t.header {
            Some(h) => format!(
                r#"{{"name":"{}","inputSchema":{{"type":"object","properties":{{"a":{{"type":"string","x-mcp-header":"{h}"}}}}}}}}"#,
                t.name
            ),
            None => format!(r#"{{"name":"{}","inputSchema":{{"type":"object"}}}}"#, t.name),
        })
        .collect();
    let mut o = String::from("{");
    if p.ttl {
        o.push_str(r#""ttlMs":60000,"#);
    }
    o.push_str(&format!(r#""tools":[{}]"#, tools.join(",")));
    if !p.next.is_empty() {
        o.push_str(&format!(r#","nextCursor":"{}""#, p.next));
    }
    if p.big {
        // Over the byte cap alone (R15): Rust doesn't keep it.
        let pad = "d".repeat(mcp_gate::mcpsdk::client::MAX_TOOLS_CACHE_BYTES);
        o.push_str(&format!(r#","pad":"{pad}""#));
    }
    o.push('}');
    o
}

/// One request the companion saw: the method, the cursor or tool name,
/// and the `Mcp-Param-*` headers (lowercased, sorted).
#[derive(Clone, Debug, PartialEq, Eq)]
struct WReq {
    method: String,
    arg: String,
    params: Vec<(String, String)>,
}

/// A companion answering from the world (not from a script), so that
/// go-sdk's model and the Rust client can send different requests.
struct DynSrv {
    port: u16,
    world: Mutex<World>,
    reqs: Mutex<Vec<WReq>>,
    stop: Notify,
}

impl DynSrv {
    async fn start(w: World) -> (Arc<DynSrv>, tokio::task::JoinHandle<()>) {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv = Arc::new(DynSrv {
            port: ln.local_addr().unwrap().port(),
            world: Mutex::new(w),
            reqs: Mutex::new(Vec::new()),
            stop: Notify::new(),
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

    async fn serve(self: Arc<Self>, nc: TcpStream) {
        let mut br = BufReader::new(nc);
        loop {
            let Some((method, raw)) = read_request(&mut br).await else {
                return;
            };
            let at = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let head = String::from_utf8_lossy(&raw[..at]).to_string();
            let v: Json = serde_json::from_slice(&raw[at + 4..]).unwrap_or(Json::Null);
            let m = v["method"].as_str().unwrap_or("").to_string();
            let id = v["id"].to_string();
            let (status, ctype, body, late) = if method == "GET" {
                (405, "", String::new(), false)
            } else if method == "DELETE" || v.get("id").is_none() {
                (
                    if method == "DELETE" { 200 } else { 202 },
                    "",
                    String::new(),
                    false,
                )
            } else {
                let mut params: Vec<(String, String)> = head
                    .split("\r\n")
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
                    .filter(|(k, _)| k.starts_with("mcp-param-"))
                    .collect();
                params.sort();
                let res = |r: String| format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{r}}}"#);
                let err = |c: i64| {
                    format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{c},"message":"no"}}}}"#
                    )
                };
                let arg = v["params"][if m == "tools/call" { "name" } else { "cursor" }]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let mut w = self.world.lock().unwrap();
                if m != "server/discover" {
                    self.reqs.lock().unwrap().push(WReq {
                        method: m.clone(),
                        arg: arg.clone(),
                        params: params.clone(),
                    });
                }
                match m.as_str() {
                    "server/discover" => (200, "application/json", res(r#"{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"up","version":"2"}}}"#.into()), false),
                    "tools/list" => match w.list(&arg) {
                        ListAns::Page(p) => (200, "application/json", res(page_json(&p)), false),
                        ListAns::Err => (200, "application/json", err(-32603), false),
                        ListAns::Late => (200, "application/json", err(-32603), true),
                    },
                    "tools/call" if w.call_ok(&arg, &params) => {
                        (200, "application/json", res(r#"{"content":[]}"#.into()), false)
                    }
                    "tools/call" => (200, "application/json", err(-32020), false),
                    "prompts/list" if std::mem::take(&mut w.notify) => (
                        200,
                        "text/event-stream",
                        format!(
                            "data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\",\"params\":{{}}}}\n\ndata: {}\n\n",
                            res(r#"{"prompts":[]}"#.into())
                        ),
                        false,
                    ),
                    "prompts/list" => (200, "application/json", res(r#"{"prompts":[]}"#.into()), false),
                    _ => (200, "application/json", err(-32601), false),
                }
            };
            if late {
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            let mut out = format!(
                "HTTP/1.1 {status} {}\r\n",
                gocompat::http::status_text(status)
            );
            if !ctype.is_empty() {
                out.push_str(&format!("Content-Type: {ctype}\r\n"));
            }
            out.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
            if br.get_mut().write_all(out.as_bytes()).await.is_err() {
                return;
            }
        }
    }
}

/// An outcome: a list's tool names and next cursor, a call's result, a
/// JSON-RPC error's code, R15's refusal, the deadline; or (the model
/// only) any error, where Rust stops early on its own.
#[derive(Clone, Debug, PartialEq)]
enum Want {
    Tools(Vec<String>, String),
    Done,
    Wire(i64),
    Refused,
    Late,
    AnyErr,
}

/// go-sdk's client as the companion sees it (its unbounded tools cache,
/// `lookupTool`, `refreshTool`), plus whether the Rust client's cache
/// is still go-sdk's: false from the first page Rust drops or doesn't
/// keep, or the first refresh R15 cuts, for the rest of the session.
struct GoModel {
    cache: std::collections::HashMap<String, WPage>,
    vouched: bool,
    /// How often each path ran while vouched (the test asserts each did).
    cov: std::collections::BTreeMap<&'static str, usize>,
}

impl GoModel {
    fn lookup(&self, name: &str) -> Option<String> {
        self.cache
            .values()
            .flat_map(|p| &p.tools)
            .find(|t| t.name == name)
            .and_then(|t| t.header.clone())
    }

    fn hit(&mut self, k: &'static str) {
        if self.vouched {
            *self.cov.entry(k).or_default() += 1;
        }
    }

    /// `ListTools`: a page with ttlMs is a hit; one without is dropped
    /// and listed again (cache.go `get`).
    fn list(&mut self, w: &mut World, cursor: &str, reqs: &mut Vec<WReq>) -> Result<WPage, Want> {
        if let Some(p) = self.cache.get(cursor) {
            if p.ttl {
                let p = p.clone();
                self.hit("list: cache hit");
                return Ok(p);
            }
            self.cache.remove(cursor);
        }
        reqs.push(WReq {
            method: "tools/list".into(),
            arg: cursor.into(),
            params: Vec::new(),
        });
        match w.list(cursor) {
            ListAns::Page(p) => {
                self.cache.insert(cursor.to_string(), p.clone());
                self.hit("list: fetched");
                if p.big {
                    self.hit("diverged: page over the byte cap");
                    self.vouched = false;
                } else if self.cache.len() > mcp_gate::mcpsdk::client::MAX_TOOLS_CACHE_PAGES {
                    self.hit("diverged: page dropped past 100");
                    self.vouched = false;
                }
                Ok(p)
            }
            ListAns::Err => {
                self.hit("list: error");
                Err(Want::Wire(-32603))
            }
            ListAns::Late => {
                self.hit("list: deadline");
                Err(Want::Late)
            }
        }
    }

    /// `CallTool` with the -32020 refresh; R15's stops (100 pages, a
    /// repeated cursor) end the vouching.
    fn call(&mut self, w: &mut World, name: &str, reqs: &mut Vec<WReq>) -> Want {
        let old = self.lookup(name);
        let params = tool_params(&old);
        reqs.push(WReq {
            method: "tools/call".into(),
            arg: name.into(),
            params: params.clone(),
        });
        self.hit(if params.is_empty() {
            "call: sent without headers"
        } else {
            "call: sent with headers"
        });
        if w.call_ok(name, &params) {
            return Want::Done;
        }
        self.hit("refresh");
        self.cache.clear();
        let mut asked = std::collections::HashSet::new();
        let mut cur = String::new();
        for _ in 0..mcp_gate::mcpsdk::client::MAX_TOOL_PAGES {
            if !asked.insert(cur.clone()) {
                self.hit("diverged: refresh cut at a repeated cursor");
                self.vouched = false;
                return Want::Wire(-32020);
            }
            let p = match self.list(w, &cur, reqs) {
                Ok(p) => p,
                Err(e) => {
                    self.hit(if e == Want::Late {
                        "refresh: stopped by the deadline"
                    } else {
                        "refresh: stopped by a failed list"
                    });
                    return Want::Wire(-32020);
                }
            };
            if !self.vouched {
                return Want::AnyErr;
            }
            if let Some(t) = p.tools.iter().find(|t| t.name == name) {
                let lower = |h: &Option<String>| h.as_ref().map(|h| h.to_ascii_lowercase());
                if lower(&old) == lower(&t.header) {
                    self.hit("refresh: found, same bindings");
                    return Want::Wire(-32020);
                }
                self.hit("refresh: found, retried");
                let params = tool_params(&t.header);
                reqs.push(WReq {
                    method: "tools/call".into(),
                    arg: name.into(),
                    params: params.clone(),
                });
                return if w.call_ok(name, &params) {
                    Want::Done
                } else {
                    Want::Wire(-32020)
                };
            }
            if p.next.is_empty() {
                self.hit("refresh: ended, not found");
                return Want::Wire(-32020);
            }
            cur = p.next;
        }
        self.hit("diverged: refresh cut at 100 pages");
        self.vouched = false;
        Want::Wire(-32020)
    }
}

#[derive(Clone, Debug)]
enum Step {
    List(String),
    Walk(usize),
    Call(String, bool),
    Notify,
    Rebind(String, Option<String>),
    Grow(usize),
    Shrink(usize),
    Cycle(Option<usize>),
    Big(usize),
    Ttl(usize),
    ListErr,
    Stubborn(Option<String>),
}

fn rust_want<T>(
    r: &Result<T, mcp_gate::mcpsdk::client::ClientError>,
    ok: impl Fn(&T) -> Want,
) -> Want {
    match r {
        Ok(v) => ok(v),
        Err(e) if e.is_tools_cache() => Want::Refused,
        Err(e) => match e.rpc_error() {
            Some(w) => Want::Wire(w.code),
            None => Want::Late,
        },
    }
}

struct Seq {
    srv: Arc<DynSrv>,
    cs: mcp_gate::mcpsdk::client::ClientSession,
    changed: Arc<std::sync::atomic::AtomicI64>,
    model: GoModel,
    list_err: bool,
    log: Vec<String>,
}

impl Seq {
    async fn new(w: World) -> (Seq, tokio::task::JoinHandle<()>) {
        let (srv, h) = DynSrv::start(w).await;
        let url = format!("http://127.0.0.1:{}/mcp", srv.port);
        let http = HttpClient::new(ClientConfig {
            name: "mcp-gate",
            service: "MCP",
            disable_compression: true,
            ..ClientConfig::default()
        });
        let tr = Transport::new(&url, http, 0);
        let changed = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let ch = changed.clone();
        let client = Client::new(
            Implementation {
                name: "portcullis-mcp-gate".into(),
                version: "1".into(),
                ..Implementation::default()
            },
            ClientOptions {
                capabilities: ClientCapabilities {
                    elicitation: Some(ElicitationCapabilities {
                        form: true,
                        url: true,
                    }),
                },
                on_tool_list_changed: Some(Arc::new(move || {
                    ch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })),
                ..ClientOptions::default()
            },
        );
        let ctx = Ctx::background().with_timeout(Duration::from_secs(10));
        let cs = client.connect(&ctx, &tr, "2026-07-28").await.unwrap();
        let seq = Seq {
            srv,
            cs,
            changed,
            model: GoModel {
                cache: std::collections::HashMap::new(),
                vouched: true,
                cov: std::collections::BTreeMap::new(),
            },
            list_err: false,
            log: Vec::new(),
        };
        (seq, h)
    }

    /// Runs one step on both sides and checks the invariant: while the
    /// model vouches for Rust's cache, Rust sends exactly go-sdk's
    /// requests (headers included) and answers go-sdk's outcome; once it
    /// doesn't, every tools/list and tools/call is refused with nothing
    /// sent. Returns the outcome (a list's next cursor for walks).
    async fn step(&mut self, s: &Step) -> Want {
        self.log
            .push(format!("{s:?} (vouched: {})", self.model.vouched));
        let tools_op = matches!(s, Step::List(_) | Step::Call(..));
        {
            let mut w = self.srv.world.lock().unwrap();
            match s {
                Step::Rebind(n, h) => {
                    for t in w.pages.iter_mut().flat_map(|p| p.0.iter_mut()) {
                        if &t.name == n {
                            t.header.clone_from(h);
                        }
                    }
                }
                Step::Grow(k) => {
                    for _ in 0..*k {
                        let i = w.pages.len();
                        w.pages.push((
                            vec![WTool {
                                name: format!("t{i}"),
                                header: Some(format!("G{i}")),
                            }],
                            !i.is_multiple_of(3),
                            false,
                        ));
                    }
                }
                Step::Shrink(k) => {
                    let n = w.pages.len().saturating_sub(*k).max(1);
                    w.pages.truncate(n);
                    if w.cycle.is_some_and(|c| c >= n) {
                        w.cycle = None;
                    }
                }
                Step::Cycle(c) => w.cycle = c.filter(|c| *c < w.pages.len()),
                Step::Big(i) => {
                    if let Some(p) = w.pages.get_mut(*i) {
                        p.2 = !p.2;
                    }
                }
                Step::Ttl(i) => {
                    if let Some(p) = w.pages.get_mut(*i) {
                        p.1 = !p.1;
                    }
                }
                Step::ListErr => self.list_err = true,
                Step::Stubborn(n) => w.stubborn.clone_from(n),
                Step::Call(_, true) => w.late = Some(0),
                Step::Notify => w.notify = true,
                _ => {}
            }
            if tools_op {
                w.list_err = std::mem::take(&mut self.list_err);
            }
            w.lists = 0;
        }
        let mut sim = self.srv.world.lock().unwrap().clone();
        let vouched = self.model.vouched;
        let mut want_reqs = Vec::new();
        let want = match s {
            Step::List(c) => match self.model.list(&mut sim, c, &mut want_reqs) {
                Ok(p) => Want::Tools(p.tools.iter().map(|t| t.name.clone()).collect(), p.next),
                Err(e) => e,
            },
            Step::Call(n, _) => self.model.call(&mut sim, n, &mut want_reqs),
            Step::Notify => {
                want_reqs.push(WReq {
                    method: "prompts/list".into(),
                    arg: String::new(),
                    params: Vec::new(),
                });
                self.model.cache.clear();
                Want::Done
            }
            _ => Want::Done,
        };
        let from = self.srv.reqs.lock().unwrap().len();
        let before = self.changed.load(std::sync::atomic::Ordering::SeqCst);
        let got = match s {
            Step::List(c) => {
                let p = ListParams {
                    cursor: c.clone(),
                    ..ListParams::default()
                };
                let r = self.cs.list_tools(&Ctx::background(), &p).await;
                rust_want(&r, |r| {
                    Want::Tools(
                        r.tools
                            .as_slice()
                            .iter()
                            .flatten()
                            .map(|t| t.name.clone())
                            .collect(),
                        r.next_cursor.clone(),
                    )
                })
            }
            Step::Call(n, late) => {
                let mut ctx = Ctx::background();
                if *late {
                    ctx = ctx.with_timeout(Duration::from_millis(150));
                }
                let p = CallToolParams {
                    name: n.clone(),
                    arguments: Some(br#"{"a":"v"}"#.to_vec()),
                    ..CallToolParams::default()
                };
                rust_want(&self.cs.call_tool(&ctx, &p).await, |_| Want::Done)
            }
            Step::Notify => {
                let r = self
                    .cs
                    .list_prompts(&Ctx::background(), &ListParams::default())
                    .await;
                // The handler runs on the reader: wait for it.
                for _ in 0..400 {
                    if self.changed.load(std::sync::atomic::Ordering::SeqCst) > before {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(
                    self.changed.load(std::sync::atomic::Ordering::SeqCst),
                    before + 1,
                    "{}",
                    self.log.join("\n")
                );
                rust_want(&r, |_| Want::Done)
            }
            _ => Want::Done,
        };
        {
            let mut w = self.srv.world.lock().unwrap();
            w.late = None;
            w.notify = false;
            w.list_err = false;
        }
        let got_reqs: Vec<WReq> = self.srv.reqs.lock().unwrap()[from..].to_vec();
        let ctx = || {
            format!(
                "{}\n  want {want:?} {want_reqs:?}\n  got  {got:?} {got_reqs:?}",
                self.log.join("\n")
            )
        };
        let after = match s {
            Step::Call(..) => "refused after divergence: call",
            Step::List(_) => "refused after divergence: list",
            _ => "list_changed after divergence",
        };
        if !vouched && (tools_op || matches!(s, Step::Notify)) {
            *self.model.cov.entry(after).or_default() += 1;
        } else if matches!(s, Step::Notify) {
            *self.model.cov.entry("list_changed").or_default() += 1;
        }
        if !vouched && tools_op {
            assert_eq!(got, Want::Refused, "{}", ctx());
            assert!(got_reqs.is_empty(), "{}", ctx());
        } else {
            assert_eq!(got_reqs, want_reqs, "{}", ctx());
            if want == Want::AnyErr {
                assert!(!matches!(got, Want::Tools(..) | Want::Done), "{}", ctx());
            } else {
                assert_eq!(got, want, "{}", ctx());
            }
        }
        got
    }
}

fn random_world(r: &mut Rng) -> World {
    let n = if r.pct(15) {
        99 + r.below(4)
    } else {
        1 + r.below(5)
    };
    let mut w = World::default();
    for i in 0..n {
        let tools = (0..r.below(3))
            .map(|j| WTool {
                name: format!("p{i}t{j}"),
                header: r.pct(60).then(|| format!("H{i}x{j}")),
            })
            .collect();
        w.pages.push((tools, r.pct(70), false));
    }
    if r.pct(10) && n > 1 {
        w.cycle = Some(1 + r.below(n - 1));
    }
    w
}

fn random_step(r: &mut Rng, w: &World, gen: &mut usize) -> Step {
    let names: Vec<String> = w
        .pages
        .iter()
        .flat_map(|p| &p.0)
        .map(|t| t.name.clone())
        .collect();
    let pick = |r: &mut Rng| {
        if names.is_empty() || r.pct(10) {
            "nope".to_string()
        } else {
            names[r.below(names.len())].clone()
        }
    };
    let n = w.pages.len();
    match r.below(100) {
        0..=29 => Step::Call(pick(r), r.pct(6)),
        30..=44 => Step::Walk(
            1 + if r.pct(20) {
                100 + r.below(4)
            } else {
                r.below(6)
            },
        ),
        45..=54 => Step::List(cursor_of(r.below(n + 1))),
        55..=64 => Step::Notify,
        65..=76 => {
            *gen += 1;
            Step::Rebind(pick(r), r.pct(70).then(|| format!("R{gen}")))
        }
        77..=80 => Step::Grow(if r.pct(30) {
            101usize.saturating_sub(n)
        } else {
            1 + r.below(3)
        }),
        81..=83 => Step::Shrink(1 + r.below(3)),
        84..=86 => Step::Cycle(r.pct(70).then(|| r.below(n))),
        87..=88 => Step::Big(r.below(n)),
        89..=92 => Step::Ttl(r.below(n)),
        93..=96 => Step::ListErr,
        _ => Step::Stubborn(r.pct(70).then(|| pick(r))),
    }
}

/// A step; a walk lists from "" along the next cursors, one step a page.
async fn run_step(seq: &mut Seq, s: &Step) {
    if let Step::Walk(n) = s {
        let mut cur = String::new();
        for _ in 0..*n {
            match seq.step(&Step::List(cur.clone())).await {
                Want::Tools(_, next) if !next.is_empty() => cur = next,
                _ => break,
            }
        }
    } else {
        seq.step(s).await;
    }
}

async fn run_seq(
    w: World,
    steps: &[Step],
    r: Option<&mut Rng>,
    cov: &mut std::collections::BTreeMap<&'static str, usize>,
) {
    let (mut seq, h) = Seq::new(w).await;
    for s in steps {
        run_step(&mut seq, s).await;
    }
    if let Some(r) = r {
        let mut gen = 0;
        for _ in 0..4 + r.below(10) {
            let w = seq.srv.world.lock().unwrap().clone();
            let s = random_step(r, &w, &mut gen);
            run_step(&mut seq, &s).await;
        }
    }
    for (k, n) in &seq.model.cov {
        *cov.entry(k).or_default() += n;
    }
    // The SDK's own test session (clippy.toml's ClientSession::close rule).
    #[allow(clippy::disallowed_methods)]
    let _ = seq.cs.close().await;
    seq.srv.stop.notify_waiters();
    let _ = h.await;
}

/// R15, fix round 6: one send invariant for the tools cache. Every path
/// that replaces or reads it — a full listing, list_changed, a -32020
/// refresh (ending as go-sdk's, cut at 100 pages or a repeated cursor,
/// stopped by a failed list or the deadline), a page dropped past 100
/// pages or over the byte cap, the companion changing its tools — in
/// random orders (a fixed seed), checked after every step against
/// go-sdk's model: each tools/call or tools/list matches go-sdk's
/// requests and headers, or is refused with nothing sent; once the
/// model can't vouch for Rust's cache (a cut or a loss), always the
/// latter, for the rest of the session. The first two sequences are C3:
/// a cut refresh, then list_changed or a second -32020 refresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tools_cache_send_invariant() {
    let tool = |n: &str, h: Option<&str>| WTool {
        name: n.into(),
        header: h.map(str::to_string),
    };
    let mut cov = std::collections::BTreeMap::new();
    let mut c3 = World::default();
    for i in 0..=100 {
        let mut tools = Vec::new();
        if i == 0 {
            tools.push(tool("g", Some("G")));
        }
        if i == 100 {
            tools.push(tool("h", Some("A")));
        }
        c3.pages.push((tools, true, false));
    }
    run_seq(
        c3.clone(),
        &[
            Step::Call("h".into(), false),
            Step::Notify,
            Step::Call("h".into(), false),
        ],
        None,
        &mut cov,
    )
    .await;
    run_seq(
        c3,
        &[
            Step::Call("h".into(), false),
            Step::Rebind("g".into(), Some("G2".into())),
            Step::Call("g".into(), false),
            Step::Call("h".into(), false),
        ],
        None,
        &mut cov,
    )
    .await;
    let mut r = Rng(0x5EED_0006);
    for _ in 0..300 {
        let w = random_world(&mut r);
        run_seq(w, &[], Some(&mut r), &mut cov).await;
    }
    eprintln!("tools_cache_send_invariant coverage: {cov:#?}");
    // Every path ran: a change to the generator can't leave one out.
    for k in [
        "list: cache hit",
        "list: fetched",
        "list: error",
        "list: deadline",
        "call: sent with headers",
        "call: sent without headers",
        "refresh",
        "refresh: found, retried",
        "refresh: found, same bindings",
        "refresh: ended, not found",
        "refresh: stopped by a failed list",
        "refresh: stopped by the deadline",
        "list_changed",
        "diverged: page over the byte cap",
        "diverged: page dropped past 100",
        "diverged: refresh cut at 100 pages",
        "diverged: refresh cut at a repeated cursor",
        "refused after divergence: call",
        "refused after divergence: list",
        "list_changed after divergence",
    ] {
        assert!(cov.get(k).is_some_and(|n| *n > 0), "never ran: {k}");
    }
}
