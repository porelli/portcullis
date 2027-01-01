#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! bridge_test.go's TestServerToClientRequests and its MultiRoundTrip
//! variant (Task 17): a companion's requests to the person (sampling,
//! roots, form and URL elicitations) go through the gate's screen, on a
//! 2025-11-25 companion (in-band requests) and a 2026-07-28 one
//! (input_required results), for both client versions.

mod support;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gocompat::json::{GoMap, Value};
use mcp_gate::mcpsdk::client::{
    CallToolParams, ClientCapabilities, ClientError, ClientOptions, ClientSession,
    ElicitationCapabilities, ElicitationHandler,
};
use mcp_gate::mcpsdk::protocol::{
    CallToolResult, ElicitParams, ElicitResult, GoAny, InputRequest, InputRequestMap,
};
use mcp_gate::mcpsdk::server::{BoxFuture, Middleware, ServerResult, ToolHandler};

use support::cut_companion;
use support::fake_companion::{self, any, text_result, tool};
use support::{call, ctx10, res_mut, result_text, snapshot, ClientOpts, Harness, GITEA_UP};

const NAME_SCHEMA: &str = r#"{"type":"object","properties":{"name":{"type":"string"}}}"#;

fn caps() -> ClientCapabilities {
    ClientCapabilities {
        elicitation: Some(ElicitationCapabilities {
            form: true,
            url: true,
        }),
    }
}

/// The person's elicitation handler: records "<mode>:<url>", accepts
/// (a form with name Al).
fn person(seen: Arc<Mutex<Vec<String>>>) -> ElicitationHandler {
    Arc::new(move |_ctx, p: ElicitParams| {
        let mode = p.inferred_mode().to_string();
        seen.lock().unwrap().push(format!("{mode}:{}", p.url));
        Box::pin(async move { Ok(accept(&mode)) })
    })
}

fn accept(mode: &str) -> ElicitResult {
    let content = if mode == "url" {
        GoMap(None)
    } else {
        let mut c = BTreeMap::new();
        c.insert("name".to_string(), any(r#""Al""#));
        GoMap(Some(c))
    };
    ElicitResult {
        action: "accept".to_string(),
        content,
        ..ElicitResult::default()
    }
}

fn name_of(r: &ElicitResult) -> String {
    match r.content.0.as_ref().and_then(|c| c.get("name")) {
        Some(GoAny(Value::String(s))) => s.clone(),
        Some(_) => "?".to_string(),
        None => "<nil>".to_string(),
    }
}

/// TestServerToClientRequests: a 2025-11-25 companion's sampling and
/// roots requests are declined by the gate (the person is never asked),
/// a form elicitation reaches her, URL elicitations only on the
/// resource's hosts or people.<main domain> (the other two declined,
/// deny:url_elicitation each).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_to_client_requests() {
    let up = fake_companion::start(&["2025-11-25"], |_, s| {
        let ask: ToolHandler = Arc::new(|ctx, req| -> BoxFuture<_> {
            Box::pin(async move {
                let mut out = Vec::new();
                let t = Duration::from_secs(10);
                let sampling = br#"{"maxTokens":5,"messages":[{"role":"user","content":{"type":"text","text":"hi"}}]}"#;
                out.push(
                    match req
                        .session
                        .request_raw(&ctx, "sampling/createMessage", sampling.to_vec(), t)
                        .await
                    {
                        Ok(_) => "sampling:ANSWERED",
                        Err(_) => "sampling:declined",
                    }
                    .to_string(),
                );
                out.push(
                    match req
                        .session
                        .request_raw(&ctx, "roots/list", b"{}".to_vec(), t)
                        .await
                    {
                        Ok(_) => "roots:ANSWERED",
                        Err(_) => "roots:declined",
                    }
                    .to_string(),
                );
                let form = ElicitParams {
                    message: "name?".to_string(),
                    requested_schema: any(NAME_SCHEMA),
                    ..ElicitParams::default()
                };
                out.push(match req.session.elicit(&ctx, &form, t).await {
                    Ok(r) => format!("form:{}:{}", r.action, name_of(&r)),
                    Err(_) => "form:error".to_string(),
                });
                for url in [
                    "https://gitea.example.com/x",
                    "https://people.example.com/y",
                    "https://evil.example/z",
                    "https://auth.example.com/realms/portcullis",
                ] {
                    let p = ElicitParams {
                        mode: "url".to_string(),
                        message: "open".to_string(),
                        url: url.to_string(),
                        elicitation_id: "e1".to_string(),
                        ..ElicitParams::default()
                    };
                    out.push(match req.session.elicit(&ctx, &p, t).await {
                        Ok(r) => format!("url:{}", r.action),
                        Err(_) => "url:error".to_string(),
                    });
                }
                Ok(text_result(&out.join(" ")))
            })
        });
        s.add_tool(tool("ask"), Some(ask)).unwrap();
    })
    .await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (cs, _) = h
        .connect(
            "alice",
            ClientOpts {
                version: "2025-11-25".to_string(),
                opts: Some(ClientOptions {
                    capabilities: caps(),
                    elicitation_handler: Some(person(seen.clone())),
                    ..ClientOptions::default()
                }),
                ..ClientOpts::default()
            },
        )
        .await;
    let r = call(&cs, "ask", None).await.unwrap();
    assert_eq!(
        result_text(&r),
        "sampling:declined roots:declined form:accept:Al url:accept url:accept url:decline url:decline"
    );
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "form:",
            "url:https://gitea.example.com/x",
            "url:https://people.example.com/y"
        ]
    );
    let d = h.decisions("");
    assert_eq!(
        d.iter().filter(|x| *x == "deny:url_elicitation").count(),
        2,
        "{d:?}"
    );
    assert!(d.contains(&"deny:sampling".to_string()), "{d:?}");
    assert!(d.contains(&"deny:roots".to_string()), "{d:?}");
}

/// The answers a 2026-07-28 retry carries, as `{"<key>": result}`.
fn answers(r: &CallToolResult, seen: &Arc<Mutex<Vec<String>>>) -> Vec<u8> {
    let mut out = serde_json::Map::new();
    for (k, ir) in r.input_requests.requests() {
        let InputRequest::Elicit(p) = ir else {
            panic!("the gate relayed a non-elicitation request")
        };
        let mode = p.inferred_mode().to_string();
        seen.lock().unwrap().push(format!("{mode}:{}", p.url));
        let v = if mode == "url" {
            serde_json::json!({"action": "accept"})
        } else {
            serde_json::json!({"action": "accept", "content": {"name": "Al"}})
        };
        out.insert(k.clone(), v);
    }
    serde_json::to_vec(&out).unwrap()
}

/// go-sdk's automatic multi round-trip, by hand (the Rust client has it
/// off): answer every input request and retry with the request state.
async fn mrtr(
    cs: &ClientSession,
    name: &str,
    seen: &Arc<Mutex<Vec<String>>>,
) -> Result<CallToolResult, ClientError> {
    let mut r = call(cs, name, None).await?;
    for _ in 0..4 {
        if !r.needs_input() {
            return Ok(r);
        }
        r = cs
            .call_tool(
                &ctx10(),
                &CallToolParams {
                    name: name.to_string(),
                    input_responses: Some(answers(&r, seen)),
                    request_state: r.request_state.clone(),
                    ..CallToolParams::default()
                },
            )
            .await?;
    }
    Ok(r)
}

fn input(entries: Vec<(&str, ElicitParams)>) -> InputRequestMap {
    InputRequestMap(Some(
        entries
            .into_iter()
            .map(|(k, p)| (k.to_string(), InputRequest::Elicit(p)))
            .collect(),
    ))
}

fn params_json(req: &mcp_gate::mcpsdk::server::Request) -> serde_json::Value {
    req.params
        .as_deref()
        .and_then(|p| serde_json::from_slice(p).ok())
        .unwrap_or_default()
}

fn answer_of(p: &serde_json::Value, k: &str) -> Option<(String, String)> {
    let a = p.get("inputResponses")?.get(k)?;
    let action = a.get("action")?.as_str()?.to_string();
    let name = a
        .get("content")
        .and_then(|c| c.get("name"))
        .and_then(|n| n.as_str())
        .map_or_else(|| "<nil>".to_string(), str::to_string);
    Some((action, name))
}

/// TestServerToClientRequestsMultiRoundTrip: a 2026-07-28 companion asks
/// through input_required results. Its form and resource-host URL reach
/// the person, the hub URL is declined by the gate (deny:url_elicitation),
/// sampling is refused (deny:sampling); for both client versions, and the
/// side-channel events name the AI client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_to_client_requests_multi_round_trip() {
    let up = fake_companion::start(&["2026-07-28"], |_, s| {
        let ask: ToolHandler = Arc::new(|_ctx, req| -> BoxFuture<_> {
            let p = params_json(&req);
            let r = if p.get("inputResponses").is_none() {
                CallToolResult {
                    input_requests: input(vec![
                        (
                            "f",
                            ElicitParams {
                                mode: "form".to_string(),
                                message: "name?".to_string(),
                                requested_schema: any(NAME_SCHEMA),
                                ..ElicitParams::default()
                            },
                        ),
                        (
                            "u",
                            ElicitParams {
                                mode: "url".to_string(),
                                message: "open".to_string(),
                                url: "https://gitea.example.com/x".to_string(),
                                elicitation_id: "e1".to_string(),
                                ..ElicitParams::default()
                            },
                        ),
                    ]),
                    request_state: "st1".to_string(),
                    ..CallToolResult::default()
                }
            } else {
                let mut out = Vec::new();
                for k in ["f", "u"] {
                    out.push(match answer_of(&p, k) {
                        Some((a, n)) => format!("{k}:{a}:{n}"),
                        None => format!("{k}:missing"),
                    });
                }
                let st = p["requestState"].as_str().unwrap_or_default().to_string();
                text_result(&format!("{} state={st}", out.join(" ")))
            };
            Box::pin(async move { Ok(r) })
        });
        s.add_tool(tool("ask"), Some(ask)).unwrap();
        let evil: ToolHandler = Arc::new(|_ctx, req| -> BoxFuture<_> {
            let p = params_json(&req);
            let r = if p.get("inputResponses").is_none() {
                CallToolResult {
                    input_requests: input(vec![(
                        "u",
                        ElicitParams {
                            mode: "url".to_string(),
                            message: "open".to_string(),
                            url: "https://hub.example.com/".to_string(),
                            elicitation_id: "e2".to_string(),
                            ..ElicitParams::default()
                        },
                    )]),
                    request_state: "st2".to_string(),
                    ..CallToolResult::default()
                }
            } else {
                let a = answer_of(&p, "u").map(|(a, _)| a).unwrap_or_default();
                text_result(&format!("evil:{a}"))
            };
            Box::pin(async move { Ok(r) })
        });
        s.add_tool(tool("evil"), Some(evil)).unwrap();
        s.add_tool(tool("sample"), None).unwrap_or(());
        // A sampling input request (the Rust SDK builds none itself): the
        // raw answer go-sdk's server writes for it.
        let mw: Middleware = Arc::new(|ctx, method, req, next| -> BoxFuture<_> {
            let p = params_json(&req);
            if method == "tools/call" && p["name"] == "sample" {
                let body: &[u8] = if p.get("inputResponses").is_none() {
                    br#"{"content":[],"inputRequests":{"s":{"method":"sampling/createMessage","params":{"maxTokens":5,"messages":[{"role":"user","content":{"type":"text","text":"hi"}}]}}},"resultType":"input_required"}"#
                } else {
                    br#"{"content":[{"type":"text","text":"SAMPLED"}]}"#
                };
                return Box::pin(async move { Ok(Some(ServerResult::Raw(body.to_vec()))) });
            }
            next(ctx, method, req)
        });
        s.add_receiving_middleware(mw);
    })
    .await;
    let sn = snapshot(
        |f| res_mut(f, "gitea")["protocol"] = serde_json::json!(["2026-07-28"]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
    for ver in ["2025-11-25", "2026-07-28"] {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let (cs, _) = h
            .connect(
                "alice",
                ClientOpts {
                    version: ver.to_string(),
                    opts: Some(ClientOptions {
                        capabilities: caps(),
                        elicitation_handler: Some(person(seen.clone())),
                        ..ClientOptions::default()
                    }),
                    ..ClientOpts::default()
                },
            )
            .await;
        let r = mrtr(&cs, "ask", &seen).await.unwrap();
        assert_eq!(
            result_text(&r),
            "f:accept:Al u:accept:<nil> state=st1",
            "{ver} ask"
        );
        let r = mrtr(&cs, "evil", &seen).await.unwrap();
        assert_eq!(result_text(&r), "evil:decline", "{ver} evil");
        // Refused: an error, or an isError result that never ran.
        if let Ok(r) = mrtr(&cs, "sample", &seen).await {
            assert!(
                r.is_error && !result_text(&r).contains("SAMPLED"),
                "{ver} sample: {}",
                result_text(&r)
            );
        }
        let mut s = seen.lock().unwrap().clone();
        s.sort();
        assert_eq!(s, ["form:", "url:https://gitea.example.com/x"], "{ver}");
    }
    let d = h.decisions("");
    assert!(d.contains(&"deny:url_elicitation".to_string()), "{d:?}");
    assert!(d.contains(&"deny:sampling".to_string()), "{d:?}");
    // Final review M8: the side-channel lines name the AI client.
    let side: Vec<_> = h
        .event_list()
        .into_iter()
        .filter(|e| e.method == "elicitation/create" || e.method == "sampling/createMessage")
        .collect();
    assert!(!side.is_empty(), "no side-channel event");
    for e in side {
        assert!(!e.client.is_empty(), "{e:?}");
    }
}

/// Round 5 (harness CI 52241503506, companion_server_requests_declared):
/// the companion's in-band elicitation `elicit-1` (cut_companion's `ask`)
/// reaches the person, who never answers; the companion gives up after
/// 1 s and ends the call. Go cancels the call's context once its answer
/// is written (jsonrpc2 processResult), so the relay ends there and the
/// companion gets `decline` at once, not after ELICIT_WAIT (60 s). Then a
/// second `ask` on the same link, with the same id; the person answers it
/// when `second_answers`. → (the two results, the companion's answers,
/// how long after the first call the first answer came, the person's
/// elicitations).
async fn ask_twice(ver: &str, second_answers: bool) -> (Vec<String>, Vec<String>, Duration, usize) {
    let up = cut_companion::start(ver, cut_companion::Shape::Sse).await;
    let sn = snapshot(
        |f| res_mut(f, "gitea")["protocol"] = serde_json::json!([ver]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let a2 = asked.clone();
    let handler: ElicitationHandler = Arc::new(move |_ctx, _p: ElicitParams| {
        let n = a2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if n == 0 || !second_answers {
                std::future::pending::<()>().await;
            }
            Ok(ElicitResult {
                action: "accept".to_string(),
                content: GoMap(Some(BTreeMap::new())),
                ..ElicitResult::default()
            })
        })
    });
    let (cs, _) = h
        .connect(
            "alice",
            ClientOpts {
                version: "2025-11-25".to_string(),
                opts: Some(ClientOptions {
                    capabilities: caps(),
                    elicitation_handler: Some(handler),
                    ..ClientOptions::default()
                }),
                ..ClientOpts::default()
            },
        )
        .await;
    let mut texts = Vec::new();
    let r = call(&cs, "ask", None).await.unwrap();
    texts.push(result_text(&r));
    let ended = std::time::Instant::now();
    assert!(
        support::eventually(5, || !up.elicit_answers.lock().unwrap().is_empty()).await,
        "{ver}: the companion's elicitation was never answered after its call ended"
    );
    let first_after = up.elicit_answers.lock().unwrap()[0]
        .1
        .saturating_duration_since(ended);
    let r = call(&cs, "ask", None).await.unwrap();
    texts.push(result_text(&r));
    assert!(
        support::eventually(5, || up.elicit_answers.lock().unwrap().len() >= 2).await,
        "{ver}: the second elicitation was never answered"
    );
    let answers = up
        .elicit_answers
        .lock()
        .unwrap()
        .iter()
        .map(|(a, _)| a.clone())
        .collect();
    (
        texts,
        answers,
        first_after,
        asked.load(std::sync::atomic::Ordering::SeqCst),
    )
}

/// The person's answer is written before her call's context ends, and
/// the relay pending on that context is then declined at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relayed_elicitation_declined_when_its_call_answers() {
    for ver in ["2026-07-28", "2025-11-25"] {
        let (texts, answers, after, asked) = ask_twice(ver, false).await;
        assert_eq!(texts, ["elicit none", "elicit none"], "{ver}");
        assert_eq!(answers, ["decline", "decline"], "{ver}");
        assert!(
            after < Duration::from_secs(5),
            "{ver}: declined {after:?} after the call"
        );
        assert_eq!(asked, 2, "{ver}: the person is asked each time");
    }
}

/// A later server request reusing the id `elicit-1` is handled (the
/// first one's relay ended with its call), not refused as a duplicate:
/// the person's answer to it reaches the companion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reused_server_request_id_handled_after_its_call() {
    for ver in ["2026-07-28", "2025-11-25"] {
        let (texts, answers, _, asked) = ask_twice(ver, true).await;
        assert_eq!(texts, ["elicit none", "elicit accept"], "{ver}");
        assert_eq!(answers, ["decline", "accept"], "{ver}");
        assert_eq!(asked, 2, "{ver}");
    }
}
