#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! oracle/bridge_transcripts.json (internal/bridge/oracle_transcript_test.go,
//! Task 17): what the bridge writes to the person, byte for byte.
//! - `elicit`: a 2025-11-25 companion's form elicitation relayed to a
//!   2025-11-25 person (Task 14's M4: the forwarded schema's bytes, as
//!   ss.Elicit re-encodes the decoded `any`), her answer as the companion
//!   gets it, the events.
//! - `results`: a 2025-11-25 companion's raw tools/call answers relayed to
//!   both client versions. The mislabelled-input shapes (`r12`) are Go's
//!   allow (the vector records it) and Rust's deny:input (R12, pinned in
//!   accepted/bridge_r12_mislabelled_input.json); every other answer is
//!   compared byte for byte with Go's, with the same events.

mod support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use gocompat::json::{self, GoMap};
use mcp_gate::mcpsdk::client::{
    ClientCapabilities, ClientOptions, ElicitationCapabilities, ElicitationHandler,
};
use mcp_gate::mcpsdk::protocol::{ElicitParams, ElicitResult};
use mcp_gate::mcpsdk::server::{BoxFuture, Middleware, ServerResult, ToolHandler};

use support::fake_companion::{self, any, text_result, tool};
use support::{call, res_mut, result_text, snapshot, ClientOpts, Harness, GITEA_UP};

fn vectors() -> serde_json::Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/oracle/bridge_transcripts.json"
    );
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn strs(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

fn saw(v: &serde_json::Value) -> Vec<Vec<String>> {
    v.as_array().unwrap().iter().map(strs).collect()
}

fn events(h: &Harness) -> Vec<String> {
    h.event_list()
        .iter()
        .map(|e| {
            format!(
                "{} {} {} {}",
                e.method, e.tool, e.decision, e.upstream_status
            )
        })
        .collect()
}

fn form_caps() -> ClientCapabilities {
    ClientCapabilities {
        elicitation: Some(ElicitationCapabilities {
            form: true,
            url: false,
        }),
    }
}

fn answer_handler(answer: String) -> ElicitationHandler {
    Arc::new(move |_ctx, _p| {
        let r = if answer == "decline" {
            ElicitResult {
                action: "decline".to_string(),
                ..ElicitResult::default()
            }
        } else {
            let obj: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&answer).unwrap();
            let content: BTreeMap<_, _> = obj
                .iter()
                .map(|(k, v)| (k.clone(), any(&v.to_string())))
                .collect();
            ElicitResult {
                action: "accept".to_string(),
                content: GoMap(Some(content)),
                ..ElicitResult::default()
            }
        };
        Box::pin(async move { Ok(r) })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_transcripts_elicit() {
    let v = vectors();
    let cases = v["elicit"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let schema = c["schema"].as_str().unwrap().to_string();
        let up = fake_companion::start(&["2025-11-25"], move |_, s| {
            let ask: ToolHandler = Arc::new(move |ctx, req| -> BoxFuture<_> {
                let p = ElicitParams {
                    message: "m".to_string(),
                    requested_schema: any(&schema),
                    ..ElicitParams::default()
                };
                Box::pin(async move {
                    Ok(
                        match req.session.elicit(&ctx, &p, Duration::from_secs(60)).await {
                            Ok(r) => text_result(&format!(
                                "{}:{}",
                                r.action,
                                String::from_utf8(json::marshal(&r.content)).unwrap()
                            )),
                            Err(_) => text_result("error"),
                        },
                    )
                })
            });
            s.add_tool(tool("ask"), Some(ask)).unwrap();
        })
        .await;
        let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
        let (cs, rt) = h
            .connect(
                "alice",
                ClientOpts {
                    version: "2025-11-25".to_string(),
                    opts: Some(ClientOptions {
                        capabilities: form_caps(),
                        elicitation_handler: Some(answer_handler(
                            c["answer"].as_str().unwrap().to_string(),
                        )),
                        ..ClientOptions::default()
                    }),
                    ..ClientOpts::default()
                },
            )
            .await;
        let companion = match call(&cs, "ask", None).await {
            Ok(r) => result_text(&r),
            Err(e) => format!("error: {}", e.text()),
        };
        assert_eq!(companion, c["companion"].as_str().unwrap(), "{name}");
        assert_eq!(rt.tool_calls(), saw(&c["person_saw"]), "{name}");
        assert_eq!(events(&h), strs(&c["events"]), "{name}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_transcripts_results() {
    let v = vectors();
    let cases = v["results"].as_array().unwrap();
    assert!(cases.len() >= 20);
    let mut r12 = 0;
    for c in cases {
        let name = format!(
            "{} {}",
            c["name"].as_str().unwrap(),
            c["version"].as_str().unwrap()
        );
        let raw: &'static str =
            Box::leak(c["result"].as_str().unwrap().to_string().into_boxed_str());
        let up = fake_companion::start(&["2025-11-25"], move |_, s| {
            s.add_tool(tool("t"), None).unwrap_or(());
            let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
                if method == "tools/call" {
                    return Box::pin(async move {
                        Ok(Some(ServerResult::Raw(raw.as_bytes().to_vec())))
                    });
                }
                next(ctx, method, req)
            });
            s.add_receiving_middleware(mw);
        })
        .await;
        let sn = snapshot(
            |f| res_mut(f, "gitea")["protocol"] = serde_json::json!(["2025-11-25"]),
            false,
        );
        let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
        let decline = Arc::new(|_ctx, _p| -> BoxFuture<_> {
            Box::pin(async {
                Ok(ElicitResult {
                    action: "decline".to_string(),
                    ..ElicitResult::default()
                })
            })
        });
        let (cs, rt) = h
            .connect(
                "alice",
                ClientOpts {
                    version: c["version"].as_str().unwrap().to_string(),
                    opts: Some(ClientOptions {
                        capabilities: form_caps(),
                        elicitation_handler: Some(decline),
                        ..ClientOptions::default()
                    }),
                    ..ClientOpts::default()
                },
            )
            .await;
        let client = if call(&cs, "t", None).await.is_ok() {
            "ok"
        } else {
            "error"
        };
        if c["r12"] == true {
            // Go relays it (allow); Rust refuses it (R12, deny-side).
            r12 += 1;
            assert_eq!(strs(&c["events"]), ["tools/call t allow 200"], "{name}");
            assert_eq!(client, "error", "{name}");
            assert_eq!(
                rt.tool_calls(),
                [[
                    r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":"Gitea asked for input here, which Portcullis doesn't pass on"}}"#
                ]],
                "{name}"
            );
            assert_eq!(events(&h), ["tools/call t deny:input 200"], "{name}");
            continue;
        }
        assert_eq!(client, c["client"].as_str().unwrap(), "{name}");
        assert_eq!(rt.tool_calls(), saw(&c["person_saw"]), "{name}");
        assert_eq!(events(&h), strs(&c["events"]), "{name}");
    }
    assert_eq!(r12, 10);
    // The R12 pin names exactly these five shapes.
    let pin: serde_json::Value = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/accepted/bridge_r12_mislabelled_input.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let mut pinned: Vec<&str> = pin["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["upstream_result"].as_str().unwrap())
        .collect();
    let mut recorded: Vec<&str> = cases
        .iter()
        .filter(|c| c["r12"] == true)
        .map(|c| c["result"].as_str().unwrap())
        .collect();
    pinned.sort_unstable();
    recorded.sort_unstable();
    recorded.dedup();
    assert_eq!(pinned, recorded);
}
