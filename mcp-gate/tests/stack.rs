#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! The worker stack (Task 19 carry): the gate's runtime threads have
//! exactly [`cli::THREAD_STACK_SIZE`]; every decoder a request or an
//! upstream answer reaches runs there. Maximally nested inputs (Go's
//! encoding/json depth cap, 10,000, one past it, and as deep as a body
//! can be) through the real gate: the client's params, arguments,
//! `_meta`, `inputResponses` and cursors; the companion's results and
//! lists (the bridge's dispatch decode, `filter_tools`); the aggregate's
//! refresh (`decode_item` / `copy_of`), its route (`name_of` /
//! `tool_of`) and list cursors; the Hub's People answers. Then the gob
//! cursor decoder directly. A stack overflow aborts the process: the
//! test passing is the proof.
//!
//! Release profile, plain and with debug assertions (CI). `cargo test`
//! builds the crate with `test-hooks`, which a release build refuses
//! unless `MCP_GATE_RELEASE_STACK_TEST=1` (src/lib.rs):
//! `MCP_GATE_RELEASE_STACK_TEST=1 cargo test --locked --release --test
//! stack -- --ignored`, then the same with
//! `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true`.

mod common;
mod gate_env;
mod support;

use std::sync::Arc;
use std::time::Duration;

use mcp_gate::cli::THREAD_STACK_SIZE;
use mcp_gate::mcpsdk::client::{CallToolParams, ListParams};
use mcp_gate::mcpsdk::server::{self, Middleware, ServerResult};

use common::gob_shapes::deep_value;
use gate_env::*;
use support::ctx10;

/// Go's encoding/json nesting cap, one past it, and as deep as an 8 MiB
/// body holds (two bytes a level).
const DEPTHS: [usize; 3] = [10_000, 10_001, 4_000_000];

fn arr(d: usize) -> String {
    format!("{}{}", "[".repeat(d), "]".repeat(d))
}

fn obj(d: usize) -> String {
    format!("{}1{}", r#"{"a":"#.repeat(d), "}".repeat(d))
}

/// A companion / Hub that answers deep results and lists once `on` is set.
fn deep_answers(d: usize) -> Middleware {
    let result = format!(
        r#"{{"content":[{{"type":"text","text":"deep","_meta":{{"x":{}}}}}],"structuredContent":{{"x":{}}}}}"#,
        arr(d),
        obj(d)
    )
    .into_bytes();
    let list = format!(
        r#"{{"tools":[{{"name":"list_issues","inputSchema":{{"type":"object","properties":{{"x":{}}}}}}},{{"name":"my_apps","inputSchema":{{"type":"object","x":{}}}}}],"nextCursor":{}}}"#,
        obj(d),
        arr(d),
        arr(d)
    )
    .into_bytes();
    Arc::new(move |ctx, method, req, next| -> server::BoxFuture<_> {
        let (result, list) = (result.clone(), list.clone());
        Box::pin(async move {
            let p = req.params.as_deref().cloned().unwrap_or_default();
            let deep = String::from_utf8_lossy(&p).contains("deep-answer");
            match method.as_str() {
                "tools/call" if deep => Ok(Some(ServerResult::Raw(result))),
                "tools/list" if deep => Ok(Some(ServerResult::Raw(list))),
                _ => next(ctx, method, req).await,
            }
        })
    })
}

async fn flows(d: usize) {
    let e = Env::new(|_| {}).await;
    e.comp.server.add_receiving_middleware(deep_answers(d));
    e.hub.people.add_receiving_middleware(deep_answers(d));
    e.hub.admin.add_receiving_middleware(deep_answers(d));
    let deep_args = format!(r#"{{"q":"deep-answer","x":{}}}"#, arr(d));
    let deep_obj_args = format!(r#"{{"q":"deep-answer","x":{}}}"#, obj(d));
    let gob = gocompat::base64::URL_PADDED.encode_to_string(&deep_value(d.min(100_000)));
    let deep_json = arr(d);
    for v in ["2025-11-25", "2026-07-28"] {
        // A companion, the aggregate, the people and admin resources.
        let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
        let (gitea, _) = e
            .connect_to("gitea.example.com", &tok, v, None)
            .await
            .unwrap();
        let tok = e.token("alice", MCP_URL, "mcp:all");
        let (agg, _) = e
            .connect_to("mcp.example.com", &tok, v, None)
            .await
            .unwrap();
        let tok = e.token("alice", PEOPLE_URL, "mcp:portcullis.people");
        let (people, _) = e
            .connect_to("people.example.com", &tok, v, None)
            .await
            .unwrap();
        let tok = e.token("root", HUB_URL, "mcp:portcullis.admin");
        let (admin, _) = e
            .connect_to("hub.example.com", &tok, v, None)
            .await
            .unwrap();
        for (cs, tool) in [
            (&gitea, "list_issues"),
            (&agg, "gitea__list_issues"),
            (&agg, "portcullis__my_apps"),
            (&people, "my_apps"),
            (&admin, "list_instances"),
        ] {
            for args in [&deep_args, &deep_obj_args, &deep_json] {
                let _ = call_res(cs, tool, Some(args)).await;
            }
            // A plain call whose answer is deep.
            let _ = call_res(cs, tool, Some(r#"{"q":"deep-answer"}"#)).await;
            // A 2026-07-28 retry: deep inputResponses, a deep state.
            let _ = cs
                .call_tool(
                    &ctx10(),
                    &CallToolParams {
                        name: tool.to_string(),
                        arguments: Some(br#"{"q":"deep-answer"}"#.to_vec()),
                        input_responses: Some(format!(r#"{{"k":{}}}"#, obj(d)).into_bytes()),
                        request_state: "portcullis-gate:deep".to_string(),
                        ..CallToolParams::default()
                    },
                )
                .await;
            // Cursors: a deep gob, deep JSON text.
            for cursor in [gob.clone(), deep_json.clone()] {
                let _ = cs
                    .list_tools(
                        &ctx10(),
                        &ListParams {
                            cursor,
                            ..ListParams::default()
                        },
                    )
                    .await;
            }
        }
        // The aggregate's refresh and the bridge's list filter on deep
        // upstream lists (the middleware's deep tools/list).
        let _ = agg.list_tools(&ctx10(), &ListParams::default()).await;
        // Raw bodies: deep params, `_meta`, capabilities, a deep message.
        let tok = e.token("alice", GITEA_URL, "mcp:gitea.gitea");
        for body in [
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"list_issues","arguments":{{}},"_meta":{}}}}}"#,
                obj(d)
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}}"#,
                obj(d)
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{{"name":"x","version":"1"}}}}}}"#,
                obj(d)
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{"cursor":{}}}}}"#,
                arr(d)
            ),
            deep_json.clone(),
            obj(d),
        ] {
            for host in ["gitea.example.com", "mcp.example.com"] {
                let _ = raw_try(
                    e.addr,
                    "POST",
                    host,
                    &tok,
                    &body,
                    &[("Mcp-Protocol-Version", v)],
                    true,
                )
                .await;
            }
        }
    }
    // The gate still answers.
    let r = raw_to(e.addr, "GET", "x", "", "", &[], false).await;
    assert_ne!(r.status, 0);
    let ok = e.connect("alice").await;
    assert_eq!(
        text(&call(&ok, "list_issues", None).await),
        "ok list_issues"
    );
}

/// The gob cursor decoder and the gate's own decoders, called directly
/// on a thread of the worker's size.
fn direct(d: usize) {
    let gob = gocompat::base64::URL_PADDED.encode_to_string(&deep_value(d));
    let _ = mcp_gate::mcpsdk::cursor::decode(&gob);
    for body in [arr(d), obj(d)] {
        let call = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"x","arguments":{{"x":{body}}}}}}}"#
        );
        let _ = mcp_gate::server::parse_call(call.as_bytes());
        let _ = mcp_gate::canon::arguments(format!(r#"{{"x":{body}}}"#).as_bytes());
        let mut h = gocompat::http::Header::new();
        h.set(b"Mcp-Protocol-Version", b"2025-11-25");
        let _ = mcp_gate::authz::check_protocol(&h, call.as_bytes());
        let _ = mcp_gate::mcpsdk::sdk::decode(call.as_bytes());
        let _ = mcp_gate::mcpsdk::sdk::decode(body.as_bytes());
    }
}

#[test]
#[ignore = "release profile in CI: cargo test --release --test stack -- --ignored"]
fn deep_inputs_on_the_worker_stack() {
    for d in DEPTHS {
        std::thread::Builder::new()
            .stack_size(THREAD_STACK_SIZE)
            .spawn(move || direct(d))
            .unwrap()
            .join()
            .unwrap();
    }
    // The gate's own runtime shape: every task (the server's, the
    // clients') on a worker of exactly the gate's stack size.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(THREAD_STACK_SIZE)
        .enable_all()
        .build()
        .unwrap();
    for d in DEPTHS {
        let h = rt.spawn(flows(d));
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(600), h)
                .await
                .expect("stuck")
                .expect("a flow failed");
        });
    }
}
