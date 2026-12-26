#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

//! bridge_4_test.go's confirmation shapes (Task 17), R12 / R15 through
//! the bridge, and a mint cancelled by the person (Task 16's carry).

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use mcp_gate::bridge::identity::{MintError, Minter};
use mcp_gate::bridge::{Call, ConfirmError, Confirmer, Outcome};
use mcp_gate::mcpsdk::client::{
    self as mcpclient, CallToolParams, ClientCapabilities, ClientOptions, ElicitationCapabilities,
    ElicitationHandler,
};
use mcp_gate::mcpsdk::protocol::{
    CallToolResult, Content, ElicitParams, ElicitResult, InputRequest,
};
use mcp_gate::mcpsdk::server::{self, BoxFuture, Middleware, ServerResult};
use mcp_gate::mcpsdk::streamable_client::BoxFuture as RtFuture;

use support::fake_companion::{self, tool};
use support::{call, ctx10, result_text, snapshot, v, ClientOpts, Harness, GITEA_UP};

const CONF_URL: &str = "https://people.example.com/confirm/ID";
const TEXT_ANSWER: &str = "This needs your confirmation in your browser: open https://people.example.com/confirm/ID, then ask me to try again.";

/// An accepted/ pin's first case's `rust` refusal.
fn pinned(file: &str) -> (serde_json::Value, serde_json::Value) {
    let p = format!(
        "{}/tests/vectors/accepted/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    assert_eq!(v["cases"][0]["go_allows"], true);
    (v["cases"][0]["rust"].clone(), v["cases"][0].clone())
}

fn is_error(text: &str) -> CallToolResult {
    CallToolResult {
        content: vec![Content::Text {
            text: text.to_string(),
            meta: gocompat::json::GoMap(None),
            annotations: None,
        }],
        is_error: true,
        ..CallToolResult::default()
    }
}

type Script = Box<dyn Fn(&Call) -> Outcome + Send + Sync>;

#[derive(Default)]
struct Seen {
    tool: String,
    args: Vec<u8>,
    elicited: Option<String>,
    reason: &'static str,
    user: String,
    url: String,
}

/// `scriptConfirmer`.
struct ScriptConfirmer {
    calls: Mutex<Vec<Seen>>,
    script: Mutex<Script>,
    /// `fakeConfirmer.err`: Before fails with it.
    fail: Mutex<Option<String>>,
}

impl ScriptConfirmer {
    fn new(f: impl Fn(&Call) -> Outcome + Send + Sync + 'static) -> Arc<ScriptConfirmer> {
        Arc::new(ScriptConfirmer {
            calls: Mutex::default(),
            script: Mutex::new(Box::new(f)),
            fail: Mutex::new(None),
        })
    }
    fn set(&self, f: impl Fn(&Call) -> Outcome + Send + Sync + 'static) {
        *self.script.lock().unwrap() = Box::new(f);
    }
    fn last_elicited(&self) -> Option<String> {
        self.calls.lock().unwrap().last().unwrap().elicited.clone()
    }
}

impl Confirmer for ScriptConfirmer {
    fn before<'a>(
        &'a self,
        _ctx: &'a server::Ctx,
        c: Call,
    ) -> RtFuture<'a, Result<Outcome, ConfirmError>> {
        let out = (self.script.lock().unwrap())(&c);
        self.calls.lock().unwrap().push(Seen {
            tool: c.tool.clone(),
            args: c.args.bytes().to_vec(),
            elicited: c.elicited.as_ref().map(|e| e.action.clone()),
            reason: c.reason,
            user: c.user.clone(),
            url: c.resource.url.clone(),
        });
        let fail = self.fail.lock().unwrap().clone();
        Box::pin(async move {
            match fail {
                Some(e) => Err(ConfirmError(e)),
                None => Ok(out),
            }
        })
    }
}

fn new_confirmation(c: &Call) -> Outcome {
    Outcome {
        answer: Some(is_error(TEXT_ANSWER)),
        decision: "confirm:ID".to_string(),
        elicit: Some(ElicitParams {
            mode: "url".to_string(),
            message: format!(
                "{} on Gitea needs your confirmation in your browser.",
                c.tool
            ),
            url: CONF_URL.to_string(),
            elicitation_id: "ID".to_string(),
            ..ElicitParams::default()
        }),
        ..Outcome::default()
    }
}

fn pending(_: &Call) -> Outcome {
    Outcome {
        answer: Some(is_error(
            "Still waiting for your confirmation in your browser",
        )),
        decision: "deny:pending".to_string(),
        ..Outcome::default()
    }
}

fn url_caps() -> ClientCapabilities {
    ClientCapabilities {
        elicitation: Some(ElicitationCapabilities {
            form: false,
            url: true,
        }),
    }
}

fn form_caps() -> ClientCapabilities {
    ClientCapabilities {
        elicitation: Some(ElicitationCapabilities {
            form: true,
            url: false,
        }),
    }
}

async fn retry(
    cs: &mcpclient::ClientSession,
    key: &str,
    state: &str,
    action: &str,
    args: &str,
) -> CallToolResult {
    cs.call_tool(
        &ctx10(),
        &CallToolParams {
            name: "delete_repo".to_string(),
            arguments: Some(args.as_bytes().to_vec()),
            input_responses: Some(format!(r#"{{"{key}":{{"action":"{action}"}}}}"#).into_bytes()),
            request_state: state.to_string(),
            ..CallToolParams::default()
        },
    )
    .await
    .unwrap()
}

/// TestConfirmationShape: a 2026-07-28 client that declared
/// elicitation.url gets an input_required result with exactly one URL
/// elicitation and the gate's single-use state; a 2025-11-25 one an
/// elicitation/create request, then the text; every other client only
/// the text. Never form mode, never a call upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirmation_by_version_and_capability() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let sc = ScriptConfirmer::new(new_confirmation);
    let sc2: Arc<dyn Confirmer> = sc.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.confirm = Some(sc2);
    })
    .await;

    let (cs, _) = h
        .connect(
            "alice",
            ClientOpts {
                version: "2026-07-28".to_string(),
                opts: Some(ClientOptions {
                    capabilities: url_caps(),
                    ..ClientOptions::default()
                }),
                ..ClientOpts::default()
            },
        )
        .await;
    let r = call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#))
        .await
        .unwrap();
    assert!(
        r.needs_input() && !r.is_error && r.content.is_empty(),
        "{r:?}"
    );
    let reqs: Vec<_> = r.input_requests.requests().collect();
    assert_eq!(reqs.len(), 1);
    let (key, ir) = reqs[0];
    let key = key.clone();
    let InputRequest::Elicit(ep) = ir else {
        panic!("not an elicitation")
    };
    assert_eq!(ep.mode, "url");
    assert_eq!(ep.url, CONF_URL);
    assert_eq!(
        ep.message,
        "delete_repo on Gitea needs your confirmation in your browser."
    );
    assert_eq!(ep.elicitation_id, "ID");
    assert!(ep.requested_schema.0.is_null());
    let state = r.request_state.clone();
    assert!(
        state.starts_with("portcullis-gate:") && state.len() >= 16 + 20,
        "{state}"
    );

    sc.set(pending);
    let r2 = retry(&cs, &key, &state, "accept", r#"{"repo":"x"}"#).await;
    assert!(r2.is_error);
    assert_eq!(
        result_text(&r2),
        "Still waiting for your confirmation in your browser"
    );
    assert_eq!(sc.last_elicited().as_deref(), Some("accept"));
    // Single use: a replay is a fresh call.
    retry(&cs, &key, &state, "accept", r#"{"repo":"x"}"#).await;
    assert_eq!(sc.last_elicited(), None, "replayed state accepted");
    for action in ["decline", "cancel"] {
        sc.set(new_confirmation);
        let r = call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#))
            .await
            .unwrap();
        sc.set(pending);
        retry(&cs, &key, &r.request_state, action, r#"{"repo":"x"}"#).await;
        assert_eq!(sc.last_elicited().as_deref(), Some(action));
    }
    // Bound to the arguments.
    sc.set(new_confirmation);
    let r = call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#))
        .await
        .unwrap();
    sc.set(pending);
    retry(&cs, &key, &r.request_state, "accept", r#"{"repo":"y"}"#).await;
    assert_eq!(sc.last_elicited(), None, "state used for other arguments");
    {
        let calls = sc.calls.lock().unwrap();
        let last = calls.last().unwrap();
        assert_eq!(
            (last.tool.as_str(), last.args.as_slice()),
            ("delete_repo", &br#"{"repo":"y"}"#[..])
        );
    }

    // Every other client gets only the text.
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let handler = |answer: &'static str| -> ElicitationHandler {
        let seen = seen.clone();
        Arc::new(move |_ctx, p: ElicitParams| {
            seen.lock().unwrap().push(format!(
                "{} {} {} {}",
                p.mode, p.url, p.elicitation_id, p.message
            ));
            Box::pin(async move {
                Ok(ElicitResult {
                    action: answer.to_string(),
                    ..ElicitResult::default()
                })
            })
        })
    };
    sc.set(new_confirmation);
    let cases: Vec<(&str, &str, Option<ClientOptions>, bool)> = vec![
        (
            "2025-11-25 url accept",
            "2025-11-25",
            Some(ClientOptions {
                elicitation_handler: Some(handler("accept")),
                capabilities: url_caps(),
                ..ClientOptions::default()
            }),
            true,
        ),
        (
            "2025-11-25 url decline",
            "2025-11-25",
            Some(ClientOptions {
                elicitation_handler: Some(handler("decline")),
                capabilities: url_caps(),
                ..ClientOptions::default()
            }),
            true,
        ),
        (
            "2025-11-25 form only",
            "2025-11-25",
            Some(ClientOptions {
                elicitation_handler: Some(handler("accept")),
                capabilities: form_caps(),
                ..ClientOptions::default()
            }),
            false,
        ),
        ("2025-11-25 none", "2025-11-25", None, false),
        (
            "2025-06-18 url",
            "2025-06-18",
            Some(ClientOptions {
                elicitation_handler: Some(handler("accept")),
                capabilities: url_caps(),
                ..ClientOptions::default()
            }),
            false,
        ),
        ("2026-07-28 none", "2026-07-28", None, false),
        (
            "2026-07-28 form only",
            "2026-07-28",
            Some(ClientOptions {
                capabilities: form_caps(),
                ..ClientOptions::default()
            }),
            false,
        ),
    ];
    for (name, ver, opts, elicits) in cases {
        seen.lock().unwrap().clear();
        let (cs, _) = h
            .connect(
                "alice",
                ClientOpts {
                    version: ver.to_string(),
                    opts,
                    ..ClientOpts::default()
                },
            )
            .await;
        let r = call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#))
            .await
            .unwrap();
        assert!(!r.needs_input() && r.is_error, "{name}");
        assert_eq!(result_text(&r), TEXT_ANSWER, "{name}");
        let want: Vec<String> = if elicits {
            vec![format!(
                "url {CONF_URL} ID delete_repo on Gitea needs your confirmation in your browser."
            )]
        } else {
            Vec::new()
        };
        assert_eq!(*seen.lock().unwrap(), want, "{name}");
    }
    assert!(
        up.rec.called().is_empty(),
        "upstream calls {:?}",
        up.rec.called()
    );
    for e in h.event_list() {
        if e.tool == "delete_repo" {
            assert!(
                e.decision == "confirm:ID" || e.decision == "deny:pending",
                "{}",
                e.decision
            );
        }
    }
}

/// The raw tools/call answer of the companion's `mislabel` tool (a
/// receiving middleware answers with bytes the SDK doesn't annotate).
fn raw_answers(s: &server::Server, tool_name: &'static str, raw: &'static str) {
    let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
        let hit = method == "tools/call"
            && req
                .params
                .as_deref()
                .and_then(|p| serde_json::from_slice::<serde_json::Value>(p).ok())
                .is_some_and(|v| v["name"] == tool_name);
        if hit {
            return Box::pin(async move { Ok(Some(ServerResult::Raw(raw.as_bytes().to_vec()))) });
        }
        next(ctx, method, req)
    });
    s.add_receiving_middleware(mw);
}

/// R12 (deny-side, accepted/bridge_r12_mislabelled_input.json): a result
/// asking for input whose own resultType says complete is refused
/// outright: -32603 "<label> asked for input here, which Portcullis
/// doesn't pass on", decision deny:input, status 200. Go relays it whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_mislabelled_input_refused() {
    let (want, case) = pinned("bridge_r12_mislabelled_input.json");
    let raw: &'static str = Box::leak(
        case["upstream_result"]
            .as_str()
            .unwrap()
            .to_string()
            .into_boxed_str(),
    );
    let up = fake_companion::start(&["2026-07-28"], move |_, s| {
        s.add_tool(tool("mislabel"), None).unwrap_or(());
        raw_answers(s, "mislabel", raw);
    })
    .await;
    let sn = snapshot(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!(["2026-07-28"]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
    for ver in ["2025-11-25", "2026-07-28"] {
        let (cs, _) = h.connect("alice", v(ver)).await;
        let e = call(&cs, "mislabel", None).await.unwrap_err();
        let w = e.rpc_error().expect("a JSON-RPC error");
        assert_eq!(serde_json::json!(w.code), want["code"], "{ver}");
        assert_eq!(serde_json::json!(w.message), want["message"], "{ver}");
    }
    let ev: Vec<_> = h
        .event_list()
        .into_iter()
        .filter(|e| e.tool == "mislabel")
        .collect();
    assert_eq!(ev.len(), 2);
    for e in ev {
        assert_eq!(serde_json::json!(e.decision), want["decision"]);
        assert_eq!(
            serde_json::json!(e.upstream_status),
            want["upstream_status"]
        );
    }
}

/// R15 (deny-side, accepted/bridge_r15_tools_cache.json): a companion
/// whose tools list overflows the client's tools cache (3 MiB) is
/// refused deny:tools_cache with "<label> offers more tools than
/// Portcullis can keep track of. Ask your admin about it."; the session
/// isn't dropped (no broken()), the retry is refused the same way with
/// nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r15_tools_cache_refused() {
    let big = "d".repeat(mcp_gate::mcpsdk::client::MAX_TOOLS_CACHE_BYTES);
    let list: &'static str = Box::leak(
        format!(
            r#"{{"ttlMs":60000,"tools":[{{"name":"hdr","description":"{big}","inputSchema":{{"type":"object","properties":{{"a":{{"type":"string","x-mcp-header":"A"}}}}}}}}]}}"#
        )
        .into_boxed_str(),
    );
    let up = fake_companion::start(&["2026-07-28"], move |_, s| {
        let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
            if method == "tools/list" {
                return Box::pin(
                    async move { Ok(Some(ServerResult::Raw(list.as_bytes().to_vec()))) },
                );
            }
            next(ctx, method, req)
        });
        s.add_receiving_middleware(mw);
    })
    .await;
    let sn = snapshot(
        |f| support::res_mut(f, "gitea")["protocol"] = serde_json::json!(["2026-07-28"]),
        false,
    );
    let h = Harness::new(sn, &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let (pin, _) = pinned("bridge_r15_tools_cache.json");
    let want = pin["message"].as_str().unwrap();
    let e = call(&cs, "hdr", Some(r#"{"a":"x"}"#)).await.unwrap_err();
    let w = e.rpc_error().expect("a JSON-RPC error");
    assert_eq!(serde_json::json!(w.code), pin["code"]);
    assert_eq!(w.message, want);
    let sent = up.rec.headers.lock().unwrap().len();
    let e = call(&cs, "hdr", Some(r#"{"a":"x"}"#)).await.unwrap_err();
    assert_eq!(e.rpc_error().unwrap().message, want);
    assert_eq!(
        up.rec.headers.lock().unwrap().len(),
        sent,
        "the retry sent something"
    );
    assert!(up.rec.called().is_empty());
    assert_eq!(up.rec.deletes(), 0, "the session was dropped (broken)");
    let d = h.decisions("tools/call");
    assert_eq!(d.len(), 2);
    for e in h.event_list() {
        if e.method == "tools/call" {
            assert_eq!(serde_json::json!(e.decision), pin["decision"]);
            assert_eq!(serde_json::json!(e.upstream_status), pin["upstream_status"]);
        }
    }
}

/// A minter that never finishes before its deadline.
struct Blocking(AtomicUsize);

impl Minter for Blocking {
    fn mint(
        &self,
        _: &str,
        _: &str,
        deadline: Instant,
    ) -> RtFuture<'static, Result<(), MintError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep_until(deadline).await;
            Err(MintError::Other(
                "hub unavailable: context deadline exceeded".into(),
            ))
        })
    }
}

/// Task 16's carry: the person gives up while the gate waits for a mint.
/// Ready's caller select ends on the request's context and answers
/// `preparing` (Go's identity.go), so the call is refused deny:mint_pending
/// with status 0 and nothing reaches the companion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mint_cancelled_by_person_is_mint_pending() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let m = Arc::new(Blocking(AtomicUsize::new(0)));
    let m2: Arc<dyn Minter> = m.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.minter = Some(m2);
        c.mint_wait = Duration::from_secs(20);
    })
    .await;
    let (cs, _) = h.connect("bob", v("2025-11-25")).await;
    let ctx = mcpclient::Ctx::background().with_timeout(Duration::from_millis(500));
    let r = cs
        .call_tool(
            &ctx,
            &CallToolParams {
                name: "list_issues".to_string(),
                ..CallToolParams::default()
            },
        )
        .await;
    assert!(r.is_err());
    assert!(
        support::eventually(10, || !h.decisions("tools/call").is_empty()).await,
        "no event"
    );
    let ev = h.event_list().pop().unwrap();
    assert_eq!(
        (ev.decision.as_str(), ev.upstream_status),
        ("deny:mint_pending", 0)
    );
    assert_eq!(m.0.load(Ordering::SeqCst), 1);
    assert!(up.rec.called().is_empty());
}

const X_TEXT: &str = "This needs your confirmation in your browser: open https://people.example.com/confirm/X, then ask me to try again.";

/// `fakeConfirmer`'s default answer.
fn confirm_x(_: &Call) -> Outcome {
    Outcome {
        answer: Some(is_error(X_TEXT)),
        decision: "confirm:X".to_string(),
        ..Outcome::default()
    }
}

/// TestAnnotationAddsConfirmThroughGate: destructiveHint (fetched by the
/// gate itself, no tools/list first) needs a confirmation; without a
/// confirmer it is refused deny:confirm_unavailable; with one, the
/// confirmer is asked with reason "destructive" and the canonical
/// arguments, and an approval forwards the call once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn annotation_adds_confirm_through_gate() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |_| {}).await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let r = call(&cs, "wipe", None).await.unwrap();
    assert!(
        r.is_error && result_text(&r).contains("confirmation"),
        "{r:?}"
    );
    let r = call(&cs, "delete_repo", None).await.unwrap();
    assert!(r.is_error, "{r:?}");
    assert!(
        up.rec.called().is_empty(),
        "unconfirmed calls reached upstream"
    );
    assert_eq!(
        h.decisions("tools/call"),
        ["deny:confirm_unavailable", "deny:confirm_unavailable"]
    );

    let up2 = fake_companion::start(&[], |_, _| {}).await;
    let sc = ScriptConfirmer::new(confirm_x);
    let sc2: Arc<dyn Confirmer> = sc.clone();
    let h2 = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up2.port)], |c| {
        c.confirm = Some(sc2);
    })
    .await;
    let (cs2, _) = h2.connect("alice", v("2025-11-25")).await;
    let r = call(&cs2, "wipe", Some(r#"{"x":1}"#)).await.unwrap();
    assert!(
        r.is_error && result_text(&r).contains("open https://people.example.com/confirm/X"),
        "{r:?}"
    );
    sc.set(|_| Outcome {
        proceed: true,
        ..Outcome::default()
    });
    let r = call(&cs2, "wipe", Some(r#"{"x":1}"#)).await.unwrap();
    assert_eq!(result_text(&r), "ok wipe");
    {
        let calls = sc.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        let c = &calls[0];
        assert_eq!(c.reason, "destructive");
        assert_eq!(c.tool, "wipe");
        assert_eq!(c.user, "alice");
        assert_eq!(c.args, br#"{"x":1}"#);
        assert_eq!(c.url, "https://gitea.example.com/mcp");
    }
    assert_eq!(up2.rec.called(), ["wipe"]);
}

/// TestConfirmOutcomeDecision: the confirmer's decision is the access
/// log's; a failing confirmer is deny:hub_unavailable with Go's text; an
/// Outcome without an answer never proceeds (decision "confirm").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirm_outcome_decision() {
    let up = fake_companion::start(&[], |_, _| {}).await;
    let sc = ScriptConfirmer::new(confirm_x);
    let sc2: Arc<dyn Confirmer> = sc.clone();
    let h = Harness::new(snapshot(|_| {}, false), &[(GITEA_UP, up.port)], |c| {
        c.confirm = Some(sc2);
    })
    .await;
    let (cs, _) = h.connect("alice", v("2025-11-25")).await;
    let r = call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#))
        .await
        .unwrap();
    assert!(r.is_error, "pending {r:?}");
    sc.set(|_| Outcome {
        answer: Some(is_error(
            "Too many confirmations requested; try again later",
        )),
        decision: "rate_limited".to_string(),
        ..Outcome::default()
    });
    let r = call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#))
        .await
        .unwrap();
    assert_eq!(
        result_text(&r),
        "Too many confirmations requested; try again later"
    );
    *sc.fail.lock().unwrap() = Some("hub down".to_string());
    let r = call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#))
        .await
        .unwrap();
    assert!(r.is_error);
    assert_eq!(result_text(&r), "can't check this right now; try again");
    *sc.fail.lock().unwrap() = None;
    sc.set(|_| Outcome::default());
    let r = call(&cs, "delete_repo", Some(r#"{"repo":"x"}"#))
        .await
        .unwrap();
    assert!(r.is_error, "empty outcome {r:?}");
    assert!(
        up.rec.called().is_empty(),
        "upstream called {:?}",
        up.rec.called()
    );
    assert_eq!(
        h.decisions("tools/call"),
        [
            "confirm:X",
            "rate_limited",
            "deny:hub_unavailable",
            "confirm"
        ]
    );
}
