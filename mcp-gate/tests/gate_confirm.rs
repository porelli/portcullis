#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! gate_confirm_test.go: confirmations end to end against the fake Hub,
//! through the gate's real handler.

mod common;
mod gate_env;
mod support;

use std::sync::{Arc, Mutex};

use mcp_gate::mcpsdk::client::{
    CallToolParams, ClientCapabilities, ClientOptions, ClientSession, ElicitationCapabilities,
    ElicitationHandler,
};
use mcp_gate::mcpsdk::protocol::{CallToolResult, ElicitParams, ElicitResult, InputRequest};

use gate_env::*;
use support::ctx10;

fn s(v: &serde_json::Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

type Seen = Arc<Mutex<Vec<String>>>;
type AnswerCell = Arc<Mutex<&'static str>>;

fn handler(seen: &Seen, answer: &AnswerCell) -> ElicitationHandler {
    let (seen, answer) = (seen.clone(), answer.clone());
    Arc::new(move |_ctx, p: ElicitParams| {
        seen.lock()
            .unwrap()
            .push(format!("{} {} {}", p.mode, p.url, p.message));
        let a = answer.lock().unwrap().to_string();
        Box::pin(async move {
            Ok(ElicitResult {
                action: a,
                ..ElicitResult::default()
            })
        })
    })
}

fn caps(form: bool, url: bool) -> ClientCapabilities {
    ClientCapabilities {
        elicitation: Some(ElicitationCapabilities { form, url }),
    }
}

/// go-sdk's client answers a 2026-07-28 input_required result itself
/// (its elicitation handler, then one retry with the answers and the
/// request state); the Rust client is multi round-trip off, so the test
/// does that retry.
async fn call_auto(
    cs: &ClientSession,
    args: &str,
    h: Option<&ElicitationHandler>,
) -> CallToolResult {
    let r = call(cs, "delete_repo", Some(args)).await;
    if !r.needs_input() {
        return r;
    }
    let reqs: Vec<_> = r.input_requests.requests().collect();
    assert_eq!(reqs.len(), 1, "{r:?}");
    let (key, ir) = reqs[0];
    let InputRequest::Elicit(ep) = ir else {
        panic!("not an elicitation")
    };
    let h = h.expect("input_required without a handler");
    let ans = h(
        mcp_gate::mcpsdk::client::Ctx::background(),
        ElicitParams {
            mode: ep.mode.clone(),
            message: ep.message.clone(),
            url: ep.url.clone(),
            elicitation_id: ep.elicitation_id.clone(),
            ..ElicitParams::default()
        },
    )
    .await
    .unwrap();
    cs.call_tool(
        &ctx10(),
        &CallToolParams {
            name: "delete_repo".to_string(),
            arguments: Some(args.as_bytes().to_vec()),
            input_responses: Some(
                format!(r#"{{"{key}":{{"action":"{}"}}}}"#, ans.action).into_bytes(),
            ),
            request_state: r.request_state.clone(),
            ..CallToolParams::default()
        },
    )
    .await
    .unwrap()
}

/// gate_confirm_test.go TestConfirmationShape (§15.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirmation_shape() {
    let e = Env::new(|v| {
        v["limits"]["resource_burst"] = 1000.into();
        v["limits"]["resource_rpm"] = 1000.into();
        v["limits"]["person_rpm"] = 1000.into();
        v["limits"]["confirmations_per_hour"] = 100.into();
    })
    .await;
    let seen: Seen = Arc::default();
    let answer: AnswerCell = Arc::new(Mutex::new("accept"));
    let h = handler(&seen, &answer);
    let opts = || {
        Some(ClientOptions {
            capabilities: caps(false, true),
            elicitation_handler: Some(h.clone()),
            ..ClientOptions::default()
        })
    };
    let want_seen = format!(
        "url {} delete_repo on Gitea needs your confirmation in your browser.",
        people_conf()
    );
    let text_answer = format!(
        "This needs your confirmation in your browser: open {}, then ask me to try again.",
        people_conf()
    );
    let args = r#"{"repo":"x"}"#;
    let mut rts = Vec::new();

    // 2026-07-28 + elicitation.url: answered and retried at once; the Hub
    // says pending.
    let (cs, rt) = e.connect_with("alice", "2026-07-28", opts()).await;
    rts.push(rt);
    e.hub.st.lock().unwrap().state = "pending".to_string();
    let r = call_auto(&cs, args, Some(&h)).await;
    assert!(
        r.is_error && text(&r) == "Still waiting for your confirmation in your browser",
        "2026 accept: {}",
        text(&r)
    );
    assert_eq!(e.hub.counts(), (1, 2), "2026 accept");
    assert_eq!(
        std::mem::take(&mut *seen.lock().unwrap()),
        std::slice::from_ref(&want_seen)
    );
    e.hub.st.lock().unwrap().state = String::new();

    // Decline / cancel: no call, and the retry doesn't ask the Hub.
    for a in ["decline", "cancel"] {
        *answer.lock().unwrap() = a;
        let (c0, n0) = e.hub.counts();
        let r = call_auto(&cs, args, Some(&h)).await;
        assert!(
            r.is_error && text(&r) == "You cancelled the confirmation; nothing was done",
            "2026 {a}: {}",
            text(&r)
        );
        assert_eq!(e.hub.counts(), (c0 + 1, n0 + 1), "2026 {a}");
    }

    // 2025-11-25 + elicitation.url: elicitation/create, then the text.
    for a in ["accept", "decline", "cancel"] {
        seen.lock().unwrap().clear();
        *answer.lock().unwrap() = a;
        let (cs, rt) = e.connect_with("alice", "2025-11-25", opts()).await;
        rts.push(rt);
        let r = call_auto(&cs, args, Some(&h)).await;
        assert!(
            r.is_error && text(&r) == text_answer,
            "2025-11-25 {a}: {}",
            text(&r)
        );
        assert_eq!(
            *seen.lock().unwrap(),
            std::slice::from_ref(&want_seen),
            "2025-11-25 {a}"
        );
    }

    // No URL capability (or 2025-06-18): exactly the text.
    seen.lock().unwrap().clear();
    *answer.lock().unwrap() = "accept";
    for v in ["2025-06-18", "2025-11-25", "2026-07-28"] {
        for o in [
            None,
            Some(ClientOptions {
                capabilities: caps(true, false),
                elicitation_handler: Some(h.clone()),
                ..ClientOptions::default()
            }),
        ] {
            let (cs, rt) = e.connect_with("alice", v, o).await;
            rts.push(rt);
            let r = call_auto(&cs, args, None).await;
            assert!(
                r.is_error && text(&r) == text_answer,
                "{v} without url: {}",
                text(&r)
            );
        }
    }
    let (cs, rt) = e.connect_with("alice", "2025-06-18", opts()).await;
    rts.push(rt);
    let r = call_auto(&cs, args, None).await;
    assert!(
        r.is_error && text(&r) == text_answer,
        "2025-06-18 with url: {}",
        text(&r)
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "elicitations without the capability"
    );

    // Approved → the next call acts once.
    e.hub.st.lock().unwrap().approved = true;
    let r = call_auto(&cs, args, None).await;
    assert!(
        !r.is_error && text(&r) == "ok delete_repo",
        "approved: {}",
        text(&r)
    );
    assert_eq!(e.calls(), ["delete_repo"]);
    for rt in &rts {
        for st in rt.statuses.lock().unwrap().iter() {
            assert!(*st != 401 && *st != 403, "HTTP {st} to the client");
        }
    }
    let ds: Vec<String> = e
        .lines()
        .await
        .iter()
        .filter(|l| s(l, "method") == "tools/call")
        .map(|l| s(l, "decision"))
        .collect();
    assert!(
        ds.contains(&format!("confirm:{CONFIRM_ID}"))
            && ds.contains(&"deny:pending".to_string())
            && ds.contains(&"deny:declined".to_string())
            && ds.last().map(String::as_str) == Some("allow"),
        "decisions {ds:?}"
    );
}

/// gate_confirm_test.go TestConfirmRateLimit: the 11th confirmation in
/// an hour is refused before the Hub is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirm_rate_limit() {
    let e = Env::new(|_| {}).await;
    let cs = e.connect("alice").await;
    for i in 0..11 {
        let args = format!(r#"{{"repo":"{}"}}"#, "x".repeat(i + 1));
        let r = call(&cs, "delete_repo", Some(&args)).await;
        let want = if i == 10 {
            "Too many confirmations requested; try again later".to_string()
        } else {
            format!(
                "This needs your confirmation in your browser: open {}, then ask me to try again.",
                people_conf()
            )
        };
        assert!(
            r.is_error && text(&r) == want,
            "call {}: {}",
            i + 1,
            text(&r)
        );
    }
    assert_eq!(e.hub.counts().0, 10, "confirmations created");
    let ds: Vec<String> = e
        .lines()
        .await
        .iter()
        .filter(|l| s(l, "method") == "tools/call")
        .map(|l| s(l, "decision"))
        .collect();
    assert_eq!(ds.len(), 11, "{ds:?}");
    assert_eq!(ds[0], format!("confirm:{CONFIRM_ID}"));
    assert_eq!(ds[10], "rate_limited");
}
