#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/bridge upstream links (Task 16): the session through the
//! identity transport against a fake companion (raw HTTP), in-band
//! elicitation routed to the newest in-flight downstream request, the
//! URL screening, the sampling / roots decline, the fingerprint, the
//! annotation cache and its cap (TestDestructiveMapBounded).

mod bridge_common;
mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridge_common::{Route, Snaps};
use common::load_obj;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use gocompat::gotime::Time;
use mcp_gate::bridge::identity::{lookup_url, MintGate};
use mcp_gate::bridge::upstream::{
    fingerprint, upstream_version, AnnotationError, Asked, Downstream, Link, LinkDeps, LinkError,
    LinkEvent, ELICIT_WAIT, MAX_DESTRUCTIVE,
};
use mcp_gate::config::Snapshot;
use mcp_gate::mcpsdk::client::Ctx;
use mcp_gate::mcpsdk::protocol::{
    ElicitParams, ElicitResult, Tool, ToolAnnotations, ToolAnnotationsFields,
};
use mcp_gate::mcpsdk::server;
use mcp_gate::mcpsdk::streamable_client::{BoxFuture, RoundTrip};

const GRAFANA: &str = "https://grafana.example.com/mcp";
const GITEA: &str = "https://gitea.example.com/mcp";
const NOW: i64 = 1_798_416_000;

fn case_snaps(name: &str) -> Snaps {
    let v = load_obj("oracle/identity_headers.json");
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
        .clone();
    Snaps::new(&c["snaps"])
}

type Events = Arc<Mutex<Vec<LinkEvent>>>;

fn deps(base: Arc<dyn RoundTrip>, snaps: &Snaps, events: &Events) -> LinkDeps {
    let ev = events.clone();
    LinkDeps {
        base,
        snapshot: snaps.source(),
        gate: Arc::new(MintGate::new(None, Duration::ZERO, Duration::ZERO)),
        now: Arc::new(|| Time::from_unix(NOW, 0)),
        max_result: 16 << 20,
        timeout: Duration::from_secs(10),
        on_event: Some(Arc::new(move |e| ev.lock().unwrap().push(e))),
        connect_limits: None,
        pool: None,
    }
}

fn link(
    base: Arc<dyn RoundTrip>,
    snaps: &Snaps,
    url: &str,
    user: &str,
    ss: Option<Arc<dyn Downstream>>,
    events: &Events,
) -> Link {
    let sn = snaps.get().unwrap();
    let res = lookup_url(&sn, url).unwrap();
    Link::new(deps(base, snaps, events), user, &res, ss)
}

// ---- a fake companion (2025-11-25 over raw HTTP)

struct Companion {
    port: u16,
    reqs: Arc<Mutex<Vec<String>>>,
}

fn answer(status: &str, extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nSet-Cookie: c=1\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

async fn companion() -> Companion {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let reqs = Arc::new(Mutex::new(Vec::new()));
    let q = reqs.clone();
    tokio::spawn(async move {
        loop {
            let Ok((c, _)) = ln.accept().await else {
                return;
            };
            let q = q.clone();
            tokio::spawn(async move {
                let (rd, mut wr) = c.into_split();
                let mut rd = BufReader::new(rd);
                loop {
                    let mut head = String::new();
                    let mut cl = 0usize;
                    loop {
                        let mut line = String::new();
                        match rd.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            cl = v.trim().parse().unwrap_or(0);
                        }
                        head.push_str(&line);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0u8; cl];
                    if rd.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    q.lock().unwrap().push(head.clone());
                    let msg: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let id = msg.get("id").cloned().unwrap_or(Value::Null);
                    let m = msg.get("method").and_then(Value::as_str).unwrap_or("");
                    let resp = if head.starts_with("GET ") {
                        "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_string()
                    } else if head.starts_with("DELETE ") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string()
                    } else if m == "initialize" {
                        answer(
                            "200 OK",
                            "Mcp-Session-Id: s1\r\n",
                            &format!(
                                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"protocolVersion":"2025-11-25","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"fake","version":"1"}}}}}}"#
                            ),
                        )
                    } else if m == "tools/list" {
                        answer(
                            "200 OK",
                            "",
                            &format!(
                                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"tools":[{{"name":"Wipe","inputSchema":{{"type":"object"}},"annotations":{{"destructiveHint":true}}}},{{"name":"list_issues","inputSchema":{{"type":"object"}}}}]}}}}"#
                            ),
                        )
                    } else if id.is_null() {
                        "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n".to_string()
                    } else {
                        answer(
                            "200 OK",
                            "",
                            &format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{}}}}"#),
                        )
                    };
                    if wr.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Companion { port, reqs }
}

/// The session goes through the identity transport: every request
/// carries the identity and the gate's User-Agent, none the client's; the
/// annotations come from the gate's own tools/list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_through_identity_transport() {
    let comp = companion().await;
    let snaps = case_snaps("identity_headers_alice");
    let events: Events = Arc::default();
    let l = link(
        Route::new(comp.port),
        &snaps,
        GRAFANA,
        "alice",
        None,
        &events,
    );
    assert_eq!(l.version(), "2025-11-25");
    let ctx = Ctx::background().with_timeout(Duration::from_secs(10));
    let cs = l
        .session(&ctx)
        .await
        .unwrap_or_else(|e| panic!("session: {e}"));
    let again = l.session(&ctx).await.unwrap();
    assert!(cs.same(&again), "a second session for the link");
    let a = l.annotation(&ctx, &cs, "wipe").await.unwrap();
    assert_eq!(
        a.unwrap().0.destructive_hint,
        Some(true),
        "folded, destructive"
    );
    assert!(l
        .annotation(&ctx, &cs, "list_issues")
        .await
        .unwrap()
        .is_none());
    l.close().await;
    assert!(l.is_closed());
    assert!(matches!(l.session(&ctx).await, Err(LinkError::Closed)));
    let reqs = comp.reqs.lock().unwrap().clone();
    assert!(reqs.len() >= 3, "{reqs:?}");
    for r in &reqs {
        assert!(r.contains("\r\nUser-Agent: portcullis-mcp-gate\r\n"), "{r}");
        assert!(
            r.contains("\r\nAuthorization: Bearer caller-RDSECRET22-grafana\r\n"),
            "{r}"
        );
        assert!(r.contains("\r\nX-Forwarded-User: alice\r\n"), "{r}");
        assert!(
            r.contains("Host: portcullis-mcp-grafana--grafana:8000\r\n"),
            "{r}"
        );
    }
    assert!(
        reqs.iter().any(|r| r.starts_with("DELETE ")),
        "no DELETE on close"
    );
}

/// Identity first: without the identity no session (and no request).
#[tokio::test]
async fn session_refused_without_identity() {
    let comp = companion().await;
    let snaps = case_snaps("identity_headers_no_secret");
    let events: Events = Arc::default();
    let base = Route::new(comp.port);
    let l = link(base.clone(), &snaps, GRAFANA, "alice", None, &events);
    let Err(e) = l.session(&Ctx::background()).await else {
        panic!("a session without the identity");
    };
    assert_eq!(e.identity().unwrap().reason, "no_secret");
    assert!(!e.is_tools_cache());
    assert_eq!(base.sent.load(Ordering::SeqCst), 0);
    assert!(comp.reqs.lock().unwrap().is_empty());
}

// ---- elicitation routing

#[derive(Default)]
struct FakeDown {
    asked: Mutex<Vec<(String, String, Duration)>>,
}

impl Downstream for FakeDown {
    fn elicit<'a>(
        &'a self,
        ctx: &'a server::Ctx,
        params: &'a ElicitParams,
        timeout: Duration,
    ) -> BoxFuture<'a, Asked> {
        self.asked.lock().unwrap().push((
            ctx.header_version.clone(),
            params.message.clone(),
            timeout,
        ));
        Box::pin(async {
            Asked::Answer(ElicitResult {
                action: "accept".into(),
                ..ElicitResult::default()
            })
        })
    }
}

fn sctx(marker: &str) -> server::Ctx {
    server::Ctx {
        header_version: marker.to_string(),
        ..server::Ctx::default()
    }
}

fn form(msg: &str) -> ElicitParams {
    ElicitParams {
        message: msg.into(),
        ..ElicitParams::default()
    }
}

fn url_el(u: &str) -> ElicitParams {
    ElicitParams {
        mode: "url".into(),
        url: u.into(),
        elicitation_id: "e1".into(),
        message: "open".into(),
        ..ElicitParams::default()
    }
}

#[tokio::test]
async fn elicitation_to_newest_in_flight_request() {
    let snaps = case_snaps("app_token_format");
    let events: Events = Arc::default();
    let down = Arc::new(FakeDown::default());
    let base = Route::new(1);
    let l = link(base, &snaps, GITEA, "alice", Some(down.clone()), &events);
    // Nobody in flight: declined, nobody asked.
    assert_eq!(l.elicit(form("q0")).await.action, "decline");
    assert!(down.asked.lock().unwrap().is_empty());
    let a = l.enter(&sctx("A"), "claude", "req-A", None);
    let b = l.enter(&sctx("B"), "claude", "req-B", None);
    assert_eq!(l.elicit(form("q1")).await.action, "accept");
    drop(b);
    assert_eq!(l.elicit(form("q2")).await.action, "accept");
    // URL mode on the resource's own host and people.<main domain>.
    assert_eq!(
        l.elicit(url_el("https://gitea.example.com/x")).await.action,
        "accept"
    );
    assert_eq!(
        l.elicit(url_el("https://people.example.com/confirm/1"))
            .await
            .action,
        "accept"
    );
    {
        let asked = down.asked.lock().unwrap();
        let got: Vec<(&str, &str)> = asked
            .iter()
            .map(|(c, m, _)| (c.as_str(), m.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![("B", "q1"), ("A", "q2"), ("A", "open"), ("A", "open")]
        );
        assert!(asked.iter().all(|(_, _, t)| *t == ELICIT_WAIT));
    }
    assert!(events.lock().unwrap().is_empty());
    // Refused: another host, a form carrying a URL, an unknown mode.
    assert_eq!(
        l.elicit(url_el("https://hub.example.com/")).await.action,
        "decline"
    );
    // (Without a mode a URL makes it URL mode, as Go's elicitMode.)
    let mut f = form("f");
    f.mode = "form".into();
    f.url = "https://gitea.example.com/x".into();
    assert_eq!(l.elicit(f).await.action, "decline");
    let mut odd = form("o");
    odd.mode = "telepathy".into();
    assert_eq!(l.elicit(odd).await.action, "decline");
    assert_eq!(down.asked.lock().unwrap().len(), 4);
    let ev = events.lock().unwrap().clone();
    let got: Vec<(&str, &str, &str, &str)> = ev
        .iter()
        .map(|e| {
            (
                e.method.as_str(),
                e.decision.as_str(),
                e.request_id.as_str(),
                e.via.as_str(),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "elicitation/create",
                "deny:url_elicitation",
                "req-A",
                "direct"
            ),
            ("elicitation/create", "deny:elicitation", "req-A", "direct"),
        ]
    );
    assert!(ev.iter().all(|e| e.user == "alice"
        && e.client == "claude"
        && e.instance == "gitea"
        && e.companion == "gitea"
        && e.resource == GITEA));
    drop(a);
    assert_eq!(l.elicit(form("q3")).await.action, "decline");
}

/// A pooled link (no downstream session) never relays.
#[tokio::test]
async fn pooled_link_declines() {
    let snaps = case_snaps("app_token_format");
    let events: Events = Arc::default();
    let l = link(Route::new(1), &snaps, GITEA, "alice", None, &events);
    let _in = l.enter(&sctx("A"), "c", "r", None);
    assert_eq!(l.elicit(form("q")).await.action, "decline");
}

#[test]
fn sampling_and_roots_declined() {
    let snaps = case_snaps("app_token_format");
    let events: Events = Arc::default();
    let l = link(Route::new(1), &snaps, GITEA, "alice", None, &events);
    for (m, d) in [
        ("sampling/createMessage", "deny:sampling"),
        ("roots/list", "deny:roots"),
    ] {
        let e = l.decline_method(m).expect("declined");
        assert_eq!(e.code, -32601);
        assert_eq!(e.message, "declined by Portcullis");
        assert_eq!(events.lock().unwrap().last().unwrap().decision, d);
    }
    assert!(l.decline_method("ping").is_none());
    assert!(l.decline_method("elicitation/create").is_none());
    assert_eq!(events.lock().unwrap().len(), 2);
}

// ---- fingerprint and version

#[test]
fn fingerprint_and_version() {
    let snaps = case_snaps("app_token_format");
    let sn: Arc<Snapshot> = snaps.get().unwrap();
    let g = lookup_url(&sn, GITEA).unwrap();
    assert_eq!(upstream_version(&g), "2026-07-28");
    assert_eq!(
        fingerprint(&g),
        "http://portcullis-mcp-gitea--gitea:8080/mcp\0app_token\0Authorization\0token {credential}\0\0\x002026-07-28"
    );
    let gr = lookup_url(&sn, GRAFANA).unwrap();
    assert_eq!(upstream_version(&gr), "2025-11-25");
    let events: Events = Arc::default();
    let l = link(Route::new(1), &snaps, GITEA, "alice", None, &events);
    assert_eq!(l.fingerprint(), fingerprint(&g));
}

// ---- TestDestructiveMapBounded

fn destructive(name: &str) -> Option<Tool> {
    Some(Tool {
        name: name.into(),
        annotations: Some(ToolAnnotations(ToolAnnotationsFields {
            destructive_hint: Some(true),
            ..ToolAnnotationsFields::default()
        })),
        ..Tool::default()
    })
}

#[tokio::test]
async fn destructive_map_bounded() {
    // A real session to pass (the list is marked loaded, so it is never
    // asked).
    let comp = companion().await;
    let gsnaps = case_snaps("identity_headers_alice");
    let events: Events = Arc::default();
    let gl = link(
        Route::new(comp.port),
        &gsnaps,
        GRAFANA,
        "alice",
        None,
        &events,
    );
    let cs = gl
        .session(&Ctx::background().with_timeout(Duration::from_secs(10)))
        .await
        .unwrap_or_else(|e| panic!("session: {e}"));
    let snaps = case_snaps("app_token_format");
    let l = link(Route::new(1), &snaps, GITEA, "alice", None, &events);
    l.set_annotations_loaded();
    l.record_tools(&[
        destructive("bad:name"),
        destructive(&"a".repeat(200)),
        destructive("wipe"),
        None,
    ]);
    assert_eq!(l.destructive_len(), 1);
    let ctx = Ctx::background();
    assert!(l.annotation(&ctx, &cs, "WIPE").await.unwrap().is_some());
    let many: Vec<Option<Tool>> = (0..MAX_DESTRUCTIVE)
        .map(|i| destructive(&format!("t{i}")))
        .collect();
    l.record_tools(&many);
    assert!(l.destructive_len() <= MAX_DESTRUCTIVE);
    match l.annotation(&ctx, &cs, "list_issues").await {
        Err(AnnotationError::Identity(e)) => {
            assert_eq!(e.reason, "too_many_tools");
            assert!(e.tool);
        }
        other => panic!("past the cap: {other:?}"),
    }
    gl.close().await;
}

/// TestElicitWait.
#[test]
fn elicit_wait_is_60s() {
    assert_eq!(ELICIT_WAIT, Duration::from_secs(60));
}
