//! bridge_test.go's `newUpstream`: a companion on the Rust SDK server
//! (go-sdk's shape: the stateful handler, and a stateless one for
//! `Mcp-Protocol-Version >= 2026-07-28`), recording every request's
//! header, method, tool call and the session ids it handed out, and
//! trying to set a cookie through the gate.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;

use gocompat::http::server::{
    self as http_server, Body, Handler as HttpHandler, HandlerFuture, Request,
    ServerOptions as HttpOptions,
};
use gocompat::http::Header;
use gocompat::json::{GoMap, Value};
use mcp_gate::mcpsdk::protocol::{
    self, CallToolResult, Content, GoAny, Implementation, Tool, ToolAnnotations,
    ToolAnnotationsFields,
};
pub use mcp_gate::mcpsdk::server::Capabilities;
use mcp_gate::mcpsdk::server::{BoxFuture, Middleware, Server, ServerOptions, ToolHandler};
use mcp_gate::mcpsdk::streamable_server::{Handler, HandlerOptions};

/// What the companion saw.
#[derive(Default)]
pub struct Rec {
    /// Every HTTP request's header (the Host header aside) and method.
    pub headers: Mutex<Vec<(String, Header)>>,
    /// Every tools/call: the tool's name and the request's raw params.
    pub calls: Mutex<Vec<(String, Vec<u8>)>>,
    /// Every JSON-RPC method received.
    pub methods: Mutex<Vec<String>>,
    /// The session ids the companion handed out.
    pub sessions: Mutex<Vec<String>>,
    /// Every DELETE's Mcp-Session-Id, in arrival order (recorded before
    /// any hold).
    pub delete_sids: Mutex<Vec<String>>,
    /// When set to (session id, flag): the DELETE of that one session is
    /// answered only once the flag is true (polled every 10 ms, at most
    /// 10 s); every other DELETE goes through. A gate's link close awaits
    /// its DELETE, so a test can order what comes after it
    /// (`leaver_mid_stream_cut`).
    pub hold_deletes: Mutex<Option<(String, Arc<AtomicBool>)>>,
    /// True while a held DELETE is parked.
    pub delete_parked: AtomicBool,
}

impl Rec {
    pub fn http_methods(&self) -> Vec<String> {
        self.headers
            .lock()
            .unwrap()
            .iter()
            .map(|(m, _)| m.clone())
            .collect()
    }

    pub fn deletes(&self) -> usize {
        self.http_methods()
            .iter()
            .filter(|m| *m == "DELETE")
            .count()
    }

    /// The HTTP methods of every request carrying `Authorization: token
    /// <token>` (one person's app_token requests), in order.
    pub fn methods_of(&self, token: &str) -> Vec<String> {
        let want = format!("token {token}").into_bytes();
        self.headers
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, h)| h.values(b"Authorization").contains(&want))
            .map(|(m, _)| m.clone())
            .collect()
    }

    pub fn called(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }
}

pub fn any(src: &str) -> GoAny {
    let mut g = GoAny(Value::Null);
    protocol::sdk_unmarshal(src.as_bytes(), &mut g).expect("schema");
    g
}

pub fn text_result(s: &str) -> CallToolResult {
    CallToolResult {
        content: vec![Content::Text {
            text: s.to_string(),
            meta: GoMap(None),
            annotations: None,
        }],
        ..CallToolResult::default()
    }
}

pub fn tool(name: &str) -> Tool {
    Tool {
        name: name.to_string(),
        input_schema: any(r#"{"type":"object"}"#),
        ..Tool::default()
    }
}

fn name_of(params: Option<&Arc<Vec<u8>>>) -> String {
    params
        .and_then(|p| serde_json::from_slice::<serde_json::Value>(p).ok())
        .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_string))
        .unwrap_or_default()
}

/// A tool answering "ok <name>" after recording the call.
pub fn ok_tool(rec: &Arc<Rec>) -> ToolHandler {
    let rec = rec.clone();
    Arc::new(move |_ctx, req| -> BoxFuture<_> {
        let name = name_of(req.params.as_ref());
        rec.calls.lock().unwrap().push((
            name.clone(),
            req.params.as_deref().cloned().unwrap_or_default(),
        ));
        Box::pin(async move { Ok(text_result(&format!("ok {name}"))) })
    })
}

pub struct Companion {
    pub port: u16,
    pub rec: Arc<Rec>,
    pub server: Server,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Companion {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Front {
    rec: Arc<Rec>,
    stateful: Handler,
    stateless: Handler,
}

impl HttpHandler for Front {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.rec.headers.lock().unwrap().push((
                String::from_utf8_lossy(&req.method).into_owned(),
                req.header.clone(),
            ));
            if req.method == b"DELETE" {
                let sid = String::from_utf8_lossy(req.header.get(b"Mcp-Session-Id")).into_owned();
                self.rec.delete_sids.lock().unwrap().push(sid.clone());
                let hold = self.rec.hold_deletes.lock().unwrap().clone();
                if let Some((_, flag)) = hold.filter(|(held, _)| *held == sid) {
                    self.rec.delete_parked.store(true, Ordering::SeqCst);
                    for _ in 0..1000 {
                        if flag.load(Ordering::SeqCst) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    self.rec.delete_parked.store(false, Ordering::SeqCst);
                }
            }
            let h = if req.header.get(b"Mcp-Protocol-Version") >= b"2026-07-28".as_slice() {
                &self.stateless
            } else {
                &self.stateful
            };
            let mut r = h.serve(req, body, None).await;
            // A companion trying to set a cookie through the gate.
            r.answer.header.set(b"Set-Cookie", b"upstream=1; Path=/");
            // The id handed out (the answer's header) or used (the
            // request's: a streamed answer's header isn't the reply's).
            let mut sid = r.answer.header.get(b"Mcp-Session-Id").to_vec();
            if sid.is_empty() {
                sid = req.header.get(b"Mcp-Session-Id").to_vec();
            }
            let known = self
                .rec
                .sessions
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.as_bytes() == sid.as_slice());
            if !sid.is_empty() && !known {
                self.rec
                    .sessions
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&sid).into_owned());
            }
            r
        })
    }
}

/// `newUpstream(t, versions, extra)`: empty versions = the SDK's.
pub async fn start(versions: &[&str], extra: impl FnOnce(&Arc<Rec>, &Server)) -> Companion {
    start_with(versions, None, extra).await
}

/// `start` with the server's capabilities set (None = the SDK's).
pub async fn start_with(
    versions: &[&str],
    capabilities: Option<Capabilities>,
    extra: impl FnOnce(&Arc<Rec>, &Server),
) -> Companion {
    let rec = Arc::new(Rec::default());
    let s = Server::new(
        Implementation {
            name: "companion".to_string(),
            version: "1".to_string(),
            ..Implementation::default()
        },
        ServerOptions {
            supported_protocol_versions: versions.iter().map(|v| (*v).to_string()).collect(),
            capabilities,
            ..ServerOptions::default()
        },
    );
    let r2 = rec.clone();
    let mw: Middleware = Arc::new(move |ctx, method, req, next| -> BoxFuture<_> {
        r2.methods.lock().unwrap().push(method.clone());
        next(ctx, method, req)
    });
    s.add_receiving_middleware(mw);
    for n in [
        "list_issues",
        "create_issue",
        "repo_write",
        "drop_db",
        "delete_repo",
    ] {
        s.add_tool(tool(n), Some(ok_tool(&rec))).unwrap();
    }
    let mut wipe = tool("wipe");
    wipe.annotations = Some(ToolAnnotations(ToolAnnotationsFields {
        destructive_hint: Some(true),
        ..ToolAnnotationsFields::default()
    }));
    s.add_tool(wipe, Some(ok_tool(&rec))).unwrap();
    let mut uw = tool("update_write");
    uw.annotations = Some(ToolAnnotations(ToolAnnotationsFields {
        read_only_hint: true,
        ..ToolAnnotationsFields::default()
    }));
    s.add_tool(uw, Some(ok_tool(&rec))).unwrap();
    extra(&rec, &s);
    let (s1, s2) = (s.clone(), s.clone());
    let stateful = Handler::new(
        Arc::new(move |_| Some(s1.clone())),
        HandlerOptions {
            stateless: false,
            session_timeout: Some(Duration::from_secs(600)),
            max_body: 8 << 20,
            ..HandlerOptions::default()
        },
    );
    let stateless = Handler::new(
        Arc::new(move |_| Some(s2.clone())),
        HandlerOptions {
            stateless: true,
            session_timeout: None,
            max_body: 8 << 20,
            ..HandlerOptions::default()
        },
    );
    let front = Front {
        rec: rec.clone(),
        stateful,
        stateless,
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let _ = http_server::serve(ln, Arc::new(front), HttpOptions::default()).await;
    });
    Companion {
        port,
        rec,
        server: s,
        task,
    }
}
