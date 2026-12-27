//! A companion whose `big` tools/call answer starts and never ends (the
//! fix round 1 C1 cases, the same as the Go probe's): a JSON body, an SSE
//! stream without event ids, or one with ids (a complete event first,
//! then the unfinished answer). Everything else goes to a Rust SDK
//! companion behind it. Each request is recorded as `METHOD [jsonrpc
//! method [tool]]`, and `(big stream closed by the gate)` when the gate
//! drops the unfinished answer.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use zeroize::Zeroizing;

use gocompat::http::client::{self as goclient, Client as HttpClient, ClientConfig};
use gocompat::http::server::{
    self as http_server, read_all, Body, Handler as HttpHandler, HandlerFuture, Reply, Request,
    ServerOptions as HttpOptions,
};
use gocompat::http::{Answer, Header};
use mcp_gate::mcpsdk::server::{BoxFuture, ToolHandler};
use mcp_gate::mcpsdk::streamable_client::RoundTrip;

use super::fake_companion::{self, text_result, tool, Companion};

/// The unfinished answer's shape.
#[derive(Clone, Copy, Debug)]
pub enum Shape {
    Json,
    Sse,
    SseIds,
}

pub struct Cut {
    pub port: u16,
    pub rec: Arc<Mutex<Vec<String>>>,
    _inner: Companion,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Cut {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Cut {
    pub fn seen(&self) -> Vec<String> {
        self.rec.lock().unwrap().clone()
    }
}

struct Front {
    shape: Shape,
    inner: u16,
    http: HttpClient,
    rec: Arc<Mutex<Vec<String>>>,
}

/// Hop-by-hop and framing headers: each side's transport writes its own.
fn hop(k: &[u8]) -> bool {
    matches!(
        gocompat::http::canonical_mime_header_key(k).as_slice(),
        b"Content-Length"
            | b"Transfer-Encoding"
            | b"Connection"
            | b"Keep-Alive"
            | b"Host"
            | b"Accept-Encoding"
            | b"Date"
    )
}

fn streamed() -> Reply {
    Reply::from(Answer {
        status: 0,
        ..Answer::default()
    })
}

impl HttpHandler for Front {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let (b, _) = read_all(body).await;
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
            let method = String::from_utf8_lossy(&req.method).into_owned();
            let mut desc = method.clone();
            if let Some(m) = v["method"].as_str() {
                desc = format!("{desc} {m}");
                if let Some(n) = v["params"]["name"].as_str() {
                    desc = format!("{desc} {n}");
                }
            }
            self.rec.lock().unwrap().push(desc);
            if v["method"] == "tools/call" && v["params"]["name"] == "big" {
                let id = v["id"].to_string();
                let fill = "r".repeat(256 << 10);
                let mut w = body.writer();
                let note = r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"x"}}"#;
                let out = match self.shape {
                    Shape::Json => {
                        w.header().set(b"Content-Type", b"application/json");
                        format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"{fill}"#
                        )
                    }
                    Shape::Sse => {
                        w.header().set(b"Content-Type", b"text/event-stream");
                        format!("data: {note}\n\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{fill}")
                    }
                    Shape::SseIds => {
                        w.header().set(b"Content-Type", b"text/event-stream");
                        format!("id: e1\ndata: {note}\n\nid: e2\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{fill}")
                    }
                };
                w.write_header(200).await;
                let _ = w.write(out.as_bytes()).await;
                let _ = w.flush().await;
                tokio::select! {
                    () = req.client_gone() => {
                        self.rec.lock().unwrap().push("(big stream closed by the gate)".to_string());
                    }
                    () = tokio::time::sleep(Duration::from_secs(8)) => {
                        self.rec.lock().unwrap().push("(big stream timed out)".to_string());
                    }
                }
                return streamed();
            }
            // Everything else: the SDK companion behind, streamed back.
            let m: &'static str = match method.as_str() {
                "GET" => "GET",
                "DELETE" => "DELETE",
                _ => "POST",
            };
            let url =
                gocompat::url::parse(format!("http://127.0.0.1:{}/mcp", self.inner).as_bytes())
                    .unwrap();
            let mut header = Header::new();
            let mut secret_header = Vec::new();
            for (k, vs) in req.header.iter().filter(|(k, _)| !hop(k)) {
                let ck = gocompat::http::canonical_mime_header_key(k);
                if let Some(&sk) = goclient::SECRET_HEADER_KEYS
                    .iter()
                    .find(|s| **s == ck.as_slice())
                {
                    for v in vs {
                        secret_header.push(goclient::SecretHeader::new(sk, v));
                    }
                    continue;
                }
                header.insert_raw(k.clone(), vs.clone());
            }
            let out = goclient::Request {
                method: m,
                url,
                host: format!("127.0.0.1:{}", self.inner).into_bytes(),
                header,
                secret_header,
                body: if b.is_empty() {
                    goclient::Body::None
                } else {
                    goclient::Body::InMemory(Zeroizing::new(b.to_vec()))
                },
            };
            let Ok(mut resp) = RoundTrip::round_trip(&self.http, m, out, None).await else {
                self.rec
                    .lock()
                    .unwrap()
                    .push(format!("(proxy failed: {method})"));
                return Reply::from(Answer {
                    status: 502,
                    ..Answer::default()
                });
            };
            let mut w = body.writer();
            for (k, vs) in resp.header.iter().filter(|(k, _)| !hop(k)) {
                w.header().insert_raw(k.clone(), vs.clone());
            }
            w.write_header(resp.status).await;
            while let Ok(Some(c)) = resp.body.next_chunk(None).await {
                if w.write(&c).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
            }
            streamed()
        })
    }
}

/// A cut companion speaking `version`, its big answer of `shape`.
pub async fn start(version: &str, shape: Shape) -> Cut {
    let inner = fake_companion::start(&[version], |_, s| {
        s.add_tool(tool("big"), None).unwrap();
        // `slow`: a healthy call still running while another is refused.
        let h: ToolHandler = Arc::new(|_ctx, _req| -> BoxFuture<_> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(800)).await;
                Ok(text_result("ok slow"))
            })
        });
        s.add_tool(tool("slow"), Some(h)).unwrap();
    })
    .await;
    let rec: Arc<Mutex<Vec<String>>> = Arc::default();
    let front = Front {
        shape,
        inner: inner.port,
        http: HttpClient::new(ClientConfig {
            name: "cut",
            service: "MCP",
            dial_timeout: Duration::from_secs(2),
            disable_compression: true,
            ..ClientConfig::default()
        }),
        rec: rec.clone(),
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let _ = http_server::serve(ln, Arc::new(front), HttpOptions::default()).await;
    });
    Cut {
        port,
        rec,
        _inner: inner,
        task,
    }
}
