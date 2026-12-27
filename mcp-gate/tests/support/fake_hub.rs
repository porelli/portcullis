//! A fake Hub (the gate tests' `httptest` Hub): `POST
//! /internal/credentials` answered by a script, every request recorded
//! (path, body, whether the gate's secret came with it), and a hook run
//! after each answer (a test publishes the minted credential's snapshot
//! there). Paired with the real `hubapi::Client` and `HubMinter`.

use std::sync::{Arc, Mutex};

use tokio::net::TcpListener;
use zeroize::Zeroizing;

use gocompat::http::server::{
    self as http_server, read_all, Body, Handler as HttpHandler, HandlerFuture, Request,
    ServerOptions as HttpOptions,
};
use gocompat::http::Answer;
use mcp_gate::hubapi;
use mcp_gate::secret::Secret;

/// The gate's Hub secret in these tests (a fixture).
pub const HUB_SECRET: &str = "RDSECRET31-hub-secret-for-the-fake-hub-0123456789";

/// The answer to one request: (status, JSON body).
pub type Script = Box<dyn Fn(&str, &[u8]) -> (u16, String) + Send + Sync>;

#[derive(Default)]
pub struct Seen {
    /// (path, body, X-Portcullis-Mcp-Secret was the gate's secret).
    pub requests: Mutex<Vec<(String, Vec<u8>, bool)>>,
}

/// The hook run after every answer.
type After = Arc<Mutex<Option<Box<dyn Fn() + Send + Sync>>>>;

pub struct FakeHub {
    pub port: u16,
    pub seen: Arc<Seen>,
    script: Arc<Mutex<Script>>,
    after: After,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeHub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Serve {
    seen: Arc<Seen>,
    script: Arc<Mutex<Script>>,
    after: After,
}

impl HttpHandler for Serve {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let (b, _) = read_all(body).await;
            let path = String::from_utf8_lossy(&req.url.path).into_owned();
            let authed = req.header.get(b"X-Portcullis-Mcp-Secret") == HUB_SECRET.as_bytes();
            self.seen
                .requests
                .lock()
                .unwrap()
                .push((path.clone(), b.to_vec(), authed));
            let (status, out) = (self.script.lock().unwrap())(&path, &b);
            if let Some(f) = self.after.lock().unwrap().as_ref() {
                f();
            }
            let mut a = Answer {
                status,
                ..Answer::default()
            };
            a.header.set(b"Content-Type", b"application/json");
            a.body.write(out.as_bytes());
            a.into()
        })
    }
}

impl FakeHub {
    /// A Hub answering every request 200 `{}` until [`Self::set`].
    pub async fn start() -> FakeHub {
        let seen = Arc::new(Seen::default());
        let script: Arc<Mutex<Script>> =
            Arc::new(Mutex::new(Box::new(|_, _| (200, "{}".to_string()))));
        let after: After = Arc::default();
        let serve = Serve {
            seen: seen.clone(),
            script: script.clone(),
            after: after.clone(),
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let _ = http_server::serve(ln, Arc::new(serve), HttpOptions::default()).await;
        });
        FakeHub {
            port,
            seen,
            script,
            after,
            task,
        }
    }

    pub fn set(&self, f: impl Fn(&str, &[u8]) -> (u16, String) + Send + Sync + 'static) {
        *self.script.lock().unwrap() = Box::new(f);
    }

    /// Run `f` after every answer.
    pub fn after(&self, f: impl Fn() + Send + Sync + 'static) {
        *self.after.lock().unwrap() = Some(Box::new(f));
    }

    /// The gate's real Hub client for this fake.
    pub fn client(&self) -> hubapi::Client {
        hubapi::Client::new(
            &format!("http://127.0.0.1:{}", self.port),
            &Secret::new(Zeroizing::new(HUB_SECRET.to_string())),
        )
        .expect("the fake Hub's URL")
    }

    pub fn requests(&self) -> Vec<(String, Vec<u8>, bool)> {
        self.seen.requests.lock().unwrap().clone()
    }
}
