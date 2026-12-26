//! Shared helpers of the bridge tests: snapshots from the oracle's
//! identity vectors, a raw recording upstream, a routing base round trip
//! (the oracle's DialContext: every dial reaches the recording server, the
//! wire bytes unchanged) and a scripted minter.

#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::Instant;
use zeroize::Zeroizing;

use gocompat::gotime::Time;
use gocompat::http::client::{self as goclient, Client as HttpClient, ClientConfig};
use mcp_gate::bridge::identity::{MintError, Minter, SnapshotSource};
use mcp_gate::config::{self, Cred, CredKey, Snapshot};
use mcp_gate::mcpsdk::streamable_client::{BoxFuture, RoundTrip, RtError, RtResponse};
use mcp_gate::secret::Secret;

/// The oracle's `obJSONResp`.
pub const JSON_RESP: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: up=1; Path=/\r\nSet-Cookie2: x=1\r\nX-Up: 1\r\nContent-Length: 2\r\n\r\n{}";

/// `obSnap.build`: None = Go's nil snapshot.
pub fn build_snapshot(s: &Value) -> Option<Arc<Snapshot>> {
    if s.get("nil").and_then(Value::as_bool).unwrap_or(false) {
        return None;
    }
    if s.get("err").and_then(Value::as_bool).unwrap_or(false) {
        return Some(Arc::new(Snapshot {
            err: Some("broken".to_string()),
            ..Snapshot::default()
        }));
    }
    let mut sn = Snapshot {
        off: s.get("off").and_then(Value::as_bool).unwrap_or(false),
        ..Snapshot::default()
    };
    if let Some(f) = s.get("file").and_then(Value::as_str) {
        sn.file = Some(config::parse_gate(f.as_bytes()).expect("snapshot file"));
    }
    for c in s
        .get("creds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        sn.creds.insert(
            CredKey {
                instance: c["instance"].as_str().unwrap().to_string(),
                companion: c["companion"].as_str().unwrap().to_string(),
                user: c["user"].as_str().unwrap().to_string(),
            },
            Cred {
                id: c["id"].as_str().unwrap().to_string(),
                minted_at: Time::from_unix(0, 0),
                secret: Secret::new(Zeroizing::new(c["secret"].as_str().unwrap().to_string())),
            },
        );
    }
    if let Some(m) = s.get("secrets").and_then(Value::as_object) {
        for (k, v) in m {
            sn.secrets.insert(
                k.clone(),
                Secret::new(Zeroizing::new(v.as_str().unwrap().to_string())),
            );
        }
    }
    if let Some(a) = s.get("attrs").and_then(Value::as_str) {
        let log: config::Log = Arc::new(|_: &str| {});
        sn.attrs = Some(config::parse_attributes(a.as_bytes(), &log).expect("attributes"));
    }
    Some(Arc::new(sn))
}

/// A switchable snapshot source (the oracle's `get` / `set`).
#[derive(Clone)]
pub struct Snaps {
    all: Arc<BTreeMap<String, Option<Arc<Snapshot>>>>,
    cur: Arc<Mutex<Option<Arc<Snapshot>>>>,
}

impl Snaps {
    pub fn new(snaps: &Value) -> Snaps {
        let all: BTreeMap<String, Option<Arc<Snapshot>>> = snaps
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), build_snapshot(v)))
            .collect();
        let cur = all["base"].clone();
        Snaps {
            all: Arc::new(all),
            cur: Arc::new(Mutex::new(cur)),
        }
    }

    pub fn of(sn: Snapshot) -> Snaps {
        let s = Some(Arc::new(sn));
        let mut all = BTreeMap::new();
        all.insert("base".to_string(), s.clone());
        Snaps {
            all: Arc::new(all),
            cur: Arc::new(Mutex::new(s)),
        }
    }

    pub fn set(&self, name: &str) {
        *self.cur.lock().unwrap() = self.all[name].clone();
    }

    pub fn put(&self, sn: Snapshot) {
        *self.cur.lock().unwrap() = Some(Arc::new(sn));
    }

    pub fn get(&self) -> Option<Arc<Snapshot>> {
        self.cur.lock().unwrap().clone()
    }

    pub fn source(&self) -> SnapshotSource {
        let s = self.clone();
        Arc::new(move || s.get())
    }
}

/// The raw recording upstream (`obUpstream`): every request's bytes, and
/// one scripted answer for each.
pub struct Upstream {
    pub port: u16,
    pub resp: Arc<Mutex<String>>,
    pub reqs: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    pub async fn start() -> Upstream {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let resp = Arc::new(Mutex::new(JSON_RESP.to_string()));
        let reqs = Arc::new(Mutex::new(Vec::new()));
        let (r1, q1) = (resp.clone(), reqs.clone());
        tokio::spawn(async move {
            loop {
                let Ok((c, _)) = ln.accept().await else {
                    return;
                };
                let (r2, q2) = (r1.clone(), q1.clone());
                tokio::spawn(async move { serve(c, r2, q2).await });
            }
        });
        Upstream { port, resp, reqs }
    }

    pub fn count(&self) -> usize {
        self.reqs.lock().unwrap().len()
    }
}

async fn serve(c: tokio::net::TcpStream, resp: Arc<Mutex<String>>, reqs: Arc<Mutex<Vec<String>>>) {
    let (rd, mut wr) = c.into_split();
    let mut rd = BufReader::new(rd);
    loop {
        let mut raw = Vec::new();
        let mut cl = 0usize;
        loop {
            let mut line = Vec::new();
            match rd.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            raw.extend_from_slice(&line);
            let l = String::from_utf8_lossy(&line).to_ascii_lowercase();
            if let Some(v) = l.strip_prefix("content-length:") {
                cl = v.trim().parse().unwrap_or(0);
            }
            if line == b"\r\n" || line == b"\n" {
                break;
            }
        }
        let mut body = vec![0u8; cl];
        if rd.read_exact(&mut body).await.is_err() {
            return;
        }
        raw.extend_from_slice(&body);
        let answer = {
            reqs.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&raw).into_owned());
            resp.lock().unwrap().clone()
        };
        if wr.write_all(answer.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// The oracle's base transport: Go's `http.Transport` with a DialContext
/// to the recording server. Here the URL's host is swapped for the
/// server's address and `Host` set to the original one, so the bytes on
/// the wire are those of a dial to the URL's own host.
pub struct Route {
    pub http: HttpClient,
    pub port: u16,
    pub sent: AtomicUsize,
}

impl Route {
    pub fn new(port: u16) -> Arc<Route> {
        Arc::new(Route {
            http: HttpClient::new(ClientConfig {
                name: "mcp-gate",
                service: "MCP",
                dial_timeout: Duration::from_secs(2),
                disable_compression: true,
                ..ClientConfig::default()
            }),
            port,
            sent: AtomicUsize::new(0),
        })
    }
}

impl RoundTrip for Route {
    fn round_trip(
        &self,
        method: &'static str,
        mut req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        self.sent.fetch_add(1, Ordering::SeqCst);
        if req.host.is_empty() {
            req.host = req.url.host.clone();
        }
        req.url.host = format!("127.0.0.1:{}", self.port).into_bytes();
        RoundTrip::round_trip(&self.http, method, req, deadline)
    }
}

/// Go's url.Error text without its `Op "URL": ` prefix (the URL here is
/// the routed one).
pub fn strip_url_error(s: &str) -> String {
    for op in ["Post", "Get", "Delete", "Put"] {
        if let Some(rest) = s.strip_prefix(&format!("{op} \"")) {
            if let Some(i) = rest.find("\": ") {
                return rest[i + 3..].to_string();
            }
        }
    }
    s.to_string()
}

/// The scripted minter (`obMinter`).
pub struct ScriptMinter {
    pub kind: String,
    pub snaps: Snaps,
    pub calls: AtomicUsize,
}

impl Minter for ScriptMinter {
    fn mint(
        &self,
        _: &str,
        _: &str,
        deadline: Instant,
    ) -> BoxFuture<'static, Result<(), MintError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let snaps = self.snaps.clone();
        let kind = self.kind.clone();
        Box::pin(async move {
            match kind.as_str() {
                "ok_appear" => {
                    snaps.set("minted");
                    Ok(())
                }
                "ok_late" => {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        snaps.set("minted");
                    });
                    Ok(())
                }
                "ok_never" => Ok(()),
                "no_account" => Err(MintError::NoAccount),
                "mint_failed" => Err(MintError::MintFailed),
                "not_allowed" => Err(MintError::NotAllowed),
                "rate_limited" => Err(MintError::RateLimited),
                "block" => {
                    tokio::time::sleep_until(deadline).await;
                    Err(MintError::Other(
                        "hub unavailable: context deadline exceeded".into(),
                    ))
                }
                _ => Err(MintError::Other("dial tcp: connection refused".into())),
            }
        })
    }
}

/// A method name as the client's `&'static str`.
pub fn method(m: &str) -> &'static str {
    match m {
        "POST" => "POST",
        "GET" => "GET",
        "DELETE" => "DELETE",
        "PUT" => "PUT",
        _ => panic!("method {m}"),
    }
}
