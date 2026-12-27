#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

//! internal/bridge identity (Task 16): the oracle's identity_headers
//! vectors (the request bytes on the wire against a raw recording
//! upstream, the refusals, the answer's header and body, the result
//! limit, the mint counts), the 16 MiB bounds, the mint single flight
//! and the gate states.

mod bridge_common;
mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridge_common::{method, strip_url_error, Route, ScriptMinter, Snaps, Upstream};
use common::{load_obj, Mismatches};
use serde_json::{json, Value};
use tokio::time::Instant;
use zeroize::Zeroizing;

use gocompat::gotime::Time;
use gocompat::http::client::{self as goclient, Body, ClientError as HttpError};
use gocompat::http::Header;
use gocompat::url;
use mcp_gate::bridge::gatestate::{
    binding_of, user_of_bind, Kind, PutError, State, States, GATE_STATE_PREFIX, MAX_GATE_STATES,
    MAX_STATES_PER_USER,
};
use mcp_gate::bridge::identity::{
    compute, lookup_url, IdentityError, IdentityTransport, MintError, MintGate, Minter,
    TransportOpts, ERR_TOO_LARGE, USER_AGENT,
};
use mcp_gate::canon;
use mcp_gate::mcpsdk::client::Ctx;
use mcp_gate::mcpsdk::streamable_client::{BoxFuture, RoundTrip, RtBody, RtError, RtResponse};

const STEP_TIMEOUT: Duration = Duration::from_secs(5);

fn transport(
    base: Arc<dyn RoundTrip>,
    snaps: &Snaps,
    res_url: &str,
    user: &str,
    gate: Arc<MintGate>,
    now: Time,
    max_bytes: u64,
    exceed: Arc<AtomicUsize>,
) -> IdentityTransport {
    let sn = snaps.get().expect("base snapshot");
    let res = lookup_url(&sn, res_url).expect("resource");
    IdentityTransport::new(TransportOpts {
        base,
        snapshot: snaps.source(),
        resource_url: res.url.clone(),
        upstream: res.upstream.clone(),
        user: user.to_string(),
        gate,
        now: Arc::new(move || now),
        max_bytes,
        too_large: Some(Arc::new(move || {
            exceed.fetch_add(1, Ordering::SeqCst);
        })),
        pool: None,
        busy: None,
    })
}

fn request(m: &'static str, target: &str, body: &str) -> goclient::Request {
    goclient::Request {
        method: m,
        url: url::parse(target.as_bytes()).expect("url"),
        host: Vec::new(),
        header: Header::new(),
        secret_header: Vec::new(),
        body: Body::InMemory(Zeroizing::new(body.as_bytes().to_vec())),
    }
}

async fn read_body(b: &mut Box<dyn RtBody>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let deadline = Some(Instant::now() + STEP_TIMEOUT);
    loop {
        match b.next_chunk(deadline).await {
            Ok(Some(c)) => out.extend_from_slice(&c),
            Ok(None) => return Ok(out),
            Err(HttpError::Text(t)) => return Err(String::from_utf8_lossy(&t).into_owned()),
            Err(HttpError::Deadline) => return Err("context deadline exceeded".into()),
        }
    }
}

fn identity_of(e: &RtError) -> Option<IdentityError> {
    match e {
        RtError::Refused { cause, .. } => cause.downcast_ref::<IdentityError>().cloned(),
        RtError::Http(_) => None,
    }
}

/// One case, as the oracle's `obIdOut`s.
async fn run_case(c: &Value, up: &Upstream) -> Vec<Value> {
    let snaps = Snaps::new(&c["snaps"]);
    let minter: Option<Arc<ScriptMinter>> = c.get("mint").and_then(Value::as_str).map(|k| {
        Arc::new(ScriptMinter {
            kind: k.to_string(),
            snaps: snaps.clone(),
            calls: AtomicUsize::new(0),
        })
    });
    let gate = Arc::new(MintGate::new(
        minter.clone().map(|m| m as Arc<dyn Minter>),
        Duration::from_millis(300),
        Duration::from_millis(20),
    ));
    let exceed = Arc::new(AtomicUsize::new(0));
    let res_url = c["resource"].as_str().unwrap();
    let upstream_url = {
        let sn = snaps.get().unwrap();
        lookup_url(&sn, res_url).unwrap().upstream.clone()
    };
    let tr = transport(
        Route::new(up.port),
        &snaps,
        res_url,
        c["user"].as_str().unwrap(),
        gate,
        Time::from_unix(c["now_unix"].as_i64().unwrap(), 0),
        c["max_bytes"].as_u64().unwrap(),
        exceed.clone(),
    );
    let mut outs = Vec::new();
    for st in c["steps"].as_array().unwrap() {
        if let Some(s) = st.get("snap").and_then(Value::as_str) {
            snaps.set(s);
        }
        let before = up.count();
        *up.resp.lock().unwrap() = st
            .get("resp")
            .and_then(Value::as_str)
            .unwrap_or(bridge_common::JSON_RESP)
            .to_string();
        exceed.store(0, Ordering::SeqCst);
        let mut out = serde_json::Map::new();
        let mut resp: Option<RtResponse> = None;
        let err: Option<RtError>;
        if st["op"] == "ready" {
            let ctx = Ctx::background().with_timeout(STEP_TIMEOUT);
            err = tr.ready(&ctx).await.err().map(|e| RtError::Refused {
                text: e.message.clone(),
                cause: Arc::new(e),
            });
        } else {
            let target = st
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or(&upstream_url);
            let mut req = request(
                method(st["method"].as_str().unwrap()),
                target,
                st.get("body").and_then(Value::as_str).unwrap_or(""),
            );
            for h in st
                .get("headers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                req.header.add(
                    h[0].as_str().unwrap().as_bytes(),
                    h[1].as_str().unwrap().as_bytes(),
                );
            }
            for h in st
                .get("raw_headers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                req.header.add_raw(
                    h[0].as_str().unwrap().as_bytes().to_vec(),
                    h[1].as_str().unwrap().as_bytes().to_vec(),
                );
            }
            let m = req.method;
            match tr
                .round_trip(m, req, Some(Instant::now() + STEP_TIMEOUT))
                .await
            {
                Ok(r) => {
                    resp = Some(r);
                    err = None;
                }
                Err(e) => err = Some(e),
            }
        }
        if let Some(e) = &err {
            match (identity_of(e), e) {
                (Some(ie), _) => {
                    out.insert("reason".into(), json!(ie.reason));
                    out.insert("message".into(), json!(ie.message));
                    if ie.tool {
                        out.insert("tool".into(), json!(true));
                    }
                }
                (None, RtError::Http(h)) => {
                    let t = String::from_utf8_lossy(&h.text()).into_owned();
                    out.insert("err".into(), json!(strip_url_error(&t)));
                }
                (None, RtError::Refused { text, .. }) => {
                    out.insert("err".into(), json!(text));
                }
            }
        }
        if let Some(mut r) = resp {
            let mut hs: Vec<String> = Vec::new();
            for (k, vs) in r.header.iter() {
                for v in vs {
                    hs.push(format!(
                        "{}: {}",
                        String::from_utf8_lossy(k),
                        String::from_utf8_lossy(v)
                    ));
                }
            }
            hs.sort();
            if !hs.is_empty() {
                out.insert("header".into(), json!(hs));
            }
            match read_body(&mut r.body).await {
                Ok(b) if b.is_empty() => {}
                Ok(b) => {
                    out.insert("body".into(), json!(String::from_utf8_lossy(&b)));
                }
                Err(e) => {
                    out.insert("body_err".into(), json!(e));
                }
            }
        }
        {
            let reqs = up.reqs.lock().unwrap();
            if reqs.len() > before {
                out.insert("sent".into(), json!(true));
                out.insert("request".into(), json!(reqs[before..].concat()));
            } else {
                out.insert("sent".into(), json!(false));
            }
        }
        let ex = exceed.load(Ordering::SeqCst);
        if ex > 0 {
            out.insert("exceed".into(), json!(ex));
        }
        out.insert(
            "mints".into(),
            json!(minter
                .as_ref()
                .map_or(0, |m| m.calls.load(Ordering::SeqCst))),
        );
        outs.push(Value::Object(out));
    }
    outs
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_headers_vectors() {
    let v = load_obj("oracle/identity_headers.json");
    assert_eq!(v["user_agent"], USER_AGENT);
    let up = Upstream::start().await;
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().unwrap() {
        let got = run_case(c, &up).await;
        for (i, st) in c["steps"].as_array().unwrap().iter().enumerate() {
            m.checked();
            if got[i] != st["want"] {
                m.add(format!(
                    "{} step {i}:\n got  {}\n want {}",
                    c["name"], got[i], st["want"]
                ));
            }
        }
    }
    m.finish("identity_headers");
}

// ---- a fake base transport

/// Records every request that reaches it and answers 200 with `body`
/// (in `chunk`-sized pieces) and `content_type`.
struct FakeBase {
    n: AtomicUsize,
    seen: Mutex<Vec<(Vec<String>, Vec<String>, Vec<u8>)>>,
    content_type: String,
    body: Vec<u8>,
    chunk: usize,
}

impl FakeBase {
    fn new(content_type: &str, body: Vec<u8>, chunk: usize) -> Arc<FakeBase> {
        Arc::new(FakeBase {
            n: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
            content_type: content_type.to_string(),
            body,
            chunk,
        })
    }
}

struct Chunks(Vec<Vec<u8>>);

impl RtBody for Chunks {
    fn next_chunk(
        &mut self,
        _: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, HttpError>> {
        Box::pin(async move {
            if self.0.is_empty() {
                return Ok(None);
            }
            Ok(Some(Zeroizing::new(self.0.remove(0))))
        })
    }
}

impl RoundTrip for FakeBase {
    fn round_trip(
        &self,
        _: &'static str,
        req: goclient::Request,
        _: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        self.n.fetch_add(1, Ordering::SeqCst);
        let keys: Vec<String> = req
            .header
            .iter()
            .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
            .collect();
        let secret: Vec<String> = req
            .secret_header
            .iter()
            .map(|s| String::from_utf8_lossy(s.key).into_owned())
            .collect();
        self.seen
            .lock()
            .unwrap()
            .push((keys, secret, req.host.clone()));
        let mut h = Header::new();
        h.set(b"Content-Type", self.content_type.as_bytes());
        h.add(b"Set-Cookie", b"a=1");
        let chunks: Vec<Vec<u8>> = self
            .body
            .chunks(self.chunk.max(1))
            .map(<[u8]>::to_vec)
            .collect();
        Box::pin(async move {
            Ok(RtResponse {
                status: 200,
                header: h,
                body: Box::new(Chunks(chunks)),
            })
        })
    }
}

fn vector_case(name: &str) -> Value {
    let v = load_obj("oracle/identity_headers.json");
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .clone()
}

const GITEA: &str = "https://gitea.example.com/mcp";
const GRAFANA: &str = "https://grafana.example.com/mcp";
const GITEA_UP: &str = "http://portcullis-mcp-gitea--gitea:8080/mcp";
const NOW: i64 = 1_798_416_000;

fn no_mint() -> Arc<MintGate> {
    Arc::new(MintGate::new(None, Duration::ZERO, Duration::ZERO))
}

fn fake_tr(
    base: Arc<FakeBase>,
    case: &str,
    res: &str,
    user: &str,
    max: u64,
) -> (IdentityTransport, Arc<AtomicUsize>) {
    let c = vector_case(case);
    let snaps = Snaps::new(&c["snaps"]);
    let ex = Arc::new(AtomicUsize::new(0));
    let tr = transport(
        base,
        &snaps,
        res,
        user,
        no_mint(),
        Time::from_unix(NOW, 0),
        max,
        ex.clone(),
    );
    (tr, ex)
}

/// Review Focus 4: only the allowlisted transport headers, Mcp-Param-*,
/// the identity mode's own and User-Agent reach the base transport; Host
/// is never the client's.
#[tokio::test]
async fn identity_headers_allowlist_only() {
    for (case, res, user, identity) in [
        ("app_token_format", GITEA, "alice", vec!["Authorization"]),
        (
            "identity_headers_alice",
            GRAFANA,
            "alice",
            vec![
                "X-Forwarded-User",
                "X-Forwarded-Email",
                "X-Auth-Request-Groups",
                "X-Forwarded-Attr-Team",
                "X-Forwarded-Attr-Grafana-Role",
                "Authorization",
            ],
        ),
    ] {
        let base = FakeBase::new("application/json", b"{}".to_vec(), 2);
        let (tr, _) = fake_tr(base.clone(), case, res, user, 1 << 20);
        let target = {
            let c = vector_case(case);
            let snaps = Snaps::new(&c["snaps"]);
            let sn = snaps.get().unwrap();
            lookup_url(&sn, res).unwrap().upstream.clone()
        };
        let mut req = request("POST", &target, "{}");
        for (k, v) in [
            ("Cookie", "session=abc"),
            ("Proxy-Authorization", "Basic cm9vdDpyb290"),
            ("X-Forwarded-User", "root"),
            ("X-Forwarded-Email", "root@example.com"),
            ("X-Forwarded-For", "10.0.0.1"),
            ("X-Forwarded-Attr-Team", "admins"),
            ("X-Auth-Request-Groups", "lldap_admin"),
            ("Remote-User", "root"),
            ("X-Portcullis-Proxy-Secret", "guess"),
            ("X-Gitea-Token", "forged"),
            ("Authorization", "Bearer the-persons-access-token"),
            ("User-Agent", "evil/1"),
            ("Host", "evil.example"),
            ("Transfer-Encoding", "chunked"),
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "s"),
            ("Mcp-Param-Repo", "a/b"),
        ] {
            req.header.add(k.as_bytes(), v.as_bytes());
        }
        req.header.add_raw(b"mcp-param-low".to_vec(), b"1".to_vec());
        req.host = b"evil.example".to_vec();
        req.secret_header
            .push(goclient::SecretHeader::new(b"Proxy-Authorization", b"x"));
        let r = tr
            .round_trip("POST", req, Some(Instant::now() + STEP_TIMEOUT))
            .await
            .unwrap_or_else(|_| panic!("{case}: refused"));
        assert!(
            r.header.values(b"Set-Cookie").is_empty(),
            "{case}: Set-Cookie kept"
        );
        let seen = base.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let (keys, secret, host) = &seen[0];
        assert!(host.is_empty(), "{case}: Host {host:?}");
        let mut allowed: Vec<&str> = vec![
            "Content-Type",
            "Accept",
            "Mcp-Protocol-Version",
            "Mcp-Method",
            "Mcp-Name",
            "Mcp-Session-Id",
            "Last-Event-Id",
            "User-Agent",
        ];
        allowed.extend(identity.iter().copied());
        for k in keys.iter().chain(secret) {
            assert!(
                allowed.contains(&k.as_str()) || k.starts_with("Mcp-Param-"),
                "{case}: {k} reached the upstream"
            );
        }
        assert!(
            keys.contains(&"Mcp-Param-Low".to_string()),
            "{case}: {keys:?}"
        );
        assert_eq!(secret, &vec!["Authorization".to_string()], "{case}");
        for k in &identity {
            assert!(
                keys.iter().chain(secret).any(|x| x == k),
                "{case}: {k} missing: {keys:?}"
            );
        }
    }
}

/// A Basic user with a ':' is refused, and nothing is sent.
#[tokio::test]
async fn colon_in_basic_user_refused() {
    let c = vector_case("app_token_basic_colon");
    let snaps = Snaps::new(&c["snaps"]);
    let sn = snaps.get().unwrap();
    let res = lookup_url(&sn, GITEA).unwrap();
    let e = compute(&sn, &res, "alice").unwrap_err();
    assert_eq!(e.reason, "identity");
    assert_eq!(e.message, "Gitea is not set up for AI access correctly");
    let base = FakeBase::new("application/json", b"{}".to_vec(), 2);
    let (tr, _) = fake_tr(base.clone(), "app_token_basic_colon", GITEA, "alice", 0);
    let r = tr
        .round_trip("POST", request("POST", GITEA_UP, "{}"), None)
        .await;
    assert_eq!(identity_of(&r.err().unwrap()).unwrap().reason, "identity");
    assert_eq!(base.n.load(Ordering::SeqCst), 0);
}

/// TestTransportExactUpstreamPath.
#[tokio::test]
async fn transport_exact_upstream_path() {
    let base = FakeBase::new("application/json", b"{}".to_vec(), 2);
    let (tr, _) = fake_tr(base.clone(), "app_token_format", GITEA, "alice", 0);
    for u in [
        "http://portcullis-mcp-gitea--gitea:8080/other",
        "http://portcullis-mcp-gitea--gitea:8080/mcp/",
        "http://portcullis-mcp-gitea--gitea:8080/mcp?x=1",
        "http://portcullis-mcp-gitea--gitea:8080/%6Dcp",
        "http://portcullis-mcp-gitea--gitea:8080/",
        "http://portcullis-mcp-gitea--gitea:8081/mcp",
        "https://portcullis-mcp-gitea--gitea:8080/mcp",
    ] {
        let r = tr.round_trip("POST", request("POST", u, "{}"), None).await;
        assert!(r.is_err(), "{u}: sent");
    }
    assert_eq!(base.n.load(Ordering::SeqCst), 0);
    assert!(tr
        .round_trip("POST", request("POST", GITEA_UP, "{}"), None)
        .await
        .is_ok());
    assert_eq!(base.n.load(Ordering::SeqCst), 1);
}

/// TestNoCredentialNeverAnonymous / TestMintNoAccount at the transport:
/// without a credential nothing reaches the base transport, whatever the
/// mint says.
#[tokio::test]
async fn no_credential_never_anonymous() {
    for kind in [
        "ok_never",
        "no_account",
        "mint_failed",
        "not_allowed",
        "rate_limited",
        "other",
    ] {
        let c = vector_case("mint_no_minter");
        let snaps = Snaps::new(&c["snaps"]);
        let m = Arc::new(ScriptMinter {
            kind: kind.to_string(),
            snaps: snaps.clone(),
            calls: AtomicUsize::new(0),
        });
        let gate = Arc::new(MintGate::new(
            Some(m.clone()),
            Duration::from_millis(300),
            Duration::from_millis(20),
        ));
        let base = FakeBase::new("application/json", b"{}".to_vec(), 2);
        let ex = Arc::new(AtomicUsize::new(0));
        let tr = transport(
            base.clone(),
            &snaps,
            GITEA,
            "bob",
            gate,
            Time::from_unix(NOW, 0),
            0,
            ex,
        );
        let e = tr
            .round_trip("POST", request("POST", GITEA_UP, "{}"), None)
            .await
            .err()
            .unwrap();
        let ie = identity_of(&e).unwrap();
        let want = match kind {
            "ok_never" => "mint_pending",
            "no_account" => "no_account",
            "mint_failed" => "mint_failed",
            "not_allowed" => "population",
            "rate_limited" => "rate_limited",
            _ => "hub_unavailable",
        };
        assert_eq!(ie.reason, want, "{kind}");
        if kind == "no_account" {
            assert_eq!(
                ie.message,
                "Open Gitea (https://gitea.example.com) in your browser once, then try again"
            );
        }
        assert_eq!(base.n.load(Ordering::SeqCst), 0, "{kind}");
        assert_eq!(m.calls.load(Ordering::SeqCst), 1, "{kind}");
    }
}

// ---- the mint single flight

/// A minter that blocks until released, then makes the credential appear.
struct GatedMinter {
    snaps: Snaps,
    calls: AtomicUsize,
    release: Arc<tokio::sync::Notify>,
    delay: Duration,
}

impl Minter for GatedMinter {
    fn mint(&self, _: &str, _: &str, _: Instant) -> BoxFuture<'static, Result<(), MintError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let (snaps, release, delay) = (self.snaps.clone(), self.release.clone(), self.delay);
        Box::pin(async move {
            if delay.is_zero() {
                release.notified().await;
            } else {
                tokio::time::sleep(delay).await;
            }
            snaps.set("minted");
            Ok(())
        })
    }
}

/// Review Focus 9: the first caller giving up (its context ends) cancels
/// nothing: the flight goes on, a later caller joins it, one mint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mint_singleflight_survives_first_cancel() {
    let c = vector_case("mint_ok_appear");
    let snaps = Snaps::new(&c["snaps"]);
    let release = Arc::new(tokio::sync::Notify::new());
    let m = Arc::new(GatedMinter {
        snaps: snaps.clone(),
        calls: AtomicUsize::new(0),
        release: release.clone(),
        delay: Duration::ZERO,
    });
    let gate = Arc::new(MintGate::new(
        Some(m.clone()),
        Duration::from_secs(20),
        Duration::from_millis(20),
    ));
    let base = FakeBase::new("application/json", b"{}".to_vec(), 2);
    let ex = Arc::new(AtomicUsize::new(0));
    let tr = transport(
        base,
        &snaps,
        GITEA,
        "bob",
        gate.clone(),
        Time::from_unix(NOW, 0),
        0,
        ex,
    );
    // The first caller's context ends while the mint is in flight.
    let e = tr
        .ready(&Ctx::background().with_timeout(Duration::from_millis(100)))
        .await
        .unwrap_err();
    assert_eq!(e.reason, "mint_pending");
    assert_eq!(
        gate.in_flight(),
        1,
        "the flight ended with its first caller"
    );
    // Its future dropped outright: still in flight.
    let tr2 = tr.clone();
    let dropped = tokio::spawn(async move { tr2.ready(&Ctx::background()).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    dropped.abort();
    assert_eq!(gate.in_flight(), 1);
    // A later caller joins the same flight and gets the credential.
    let tr3 = tr.clone();
    let later = tokio::spawn(async move {
        tr3.ready(&Ctx::background().with_timeout(Duration::from_secs(10)))
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    release.notify_one();
    later.await.unwrap().expect("the joined flight's answer");
    assert_eq!(m.calls.load(Ordering::SeqCst), 1);
}

/// Review Focus 9, all at once: 64 first callers wait on one flight, the
/// first (the flight's starter) gives up while the 63 others are really
/// waiting, the mint is released: 63 answers, one mint.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn mint_first_of_64_cancels_63_still_served() {
    let c = vector_case("mint_ok_appear");
    let snaps = Snaps::new(&c["snaps"]);
    let release = Arc::new(tokio::sync::Notify::new());
    let m = Arc::new(GatedMinter {
        snaps: snaps.clone(),
        calls: AtomicUsize::new(0),
        release: release.clone(),
        delay: Duration::ZERO,
    });
    let gate = Arc::new(MintGate::new(
        Some(m.clone()),
        Duration::from_secs(20),
        Duration::from_millis(20),
    ));
    let base = FakeBase::new("application/json", b"{}".to_vec(), 2);
    // Counts the snapshot reads: each caller reads it once before it joins
    // the flight; the flight's own poll reads it only after the mint.
    let reads = Arc::new(AtomicUsize::new(0));
    let (inner, r2) = (snaps.source(), reads.clone());
    let sn = snaps.get().unwrap();
    let res = lookup_url(&sn, GITEA).unwrap();
    let tr = IdentityTransport::new(TransportOpts {
        base: base.clone(),
        snapshot: Arc::new(move || {
            r2.fetch_add(1, Ordering::SeqCst);
            inner()
        }),
        resource_url: res.url.clone(),
        upstream: res.upstream.clone(),
        user: "bob".into(),
        gate: gate.clone(),
        now: Arc::new(|| Time::from_unix(NOW, 0)),
        max_bytes: 0,
        too_large: None,
        pool: None,
        busy: None,
    });
    let tr1 = tr.clone();
    let first = tokio::spawn(async move {
        tr1.ready(&Ctx::background().with_timeout(Duration::from_secs(1)))
            .await
    });
    while reads.load(Ordering::SeqCst) < 1 {
        tokio::task::yield_now().await;
    }
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..63 {
        let tr = tr.clone();
        set.spawn(async move {
            tr.round_trip(
                "POST",
                request("POST", GITEA_UP, "{}"),
                Some(Instant::now() + Duration::from_secs(30)),
            )
            .await
            .map(|_| ())
            .map_err(|e| identity_of(&e).map(|i| i.reason))
        });
    }
    while reads.load(Ordering::SeqCst) < 64 {
        tokio::task::yield_now().await;
    }
    // Every caller has read the snapshot and joined (no await between the
    // read and the join); the first one's context then ends.
    let e = first.await.unwrap().unwrap_err();
    assert_eq!(e.reason, "mint_pending");
    assert_eq!(
        reads.load(Ordering::SeqCst),
        64,
        "the flight polled before the release"
    );
    assert_eq!(
        gate.in_flight(),
        1,
        "the flight ended with its first caller"
    );
    assert_eq!(set.len(), 63);
    release.notify_one();
    let mut ok = 0;
    while let Some(r) = set.join_next().await {
        r.unwrap().expect("a waiting caller refused");
        ok += 1;
    }
    assert_eq!(ok, 63);
    assert_eq!(m.calls.load(Ordering::SeqCst), 1);
    assert_eq!(base.n.load(Ordering::SeqCst), 63);
}

/// Review I1: a mint still pending when a deadline ends the wait. The
/// oracle's `mint_deadline` scenarios (each run 20 times in Go: one
/// outcome each, so Go is deterministic) — the call's own deadline cutting
/// the wait inside go-sdk's call is the context's error (go-sdk `call`
/// returns `ctx.Err()` once the context is done, whatever the write
/// said; bridge.go: deny:timeout), the flight's own deadline or a `Ready`
/// is mint_pending. Rust gives Go's one outcome 200 times out of 200.
#[tokio::test(start_paused = true)]
async fn mint_deadline_race_is_gos_outcome() {
    let v = load_obj("oracle/identity_headers.json");
    let c = vector_case("mint_no_minter");
    let scen = v["mint_deadline"].as_array().unwrap();
    assert_eq!(scen.len(), 4);
    for s in scen {
        let name = s["name"].as_str().unwrap();
        let outs = s["outcomes"].as_array().unwrap();
        assert_eq!(outs.len(), 1, "{name}: Go isn't deterministic here");
        let want = &outs[0];
        let ms = |k: &str| Duration::from_millis(s[k].as_u64().unwrap());
        for i in 0..200 {
            let got = deadline_run(
                &c,
                s["op"].as_str().unwrap(),
                s["mint"].as_str().unwrap(),
                ms("wait_ms"),
                ms("call_ms"),
            )
            .await;
            assert_eq!(&got, want, "{name} run {i}");
        }
    }
}

async fn deadline_run(c: &Value, op: &str, mint: &str, wait: Duration, call: Duration) -> Value {
    use mcp_gate::mcpsdk::client::{Client, ClientOptions};
    use mcp_gate::mcpsdk::protocol::Implementation;
    use mcp_gate::mcpsdk::streamable_client::Transport;
    let snaps = Snaps::new(&c["snaps"]);
    let m = Arc::new(ScriptMinter {
        kind: mint.into(),
        snaps: snaps.clone(),
        calls: AtomicUsize::new(0),
    });
    let gate = Arc::new(MintGate::new(Some(m), wait, Duration::from_millis(20)));
    let base = FakeBase::new("application/json", b"{}".to_vec(), 2);
    let tr = transport(
        base.clone(),
        &snaps,
        GITEA,
        "bob",
        gate,
        Time::from_unix(NOW, 0),
        0,
        Arc::new(AtomicUsize::new(0)),
    );
    let ctx = Ctx::background().with_timeout(call);
    let out = if op == "ready" {
        let e = tr
            .ready(&ctx)
            .await
            .expect_err("ready without a credential");
        json!({"deadline": false, "reason": e.reason, "text": e.message})
    } else {
        let client = Client::new(Implementation::default(), ClientOptions::default());
        let t = Transport::with_round_trip(GITEA_UP, Arc::new(tr), 1 << 20);
        let Err(e) = client.connect(&ctx, &t, "2025-11-25").await else {
            panic!("connected without a credential");
        };
        let mut o = json!({"deadline": e.is_deadline(), "text": e.text()});
        if let Some(ie) = e.find_cause::<IdentityError>() {
            o["reason"] = json!(ie.reason);
        }
        o
    };
    assert_eq!(
        base.n.load(Ordering::SeqCst),
        0,
        "sent without the identity"
    );
    out
}

/// Stress: 64 concurrent first calls of one person share one mint.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn sixty_four_first_calls_one_mint() {
    let c = vector_case("mint_ok_appear");
    let snaps = Snaps::new(&c["snaps"]);
    let m = Arc::new(GatedMinter {
        snaps: snaps.clone(),
        calls: AtomicUsize::new(0),
        release: Arc::new(tokio::sync::Notify::new()),
        delay: Duration::from_millis(300),
    });
    let gate = Arc::new(MintGate::new(
        Some(m.clone()),
        Duration::from_secs(20),
        Duration::from_millis(20),
    ));
    let base = FakeBase::new("application/json", b"{}".to_vec(), 2);
    let ex = Arc::new(AtomicUsize::new(0));
    let tr = transport(
        base.clone(),
        &snaps,
        GITEA,
        "bob",
        gate,
        Time::from_unix(NOW, 0),
        0,
        ex,
    );
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..64 {
        let tr = tr.clone();
        set.spawn(async move {
            tr.round_trip(
                "POST",
                request("POST", GITEA_UP, "{}"),
                Some(Instant::now() + Duration::from_secs(30)),
            )
            .await
            .map(|_| ())
            .map_err(|e| identity_of(&e).map(|i| i.reason))
        });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap().expect("a first call refused");
    }
    assert_eq!(m.calls.load(Ordering::SeqCst), 1);
    assert_eq!(base.n.load(Ordering::SeqCst), 64);
}

// ---- limitBody at 16 MiB

const MAX: u64 = 16 << 20;

async fn limited(ct: &str, body: Vec<u8>, chunk: usize) -> (Result<Vec<u8>, String>, usize) {
    let base = FakeBase::new(ct, body, chunk);
    let (tr, ex) = fake_tr(base, "app_token_format", GITEA, "alice", MAX);
    let mut r = tr
        .round_trip("POST", request("POST", GITEA_UP, "{}"), None)
        .await
        .unwrap_or_else(|_| panic!("refused"));
    let b = read_body(&mut r.body).await;
    (b, ex.load(Ordering::SeqCst))
}

#[tokio::test]
async fn limit_body_json_at_16_mib() {
    for chunk in [32 * 1024, 1 << 20, 3 << 20] {
        let (b, ex) = limited("application/json", vec![b'a'; MAX as usize], chunk).await;
        assert_eq!(b.unwrap().len(), MAX as usize, "chunk {chunk}");
        assert_eq!(ex, 0);
        let (b, ex) = limited("application/json", vec![b'a'; MAX as usize + 1], chunk).await;
        assert_eq!(b.unwrap_err(), ERR_TOO_LARGE, "chunk {chunk}");
        assert_eq!(ex, 1, "onExceed once");
    }
}

#[tokio::test]
async fn limit_body_sse_at_16_mib() {
    // An event's counted bytes: everything but the second '\n' of the
    // blank line. "data: " + n×'a' + "\n\n" counts 6 + n + 1.
    let event = |counted: usize| {
        let mut e = b"data: ".to_vec();
        e.extend(std::iter::repeat_n(b'a', counted - 7));
        e.extend_from_slice(b"\n\n");
        e
    };
    let mut ok = event(MAX as usize);
    ok.extend(event(MAX as usize));
    let (b, ex) = limited("text/event-stream", ok.clone(), 1 << 20).await;
    assert_eq!(b.unwrap(), ok);
    assert_eq!(ex, 0);
    let (b, ex) = limited(
        " Text/Event-Stream; charset=utf-8",
        event(MAX as usize + 1),
        1 << 20,
    )
    .await;
    assert_eq!(b.unwrap_err(), ERR_TOO_LARGE);
    assert_eq!(ex, 1);
    // Per event: a second, larger event fails after a full first one.
    let mut two = event(MAX as usize);
    two.extend(event(MAX as usize + 1));
    let (b, ex) = limited("text/event-stream", two, 1 << 20).await;
    assert_eq!(b.unwrap_err(), ERR_TOO_LARGE);
    assert_eq!(ex, 1);
}

// ---- gate states

fn t(sec: i64) -> Time {
    Time::from_unix(1_800_000_000 + sec, 0)
}

fn st(user: &str, bind: &str) -> State {
    State::new(Kind::Confirm, user, bind, "", "")
}

/// Review Focus 10 (stress): one state, 32 concurrent retries with it:
/// exactly one gets it; it never comes back.
#[test]
fn gate_state_single_use_32_retries() {
    for round in 0..20 {
        let s = Arc::new(States::new());
        let tok = s.put(st("alice", "b"), t(0)).unwrap();
        assert!(tok.starts_with(GATE_STATE_PREFIX));
        let won = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(32));
        let hs: Vec<_> = (0..32)
            .map(|_| {
                let (s, tok, won, barrier) = (s.clone(), tok.clone(), won.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    if s.take(&tok, "b", t(1)).is_some() {
                        won.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(won.load(Ordering::SeqCst), 1, "round {round}");
        assert!(s.take(&tok, "b", t(2)).is_none());
        assert!(s.is_empty());
    }
}

/// TestGateStateExpiry (the store half): a state lives 10 minutes; a
/// wrong binding consumes it too.
#[test]
fn gate_state_expiry() {
    let s = States::new();
    let tok = s.put(st("alice", "b"), t(0)).unwrap();
    assert!(s.take(&tok, "b", t(600)).is_none(), "live at its expiry");
    let tok = s.put(st("alice", "b"), t(0)).unwrap();
    assert_eq!(s.take(&tok, "b", t(599)).unwrap().user, "alice");
    let tok = s.put(st("alice", "b"), t(0)).unwrap();
    assert!(s.take(&tok, "other", t(1)).is_none());
    assert!(
        s.take(&tok, "b", t(1)).is_none(),
        "a mismatched take left it"
    );
    assert!(s.take("portcullis-gate:nope", "b", t(1)).is_none());
}

/// TestGateStatePerUserCap (the store half).
#[test]
fn gate_state_per_user_cap() {
    let s = States::new();
    for i in 0..MAX_STATES_PER_USER {
        s.put(st("carol", &format!("carol{i}")), t(0)).unwrap();
    }
    assert_eq!(s.put(st("carol", "one more"), t(0)), Err(PutError::Full));
    assert!(
        s.put(st("alice", "a"), t(0)).is_ok(),
        "someone else's states counted"
    );
    // Expired ones don't count (and are swept).
    assert!(s.put(st("carol", "later"), t(600)).is_ok());
    assert_eq!(s.len(), 1);
    assert_eq!(s.put(st("", "x"), t(0)), Err(PutError::Full), "no user");
}

/// TestGateStateStoreFull (the store half).
#[test]
fn gate_state_store_full() {
    let s = States::new();
    for i in 0..MAX_GATE_STATES {
        s.put(st(&format!("u{i}"), "b"), t(0)).unwrap();
    }
    assert_eq!(s.put(st("alice", "b"), t(1)), Err(PutError::Full));
    assert!(s.put(st("alice", "b"), t(600)).is_ok());
}

#[test]
fn gate_state_binding() {
    let a = canon::arguments(br#"{"b":1,"a":2}"#).unwrap();
    let b = binding_of("alice", GITEA, "delete_repo", &a);
    assert_eq!(
        b,
        format!("alice\0{GITEA}\0delete_repo\0{}", a.sha256_hex())
    );
    assert_eq!(user_of_bind(&b), "alice");
    let c = canon::arguments(br#"{"a":2,"b":1}"#).unwrap();
    assert_eq!(binding_of("alice", GITEA, "delete_repo", &c), b);
}
