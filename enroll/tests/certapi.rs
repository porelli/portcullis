//! The certificate API frame and the certificates listing (src/certapi):
//! Go's certapi_test.go / main_test.go frame tests ported over real
//! sockets, and the Go oracle's vectors (enroll's deleted oracle_certapi_test.go,
//! seed 1): `action_user` (actionUser over the Unicode corpus and
//! validateCSR's email EqualFold), `clip_text`, `cert_api` (the frame:
//! every answer, log line and operation call byte for byte) and
//! `cert_list` (GET /internal/certificates on issuedCertsWith against a
//! canned Vault: Vault's requests, the answer, the log).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use enroll::browsercert::{cert_kind, protected_cert_name, BrowserCertResult};
use enroll::certapi::{
    self, action_user, api_authorized, clip_text, issued_certs_with, with_deadline, CertApi,
    CertOps, CertRecord, Discard, OpCtx, OpError, YubiKeyCertResult,
};
use enroll::gocompat::gotime::Time;
use enroll::gocompat::http::mux::Matched;
use enroll::gocompat::http::server::{Body, Ctx, Handler, HandlerFuture, Request};
use enroll::gocompat::http::{Answer, Body as AnswerBody, Header};
use enroll::server::{bind, ListenerHandler, Routes, ServeOpts};
use enroll::vault::{CtxErr, Token, Vault};
use enroll::vault_auth::VaultAuth;
use serde_json::Value;
use zeroize::Zeroizing;

const API_SECRET: &str = "0123456789abcdef0123456789abcdef-api";

// ---------------------------------------------------------------- harness

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap()
    })
}

/// The log is process-wide: one test at a time.
fn serial() -> MutexGuard<'static, ()> {
    static M: Mutex<()> = Mutex::new(());
    M.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ApiRoutes(Arc<CertApi>);

impl Routes for ApiRoutes {
    fn call<'a, 'c: 'a>(
        &'a self,
        m: &'a Matched<'a, usize>,
        req: &'a Request,
        body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.0
                .dispatch(m.pattern, req, body)
                .await
                .unwrap_or_else(|| enroll::gocompat::http::not_found().into())
        })
    }
}

/// The loopback listener's table: no certificate route (its invite
/// route is never reached here).
struct NoRoutes;

impl Routes for NoRoutes {
    fn call<'a, 'c: 'a>(
        &'a self,
        _m: &'a Matched<'a, usize>,
        _req: &'a Request,
        _body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move { enroll::gocompat::http::not_found().into() })
    }
}

fn listen<R: Routes>(patterns: &'static [&'static str], routes: R) -> String {
    let rt = runtime();
    let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let h = Arc::new(ListenerHandler::new(patterns, false, routes).unwrap());
    rt.spawn(async move {
        let _ = enroll::server::serve(l, h, &ServeOpts::go()).await;
    });
    addr
}

const LOOPBACK: &[&str] = &[enroll::invite::ROUTE_API_CREATE];

struct T {
    api: String,
    local: String,
    logs: Sink,
    _serial: MutexGuard<'static, ()>,
}

impl Drop for T {
    fn drop(&mut self) {
        enroll::gocompat::log::set_output(None);
    }
}

fn harness_secret(secret: &str, ops: CertOps, timeouts: Option<Duration>) -> T {
    let guard = serial();
    let logs = Sink(Arc::new(Mutex::new(Vec::new())));
    enroll::gocompat::log::set_output(Some(Box::new(logs.clone())));
    let mut api = CertApi::new(Zeroizing::new(secret.as_bytes().to_vec()), ops);
    if let Some(d) = timeouts {
        api = api.with_timeouts(d, d);
    }
    let api = Arc::new(api);
    T {
        api: listen(&certapi::ROUTES, ApiRoutes(api)),
        local: listen(LOOPBACK, NoRoutes),
        logs,
        _serial: guard,
    }
}

fn harness(ops: CertOps) -> T {
    harness_secret(API_SECRET, ops, None)
}

#[derive(Debug)]
struct Resp {
    code: u16,
    body: Vec<u8>,
}

impl Resp {
    fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn error(&self) -> String {
        let v: Value = serde_json::from_slice(&self.body).unwrap();
        let o = v.as_object().unwrap();
        assert_eq!(o.len(), 1, "{}", self.body_str());
        o["error"].as_str().unwrap().to_string()
    }
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let i = b.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap().trim(), 16).unwrap();
        b = &b[i + 2..];
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&b[..n]);
        b = &b[n + 2..];
    }
}

fn parse_resp(out: &[u8]) -> Resp {
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(out)));
    let head = std::str::from_utf8(&out[..end]).unwrap();
    let mut lines = head.split("\r\n");
    let code: u16 = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let chunked = lines.any(|l| l.eq_ignore_ascii_case("Transfer-Encoding: chunked"));
    let raw = &out[end + 4..];
    Resp {
        code,
        body: if chunked { dechunk(raw) } else { raw.to_vec() },
    }
}

fn raw(addr: &str, req: &[u8]) -> Vec<u8> {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    // A server that closes without reading the whole body may refuse the
    // rest (as Go's client in the oracle, the write's error is ignored).
    let _ = c.write_all(req);
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    out
}

fn request(method: &str, path: &str, body: &str, hdr: &[(&str, &str)]) -> Vec<u8> {
    let mut r =
        format!("{method} {path} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n");
    for (k, v) in hdr {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        r.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    r.push_str("\r\n");
    r.push_str(body);
    r.into_bytes()
}

impl T {
    fn send(&self, local: bool, method: &str, path: &str, body: &str, auth: &str) -> Resp {
        let mut hdr = vec![("Content-Type", "application/json")];
        if !auth.is_empty() {
            hdr.push(("Authorization", auth));
        }
        let addr = if local { &self.local } else { &self.api };
        parse_resp(&raw(addr, &request(method, path, body, &hdr)))
    }
    fn post(&self, path: &str, body: &str) -> Resp {
        self.send(false, "POST", path, body, &hub_auth())
    }
    fn get_certificates(&self, auth: &str) -> Resp {
        self.send(false, "GET", "/internal/certificates", "", auth)
    }
    fn logs(&self) -> String {
        String::from_utf8_lossy(&self.logs.0.lock().unwrap()).into_owned()
    }
}

fn hub_auth() -> String {
    format!("Bearer {API_SECRET}")
}

/// certapi_test.go `certRoutes`.
const CERT_ROUTES: &[(&str, &str)] = &[
    (
        "/internal/browser-certificates",
        r#"{"user":"alice","days":5,"max_days":30,"max_active":3}"#,
    ),
    (
        "/internal/yubikey-certificates",
        r#"{"user":"alice","csr":"x"}"#,
    ),
    (
        "/internal/yubikey-certificates/renew",
        r#"{"user":"alice","presented":"x","csr":"x"}"#,
    ),
    (
        "/internal/certificates/revoke",
        r#"{"user":"alice","serial":"01:02"}"#,
    ),
];

const BAD_AUTHS: &[&str] = &[
    "",
    "Bearer ",
    "Bearer wrong",
    "Basic 0123456789abcdef0123456789abcdef-api",
    "0123456789abcdef0123456789abcdef-api",
    "bearer 0123456789abcdef0123456789abcdef-api",
    "Bearer 0123456789abcdef0123456789abcdef-apix",
];

fn not_after() -> Time {
    Time::from_unix(1_798_855_445, 0)
}

fn ok_browser() -> BrowserCertResult {
    BrowserCertResult {
        p12: Some(Zeroizing::new(vec![1])),
        password: Zeroizing::new("P".to_string()),
        serial: "01".into(),
        filename: "a.p12".into(),
        not_after: not_after(),
    }
}

fn ok_yubikey() -> YubiKeyCertResult {
    YubiKeyCertResult {
        pem: "x".into(),
        serial: "01".into(),
        not_after: not_after(),
    }
}

/// certapi_test.go `countingOps`: every action wired to a stub that
/// counts its calls (the listing too, separately).
fn counting_ops() -> (CertOps, Arc<AtomicUsize>) {
    let n = Arc::new(AtomicUsize::new(0));
    let (a, b, c, d) = (n.clone(), n.clone(), n.clone(), n.clone());
    let ops = CertOps {
        list_certificates: None,
        issue_browser: Some(Arc::new(move |_ctx, _u, _d, _m, _a| {
            a.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(ok_browser()) })
        })),
        issue_yubikey: Some(Arc::new(move |_ctx, _u, _c| {
            b.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(ok_yubikey()) })
        })),
        renew_yubikey: Some(Arc::new(move |_ctx, _u, _p, _c| {
            c.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(ok_yubikey()) })
        })),
        revoke: Some(Arc::new(move |_ctx, _u, _s| {
            d.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        })),
    };
    (ops, n)
}

// ---------------------------------------------------------------- Go's tests

/// TestCertAPINeedsBearer.
#[test]
fn cert_api_needs_bearer() {
    let (ops, calls) = counting_ops();
    let t = harness(ops);
    for (path, body) in CERT_ROUTES {
        for auth in BAD_AUTHS {
            let w = t.send(false, "POST", path, body, auth);
            assert_eq!(w.code, 401, "{path} with {auth:?}");
            assert_eq!(w.error(), "invalid invite API secret");
        }
        // The loopback listener (no secret) doesn't serve them.
        let w = t.send(true, "POST", path, body, "");
        assert_eq!(w.code, 404, "{path} on the loopback listener");
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "operations ran without the bearer"
    );
    // The bearer never reaches the log; method, path and peer do.
    let logs = t.logs();
    assert!(!logs.contains("0123456789abcdef"), "{logs}");
    assert!(
        logs.contains(
            "INVITE api rejected: bad or missing bearer secret (POST /internal/certificates/revoke, remote=127.0.0.1:"
        ),
        "{logs}"
    );
}

/// TestCertAPIStrictBodies.
#[test]
fn cert_api_strict_bodies() {
    let (ops, calls) = counting_ops();
    let t = harness(ops);
    for (path, body) in CERT_ROUTES {
        let trim = body.strip_suffix('}').unwrap();
        let cases: Vec<(&str, String, u16)> = vec![
            ("unknown field", format!("{trim},\"extra\":1}}"), 400),
            ("trailing json", format!("{body}{{}}"), 400),
            ("trailing text", format!("{body} x"), 400),
            ("not json", "user=alice".into(), 400),
            ("empty", String::new(), 400),
            ("array", format!("[{body}]"), 400),
            (
                "too large",
                format!("{trim},\"pad\":\"{}\"}}", "a".repeat(64 << 10)),
                413,
            ),
            ("no user", r#"{"user":"  "}"#.into(), 400),
        ];
        for (name, b, want) in cases {
            let w = t.post(path, &b);
            assert_eq!(w.code, want, "{path} {name}: {}", w.body_str());
            let msg = w.error();
            assert!(
                !msg.is_empty() && !msg.contains("alice"),
                "{path} {name}: {msg:?}"
            );
        }
        // Trailing whitespace is fine.
        let w = t.post(path, &format!("{body}\n"));
        assert!(w.code < 300, "{path}: {} {}", w.code, w.body_str());
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        CERT_ROUTES.len(),
        "only the good bodies run"
    );
}

/// TestCertAPIUnwired503.
#[test]
fn cert_api_unwired_503() {
    let t = harness(CertOps::default());
    for (path, body) in CERT_ROUTES {
        assert_eq!(t.post(path, body).code, 503, "{path} unwired");
    }
}

/// TestCertAPIStatuses.
#[test]
fn cert_api_statuses() {
    let refusal: Arc<Mutex<Option<OpError>>> = Arc::new(Mutex::new(None));
    let (mut ops, _) = counting_ops();
    let r2 = refusal.clone();
    ops.revoke = Some(Arc::new(move |_ctx, _u, _s| {
        let e = r2.lock().unwrap().clone();
        Box::pin(async move { e.map_or(Ok(()), Err) })
    }));
    let t = harness(ops);
    for ((path, body), want) in CERT_ROUTES.iter().zip([201u16, 201, 201, 204]) {
        assert_eq!(t.post(path, body).code, want, "{path}");
    }
    let revoke = |e: OpError| {
        *refusal.lock().unwrap() = Some(e);
        t.post(CERT_ROUTES[3].0, CERT_ROUTES[3].1)
    };
    // A refusal keeps its status and text; any other failure is a 503
    // that never carries the cause.
    let w = revoke(OpError::refuse(404, "no such certificate"));
    assert!(w.code == 404 && w.error() == "no such certificate", "{w:?}");
    let w = revoke(OpError::failed("vault: secret-token-xyz"));
    assert!(
        w.code == 503 && !w.body_str().contains("secret-token-xyz"),
        "{w:?}"
    );
    let w = revoke(OpError::refuse(400, "é".repeat(300)));
    assert_eq!(w.error().chars().count(), certapi::MAX_ERROR_TEXT);
}

struct Late(Arc<Mutex<Option<BrowserCertResult>>>, BrowserCertResult);

impl Discard for Late {
    fn discard(&mut self) {
        self.1.discard();
        *self.0.lock().unwrap() = Some(std::mem::take(&mut self.1));
    }
}

/// A request for `with_deadline`'s `Authorized` proof.
fn test_request() -> Request {
    let mut header = Header::new();
    header.set(b"Authorization", hub_auth().as_bytes());
    Request {
        method: b"POST".to_vec(),
        request_uri: b"/internal/browser-certificates".to_vec(),
        url: enroll::gocompat::url::parse(b"/internal/browser-certificates").unwrap(),
        proto: b"HTTP/1.1".to_vec(),
        proto_major: 1,
        proto_minor: 1,
        header,
        host: b"enroll.example.org".to_vec(),
        content_length: 0,
        transfer_encoding: Vec::new(),
        close: false,
        trailer: None,
        remote_addr: "127.0.0.1:1".into(),
        ctx: Ctx::new(),
    }
}

/// TestCertAPIDeadline.
#[test]
fn cert_api_deadline() {
    assert!(
        certapi::CERT_OP_TIMEOUT <= Duration::from_secs(15) && !certapi::CERT_OP_TIMEOUT.is_zero()
    );
    let had_deadline = Arc::new(AtomicBool::new(false));
    let hd = had_deadline.clone();
    let ops = CertOps {
        issue_browser: Some(Arc::new(move |ctx: OpCtx, _u, _d, _m, _a| {
            // ctx.Deadline(): ~100 ms away.
            hd.store(
                ctx.deadline() <= tokio::time::Instant::now() + Duration::from_millis(150),
                Ordering::SeqCst,
            );
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(ok_browser())
            })
        })),
        revoke: Some(Arc::new(|ctx: OpCtx, _u, _s| {
            Box::pin(async move {
                ctx.done().await;
                Err(OpError::from_ctx(ctx.err().unwrap()))
            })
        })),
        ..CertOps::default()
    };
    let t = harness_secret(API_SECRET, ops, Some(Duration::from_millis(100)));
    let start = Instant::now();
    let w = t.post(CERT_ROUTES[0].0, CERT_ROUTES[0].1);
    assert!(
        w.code == 503 && start.elapsed() < Duration::from_secs(2),
        "hung create: {} after {:?}",
        w.code,
        start.elapsed()
    );
    assert!(had_deadline.load(Ordering::SeqCst), "no deadline");
    assert_eq!(
        w.error(),
        "the certificate authority did not answer in time"
    );
    assert_eq!(
        t.post(CERT_ROUTES[3].0, CERT_ROUTES[3].1).code,
        503,
        "hung revoke"
    );

    // A result that arrives after the deadline is discarded (cleared).
    let req = test_request();
    let auth = match api_authorized(&req, API_SECRET.as_bytes()) {
        Ok(a) => a,
        Err(_) => panic!("refused"),
    };
    let got = Arc::new(Mutex::new(None));
    let g2 = got.clone();
    let res = BrowserCertResult {
        p12: Some(Zeroizing::new(vec![1, 2, 3])),
        password: Zeroizing::new("P".into()),
        ..BrowserCertResult::default()
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let r = runtime().block_on(with_deadline(
        &auth,
        certapi::ROUTE_BROWSER_CERT,
        &req.ctx,
        Duration::from_millis(100),
        move |_ctx| async move {
            let _ = rx.await;
            Ok(Late(g2, res))
        },
    ));
    match r {
        Err(OpError::Failed { ctx, .. }) => assert_eq!(ctx, Some(CtxErr::Deadline)),
        _ => panic!("late op: not the deadline"),
    }
    tx.send(()).unwrap();
    let start = Instant::now();
    loop {
        if let Some(b) = got.lock().unwrap().take() {
            assert!(
                b.p12.is_none() && b.password.is_empty(),
                "the late result wasn't cleared"
            );
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "the late result was never discarded"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// TestCertAPIProtectedNames (the frame half: the operations stand in for
/// fakePKI, so "Vault called" is "an operation ran"; the Vault half of
/// the YubiKey operations is tests/yubikey.rs's
/// `cert_api_protected_names_no_vault_call`, the browser one Task 15's).
#[test]
fn cert_api_protected_names() {
    let (ops, calls) = counting_ops();
    let t = harness(ops);
    for user in [
        "admin",
        "Admin",
        "portcullis-hub",
        "Portcullis-X",
        " portcullis-enroll ",
    ] {
        let u = serde_json::to_string(user).unwrap();
        for (path, body) in CERT_ROUTES {
            let w = t.post(path, &body.replacen("\"alice\"", &u, 1));
            assert!(
                w.code == 409 && w.body_str().trim() == r#"{"error":"protected account"}"#,
                "{path} for {user:?}: {} {}",
                w.code,
                w.body_str()
            );
        }
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "an operation ran for a protected name"
    );
}

/// TestCertAPIUserGrammar (the frame half: no operation runs for a
/// refused name; the CN-exact revoke half is tests/yubikey.rs's
/// `cert_api_user_grammar_operations`).
#[test]
fn cert_api_user_grammar() {
    let (ops, calls) = counting_ops();
    let t = harness(ops);
    let long = "a".repeat(65);
    for user in [
        "portculliſ-hub",
        "ADMIN",
        "Alice",
        "alicé",
        "al ice",
        "-alice",
        "",
        long.as_str(),
    ] {
        let u = serde_json::to_string(user).unwrap();
        for (path, body) in CERT_ROUTES {
            let w = t.post(path, &body.replacen("\"alice\"", &u, 1));
            assert!(
                w.code == 400 || w.code == 409,
                "{path} for {user:?}: {} {}",
                w.code,
                w.body_str()
            );
        }
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "an operation ran for a refused name"
    );
}

fn list_ops(
    f: impl Fn(OpCtx) -> certapi::OpFuture<Vec<CertRecord>> + Send + Sync + 'static,
) -> CertOps {
    CertOps {
        list_certificates: Some(Arc::new(f)),
        ..CertOps::default()
    }
}

/// TestInternalCertificatesNeedsBearer.
#[test]
fn internal_certificates_needs_bearer() {
    let called = Arc::new(AtomicBool::new(false));
    let c2 = called.clone();
    let ops = list_ops(move |_| {
        c2.store(true, Ordering::SeqCst);
        Box::pin(async { Ok(Vec::new()) })
    });
    {
        let t = harness(ops.clone());
        for auth in BAD_AUTHS {
            assert_eq!(t.get_certificates(auth).code, 401, "Authorization {auth:?}");
        }
        assert!(!called.load(Ordering::SeqCst), "listed without the bearer");
        let w = t.get_certificates(&hub_auth());
        assert_eq!(w.code, 200, "{}", w.body_str());
        // The loopback listener doesn't serve it.
        assert_eq!(
            t.send(true, "GET", "/internal/certificates", "", "").code,
            404
        );
    }
    // No secret configured: nothing is accepted.
    let t = harness_secret("", ops, None);
    assert_eq!(t.get_certificates("Bearer ").code, 401);
    assert_eq!(t.get_certificates(&hub_auth()).code, 401);
}

// ---------------------------------------------------------------- a fake Vault

/// A Vault that answers canned bodies by "<method> <request URI>" and
/// records every request; "HANG" never answers (until the client goes).
struct FakeVault {
    answers: HashMap<String, (u16, Vec<u8>)>,
    read_default: Option<(u16, Vec<u8>)>,
    reqs: Mutex<Vec<String>>,
}

impl Handler for FakeVault {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, _body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let key = format!(
                "{} {}",
                String::from_utf8_lossy(&req.method),
                String::from_utf8_lossy(&req.request_uri)
            );
            self.reqs.lock().unwrap().push(key.clone());
            let path = &req.url.path;
            let (status, body) = match self.answers.get(&key) {
                Some(a) => a.clone(),
                None => match &self.read_default {
                    Some(d)
                        if path.starts_with(b"/v1/") && path.windows(6).any(|w| w == b"/cert/") =>
                    {
                        d.clone()
                    }
                    _ => (404, br#"{"errors":[]}"#.to_vec()),
                },
            };
            if body == b"HANG" {
                tokio::select! {
                    _ = req.ctx.done() => {}
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
                return Answer::default().into();
            }
            let mut header = Header::new();
            header.set(b"Content-Type", b"application/json");
            Answer {
                status,
                header,
                body: AnswerBody::Plain(body),
            }
            .into()
        })
    }
}

fn fake_vault(
    answers: HashMap<String, (u16, Vec<u8>)>,
    read_default: Option<(u16, Vec<u8>)>,
) -> (String, Arc<FakeVault>) {
    let rt = runtime();
    let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let fv = Arc::new(FakeVault {
        answers,
        read_default,
        reqs: Mutex::new(Vec::new()),
    });
    let h: Arc<dyn Handler> = fv.clone();
    rt.spawn(async move {
        let _ = enroll::server::serve(l, h, &ServeOpts::go()).await;
    });
    (format!("http://{addr}"), fv)
}

/// The listing on issuedCertsWith against Vault at `addr` (token "t").
fn vault_list_ops(addr: String) -> CertOps {
    list_ops(move |ctx: OpCtx| {
        let addr = addr.clone();
        Box::pin(async move {
            let v = Vault::new(&addr).map_err(OpError::from)?;
            issued_certs_with(&ctx, &v, &Token::new(b"t".to_vec()))
                .await
                .map_err(OpError::from)
        })
    })
}

fn cl_vectors() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| vectors("cert_list"))
}

/// The certificate PEMs of cert_list's both_mounts scenario (made by the
/// Go oracle): Alice (client), bob (client), the server leaf, the CA,
/// both usages, carol (client).
fn vector_cert(uri: &str) -> String {
    let sc = cl_vectors()["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "both_mounts")
        .unwrap();
    let a = &sc["answers"][format!("GET /v1/{uri}")];
    let body: Value = serde_json::from_slice(&hx(&a["body"])).unwrap();
    body["data"]["certificate"].as_str().unwrap().to_string()
}

fn jbody(v: Value) -> (u16, Vec<u8>) {
    (200, serde_json::to_vec(&v).unwrap())
}

/// TestInternalCertificatesLists (the Go test's certificates are the
/// oracle's: 2027-01-01T03:04:05Z – 2027-01-02T03:04:05Z).
#[test]
fn internal_certificates_lists() {
    let alice = vector_cert("pki_int/cert/1a:2b");
    let bob = vector_cert("pki_int/cert/3C:4D");
    let server = vector_cert("pki_int/cert/5e:6f");
    let ca = vector_cert("pki_int/cert/7a:8b");
    let both = vector_cert("pki_int/cert/9c:0d");
    let carol = vector_cert("pki_file/cert/01:02");
    let data: Vec<(&str, Option<Value>)> = vec![
        (
            "1a:2b",
            Some(serde_json::json!({"certificate": alice, "revocation_time": 0})),
        ),
        (
            "3c:4d",
            Some(
                serde_json::json!({"certificate": bob, "revocation_time": 1767225600, "revocation_time_rfc3339": "2026-01-01T00:00:00Z"}),
            ),
        ),
        (
            "5e:6f",
            Some(serde_json::json!({"certificate": server, "revocation_time": 0})),
        ),
        (
            "7a:8b",
            Some(serde_json::json!({"certificate": ca, "revocation_time": 0})),
        ),
        (
            "9c:0d",
            Some(serde_json::json!({"certificate": both, "revocation_time": 0})),
        ),
        ("no-rt", Some(serde_json::json!({"certificate": carol}))),
        (
            "bad-rt",
            Some(serde_json::json!({"certificate": carol, "revocation_time": "yesterday"})),
        ),
        ("no-cert", Some(serde_json::json!({"revocation_time": 0}))),
        ("vault-500", None),
    ];
    let run = |order: &[&str]| -> (Resp, String) {
        let mut answers = HashMap::new();
        answers.insert(
            "GET /v1/pki_int/certs?list=true".to_string(),
            jbody(serde_json::json!({"data": {"keys": order}})),
        );
        answers.insert(
            "GET /v1/pki_file/certs?list=true".to_string(),
            jbody(serde_json::json!({"data": {"keys": []}})),
        );
        for (k, d) in &data {
            let a = match d {
                Some(d) => jbody(serde_json::json!({ "data": d })),
                None => (500, br#"{"errors":["internal error"]}"#.to_vec()),
            };
            answers.insert(format!("GET /v1/pki_int/cert/{k}"), a);
        }
        let (addr, _fv) = fake_vault(answers, None);
        let t = harness(vault_list_ops(addr));
        let w = t.get_certificates(&hub_auth());
        (w, t.logs())
    };
    let (w, _) = run(&["1a:2b", "3c:4d", "5e:6f", "7a:8b", "9c:0d"]);
    assert_eq!(w.code, 200, "{}", w.body_str());
    let want = r#"{"certificates":[{"user":"alice","serial":"1a:2b","kind":"yubikey","not_before":"2027-01-01T03:04:05Z","not_after":"2027-01-02T03:04:05Z","revoked":false},{"user":"bob","serial":"3c:4d","kind":"yubikey","not_before":"2027-01-01T03:04:05Z","not_after":"2027-01-02T03:04:05Z","revoked":true}]}"#;
    assert_eq!(w.body_str().trim_end(), want);
    assert!(!w.body_str().contains("BEGIN"), "the answer carries PEM");
    // Nothing issued: an empty list, not null.
    let (w, _) = run(&[]);
    assert!(
        w.code == 200 && w.body_str().trim() == r#"{"certificates":[]}"#,
        "{w:?}"
    );
    // Fail closed: one unreadable serial or revocation state fails the
    // whole answer.
    for bad in ["no-rt", "bad-rt", "no-cert", "vault-500"] {
        let (w, logs) = run(&["1a:2b", bad]);
        assert!(
            w.code == 503 && !w.body_str().contains("alice"),
            "{bad}: {} {}",
            w.code,
            w.body_str()
        );
        assert!(logs.contains("CERTIFICATES api: "), "{logs}");
    }
    let t = harness(list_ops(|_| {
        Box::pin(async { Err(OpError::failed("vault sealed")) })
    }));
    assert_eq!(t.get_certificates(&hub_auth()).code, 503, "vault down");
}

/// TestInternalCertificatesDeadline.
#[test]
fn internal_certificates_deadline() {
    assert!(
        certapi::CERT_LIST_TIMEOUT <= Duration::from_secs(15)
            && !certapi::CERT_LIST_TIMEOUT.is_zero()
    );
    // A listing that ignores its context still gets a 503 at the deadline.
    let t = harness_secret(
        API_SECRET,
        list_ops(|_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(Vec::new())
            })
        }),
        Some(Duration::from_millis(100)),
    );
    let start = Instant::now();
    let w = t.get_certificates(&hub_auth());
    assert!(
        w.code == 503 && start.elapsed() < Duration::from_secs(2),
        "hung listing: {} after {:?}",
        w.code,
        start.elapsed()
    );
    drop(t);

    // A Vault that never answers: the real listing's calls are cancelled.
    let mut answers = HashMap::new();
    answers.insert(
        "GET /v1/pki_int/certs?list=true".to_string(),
        (200, b"HANG".to_vec()),
    );
    let (addr, _fv) = fake_vault(answers, None);
    let got: Arc<Mutex<Option<Option<CtxErr>>>> = Arc::new(Mutex::new(None));
    let g2 = got.clone();
    let had_deadline = Arc::new(AtomicBool::new(false));
    let hd = had_deadline.clone();
    let ops = list_ops(move |ctx: OpCtx| {
        let addr = addr.clone();
        let g2 = g2.clone();
        hd.store(
            ctx.deadline() <= tokio::time::Instant::now() + Duration::from_millis(150),
            Ordering::SeqCst,
        );
        Box::pin(async move {
            let v = Vault::new(&addr).map_err(OpError::from)?;
            let r = issued_certs_with(&ctx, &v, &Token::new(b"t".to_vec())).await;
            *g2.lock().unwrap() = Some(r.as_ref().err().and_then(|e| e.ctx_err()));
            r.map_err(OpError::from)
        })
    });
    let t = harness_secret(API_SECRET, ops, Some(Duration::from_millis(100)));
    let start = Instant::now();
    let w = t.get_certificates(&hub_auth());
    assert!(
        w.code == 503 && start.elapsed() < Duration::from_secs(2),
        "hanging Vault: {} after {:?}",
        w.code,
        start.elapsed()
    );
    assert!(
        had_deadline.load(Ordering::SeqCst),
        "the listing's context has no deadline"
    );
    let start = Instant::now();
    loop {
        if let Some(e) = *got.lock().unwrap() {
            assert_eq!(
                e,
                Some(CtxErr::Deadline),
                "the Vault call wasn't cancelled by the deadline"
            );
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "the Vault call kept running past the deadline"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// TestCertificatesBothMountsKinds (Go's fakePKI is tests/support/pki.rs; the same
/// listing against the fake Vault: a YubiKey certificate with CN Alice,
/// a browser one for alice, a revoked one for bob, the CA not listed).
#[test]
fn certificates_both_mounts_kinds() {
    let alice = vector_cert("pki_int/cert/1a:2b");
    let carol = vector_cert("pki_file/cert/01:02");
    let ca = vector_cert("pki_int/cert/7a:8b");
    let answers = |unreadable: bool| {
        let mut a = HashMap::new();
        a.insert(
            "GET /v1/pki_int/certs?list=true".to_string(),
            jbody(serde_json::json!({"data": {"keys": ["0a:01", "0a:02"]}})),
        );
        a.insert(
            "GET /v1/pki_int/cert/0a:01".to_string(),
            jbody(serde_json::json!({"data": {"certificate": alice, "revocation_time": 0}})),
        );
        a.insert(
            "GET /v1/pki_int/cert/0a:02".to_string(),
            jbody(serde_json::json!({"data": {"certificate": ca, "revocation_time": 0}})),
        );
        a.insert(
            "GET /v1/pki_file/certs?list=true".to_string(),
            jbody(serde_json::json!({"data": {"keys": ["0b:01", "0b:02"]}})),
        );
        a.insert(
            "GET /v1/pki_file/cert/0b:01".to_string(),
            if unreadable {
                (500, br#"{"errors":["internal error"]}"#.to_vec())
            } else {
                jbody(serde_json::json!({"data": {"certificate": carol, "revocation_time": 0}}))
            },
        );
        a.insert(
            "GET /v1/pki_file/cert/0b:02".to_string(),
            jbody(
                serde_json::json!({"data": {"certificate": carol, "revocation_time": 1767225600}}),
            ),
        );
        a
    };
    let (addr, _fv) = fake_vault(answers(false), None);
    let t = harness(vault_list_ops(addr));
    let w = t.get_certificates(&hub_auth());
    assert_eq!(w.code, 200, "{}", w.body_str());
    let doc: Value = serde_json::from_slice(&w.body).unwrap();
    let got: Vec<String> = doc["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            format!(
                "{} {} {} {}",
                c["serial"].as_str().unwrap(),
                c["user"].as_str().unwrap(),
                c["kind"].as_str().unwrap(),
                if c["revoked"].as_bool().unwrap() {
                    "revoked"
                } else {
                    "valid"
                }
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            "0a:01 alice yubikey valid",
            "0b:01 carol browser valid",
            "0b:02 carol browser revoked"
        ]
    );
    assert!(
        cert_kind("pki_int") == "yubikey"
            && cert_kind("pki_file") == "browser"
            && cert_kind("pki").is_empty()
    );
    drop(t);
    // One unreadable certificate on either mount: 503 for all.
    let (addr, _fv) = fake_vault(answers(true), None);
    let t = harness(vault_list_ops(addr));
    let w = t.get_certificates(&hub_auth());
    assert!(w.code == 503 && !w.body_str().contains("alice"), "{w:?}");
}

// ---------------------------------------------------------------- vectors

fn vectors(name: &str) -> Value {
    let p =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/vectors/{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn reply_parts(r: &enroll::gocompat::http::server::Reply) -> (u16, Vec<u8>) {
    let body = match &r.answer.body {
        AnswerBody::Plain(b) => b.clone(),
        AnswerBody::Secret(b) => b.to_vec(),
        #[allow(unreachable_patterns)]
        _ => panic!("unexpected body kind"),
    };
    (r.answer.status, body)
}

/// action_user.json: actionUser (409 / 400 / the trimmed user) and
/// protectedCertName over Task 3's Unicode corpus and fold variants of
/// the protected names (İ, ſ, K), and validateCSR's email EqualFold.
#[test]
fn action_user_folding_vectors() {
    let v = vectors("action_user");
    let users = v["users"].as_array().unwrap();
    assert!(users.len() > 3000, "{}", users.len());
    let mut bad = Vec::new();
    let (mut n409, mut n400, mut nok) = (0, 0, 0);
    for c in users {
        let input = hx(&c["in"]);
        let want_status = c["status"].as_u64().unwrap() as u16;
        match action_user(&input) {
            Ok(u) => {
                nok += 1;
                if want_status != 0 || u != hx(&c["user"]) {
                    bad.push(format!("{input:?}: accepted as {u:?}, Go {want_status}"));
                }
            }
            Err(r) => {
                let (st, body) = reply_parts(&r);
                if st == 409 {
                    n409 += 1;
                } else {
                    n400 += 1;
                }
                if st != want_status || body != hx(&c["body"]) {
                    bad.push(format!(
                        "{input:?}: {st} {:?}, Go {want_status}",
                        String::from_utf8_lossy(&body)
                    ));
                }
            }
        }
        if protected_cert_name(&input) != c["protected"].as_bool().unwrap() {
            bad.push(format!("{input:?}: protected_cert_name"));
        }
    }
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
    assert!(n409 > 100 && n400 > 1000 && nok > 10, "{n409} {n400} {nok}");

    let csrs = v["csr_email"].as_array().unwrap();
    assert!(csrs.len() > 200, "{}", csrs.len());
    let mut accepted = 0;
    for c in csrs {
        let pem = hx(&c["pem"]);
        let user = String::from_utf8(hx(&c["user"])).unwrap();
        let email = String::from_utf8(hx(&c["email"])).unwrap();
        let got = match enroll::csr::validate_csr(&pem, &user, &email) {
            Ok(()) => {
                accepted += 1;
                String::new()
            }
            Err(e) => e,
        };
        if got != c["result"].as_str().unwrap() {
            bad.push(format!("{}: {got:?}, Go {:?}", c["name"], c["result"]));
        }
    }
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
    assert!(accepted > 20, "{accepted}");
}

/// clip_text.json.
#[test]
fn clip_text_vectors() {
    let v = vectors("clip_text");
    assert_eq!(v["max"].as_u64().unwrap() as usize, certapi::MAX_ERROR_TEXT);
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 2000);
    let bad: Vec<String> = cases
        .iter()
        .filter(|c| clip_text(&hx(&c["in"])) != hx(&c["out"]))
        .map(|c| c["in"].as_str().unwrap().to_string())
        .collect();
    assert!(bad.is_empty(), "{} differences: {bad:?}", bad.len());
}

/// The log lines without the timestamp prefix (a continuation line of a
/// multi-line message has none), 127.0.0.1 ports masked.
fn log_mask(logs: &[u8]) -> Vec<u8> {
    let ts = |l: &[u8]| {
        l.len() >= 20
            && l[..20].iter().enumerate().all(|(i, &b)| match i {
                4 | 7 => b == b'/',
                10 | 19 => b == b' ',
                13 | 16 => b == b':',
                _ => b.is_ascii_digit(),
            })
    };
    let mut out = Vec::new();
    for l in logs.split_inclusive(|&b| b == b'\n') {
        out.extend_from_slice(if ts(l) { &l[20..] } else { l });
    }
    pattern(r"127\.0\.0\.1:[0-9]+")
        .replace_all_literal(&out, b"127.0.0.1:*")
        .unwrap()
}

fn pattern(p: &'static str) -> enroll::gocompat::regexp::Pattern {
    enroll::gocompat::regexp::Pattern::new(p).unwrap()
}

fn date_mask(b: &[u8]) -> Vec<u8> {
    pattern("\r\nDate: [^\r\n]*\r\n")
        .replace_all_literal(b, b"\r\nDate: *\r\n")
        .unwrap()
}

/// oracle_certapi_test.go `capiReq.bytes`.
fn capi_bytes(st: &Value) -> Vec<u8> {
    let mut body = hx(&st["body"]);
    let n = st["pad_n"].as_u64().unwrap() as usize;
    body.extend(st["pad_char"].as_str().unwrap().as_bytes().repeat(n));
    body.extend(hx(&st["tail"]));
    let method = st["method"].as_str().unwrap();
    let mut b = format!(
        "{method} {} HTTP/1.1\r\nHost: enroll.example.org\r\n",
        st["target"].as_str().unwrap()
    )
    .into_bytes();
    let keep = st["keep_alive"].as_bool().unwrap();
    if !keep {
        b.extend_from_slice(b"Connection: close\r\n");
    }
    for h in st["header"].as_array().into_iter().flatten() {
        b.extend_from_slice(
            format!("{}: {}\r\n", h[0].as_str().unwrap(), h[1].as_str().unwrap()).as_bytes(),
        );
    }
    if st["chunked"].as_bool().unwrap() {
        b.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        if !body.is_empty() {
            b.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
            b.extend_from_slice(&body);
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice(b"0\r\n\r\n");
    } else {
        if !body.is_empty() || method == "POST" {
            b.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        b.extend_from_slice(b"\r\n");
        b.extend_from_slice(&body);
    }
    if keep {
        b.extend_from_slice(
            b"GET /next HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n",
        );
    }
    b
}

/// Go's `%q`.
fn q(s: &str) -> String {
    enroll::gocompat::strconv::quote_bytes(s.as_bytes())
}

/// The oracle's operations (generateCertAPI): the step's op decides.
fn vector_ops(op: Arc<Mutex<String>>, args: Arc<Mutex<String>>) -> CertOps {
    async fn outcome(ctx: &OpCtx, op: &str) -> Result<(), OpError> {
        match op {
            "refuse" => Err(OpError::refuse(404, "no such certificate")),
            "refuse_long" => {
                let mut m = "é".repeat(300).into_bytes();
                m.extend_from_slice(b"\x01\n");
                Err(OpError::refuse(400, m))
            }
            "refuse_ctrl" => Err(OpError::refuse(
                403,
                b"bad\x00\x7f\xc2\x85x\xff\tend".to_vec(),
            )),
            "refuse_429" => Err(OpError::refuse(429, "too many browser certificates")),
            "fail" => Err(OpError::failed("vault: secret-token-xyz")),
            "fail_multiline" => Err(OpError::failed(
                "Error making API request.\n\nCode: 500. Errors:\n\n* internal",
            )),
            "wrapped_deadline" => {
                Err(OpError::from_ctx(CtxErr::Deadline).wrap("read pki_int/cert/x: "))
            }
            "canceled" => Err(OpError::from_ctx(CtxErr::Canceled).wrap("vault: ")),
            "deadline" => {
                ctx.done().await;
                Err(OpError::from_ctx(ctx.err().unwrap()))
            }
            "hang" => {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(())
            }
            "slow_ok" => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(())
            }
            _ => Ok(()),
        }
    }
    let na = Time {
        unix: 1_798_855_445,
        nsec: 6,
        offset: 3600,
    };
    let (o1, o2, o3, o4, o5) = (op.clone(), op.clone(), op.clone(), op.clone(), op);
    let (a1, a2, a3, a4, a5) = (args.clone(), args.clone(), args.clone(), args.clone(), args);
    let yk = move |op: String| {
        move |ctx: OpCtx| async move {
            outcome(&ctx, &op).await?;
            Ok(match op.as_str() {
                "empty_result" => YubiKeyCertResult {
                    pem: String::new(),
                    serial: String::new(),
                    not_after: Time::from_unix(enroll::gocompat::json::GO_ZERO_TIME_UNIX, 0),
                },
                "pem_html" => YubiKeyCertResult {
                    pem: "-----BEGIN CERTIFICATE-----\n<a>&b\u{2028}\n-----END CERTIFICATE-----\n"
                        .into(),
                    serial: "ÉÀ".into(),
                    not_after: Time::from_unix(-62_324_985_600, 0),
                },
                _ => YubiKeyCertResult {
                    pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
                    serial: "1a:2b".into(),
                    not_after: na,
                },
            })
        }
    };
    CertOps {
        issue_browser: Some(Arc::new(move |ctx: OpCtx, user: String, d, m, a| {
            let op = o1.lock().unwrap().clone();
            *a1.lock().unwrap() = format!("browser {} {d} {m} {a}", q(&user));
            Box::pin(async move {
                outcome(&ctx, &op).await?;
                Ok(match op.as_str() {
                    "big" => BrowserCertResult {
                        p12: Some(Zeroizing::new(
                            (0..3000).map(|i: u32| (i * 7) as u8).collect(),
                        )),
                        password: Zeroizing::new("ABCDE-FGHJK-MNPQR-STVWX".into()),
                        serial: "0a:0b".into(),
                        filename: "alice-0a0b.p12".into(),
                        not_after: na,
                    },
                    "nil_p12" => BrowserCertResult {
                        p12: None,
                        password: Zeroizing::new("PW".into()),
                        serial: "0a:0b".into(),
                        filename: "a.p12".into(),
                        not_after: na,
                    },
                    "empty_result" => BrowserCertResult::default(),
                    _ => BrowserCertResult {
                        p12: Some(Zeroizing::new(vec![1, 2, 3, 0xff])),
                        password: Zeroizing::new("PW<1>".into()),
                        serial: "0a:0b".into(),
                        filename: "alice.p12".into(),
                        not_after: na,
                    },
                })
            })
        })),
        issue_yubikey: Some(Arc::new(move |ctx: OpCtx, user: String, csr: String| {
            let op = o2.lock().unwrap().clone();
            *a2.lock().unwrap() = format!("issue {} {}", q(&user), q(&csr));
            Box::pin(yk(op)(ctx))
        })),
        renew_yubikey: Some(Arc::new(
            move |ctx: OpCtx, user: String, p: String, csr: String| {
                let op = o3.lock().unwrap().clone();
                *a3.lock().unwrap() = format!("renew {} {} {}", q(&user), q(&p), q(&csr));
                Box::pin(yk(op)(ctx))
            },
        )),
        revoke: Some(Arc::new(move |ctx: OpCtx, user: String, serial: String| {
            let op = o4.lock().unwrap().clone();
            *a4.lock().unwrap() = format!("revoke {} {}", q(&user), q(&serial));
            Box::pin(async move { outcome(&ctx, &op).await })
        })),
        list_certificates: Some(Arc::new(move |ctx: OpCtx| {
            let op = o5.lock().unwrap().clone();
            *a5.lock().unwrap() = "list".into();
            Box::pin(async move {
                outcome(&ctx, &op).await?;
                Ok(match op.as_str() {
                    "big" => records(40),
                    "empty_result" | "nil_list" => Vec::new(),
                    _ => records(0),
                })
            })
        })),
    }
}

/// oracle_certapi_test.go `capiRecords`.
fn records(n: usize) -> Vec<CertRecord> {
    let r = |user: &str, serial: &str, kind: &'static str, revoked: bool| CertRecord {
        user: user.as_bytes().to_vec(),
        serial: serial.as_bytes().to_vec(),
        kind,
        not_before: "2027-01-01T03:04:05Z".into(),
        not_after: "2027-01-02T03:04:05Z".into(),
        revoked,
    };
    let mut out = vec![
        r("ålice", "1a:2b", "yubikey", false),
        r("bob<&>", "3c:4d", "browser", true),
    ];
    for i in 0..n {
        out.push(r(
            &format!("user{i}"),
            &format!("{i:02x}:{i:02x}"),
            "browser",
            i % 3 == 0,
        ));
    }
    out
}

/// cert_api.json: the frame over real sockets, step by step (bearer,
/// unwired, bodies and the MaxBytesReader trip, users, the operations'
/// outcomes and the deadline, the listing's outcomes, the mux's edges).
#[test]
fn cert_api_frame_vectors() {
    let v = vectors("cert_api");
    let timeout = Duration::from_millis(v["timeout_ms"].as_u64().unwrap());
    assert_eq!(v["api_secret"], API_SECRET);
    let op = Arc::new(Mutex::new(String::new()));
    let args = Arc::new(Mutex::new(String::new()));
    let wired = harness_secret(
        API_SECRET,
        vector_ops(op.clone(), args.clone()),
        Some(timeout),
    );
    // The unwired service, on its own listener (the log is the harness's).
    let unwired = Arc::new(
        CertApi::new(
            Zeroizing::new(API_SECRET.as_bytes().to_vec()),
            CertOps::default(),
        )
        .with_timeouts(timeout, timeout),
    );
    let unwired_addr = listen(&certapi::ROUTES, ApiRoutes(unwired));
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() > 380, "{}", steps.len());
    let mut bad = Vec::new();
    for st in steps {
        let name = st["name"].as_str().unwrap();
        *op.lock().unwrap() = st["op"].as_str().unwrap().to_string();
        args.lock().unwrap().clear();
        let addr = match (
            st["listener"].as_str().unwrap(),
            st["wired"].as_bool().unwrap(),
        ) {
            ("local", _) => wired.local.clone(),
            (_, true) => wired.api.clone(),
            (_, false) => unwired_addr.clone(),
        };
        let before = wired.logs.0.lock().unwrap().len();
        let got = raw(&addr, &capi_bytes(st));
        let logs = wired.logs.0.lock().unwrap()[before..].to_vec();
        let want = hx(&st["response"]);
        let mine = date_mask(&got);
        if mine != want {
            bad.push(format!(
                "{name}: answer\n--- go\n{}\n--- rust\n{}",
                String::from_utf8_lossy(&want[..want.len().min(600)]),
                String::from_utf8_lossy(&mine[..mine.len().min(600)])
            ));
        }
        let lines = log_mask(&logs);
        let want_log = hx(&st["log"]);
        if lines != want_log {
            bad.push(format!(
                "{name}: log\n--- go\n{}--- rust\n{}",
                String::from_utf8_lossy(&want_log),
                String::from_utf8_lossy(&lines)
            ));
        }
        let a = args.lock().unwrap().clone();
        if a != st["args"].as_str().unwrap() {
            bad.push(format!("{name}: args {a:?}, Go {:?}", st["args"]));
        }
    }
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
    // No secret in the logs: the bearer never, the p12 / password never.
    let all = wired.logs();
    for s in [API_SECRET, "PW<1>", "ABCDE-FGHJK"] {
        assert!(!all.contains(s), "{s} in the log");
    }
}

/// cert_list.json: GET /internal/certificates on issued_certs_with
/// against the same canned Vault answers: Vault's requests in order, the
/// answer and the log.
#[test]
fn cert_list_vectors() {
    let v = cl_vectors();
    let timeout = Duration::from_millis(v["timeout_ms"].as_u64().unwrap());
    let scenarios = v["scenarios"].as_array().unwrap();
    assert!(scenarios.len() > 60, "{}", scenarios.len());
    let mut bad = Vec::new();
    let answer = |a: &Value| (a["status"].as_u64().unwrap() as u16, hx(&a["body"]));
    for sc in scenarios {
        let name = sc["name"].as_str().unwrap();
        let answers: HashMap<String, (u16, Vec<u8>)> = sc["answers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, a)| (k.clone(), answer(a)))
            .collect();
        let rd = (!sc["read_default"].is_null()).then(|| answer(&sc["read_default"]));
        let (addr, fv) = fake_vault(answers, rd);
        let t = harness_secret(API_SECRET, vault_list_ops(addr), Some(timeout));
        let req = request(
            "GET",
            "/internal/certificates",
            "",
            &[("Authorization", &hub_auth())],
        );
        let got = raw(&t.api, &req);
        // The Vault side ends with the listing (a hung read is dropped).
        std::thread::sleep(Duration::from_millis(20));
        let want = hx(&sc["response"]);
        let mine = date_mask(&got);
        if mine != want {
            bad.push(format!(
                "{name}: answer\n--- go\n{}\n--- rust\n{}",
                String::from_utf8_lossy(&want[..want.len().min(800)]),
                String::from_utf8_lossy(&mine[..mine.len().min(800)])
            ));
        }
        let lines = log_mask(&t.logs.0.lock().unwrap());
        let want_log = hx(&sc["log"]);
        if lines != want_log {
            bad.push(format!(
                "{name}: log\n--- go\n{}--- rust\n{}",
                String::from_utf8_lossy(&want_log),
                String::from_utf8_lossy(&lines)
            ));
        }
        let reqs = fv.reqs.lock().unwrap().clone();
        let want_reqs: Vec<String> = sc["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_string())
            .collect();
        if reqs != want_reqs {
            bad.push(format!(
                "{name}: Vault requests {reqs:?}\n  Go {want_reqs:?}"
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

// ---------------------------------------------------------------- the listing's 403 retry

/// A Vault for vaultAuth.do's retry: every AppRole login issues tok-<n>;
/// the lists answer 403 for the tokens of the first `forbid` logins, else
/// 404 (no certificate). Requests recorded as "<method> <URI> <token>".
struct RetryVault {
    forbid: usize,
    logins: AtomicUsize,
    reqs: Mutex<Vec<String>>,
}

impl Handler for RetryVault {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, _body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let token = String::from_utf8_lossy(req.header.get(b"X-Vault-Token")).into_owned();
            let uri = String::from_utf8_lossy(&req.request_uri).into_owned();
            let method = String::from_utf8_lossy(&req.method).into_owned();
            self.reqs
                .lock()
                .unwrap()
                .push(format!("{method} {uri} {token}"));
            let (status, body) = if uri == "/v1/auth/approle/login" {
                let n = self.logins.fetch_add(1, Ordering::SeqCst) + 1;
                (
                    200,
                    format!(
                        r#"{{"auth":{{"client_token":"tok-{n}","lease_duration":3600,"renewable":true}}}}"#
                    ),
                )
            } else {
                let n: usize = token
                    .strip_prefix("tok-")
                    .and_then(|x| x.parse().ok())
                    .unwrap_or(0);
                if n <= self.forbid {
                    (403, r#"{"errors":["permission denied"]}"#.to_string())
                } else {
                    (404, r#"{"errors":[]}"#.to_string())
                }
            };
            let mut header = Header::new();
            header.set(b"Content-Type", b"application/json");
            Answer {
                status,
                header,
                body: AnswerBody::Plain(body.into_bytes()),
            }
            .into()
        })
    }
}

fn retry_listing(forbid: usize) -> (Resp, Vec<String>, String) {
    let rt = runtime();
    let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let fv = Arc::new(RetryVault {
        forbid,
        logins: AtomicUsize::new(0),
        reqs: Mutex::new(Vec::new()),
    });
    let h: Arc<dyn Handler> = fv.clone();
    rt.spawn(async move {
        let _ = enroll::server::serve(l, h, &ServeOpts::go()).await;
    });
    let dir = std::env::temp_dir().join(format!(
        "enroll-certapi-retry-{forbid}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("role-id"), b"role-1\n").unwrap();
    std::fs::write(dir.join("secret-id"), b"secret-1").unwrap();
    let auth = Arc::new(VaultAuth::new(
        &format!("http://{addr}"),
        "approle",
        dir.join("role-id").to_str().unwrap(),
        dir.join("secret-id").to_str().unwrap(),
        enroll::vault_auth::system_clock(),
    ));
    let ops = CertOps {
        list_certificates: Some(certapi::list_op(auth)),
        ..CertOps::default()
    };
    let t = harness(ops);
    let w = t.get_certificates(&hub_auth());
    let logs = t.logs();
    drop(t);
    let _ = std::fs::remove_dir_all(&dir);
    let reqs = fv.reqs.lock().unwrap().clone();
    (w, reqs, logs)
}

/// vaultAuth.do on the listing (issuedCerts, main.go:417): a 403 with
/// the cached token logs in once more and lists again from pki_int; a
/// 403 on the retry fails closed (503, nothing listed).
#[test]
fn certificates_listing_retries_once_after_403() {
    let (w, reqs, logs) = retry_listing(1);
    assert_eq!(w.code, 200, "{}", w.body_str());
    let v: Value = serde_json::from_slice(&w.body).unwrap();
    assert!(
        v.as_array().is_none_or(|a| a.is_empty()),
        "{}",
        w.body_str()
    );
    assert_eq!(
        reqs,
        [
            "PUT /v1/auth/approle/login ",
            "GET /v1/pki_int/certs?list=true tok-1",
            "PUT /v1/auth/approle/login ",
            "GET /v1/pki_int/certs?list=true tok-2",
            "GET /v1/pki_file/certs?list=true tok-2",
        ]
    );
    assert_eq!(
        logs.matches("vault: 403 with cached token, logging in again\n")
            .count(),
        1,
        "{logs}"
    );

    let (w, reqs, logs) = retry_listing(2);
    assert_eq!(w.code, 503, "{}", w.body_str());
    assert_eq!(w.error(), "cannot read the issued certificates from Vault");
    assert_eq!(
        reqs,
        [
            "PUT /v1/auth/approle/login ",
            "GET /v1/pki_int/certs?list=true tok-1",
            "PUT /v1/auth/approle/login ",
            "GET /v1/pki_int/certs?list=true tok-2",
        ]
    );
    assert_eq!(
        logs.matches("vault: 403 with cached token, logging in again\n")
            .count(),
        1,
        "{logs}"
    );
    assert!(logs.contains("CERTIFICATES api: "), "{logs}");
    assert!(!logs.contains("tok-"), "{logs}");
}

/// cert_api.json's sweep on the four POST routes: Go's position after
/// its decoder stops (its bufio.Reader's short reads, the header length,
/// the error's depth, chunked framing, Expect), found by bisection in the
/// oracle, and the body lengths around it; every answer byte and whether
/// the pipelined request was served are Go's (no operation runs).
#[test]
fn cert_api_sweep_vectors() {
    let v = vectors("cert_api");
    let called = Arc::new(Mutex::new(String::new()));
    let t = harness_secret(
        API_SECRET,
        vector_ops(Arc::new(Mutex::new("ok".to_string())), called.clone()),
        None,
    );
    let sweep = v["sweep"].as_array().unwrap();
    assert!(sweep.len() > 1000, "{}", sweep.len());
    // Only the direct-read configs (depth 40000: 4 routes, 2 framings,
    // L-2 .. L+2) may be matched by one of several sends.
    let unstable: Vec<&str> = sweep
        .iter()
        .filter(|st| st["unstable"].as_bool() == Some(true))
        .map(|st| st["name"].as_str().unwrap())
        .collect();
    assert_eq!(unstable.len(), 40, "{unstable:?}");
    assert!(
        unstable.iter().all(|n| n.contains(" depth=40000 ")),
        "{unstable:?}"
    );
    let mut bad = Vec::new();
    for st in sweep {
        // One send; up to three for a record the oracle marked unstable
        // (a direct socket read of a large room, from about 64 KiB into
        // the body, returns what TCP has delivered so far, so a rare send
        // reads less there).
        let want = hx(&st["response"]);
        let sends = if st["unstable"].as_bool() == Some(true) {
            3
        } else {
            1
        };
        let mut got = Vec::new();
        for _ in 0..sends {
            got = sweep_send(&t.api, st, API_SECRET);
            if date_mask(&got) == want {
                break;
            }
        }
        if date_mask(&got) != want {
            bad.push(format!(
                "{}: kept {} (Go {})",
                st["name"].as_str().unwrap(),
                got.windows(23)
                    .any(|w| w == b"\r\n\r\n404 page not found\n"),
                st["kept"]
            ));
        }
    }
    assert!(called.lock().unwrap().is_empty(), "an operation ran");
    assert!(
        bad.is_empty(),
        "{} of {} differ:\n{}",
        bad.len(),
        sweep.len(),
        bad.join("\n")
    );
}

/// A sweep record's request (oracle_bodysweep_test.go `sweepRecord.bytes`),
/// sent in one write; the answer read to the end.
fn sweep_send(addr: &str, st: &Value, secret: &str) -> Vec<u8> {
    let mut body = st["head"].as_str().unwrap().as_bytes().to_vec();
    body.extend(b"a".repeat(st["an"].as_u64().unwrap() as usize));
    body.extend(st["mid"].as_str().unwrap().as_bytes());
    body.extend(b"b".repeat(st["bn"].as_u64().unwrap() as usize));
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: enroll.example.org\r\nContent-Type: application/json\r\nAuthorization: Bearer {secret}\r\n",
        st["path"].as_str().unwrap()
    )
    .into_bytes();
    let pad = st["pad"].as_u64().unwrap() as usize;
    if pad > 0 {
        req.extend(format!("X-Pad: {}\r\n", "p".repeat(pad)).as_bytes());
    }
    if st["expect"].as_bool().unwrap() {
        req.extend(b"Expect: 100-continue\r\n");
    }
    if st["chunked"].as_bool().unwrap() {
        req.extend(format!("Transfer-Encoding: chunked\r\n\r\n{:x}\r\n", body.len()).as_bytes());
        req.extend(&body);
        req.extend(b"\r\n0\r\n\r\n");
    } else {
        req.extend(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        req.extend(&body);
    }
    req.extend(b"GET /next HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n");
    raw(addr, &req)
}
