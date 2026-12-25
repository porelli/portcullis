//! The invite service (src/invite): Go's invite_test.go / protected_names_test.go
//! ported over real sockets (the listeners' shell, cross-origin protection
//! on the public listener), the Go oracle's vectors (valid_landing,
//! client_ip, rate_limit, jose) and the Task 10 additions.
//!
//! Every service here runs on the production crypto (`RustCrypto`:
//! sha2, getrandom, a fresh P-256 key), wrapped by a TEST-ONLY switch
//! that can make the RNG or the signer fail (D23 and Go's 500
//! server_error); every id_token is ES256-verified against the JWKS.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

#[path = "support/html_view.rs"]
mod html_view;

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enroll::gocompat::http::mux::Matched;
use enroll::gocompat::http::server::{Body, HandlerFuture, Request};
use enroll::gocompat::http::Header;
use enroll::invite::crypto::{InviteCrypto, RngError, RustCrypto, SignError};
use enroll::invite::state::{AuthCode, Invite, Redemption, State};
use enroll::invite::{self, InviteDeps, InviteError, InviteService};
use enroll::keycloak::{BoxFut, KeycloakError, RequireActions};
use enroll::ldap::{LdapError, User, UserLookup};
use enroll::server::{bind, ListenerHandler, Routes, ServeOpts};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const TEST_SECRET: &str = "0123456789abcdef0123456789abcdef-client-RDSECRET";
const TEST_API_SECRET: &str = "0123456789abcdef0123456789abcdef-api-RDSECRET";
const VERIFIER: &str = "verifier-verifier-verifier-verifier-verifier";

/// The CSP every recorded non-3xx HTML answer must gain (ruling R6): the
/// invite CSP for invite_flow.json's domain, example.org.
fn expected_csp() -> Option<String> {
    Some(enroll::pages::invite_csp(b"example.org"))
}

// ---------------------------------------------------------------- fakes

/// TEST ONLY: the production crypto with two failure switches.
struct TestCrypto {
    real: RustCrypto,
    fail_rng: AtomicBool,
    fail_sign: AtomicBool,
}

impl InviteCrypto for TestCrypto {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        self.real.sha256(data)
    }
    fn fill_random(&self, buf: &mut [u8]) -> Result<(), RngError> {
        if self.fail_rng.load(Ordering::SeqCst) {
            return Err(RngError);
        }
        self.real.fill_random(buf)
    }
    fn sign_es256(&self, input: &[u8]) -> Result<[u8; 64], SignError> {
        if self.fail_sign.load(Ordering::SeqCst) {
            return Err(SignError);
        }
        self.real.sign_es256(input)
    }
    fn public_xy(&self) -> ([u8; 32], [u8; 32]) {
        self.real.public_xy()
    }
}

/// user → groups, shared with a fake.
type GroupMap = Arc<Mutex<HashMap<Vec<u8>, Vec<Vec<u8>>>>>;

type GroupsFn = Box<dyn Fn(&[u8]) -> Result<Vec<Vec<u8>>, LdapError> + Send + Sync>;

struct FakeDir {
    groups: Mutex<GroupsFn>,
    group_calls: AtomicUsize,
}

fn default_groups() -> GroupsFn {
    Box::new(|u: &[u8]| match u {
        b"carol" => Ok(vec![b"users_wiki".to_vec(), b"lldap_admin".to_vec()]),
        b"dave" => Err(LdapError::Other(b"ldap down".to_vec())),
        _ => Ok(vec![b"users_wiki".to_vec()]),
    })
}

impl UserLookup for FakeDir {
    fn lookup_user<'a>(&'a self, username: &'a [u8]) -> BoxFut<'a, Result<User, LdapError>> {
        Box::pin(async move {
            match username {
                b"alice" | b"admin" | b"bob" | b"carol" | b"dave" | b"portcullis-hub" => Ok(User {
                    username: username.to_vec(),
                    ..Default::default()
                }),
                _ => Err(LdapError::Other(b"not found".to_vec())),
            }
        })
    }
    fn user_groups<'a>(
        &'a self,
        username: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<Vec<u8>>, LdapError>> {
        Box::pin(async move {
            self.group_calls.fetch_add(1, Ordering::SeqCst);
            (self.groups.lock().unwrap())(username)
        })
    }
}

#[derive(Default)]
struct FakeKc {
    /// The failures' texts (default "down").
    passkey_err: Mutex<Option<Vec<u8>>>,
    totp_err: Mutex<Option<Vec<u8>>>,
    required: Mutex<Vec<String>>,
    passkey_fail: AtomicBool,
    totp_fail: AtomicBool,
    nil_user: AtomicBool,
    no_totp: AtomicBool,
    delay_ms: AtomicU64,
}

impl RequireActions for FakeKc {
    fn require_passkey<'a>(&'a self, username: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>> {
        Box::pin(async move {
            let d = self.delay_ms.load(Ordering::SeqCst);
            if d > 0 {
                tokio::time::sleep(Duration::from_millis(d)).await;
            }
            if self.nil_user.load(Ordering::SeqCst) {
                return Err(KeycloakError::NilUser);
            }
            if self.passkey_fail.load(Ordering::SeqCst) {
                let t = self.passkey_err.lock().unwrap().clone();
                return Err(KeycloakError::Text(t.unwrap_or_else(|| b"down".to_vec())));
            }
            self.required
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(username).into_owned());
            Ok(())
        })
    }
    fn require_totp<'a>(&'a self, username: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>> {
        Box::pin(async move {
            let u = String::from_utf8_lossy(username).into_owned();
            if self.totp_fail.load(Ordering::SeqCst) {
                self.required.lock().unwrap().push(format!("fail:{u}"));
                let t = self.totp_err.lock().unwrap().clone();
                return Err(KeycloakError::Text(t.unwrap_or_else(|| b"down".to_vec())));
            }
            self.required.lock().unwrap().push(format!("totp:{u}"));
            Ok(())
        })
    }
    fn has_totp(&self) -> bool {
        !self.no_totp.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------- the harness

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

struct InviteRoutes {
    svc: Arc<InviteService>,
    local: bool,
}

impl Routes for InviteRoutes {
    fn call<'a, 'c: 'a>(
        &'a self,
        m: &'a Matched<'a, usize>,
        req: &'a Request,
        body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.svc
                .dispatch(m.pattern, m.path_value("token"), req, body, self.local)
                .await
                .unwrap_or_else(|| enroll::gocompat::http::not_found().into())
        })
    }
}

const PUBLIC: &[&str] = &[
    invite::ROUTE_AUTHORIZE,
    invite::ROUTE_SHOW,
    invite::ROUTE_REDEEM,
];
const INTERNAL: &[&str] = &[invite::ROUTE_TOKEN, invite::ROUTE_JWKS];
const API: &[&str] = &[invite::ROUTE_API_CREATE];

#[derive(Clone, Copy)]
enum L {
    Public,
    Internal,
    Api,
    Local,
}

struct T {
    svc: Arc<InviteService>,
    dir: Arc<FakeDir>,
    kc: Arc<FakeKc>,
    crypto: Arc<TestCrypto>,
    now: Arc<Mutex<SystemTime>>,
    addrs: [String; 4],
    logs: Sink,
    _serial: MutexGuard<'static, ()>,
}

impl Drop for T {
    fn drop(&mut self) {
        enroll::gocompat::log::set_output(None);
    }
}

fn start(
    svc: &Arc<InviteService>,
    patterns: &'static [&'static str],
    cop: bool,
    local: bool,
) -> String {
    let rt = runtime();
    let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let h = Arc::new(
        ListenerHandler::new(
            patterns,
            cop,
            InviteRoutes {
                svc: svc.clone(),
                local,
            },
        )
        .unwrap(),
    );
    rt.spawn(async move {
        let _ = enroll::server::serve(l, h, &ServeOpts::go()).await;
    });
    addr
}

fn harness_with(f: impl FnOnce(InviteService) -> InviteService) -> T {
    harness_secret_with(TEST_API_SECRET, f)
}

fn harness_secret_with(api_secret: &str, f: impl FnOnce(InviteService) -> InviteService) -> T {
    let guard = serial();
    let logs = Sink(Arc::new(Mutex::new(Vec::new())));
    enroll::gocompat::log::set_output(Some(Box::new(logs.clone())));
    let dir = Arc::new(FakeDir {
        groups: Mutex::new(default_groups()),
        group_calls: AtomicUsize::new(0),
    });
    let kc = Arc::new(FakeKc::default());
    let crypto = Arc::new(TestCrypto {
        real: RustCrypto::generate().unwrap(),
        fail_rng: AtomicBool::new(false),
        fail_sign: AtomicBool::new(false),
    });
    let now = Arc::new(Mutex::new(SystemTime::now()));
    let n2 = now.clone();
    let protected = enroll::config::protected_group_set(
        b"ops_root",
        std::path::Path::new("/nonexistent"),
        &|_p: &std::path::Path| Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
    );
    let svc = InviteService::new(InviteDeps {
        domain: b"example.org".to_vec(),
        client_secret: Zeroizing::new(TEST_SECRET.as_bytes().to_vec()),
        api_secret: Zeroizing::new(api_secret.as_bytes().to_vec()),
        directory: dir.clone(),
        protected,
        keycloak: kc.clone(),
        crypto: crypto.clone(),
        clock: Arc::new(move || *n2.lock().unwrap()),
    })
    .unwrap();
    let svc = Arc::new(f(svc));
    let addrs = [
        start(&svc, PUBLIC, true, false),
        start(&svc, INTERNAL, false, false),
        start(&svc, API, false, false),
        start(&svc, API, false, true),
    ];
    T {
        svc,
        dir,
        kc,
        crypto,
        now,
        addrs,
        logs,
        _serial: guard,
    }
}

fn harness() -> T {
    harness_with(|s| s)
}

#[derive(Debug)]
struct Resp {
    code: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, k: &str) -> String {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default()
    }
    fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn json(&self) -> BTreeMap<String, String> {
        let v: Value = serde_json::from_slice(&self.body).unwrap_or(Value::Null);
        let mut m = BTreeMap::new();
        if let Value::Object(o) = v {
            for (k, v) in o {
                m.insert(
                    k,
                    v.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| v.to_string()),
                );
            }
        }
        m
    }
    /// The first Set-Cookie's value.
    fn cookie(&self) -> (String, String) {
        let sc = self.header("Set-Cookie");
        let first = sc.split(';').next().unwrap_or("");
        let (n, v) = first.split_once('=').unwrap_or(("", ""));
        (n.to_string(), v.to_string())
    }
}

/// A chunked body (no trailers, as Go's server writes it): every chunk's
/// CRLF checked, and after the `0` chunk exactly `\r\n`.
fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let i = b.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap().trim(), 16).unwrap();
        b = &b[i + 2..];
        if n == 0 {
            assert_eq!(b, b"\r\n", "chunked trailer");
            return out;
        }
        out.extend_from_slice(&b[..n]);
        assert_eq!(&b[n..n + 2], b"\r\n", "chunk end");
        b = &b[n + 2..];
    }
}

impl T {
    fn addr(&self, l: L) -> &str {
        match l {
            L::Public => &self.addrs[0],
            L::Internal => &self.addrs[1],
            L::Api => &self.addrs[2],
            L::Local => &self.addrs[3],
        }
    }

    fn raw(&self, l: L, raw: &[u8]) -> Vec<u8> {
        let mut c = TcpStream::connect(self.addr(l)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(raw).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        out
    }

    fn do_(&self, l: L, method: &str, target: &str, body: &str, hdr: &[(&str, &str)]) -> Resp {
        let mut req = format!(
            "{method} {target} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n"
        );
        for (k, v) in hdr {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() || method == "POST" {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        req.push_str(body);
        let out = self.raw(l, req.as_bytes());
        parse_resp(&out)
    }

    fn api_create(&self, local: bool, user: &str, auth: &str) -> Resp {
        let body = format!("{{\"username\":\"{user}\"}}");
        self.api_post(local, &body, auth)
    }

    fn api_post(&self, local: bool, body: &str, auth: &str) -> Resp {
        let mut hdr = vec![("Content-Type", "application/json")];
        if !auth.is_empty() {
            hdr.push(("Authorization", auth));
        }
        self.do_(
            if local { L::Local } else { L::Api },
            "POST",
            "/internal/invites",
            body,
            &hdr,
        )
    }

    fn hub_post(&self, body: &str) -> Resp {
        self.api_post(false, body, &format!("Bearer {TEST_API_SECRET}"))
    }

    fn mint(&self, user: &str) -> String {
        let w = self.api_create(false, user, &format!("Bearer {TEST_API_SECRET}"));
        assert_eq!(w.code, 201, "create {user}: {}", w.body_str());
        token(&w.json()["url"])
    }

    fn redeem(&self, tok: &str) -> Resp {
        self.do_(
            L::Public,
            "POST",
            &format!("/invite/{tok}"),
            "",
            &[("Sec-Fetch-Site", "same-origin")],
        )
    }

    fn show(&self, tok: &str) -> Resp {
        self.do_(L::Public, "GET", &format!("/invite/{tok}"), "", &[])
    }

    fn authorize(&self, query: &str, cookie: Option<&(String, String)>) -> Resp {
        let c;
        let mut hdr = vec![];
        if let Some((n, v)) = cookie {
            c = format!("{n}={v}");
            hdr.push(("Cookie", c.as_str()));
        }
        self.do_(
            L::Public,
            "GET",
            &format!("/invite/authorize?{query}"),
            "",
            &hdr,
        )
    }

    fn token_req(&self, secret: &str, verifier: &str, code: &str) -> Resp {
        let redirect = String::from_utf8(self.svc.redirect_uri()).unwrap();
        let f = form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &redirect),
            ("client_id", "keycloak"),
            ("client_secret", secret),
            ("code_verifier", verifier),
        ]);
        self.do_(
            L::Internal,
            "POST",
            "/oidc/token",
            &f,
            &[("Content-Type", "application/x-www-form-urlencoded")],
        )
    }

    fn authz_query(&self, nonce: Option<&str>) -> String {
        let redirect = String::from_utf8(self.svc.redirect_uri()).unwrap();
        let challenge = challenge(VERIFIER);
        let mut kv = vec![
            ("client_id", "keycloak"),
            ("redirect_uri", redirect.as_str()),
            ("response_type", "code"),
            ("state", "st"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", "openid"),
        ];
        if let Some(n) = nonce {
            kv.push(("nonce", n));
        }
        form(&kv)
    }

    fn logs(&self) -> String {
        String::from_utf8_lossy(&self.logs.0.lock().unwrap()).into_owned()
    }

    fn required(&self) -> Vec<String> {
        self.kc.required.lock().unwrap().clone()
    }

    fn clear_required(&self) {
        self.kc.required.lock().unwrap().clear();
    }

    fn set_groups(&self, f: GroupsFn) {
        *self.dir.groups.lock().unwrap() = f;
    }

    fn advance(&self, d: Duration) {
        let mut n = self.now.lock().unwrap();
        *n += d;
    }

    fn create(
        &self,
        user: &str,
        landing: &str,
        ttl: Duration,
        allow_admin: bool,
        authenticator: bool,
    ) -> Result<String, InviteError> {
        runtime()
            .block_on(self.svc.create(
                user.as_bytes(),
                landing.as_bytes(),
                ttl.as_nanos() as i64,
                allow_admin,
                authenticator,
            ))
            .map(|(t, _)| t.to_string())
    }

    fn check(&self, user: &[u8], step: &str) -> Result<(), InviteError> {
        runtime().block_on(self.svc.check_not_protected(user, step))
    }
}

fn parse_resp(out: &[u8]) -> Resp {
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(out)));
    let head = std::str::from_utf8(&out[..end]).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap();
    let code: u16 = status.split(' ').nth(1).unwrap().parse().unwrap();
    let mut headers = Vec::new();
    let mut chunked = false;
    for l in lines {
        let (k, v) = l.split_once(": ").unwrap();
        if k.eq_ignore_ascii_case("Transfer-Encoding") && v == "chunked" {
            chunked = true;
        }
        headers.push((k.to_string(), v.as_bytes().to_vec()));
    }
    let raw = &out[end + 4..];
    let body = if chunked { dechunk(raw) } else { raw.to_vec() };
    Resp {
        code,
        headers,
        body,
    }
}

/// Go `url.Values{...}.Encode()` (sorted keys, QueryEscape).
fn form(kv: &[(&str, &str)]) -> String {
    let mut v = enroll::gocompat::url::Values::new();
    for (k, val) in kv {
        v.entry(k.as_bytes().to_vec())
            .or_default()
            .push(val.as_bytes().to_vec());
    }
    String::from_utf8(enroll::gocompat::url::encode(&v)).unwrap()
}

fn challenge(verifier: &str) -> String {
    enroll::gocompat::base64::url_nopad_encode(&Sha256::digest(verifier.as_bytes()))
}

fn token(u: &str) -> String {
    u.rsplit('/').next().unwrap_or("").to_string()
}

fn query_get(loc: &str, key: &str) -> String {
    let q = loc.split_once('?').map(|(_, q)| q).unwrap_or("");
    let (v, _) = enroll::gocompat::url::parse_query(q.as_bytes());
    String::from_utf8(enroll::gocompat::url::values_get(&v, key.as_bytes()).to_vec()).unwrap()
}

fn hub_auth() -> String {
    format!("Bearer {TEST_API_SECRET}")
}

// ---------------------------------------------------------------- Go's tests

#[test]
fn invite_api_auth_and_protected_accounts() {
    let t = harness();
    assert_eq!(t.api_create(false, "alice", "").code, 401, "no secret");
    assert_eq!(
        t.api_create(false, "alice", "Bearer wrong").code,
        401,
        "wrong secret"
    );
    for u in [
        "admin",
        "portcullis-hub",
        "portcullis-readiness-none",
        "Portcullis-Readiness-None",
        "PORTCULLIS-HUB",
        "Admin",
    ] {
        assert_eq!(
            t.api_create(false, u, &hub_auth()).code,
            409,
            "{u} via the Hub API"
        );
    }
    assert_eq!(
        t.api_create(false, "nobody", &hub_auth()).code,
        404,
        "unknown user"
    );
    let w = t.api_create(false, "alice", &hub_auth());
    let out = w.json();
    assert!(
        w.code == 201
            && out["url"].starts_with("https://enroll.example.org/invite/")
            && !out["expires_at"].is_empty(),
        "{w:?}"
    );
    let exp = enroll::gocompat::gotime::parse_rfc3339(out["expires_at"].as_bytes()).unwrap();
    let now = enroll::gocompat::gotime::Time::from_system_time(*t.now.lock().unwrap());
    let d = exp.unix - now.unix;
    assert!((71 * 3600..=73 * 3600).contains(&d), "default expiry {d}");
    assert_eq!(t.api_create(true, "admin", "").code, 201, "admin via exec");
    assert_eq!(
        t.api_create(true, "portcullis-hub", "").code,
        409,
        "portcullis-hub via exec"
    );
    for u in [
        "portcullis-readiness-none",
        "Portcullis-READINESS-none",
        "Portcullis-Hub",
    ] {
        assert_eq!(t.api_create(true, u, "").code, 409, "{u} via exec");
    }
}

#[test]
fn invite_full_flow() {
    let t = harness();
    let first = t.mint("alice");
    let tok = t.mint("alice");
    assert_eq!(t.show(&first).code, 404, "revoked invite still shown");
    for i in 0..2 {
        let w = t.show(&tok);
        assert!(
            w.code == 200 && w.body_str().contains("alice"),
            "show {i}: {}",
            w.code
        );
    }
    let w = t.do_(
        L::Public,
        "POST",
        &format!("/invite/{tok}"),
        "",
        &[("Sec-Fetch-Site", "cross-site")],
    );
    assert_eq!(w.code, 403, "cross-site redeem");
    let w = t.redeem(&tok);
    assert_eq!(w.code, 303, "redeem: {}", w.body_str());
    let loc = w.header("Location");
    assert!(
        loc.starts_with("https://auth.example.org/oauth2/start?"),
        "{loc}"
    );
    assert_eq!(query_get(&loc, "kc_idp_hint"), "portcullis-invite");
    assert_eq!(query_get(&loc, "rd"), "https://example.org/");
    assert_eq!(query_get(&loc, "prompt"), "login");
    assert_eq!(t.required(), vec!["alice"]);
    let sc = w.header("Set-Cookie");
    assert!(
        sc.starts_with("portcullis_invite=")
            && sc.contains("HttpOnly")
            && sc.contains("Secure")
            && sc.contains("Path=/invite/"),
        "{sc}"
    );
    let cookie = w.cookie();
    assert_eq!(t.redeem(&tok).code, 404, "second redeem");

    let q = t.authz_query(Some("n0"));
    let bad = q.replace(
        &form(&[(
            "redirect_uri",
            &String::from_utf8(t.svc.redirect_uri()).unwrap(),
        )]),
        &form(&[("redirect_uri", "https://evil.example.com/cb")]),
    );
    let w = t.authorize(&bad, Some(&cookie));
    assert!(
        w.code == 404 && w.header("Location").is_empty(),
        "bad redirect_uri: {}",
        w.code
    );
    assert_eq!(t.authorize(&q, None).code, 404, "authorize without cookie");
    let w = t.authorize(&q, Some(&cookie));
    assert_eq!(w.code, 302, "authorize: {}", w.body_str());
    let cb = w.header("Location");
    assert_eq!(
        cb.split('?').next().unwrap().as_bytes(),
        t.svc.redirect_uri().as_slice()
    );
    assert_eq!(query_get(&cb, "state"), "st");
    let code = query_get(&cb, "code");
    assert_eq!(t.authorize(&q, Some(&cookie)).code, 404, "second authorize");

    assert_eq!(
        t.token_req("wrong", VERIFIER, &code).code,
        401,
        "wrong secret"
    );
    assert_eq!(
        t.token_req(TEST_SECRET, "wrong-verifier", &code).code,
        400,
        "wrong verifier"
    );
    // The failed PKCE attempt burnt the code: a fresh one.
    let tok = t.mint("alice");
    let cookie = t.redeem(&tok).cookie();
    let cb = t.authorize(&q, Some(&cookie)).header("Location");
    let code = query_get(&cb, "code");
    let w = t.token_req(TEST_SECRET, VERIFIER, &code);
    assert_eq!(w.code, 200, "token: {}", w.body_str());
    let claims = verify_jwt(&t, &w.json()["id_token"]);
    assert_eq!(claims["sub"], "alice");
    assert_eq!(claims["preferred_username"], "alice");
    assert_eq!(claims["aud"], "keycloak");
    assert_eq!(claims["iss"], "https://enroll.example.org/invite");
    assert_eq!(claims["nonce"], "n0");
    assert_eq!(
        t.token_req(TEST_SECRET, VERIFIER, &code).code,
        400,
        "code reuse"
    );
}

/// The JWKS answer's one key as a p256 verifying key (x and y are
/// base64url of exactly 32 bytes each, go-jose's fixed size).
fn jwks_key(jwks: &Value) -> VerifyingKey {
    let k = &jwks["keys"][0];
    let x = enroll::gocompat::base64::raw_url_decode(k["x"].as_str().unwrap().as_bytes()).unwrap();
    let y = enroll::gocompat::base64::raw_url_decode(k["y"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!((x.len(), y.len()), (32, 32));
    let mut sec1 = vec![4u8];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    VerifyingKey::from_sec1_bytes(&sec1).unwrap()
}

/// ES256 check of a compact JWS: r ‖ s (64 bytes) over `header.payload`.
fn es256_verifies(key: &VerifyingKey, jwt: &str) -> bool {
    let Some((input, sig)) = jwt.rsplit_once('.') else {
        return false;
    };
    let Ok(sig) = enroll::gocompat::base64::raw_url_decode(sig.as_bytes()) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig) else {
        return false;
    };
    key.verify(input.as_bytes(), &sig).is_ok()
}

/// Go's verifyJWT: the header names the JWKS key and the ES256
/// signature verifies with it.
fn verify_jwt(t: &T, jwt: &str) -> serde_json::Map<String, Value> {
    let w = t.do_(L::Internal, "GET", "/oidc/jwks", "", &[]);
    let jwks: Value = serde_json::from_slice(&w.body).unwrap();
    let k = &jwks["keys"][0];
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let sig = enroll::gocompat::base64::raw_url_decode(parts[2].as_bytes()).unwrap();
    assert_eq!(sig.len(), 64);
    assert!(es256_verifies(&jwks_key(&jwks), jwt), "ES256 signature");
    let hdr: Value = serde_json::from_slice(
        &enroll::gocompat::base64::raw_url_decode(parts[0].as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(hdr["alg"], "ES256");
    assert_eq!(hdr["kid"], k["kid"]);
    let pb = enroll::gocompat::base64::raw_url_decode(parts[1].as_bytes()).unwrap();
    match serde_json::from_slice(&pb).unwrap() {
        Value::Object(o) => o,
        v => panic!("{v}"),
    }
}

#[test]
fn invite_expiry_and_landing() {
    let t = harness();
    let tok = t
        .create(
            "bob",
            "https://hub.example.org/",
            Duration::from_secs(3600),
            false,
            false,
        )
        .unwrap();
    t.advance(Duration::from_secs(7200));
    assert!(
        t.svc.peek(tok.as_bytes()).is_none(),
        "expired invite still valid"
    );
    for l in [
        "http://example.org/",
        "https://evil.com/",
        "https://example.org.evil.com/",
        "https://u@example.org/",
        "https://example.org:8443/",
        "https://hub.example.\u{212A}rg/",
        "https://hub.exampl\u{0130}.org/",
        "https://h\u{00fc}b.example.org/",
        "https://hub.example.org%C3%A4/",
    ] {
        assert!(
            t.create("bob", l, Duration::ZERO, false, false).is_err(),
            "landing {l} accepted"
        );
    }
    for l in [
        "https://HUB.Example.ORG/",
        "https://xn--hb-hoa.example.org/",
    ] {
        assert!(
            t.create("bob", l, Duration::ZERO, false, false).is_ok(),
            "landing {l} refused"
        );
    }
    assert_eq!(
        t.create("bob", "", Duration::from_secs(8 * 24 * 3600), false, false),
        Err(InviteError::TtlAbove)
    );
    assert!(
        t.svc.peek(b"short").is_none() && t.svc.consume(b"../../etc").is_none(),
        "malformed token accepted"
    );
}

#[test]
fn invite_keycloak_down_keeps_the_link() {
    let t = harness();
    t.kc.passkey_fail.store(true, Ordering::SeqCst);
    let tok = t.create("alice", "", Duration::ZERO, false, false).unwrap();
    assert_eq!(t.redeem(&tok).code, 503, "redeem with Keycloak down");
    assert!(
        t.svc.peek(tok.as_bytes()).is_some(),
        "the link was consumed although Keycloak was down"
    );
}

#[test]
fn invite_api_refuses_administrators() {
    let t = harness();
    let w = t.api_create(false, "carol", &hub_auth());
    assert!(
        w.code == 409 && w.json()["error"].contains("./portcullis invite"),
        "{w:?}"
    );
    assert_eq!(
        t.api_create(false, "dave", &hub_auth()).code,
        503,
        "group lookup failure must fail closed"
    );
    t.set_groups(Box::new(|_| Ok(vec![b"ops_root".to_vec()])));
    assert_eq!(
        t.api_create(false, "alice", &hub_auth()).code,
        409,
        "INVITE_PROTECTED_GROUPS member"
    );
    assert_eq!(
        t.api_create(true, "carol", "").code,
        201,
        "lldap_admin member via exec"
    );
    drop(t);
    // s.userGroups = nil: every API create fails closed.
    let t = harness_with(InviteService::without_user_groups);
    assert_eq!(
        t.api_create(false, "alice", &hub_auth()).code,
        503,
        "no group lookup configured must fail closed"
    );
    assert_eq!(
        t.api_create(true, "carol", "").code,
        201,
        "lldap_admin member via exec"
    );
}

#[test]
fn invite_api_recheck_after_promotion() {
    let t = harness();
    let groups: GroupMap = Arc::new(Mutex::new(HashMap::new()));
    let fails = Arc::new(AtomicBool::new(false));
    let set = |g: &[&str]| {
        groups.lock().unwrap().insert(
            b"alice".to_vec(),
            g.iter().map(|s| s.as_bytes().to_vec()).collect(),
        );
    };
    set(&["users_wiki"]);
    let (g2, f2) = (groups.clone(), fails.clone());
    t.set_groups(Box::new(move |u| {
        if f2.load(Ordering::SeqCst) {
            return Err(LdapError::Other(b"ldap down".to_vec()));
        }
        Ok(g2.lock().unwrap().get(u).cloned().unwrap_or_default())
    }));
    let authz = t.authz_query(None);

    // 1. Promoted before redeeming.
    let tok = t.mint("alice");
    set(&["users_wiki", "lldap_admin"]);
    assert_eq!(t.redeem(&tok).code, 403, "redeem after promotion");
    assert!(t.required().is_empty(), "{:?}", t.required());
    set(&["users_wiki"]);
    assert_eq!(t.redeem(&tok).code, 404, "the cancelled invite still works");

    // 2. Promoted between redeem and authorize.
    let cookie = t.redeem(&t.mint("alice")).cookie();
    set(&["lldap_admin"]);
    let w = t.authorize(&authz, Some(&cookie));
    assert!(
        w.code == 403 && w.header("Location").is_empty(),
        "authorize after promotion: {}",
        w.code
    );

    // 3. Promoted between authorize and the token exchange.
    set(&["users_wiki"]);
    let cookie = t.redeem(&t.mint("alice")).cookie();
    let cb = t.authorize(&authz, Some(&cookie)).header("Location");
    set(&["lldap_password_manager"]);
    let w = t.token_req(TEST_SECRET, VERIFIER, &query_get(&cb, "code"));
    assert!(
        w.code == 400 && !w.body_str().contains("id_token"),
        "token after promotion: {}",
        w.code
    );

    // 4. Lookup failure at redeem: fail closed, the link stays usable.
    set(&["users_wiki"]);
    let tok = t.mint("alice");
    fails.store(true, Ordering::SeqCst);
    assert_eq!(t.redeem(&tok).code, 503, "redeem with LLDAP down");
    fails.store(false, Ordering::SeqCst);
    assert!(
        t.svc.peek(tok.as_bytes()).is_some(),
        "link consumed although the group check failed"
    );

    // 5. A promoted user's server-made (CLI) invite is not affected.
    set(&["lldap_admin"]);
    let ltok = t.create("alice", "", Duration::ZERO, true, false).unwrap();
    assert_eq!(t.redeem(&ltok).code, 303, "CLI invite for an administrator");
}

#[test]
fn create_authenticator_strict_body() {
    let t = harness();
    for bad in [
        r#"{"username":"alice","authenticator":true,"x":1}"#,
        r#"{"username":"alice","Authenticator":"yes"}"#,
        r#"{"username":"alice","authenticator":"true"}"#,
        r#"{"username":"alice","otp":true}"#,
        r#"{"username":"alice"} {"username":"bob"}"#,
    ] {
        let w = t.hub_post(bad);
        assert_eq!(w.code, 400, "{bad}: {}", w.body_str());
    }
    for (body, want) in [
        (r#"{"username":"alice"}"#, false),
        (r#"{"username":"bob","authenticator":false}"#, false),
        (
            r#"{"username":"alice","ttl":"1h","landing":"https://hub.example.org/","authenticator":true}"#,
            true,
        ),
    ] {
        let w = t.hub_post(body);
        assert_eq!(w.code, 201, "{body}: {}", w.body_str());
        let inv = t.svc.peek(token(&w.json()["url"]).as_bytes()).unwrap();
        assert_eq!(inv.authenticator, want, "{body}");
    }
    assert_eq!(
        t.hub_post(r#"{"username":"carol2","authenticator":true}"#)
            .code,
        404
    );
    assert_eq!(
        t.hub_post(r#"{"username":"carol","authenticator":true}"#)
            .code,
        409,
        "lldap_admin member"
    );
}

#[test]
fn redeem_adds_totp_after_passkey() {
    let t = harness();
    let link = |body: &str| token(&t.hub_post(body).json()["url"]);
    assert_eq!(
        t.redeem(&link(r#"{"username":"bob"}"#)).code,
        303,
        "plain redeem"
    );
    assert_eq!(t.required(), vec!["bob"]);
    t.clear_required();
    let tok = link(r#"{"username":"alice","authenticator":true}"#);
    t.kc.totp_fail.store(true, Ordering::SeqCst);
    assert_eq!(t.redeem(&tok).code, 503, "totp failure");
    assert_eq!(t.required(), vec!["alice", "fail:alice"]);
    assert!(
        t.svc.peek(tok.as_bytes()).is_some(),
        "the link was used up by a failed redeem"
    );
    t.clear_required();
    t.kc.passkey_fail.store(true, Ordering::SeqCst);
    let c = t.redeem(&tok).code;
    assert!(
        c == 503 && t.required().is_empty(),
        "passkey failure: {c} {:?}",
        t.required()
    );
    t.kc.passkey_fail.store(false, Ordering::SeqCst);
    t.kc.totp_fail.store(false, Ordering::SeqCst);
    assert_eq!(t.redeem(&tok).code, 303, "retry");
    assert_eq!(t.required(), vec!["alice", "totp:alice"]);
    assert_eq!(t.redeem(&tok).code, 404, "second redeem");
}

/// TestCLINeverAuthenticator's loopback-API half (the CLI body is
/// tests/cli.rs::cli_never_sends_authenticator).
#[test]
fn loopback_never_authenticator() {
    let t = harness();
    let w = t.api_post(true, r#"{"username":"admin","authenticator":true}"#, "");
    assert_eq!(w.code, 400, "loopback authenticator: {}", w.body_str());
    assert_eq!(
        t.create("alice", "", Duration::ZERO, true, true),
        Err(InviteError::AuthenticatorCli)
    );
    t.kc.no_totp.store(true, Ordering::SeqCst);
    let w = t.hub_post(r#"{"username":"alice","authenticator":true}"#);
    assert!(
        w.code == 503 && w.body_str().contains("isn't available on this server"),
        "{}",
        w.body_str()
    );
    let w = t.api_post(true, r#"{"username":"admin"}"#, "");
    assert!(
        w.code == 201 && t.required().is_empty(),
        "loopback plain: {}",
        w.code
    );
}

const FAIL_OPEN_NAMES: &[&str] = &["a=b", "a,b", "a+b", "a\\b", "#a", "a\"b", "a;b"];

#[test]
fn protected_check_refuses_names_outside_the_grammar() {
    let t = harness();
    t.set_groups(Box::new(|_| Ok(vec![])));
    let mut refused: Vec<Vec<u8>> = FAIL_OPEN_NAMES
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
    for u in [
        &b"a b"[..],
        b"Plain",
        b"a<b",
        b"a\xffb",
        b"-a",
        b"",
        &[b'a'; 65][..],
    ] {
        refused.push(u.to_vec());
    }
    for u in &refused {
        for step in ["create", "redeem", "authorize", "token"] {
            assert_eq!(
                t.check(u, step),
                Err(InviteError::NameNotEligible),
                "{u:?} at {step}"
            );
        }
    }
    assert_eq!(t.dir.group_calls.load(Ordering::SeqCst), 0);
    let logs = t.logs();
    for u in FAIL_OPEN_NAMES {
        assert!(!logs.contains(u), "the log names {u:?}:\n{logs}");
    }
    for u in [&b"plain"[..], b"a.b", b"a_b", b"a-b", b"0", &[b'a'; 64][..]] {
        assert_eq!(t.check(u, "create"), Ok(()), "{u:?}");
    }
    assert_eq!(t.dir.group_calls.load(Ordering::SeqCst), 6);
    for u in FAIL_OPEN_NAMES {
        let q = serde_json::to_string(u).unwrap();
        let w = t.api_create(false, &q[1..q.len() - 1], &hub_auth());
        let out = w.json();
        assert!(
            w.code == 403
                && out["error"] == "this account can't use a setup link; ask an administrator"
                && !out["error"].contains(u),
            "API create {u:?}: {w:?}"
        );
    }
}

/// Go TestNameNotEligibleAtEveryStep (ruling 2026-12-22): the four steps'
/// 403s, each in its shape, nothing consumed, no lookup, no name logged.
#[test]
fn name_not_eligible_at_every_step() {
    let not_eligible_page = "This account can&#39;t use a setup link. Ask an administrator.";
    for u in FAIL_OPEN_NAMES {
        let t = harness();
        t.set_groups(Box::new(|_| Ok(vec![])));
        let exp = *t.now.lock().unwrap() + Duration::from_secs(3600);
        // create (API): 403 JSON.
        let q = serde_json::to_string(u).unwrap();
        let w = t.api_create(false, &q[1..q.len() - 1], &hub_auth());
        assert!(
            w.code == 403
                && w.json()["error"] == "this account can't use a setup link; ask an administrator",
            "{u} create: {w:?}"
        );
        // redeem: 403 page, the link unused, no Keycloak action.
        let tok = t.svc.random_token(32).unwrap().to_string();
        let k = t.svc.hash_key(tok.as_bytes());
        t.svc.with_state(|s: &mut State| {
            s.invites.insert(
                k,
                Invite {
                    user: u.as_bytes().to_vec(),
                    landing: b"https://example.org/".to_vec(),
                    expires: exp,
                    api_created: true,
                    authenticator: false,
                },
            )
        });
        let w = t.redeem(&tok);
        assert!(
            w.code == 403
                && w.body_str().contains(not_eligible_page)
                && w.header("Location").is_empty(),
            "{u} redeem: {w:?}"
        );
        assert!(t.svc.peek(tok.as_bytes()).is_some() && t.required().is_empty());
        // authorize: 403 page, no code.
        let cookie = t.svc.random_token(32).unwrap().to_string();
        let k = t.svc.hash_key(cookie.as_bytes());
        t.svc.with_state(|s: &mut State| {
            s.redemptions.insert(
                k,
                Redemption {
                    user: u.as_bytes().to_vec(),
                    landing: b"https://example.org/".to_vec(),
                    expires: exp,
                    api_created: true,
                    authenticator: false,
                },
            )
        });
        let w = t.authorize(
            &t.authz_query(None),
            Some(&("portcullis_invite".to_string(), cookie)),
        );
        assert!(
            w.code == 403
                && w.body_str().contains(not_eligible_page)
                && w.header("Location").is_empty(),
            "{u} authorize: {w:?}"
        );
        assert!(t.svc.with_state(|s: &mut State| s.codes.is_empty()));
        // token: 403 invalid_grant.
        let code = t.svc.random_token(32).unwrap().to_string();
        let k = t.svc.hash_key(code.as_bytes());
        t.svc.with_state(|s: &mut State| {
            s.codes.insert(
                k,
                AuthCode {
                    user: u.as_bytes().to_vec(),
                    nonce: vec![],
                    redirect_uri: t.svc.redirect_uri(),
                    challenge: challenge(VERIFIER).into_bytes(),
                    expires: exp,
                    api_created: true,
                },
            )
        });
        let w = t.token_req(TEST_SECRET, VERIFIER, &code);
        assert!(
            w.code == 403 && w.body == b"{\"error\":\"invalid_grant\"}\n",
            "{u} token: {w:?}"
        );
        assert_eq!(t.dir.group_calls.load(Ordering::SeqCst), 0);
        let logs = t.logs();
        assert!(!logs.contains(u), "{u}: the log names it:\n{logs}");
        let escaped = String::from_utf8(enroll::gocompat::url::query_escape(u.as_bytes())).unwrap();
        assert!(
            !logs.contains(&escaped),
            "{u}: the log names it escaped ({escaped}):\n{logs}"
        );
        assert_eq!(
            logs.matches("the username is outside the LLDAP username grammar")
                .count(),
            4,
            "{logs}"
        );
    }
}

// ---------------------------------------------------------------- Task 10 additions

/// Carry 5: Keycloak's `[null]` user list is Go's recovered panic
/// (500 internal error, Connection: close, the guard's log line); the
/// link stays unused.
#[test]
fn keycloak_nil_user_is_the_panic_answer() {
    let t = harness();
    let tok = t.mint("alice");
    t.kc.nil_user.store(true, Ordering::SeqCst);
    let w = t.redeem(&tok);
    assert_eq!(w.code, 500);
    assert_eq!(w.header("Connection"), "close");
    assert_eq!(w.body, b"internal error\n");
    assert!(
        t.logs()
            .contains("ERROR: request handler panicked (POST /invite/{token})"),
        "{}",
        t.logs()
    );
    assert!(t.svc.peek(tok.as_bytes()).is_some());
}

/// D23: a failed CSPRNG read never yields a token.
#[test]
fn rng_failure_is_the_panic_answer() {
    let t = harness();
    t.crypto.fail_rng.store(true, Ordering::SeqCst);
    let w = t.api_create(false, "alice", &hub_auth());
    assert!(w.code == 500 && w.header("Connection") == "close", "{w:?}");
    assert!(t
        .logs()
        .contains("ERROR: request handler panicked (POST /internal/invites)"));
    assert!(t.svc.with_state(|s: &mut State| s.invites.is_empty()));
}

/// The panic answer's shape: 500, Connection: close, no cookie, no
/// redirect, no token body, the route's guard line.
fn assert_rng_panic(t: &T, w: &Resp, route: &str) {
    assert!(
        w.code == 500 && w.header("Connection") == "close",
        "{route}: {w:?}"
    );
    assert_eq!(w.body, b"internal error\n", "{route}");
    assert!(
        w.headers
            .iter()
            .all(|(k, _)| !k.eq_ignore_ascii_case("Set-Cookie")),
        "{route}: {w:?}"
    );
    assert_eq!(w.header("Location"), "", "{route}");
    assert!(
        t.logs()
            .contains(&format!("ERROR: request handler panicked ({route})")),
        "{route}: {}",
        t.logs()
    );
}

/// D23 on the other three steps: the RNG fails after setup. Nothing is
/// issued; what the step already took stays consumed, as in Go (redeem
/// burns the invite, authorize removes the redemption, token removes the
/// code).
#[test]
fn rng_failure_at_redeem_authorize_and_token() {
    // redeem: no redemption cookie.
    let t = harness();
    let tok = t.mint("alice");
    t.crypto.fail_rng.store(true, Ordering::SeqCst);
    let w = t.redeem(&tok);
    assert_rng_panic(&t, &w, "POST /invite/{token}");
    assert!(t.svc.with_state(|s: &mut State| s.redemptions.is_empty()));
    drop(t);

    // authorize: no code in a redirect.
    let t = harness();
    let cookie = t.redeem(&t.mint("alice")).cookie();
    t.crypto.fail_rng.store(true, Ordering::SeqCst);
    let w = t.authorize(&t.authz_query(None), Some(&cookie));
    assert_rng_panic(&t, &w, "GET /invite/authorize");
    assert!(t.svc.with_state(|s: &mut State| s.codes.is_empty()));
    drop(t);

    // token: no access token, no id_token.
    let t = harness();
    let cookie = t.redeem(&t.mint("alice")).cookie();
    let cb = t
        .authorize(&t.authz_query(None), Some(&cookie))
        .header("Location");
    t.crypto.fail_rng.store(true, Ordering::SeqCst);
    let w = t.token_req(TEST_SECRET, VERIFIER, &query_get(&cb, "code"));
    assert_rng_panic(&t, &w, "POST /oidc/token");
    let body = String::from_utf8_lossy(&w.body);
    assert!(
        !body.contains("access_token") && !body.contains("id_token"),
        "{body}"
    );
    // As Go (invite.go:711): handleToken logs "token issued" after signing
    // and before randomToken, so the line precedes the panic's line.
    let logs = t.logs();
    let issued = logs.find("INVITE token issued user=alice").unwrap();
    let panicked = logs
        .find("ERROR: request handler panicked (POST /oidc/token)")
        .unwrap();
    assert!(issued < panicked, "{logs}");
}

/// Plan acceptance #1 from one client IP, as Go: one POST wins (303);
/// every loser is a 404 that counts one failure for the IP or, once 20
/// are counted, a 429 that counts none.
#[test]
fn redeem_single_use_under_64_concurrent_posts_one_ip() {
    let t = harness();
    let tok = t.mint("alice");
    t.kc.delay_ms.store(300, Ordering::SeqCst);
    let codes: Vec<u16> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..64)
            .map(|_| {
                let (t, tok) = (&t, &tok);
                sc.spawn(move || {
                    t.do_(
                        L::Public,
                        "POST",
                        &format!("/invite/{tok}"),
                        "",
                        &[
                            ("Sec-Fetch-Site", "same-origin"),
                            ("X-Forwarded-For", "192.0.2.77"),
                        ],
                    )
                    .code
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(codes.iter().filter(|&&c| c == 303).count(), 1, "{codes:?}");
    assert!(
        codes.iter().all(|&c| c == 303 || c == 404 || c == 429),
        "{codes:?}"
    );
    let n404 = codes.iter().filter(|&&c| c == 404).count();
    let fails: Vec<(Vec<u8>, usize)> = t
        .svc
        .with_state(|s: &mut State| s.fails.iter().map(|(k, v)| (k.clone(), v.len())).collect());
    assert_eq!(fails, vec![(b"192.0.2.77".to_vec(), n404)], "{codes:?}");
    assert_eq!(t.svc.with_state(|s: &mut State| s.redemptions.len()), 1);
}

#[test]
fn redeem_single_use_under_64_concurrent_posts() {
    let t = harness();
    let tok = t.mint("alice");
    // Keycloak slow enough that every POST passes peek first; one client
    // IP each, so the losers' failures never reach the rate limit.
    t.kc.delay_ms.store(300, Ordering::SeqCst);
    let codes: Vec<u16> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..64)
            .map(|i| {
                let (t, tok) = (&t, &tok);
                sc.spawn(move || {
                    let ip = format!("192.0.2.{i}");
                    t.do_(
                        L::Public,
                        "POST",
                        &format!("/invite/{tok}"),
                        "",
                        &[("Sec-Fetch-Site", "same-origin"), ("X-Forwarded-For", &ip)],
                    )
                    .code
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(codes.iter().filter(|&&c| c == 303).count(), 1, "{codes:?}");
    assert_eq!(codes.iter().filter(|&&c| c == 404).count(), 63, "{codes:?}");
    assert_eq!(t.svc.with_state(|s: &mut State| s.redemptions.len()), 1);
    assert!(t
        .logs()
        .contains("reason=\"token used concurrently (redeem)\""));
}

#[test]
fn promotion_between_authorize_and_token_cancels() {
    let t = harness();
    let promoted = Arc::new(AtomicBool::new(false));
    let p2 = promoted.clone();
    t.set_groups(Box::new(move |_| {
        Ok(if p2.load(Ordering::SeqCst) {
            vec![b"lldap_admin".to_vec()]
        } else {
            vec![b"users_wiki".to_vec()]
        })
    }));
    let cookie = t.redeem(&t.mint("alice")).cookie();
    let cb = t
        .authorize(&t.authz_query(None), Some(&cookie))
        .header("Location");
    // A second pending API invite, cancelled with the code.
    let other = t.mint("alice");
    let _ = other;
    promoted.store(true, Ordering::SeqCst);
    let w = t.token_req(TEST_SECRET, VERIFIER, &query_get(&cb, "code"));
    assert!(
        w.code == 400 && w.body == b"{\"error\":\"invalid_grant\"}\n",
        "{w:?}"
    );
    assert!(t.svc.with_state(|s: &mut State| s.invites.is_empty()
        && s.codes.is_empty()
        && s.redemptions.is_empty()));
    assert!(t.logs().contains("INVITE refused user=alice step=token: member of protected group lldap_admin (API invite); cancelled 1 pending"), "{}", t.logs());
}

#[test]
fn no_secret_in_invite_logs() {
    let t = harness();
    let mut secrets: Vec<String> = vec!["RDSECRET".into(), VERIFIER.into()];
    let tok = t.mint("alice");
    secrets.push(tok.clone());
    t.show(&tok);
    let w = t.redeem(&tok);
    let cookie = w.cookie();
    secrets.push(cookie.1.clone());
    let cb = t
        .authorize(&t.authz_query(Some("nonce-RDSECRET")), Some(&cookie))
        .header("Location");
    let code = query_get(&cb, "code");
    secrets.push(code.clone());
    t.token_req("wrong-RDSECRET", VERIFIER, &code);
    let cookie = t.redeem(&t.mint("alice")).cookie();
    secrets.push(cookie.1.clone());
    let cb = t
        .authorize(&t.authz_query(Some("n")), Some(&cookie))
        .header("Location");
    let code = query_get(&cb, "code");
    secrets.push(code.clone());
    let w = t.token_req(TEST_SECRET, "bad-RDSECRET", &code);
    assert_eq!(w.code, 400);
    let cookie = t.redeem(&t.mint("alice")).cookie();
    let cb = t
        .authorize(&t.authz_query(Some("n")), Some(&cookie))
        .header("Location");
    let w = t.token_req(TEST_SECRET, VERIFIER, &query_get(&cb, "code"));
    assert_eq!(w.code, 200);
    let out = w.json();
    secrets.push(out["access_token"].clone());
    secrets.push(out["id_token"].clone());
    t.api_create(false, "alice", "Bearer wrong-RDSECRET");
    t.show("x".repeat(43).as_str());
    let logs = t.logs();
    for s in &secrets {
        assert!(
            !s.is_empty() && !logs.contains(s.as_str()),
            "{s:?} in the log:\n{logs}"
        );
    }
    assert!(logs.contains("INVITE token issued user=alice"));
}

#[test]
fn rate_limit_answers_429_after_20_failures() {
    let t = harness();
    for _ in 0..20 {
        assert_eq!(t.show(&"A".repeat(43)).code, 404);
    }
    let w = t.show(&"A".repeat(43));
    assert_eq!(
        (w.code, w.body_str().as_str()),
        (429, "too many attempts, try again in a minute\n")
    );
    t.advance(Duration::from_secs(60));
    assert_eq!(t.show(&"A".repeat(43)).code, 404);
}

// ---------------------------------------------------------------- CSP (plan 10c task 3)

/// The brief's CSP for a valid domain, verbatim.
const CSP_EXAMPLE_ORG: &str = "default-src 'none'; style-src 'self'; font-src 'self'; img-src data:; form-action 'self' https://auth.example.org; base-uri 'none'; frame-ancestors 'none'";
/// The same with `form-action 'self'` only (a domain that isn't a hostname).
const CSP_SELF_ONLY: &str = "default-src 'none'; style-src 'self'; font-src 'self'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

/// An HTML page's headers: exactly one `invite_csp("example.org")`, at
/// Go's sorted position (after Cache-Control, before Content-Type), and
/// today's noStore headers kept.
fn assert_page_headers(w: &Resp, what: &str) {
    let csp = enroll::pages::invite_csp(b"example.org");
    let names: Vec<&str> = w.headers.iter().map(|(k, _)| k.as_str()).collect();
    let at = |k: &str| names.iter().position(|n| *n == k);
    assert_eq!(
        names
            .iter()
            .filter(|n| n.eq_ignore_ascii_case("Content-Security-Policy"))
            .count(),
        1,
        "{what}: {names:?}"
    );
    assert_eq!(w.header("Content-Security-Policy"), csp, "{what}");
    let (cc, csp_at, ct) = (
        at("Cache-Control").unwrap(),
        at("Content-Security-Policy").unwrap(),
        at("Content-Type").unwrap(),
    );
    assert!(cc < csp_at && csp_at < ct, "{what}: order {names:?}");
    assert_eq!(w.header("Cache-Control"), "no-store", "{what}");
    assert_eq!(w.header("Referrer-Policy"), "no-referrer", "{what}");
    assert_eq!(w.header("X-Robots-Tag"), "noindex", "{what}");
    assert_eq!(
        w.header("Content-Type"),
        "text/html; charset=utf-8",
        "{what}"
    );
}

/// Go `TestInvitePagesCarryTheCSP` (ruling R2: not the 429): show (200),
/// an unknown token (404), an administrator's API link at redeem (403),
/// the directory down (503) and Keycloak down (503).
#[test]
fn invite_pages_carry_the_csp() {
    let t = harness();
    let tok = t.mint("alice");
    let w = t.show(&tok);
    assert_eq!(w.code, 200);
    assert!(w.body_str().contains("alice"), "{}", w.body_str());
    assert_page_headers(&w, "show");

    let w = t.show(&"A".repeat(43));
    assert_eq!(w.code, 404);
    assert!(w
        .body_str()
        .contains("This setup link is invalid, expired or already used."));
    assert_page_headers(&w, "gone");

    let tok = t.mint("alice");
    t.set_groups(Box::new(|_| Ok(vec![b"lldap_admin".to_vec()])));
    let w = t.redeem(&tok);
    assert_eq!(w.code, 403);
    assert!(w
        .body_str()
        .contains("the account is now an administrator account."));
    assert_page_headers(&w, "admin");

    t.set_groups(default_groups());
    let tok = t.mint("alice");
    t.set_groups(Box::new(|_| Err(LdapError::Other(b"ldap down".to_vec()))));
    let w = t.redeem(&tok);
    assert_eq!(w.code, 503);
    assert!(w
        .body_str()
        .contains("The directory is not reachable right now."));
    assert_page_headers(&w, "directory down");

    t.set_groups(default_groups());
    t.kc.passkey_fail.store(true, Ordering::SeqCst);
    let tok = t.create("alice", "", Duration::ZERO, false, false).unwrap();
    let w = t.redeem(&tok);
    assert_eq!(w.code, 503);
    assert!(w
        .body_str()
        .contains("The sign-in service is not reachable right now."));
    assert_page_headers(&w, "keycloak down");
}

/// `invite_csp` for a valid domain is the brief's text; for anything that
/// isn't a lowercase LDH hostname (the gate's `valid_hostname`) it is
/// `form-action 'self'` only, carrying nothing from the input.
#[test]
fn invite_csp_fails_closed() {
    assert_eq!(enroll::pages::invite_csp(b"example.org"), CSP_EXAMPLE_ORG);
    assert_eq!(
        enroll::pages::invite_csp(b"a-b.c0.example.org"),
        CSP_EXAMPLE_ORG.replace("example.org", "a-b.c0.example.org")
    );
    let long = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert_eq!(long.len(), 254);
    let at_limit = &long[..253];
    assert!(enroll::pages::invite_csp(at_limit.as_bytes()).contains(" https://auth."));
    for bad in [
        &b"a;b"[..],
        b"",
        b"A B",
        b"example.org.",
        b"exa'mple.org",
        long.as_bytes(),
        b"Example.org",
        b"example",
        b"example.org; script-src *",
        b"ex ample.org",
        b"-a.org",
        b"a-.org",
        b"a..org",
        b".a.org",
        b"*.example.org",
        b"example.org:443",
        b"example.org\n",
        b"\xffexample.org",
        b"\"example.org\"",
    ] {
        assert_eq!(
            enroll::pages::invite_csp(bad),
            CSP_SELF_ONLY,
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    let label64 = format!("{}.org", "a".repeat(64));
    assert_eq!(enroll::pages::invite_csp(label64.as_bytes()), CSP_SELF_ONLY);
}

/// Go `TestNonHTMLAnswersHaveNoCSP`: the OIDC token and JWKS answers, the
/// API's JSON and redeem's redirect carry no CSP (the asset: tests/assets.rs).
#[test]
fn non_html_answers_have_no_csp() {
    // Counted by name: an empty CSP header would still be a header.
    let csps = |w: &Resp| {
        w.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Security-Policy"))
            .count()
    };
    let t = harness();
    let w = t.token_req(TEST_SECRET, VERIFIER, "nope");
    assert_eq!(w.code, 400);
    assert_eq!(csps(&w), 0, "token");
    let w = t.do_(L::Internal, "GET", "/oidc/jwks", "", &[]);
    assert_eq!(w.code, 200);
    assert_eq!(csps(&w), 0, "jwks");
    let w = t.api_create(false, "alice", &hub_auth());
    assert_eq!(w.code, 201);
    assert_eq!(csps(&w), 0, "internal/invites");
    let w = t.api_create(false, "alice", "");
    assert_eq!(w.code, 401);
    assert_eq!(csps(&w), 0, "internal/invites 401");
    let tok = t.mint("alice");
    let w = t.redeem(&tok);
    assert_eq!(w.code, 303);
    assert_eq!(csps(&w), 0, "redeem redirect");
}

/// Ruling R2: a limited IP's 429 on show, redeem and authorize is today's
/// plain-text `http.Error` answer byte for byte (the export pins it): no
/// template, no CSP.
#[test]
fn too_many_stays_plain_text() {
    let t = harness();
    for _ in 0..20 {
        assert_eq!(t.show(&"A".repeat(43)).code, 404);
    }
    let tok = "A".repeat(43);
    let reqs = [
        format!("GET /invite/{tok} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n"),
        format!("POST /invite/{tok} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n"),
        format!("GET /invite/authorize?{} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n", t.authz_query(None)),
    ];
    for r in &reqs {
        let out = t.raw(L::Public, r.as_bytes());
        let s = String::from_utf8(out).unwrap();
        let (head, body) = s.split_once("\r\n\r\n").unwrap();
        let mut lines: Vec<&str> = head.split("\r\n").collect();
        let date = lines.iter().position(|l| l.starts_with("Date: ")).unwrap();
        lines[date] = "Date: *";
        assert_eq!(
            lines,
            [
                "HTTP/1.1 429 Too Many Requests",
                "Content-Type: text/plain; charset=utf-8",
                "X-Content-Type-Options: nosniff",
                "Date: *",
                "Content-Length: 41",
                "Connection: close",
            ],
            "{}",
            r.lines().next().unwrap_or("")
        );
        assert_eq!(body, "too many attempts, try again in a minute\n");
    }
}

#[test]
fn sign_failure_is_server_error() {
    let t = harness();
    let cookie = t.redeem(&t.mint("alice")).cookie();
    let cb = t
        .authorize(&t.authz_query(None), Some(&cookie))
        .header("Location");
    t.crypto.fail_sign.store(true, Ordering::SeqCst);
    let w = t.token_req(TEST_SECRET, VERIFIER, &query_get(&cb, "code"));
    assert_eq!(
        (w.code, w.body.as_slice()),
        (500, &b"{\"error\":\"server_error\"}\n"[..])
    );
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

#[test]
fn valid_landing_vectors() {
    let v = vectors("valid_landing");
    let domains: Vec<String> = v["domains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap().to_string())
        .collect();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 800);
    let mut bad = Vec::new();
    for c in cases {
        let raw = hx(&c["raw"]);
        for (d, ok) in domains.iter().zip(c["ok"].as_array().unwrap()) {
            if invite::valid_landing(d.as_bytes(), &raw) != ok.as_bool().unwrap() {
                bad.push(format!("{:?} on {d}", String::from_utf8_lossy(&raw)));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn client_ip_vectors() {
    let v = vectors("client_ip");
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let Ok(remote) = String::from_utf8(hx(&c["remote"])) else {
            continue; // a socket's address is always text
        };
        let mut h = Header::new();
        if c["has_xff"].as_bool().unwrap() {
            let vals: Vec<Vec<u8>> = c["xff"]
                .as_array()
                .map(|a| a.iter().map(hx).collect())
                .unwrap_or_default();
            h.insert_raw(b"X-Forwarded-For".to_vec(), vals);
        }
        assert_eq!(invite::client_ip(&h, &remote), hx(&c["ip"]), "{c}");
        n += 1;
    }
    assert!(n > 300, "{n}");
}

#[test]
fn rate_limit_matches_go() {
    let v = vectors("rate_limit");
    assert_eq!(
        v["fail_per_min"].as_u64().unwrap() as usize,
        invite::INVITE_FAIL_PER_MIN
    );
    let mut limited = 0;
    for s in v["scripts"].as_array().unwrap() {
        let mut st = State::default();
        let mut now = UNIX_EPOCH + Duration::from_secs(1_766_400_000);
        for op in s["ops"].as_array().unwrap() {
            let ip = op["ip"].as_str().unwrap_or("").as_bytes();
            match op["op"].as_str().unwrap() {
                "fail" => st.fail(ip, now),
                "limited" => {
                    let l = st.limited(ip, now);
                    assert_eq!(l, op["limited"].as_bool().unwrap(), "{op}");
                    assert_eq!(
                        st.fails.get(ip).map_or(0, Vec::len) as u64,
                        op["count"].as_u64().unwrap(),
                        "{op}"
                    );
                    limited += usize::from(l);
                }
                "advance" => now += Duration::from_nanos(op["ns"].as_u64().unwrap()),
                o => panic!("{o}"),
            }
        }
    }
    assert!(limited > 30, "{limited}");
}

#[test]
fn jwks_and_jws_header_match_go_jose() {
    let v = vectors("jose");
    let kid = v["kid"].as_str().unwrap();
    let public = hx(&v["public"]);
    assert_eq!((public.len(), public[0]), (65, 4));
    let x: [u8; 32] = public[1..33].try_into().unwrap();
    let y: [u8; 32] = public[33..65].try_into().unwrap();
    assert_eq!(
        invite::jwks::jwks_body(kid.as_bytes(), &x, &y),
        hx(&v["jwks"]["body"])
    );
    let a = invite::jwks::jwks_answer(kid.as_bytes(), &x, &y);
    assert_eq!(a.header.get(b"Content-Type"), b"application/json");
    assert_eq!(a.header.len(), 1);
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let domain = c["domain"].as_str().unwrap();
        let user = hx(&c["user"]);
        let nonce = hx(&c["nonce"]);
        let issuer = format!("https://enroll.{domain}/invite");
        let claims = invite::oidc::Claims {
            issuer: issuer.as_bytes(),
            user: &user,
            audience: b"keycloak",
            now: c["now"].as_i64().unwrap(),
            ttl_secs: 300,
            nonce: &nonce,
        };
        let header = invite::oidc::jws_header(kid.as_bytes());
        let payload = invite::oidc::jws_payload(&claims);
        assert_eq!(header, hx(&c["jws_header"]));
        assert_eq!(
            payload,
            hx(&c["payload"]),
            "{}",
            String::from_utf8_lossy(&payload)
        );
        assert_eq!(
            invite::oidc::signing_input(&header, &payload),
            c["segments"].as_str().unwrap()
        );
        assert!(c["sig_ok"].as_bool().unwrap());
        // The token answer's shape (masked) and headers.
        let body = hx(&c["body"]);
        let at = "A".repeat(c["access"].as_u64().unwrap() as usize);
        let mine = invite::oidc::token_body(&at, "I");
        let masked = String::from_utf8(mine.to_vec())
            .unwrap()
            .replace(&format!("\"{at}\""), "\"<A>\"")
            .replace("\"I\"", "\"<I>\"");
        assert_eq!(masked.as_bytes(), body.as_slice());
        assert_eq!(
            String::from_utf8(hx(&c["header"])).unwrap(),
            "Cache-Control: no-store\nContent-Type: application/json\n"
        );
        assert_eq!(c["status"].as_u64().unwrap(), 200);
        assert_eq!(
            String::from_utf8_lossy(&hx(&c["log"])),
            format!(
                "INVITE token issued user={}\n",
                String::from_utf8_lossy(&user)
            )
        );
        n += 1;
    }
    assert!(n >= 80, "{n}");
}

/// The token handler end to end against one jose vector's claims shape:
/// a code seeded for a hostile user gives Go's payload bytes.
#[test]
fn token_handler_payload_matches_go() {
    let v = vectors("jose");
    let t = harness();
    let w = t.do_(L::Internal, "GET", "/oidc/jwks", "", &[]);
    let jwks: Value = serde_json::from_slice(&w.body).unwrap();
    let mut n = 0;
    for c in v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["domain"] == "example.com" && c["now"].as_i64().unwrap() >= 0)
    {
        let user = hx(&c["user"]);
        let nonce = hx(&c["nonce"]);
        let now = UNIX_EPOCH + Duration::from_secs(c["now"].as_u64().unwrap());
        *t.now.lock().unwrap() = now;
        let code = t.svc.random_token(32).unwrap().to_string();
        let k = t.svc.hash_key(code.as_bytes());
        t.svc.with_state(|s: &mut State| {
            s.codes.insert(
                k,
                AuthCode {
                    user: user.clone(),
                    nonce: nonce.clone(),
                    redirect_uri: t.svc.redirect_uri(),
                    challenge: challenge(VERIFIER).into_bytes(),
                    expires: now + Duration::from_secs(60),
                    api_created: false,
                },
            )
        });
        let w = t.token_req(TEST_SECRET, VERIFIER, &code);
        assert_eq!(w.code, 200);
        let idt = w.json()["id_token"].clone();
        let parts: Vec<&str> = idt.split('.').collect();
        assert_eq!(parts.len(), 3);
        // go-jose's protected header for this service's key id, byte for byte.
        let header = enroll::gocompat::base64::raw_url_decode(parts[0].as_bytes()).unwrap();
        assert_eq!(
            String::from_utf8(header).unwrap(),
            format!(
                "{{\"alg\":\"ES256\",\"kid\":\"{}\",\"typ\":\"JWT\"}}",
                t.svc.kid()
            )
        );
        // ES256 with the key the service's JWKS publishes.
        assert!(es256_verifies(&jwks_key(&jwks), &idt), "ES256 signature");
        let payload = enroll::gocompat::base64::raw_url_decode(parts[1].as_bytes()).unwrap();
        // The harness's domain is example.org: Go's payload with the issuer swapped.
        let want = String::from_utf8_lossy(&hx(&c["payload"]))
            .replace("enroll.example.com", "enroll.example.org");
        assert_eq!(String::from_utf8_lossy(&payload), want);
        n += 1;
    }
    assert!(n >= 30, "{n}");
}

/// The Go oracle's fixed key (scalar = sha256 of `key_label`) through
/// the production crypto: the same public point, Go's JWKS bytes, and
/// every case's id_token = Go's `header.payload` with an ES256 signature
/// that verifies under Go's public key.
#[test]
fn jose_vectors_replay_with_the_go_key() {
    let v = vectors("jose");
    let label = v["key_label"].as_str().unwrap();
    let kid = v["kid"].as_str().unwrap();
    let d: [u8; 32] = Sha256::digest(label.as_bytes()).into();
    let crypto = RustCrypto::from_scalar(&d).unwrap();
    let (x, y) = crypto.public_xy();
    let public = hx(&v["public"]);
    assert_eq!(public[0], 4);
    assert_eq!((&public[1..33], &public[33..65]), (&x[..], &y[..]));
    assert_eq!(
        invite::jwks::jwks_body(kid.as_bytes(), &x, &y),
        hx(&v["jwks"]["body"])
    );
    let go_key = VerifyingKey::from_sec1_bytes(&public).unwrap();
    let mut n = 0;
    for c in v["cases"].as_array().unwrap() {
        let domain = c["domain"].as_str().unwrap();
        let user = hx(&c["user"]);
        let nonce = hx(&c["nonce"]);
        let issuer = format!("https://enroll.{domain}/invite");
        let claims = invite::oidc::Claims {
            issuer: issuer.as_bytes(),
            user: &user,
            audience: b"keycloak",
            now: c["now"].as_i64().unwrap(),
            ttl_secs: 300,
            nonce: &nonce,
        };
        let idt = invite::oidc::id_token(&crypto, kid.as_bytes(), &claims).unwrap();
        let (input, sig) = idt.rsplit_once('.').unwrap();
        assert_eq!(input, c["segments"].as_str().unwrap());
        assert_eq!(
            enroll::gocompat::base64::raw_url_decode(sig.as_bytes())
                .unwrap()
                .len(),
            64
        );
        assert!(es256_verifies(&go_key, &idt), "case {n}");
        // A changed byte of the signing input no longer verifies.
        let tampered = idt.replacen("eyJ", "eyK", 1);
        assert!(!es256_verifies(&go_key, &tampered));
        n += 1;
    }
    assert!(n >= 80, "{n}");
}

/// SHA-256 is SHA-256 (FIPS 180-2 "abc", and Go's PKCE S256 shape), and
/// the RNG fills.
#[test]
fn rust_crypto_sha256_and_rng() {
    let c = RustCrypto::generate().unwrap();
    assert_eq!(
        hex::encode(c.sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    c.fill_random(&mut a).unwrap();
    c.fill_random(&mut b).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 32]);
}

/// go-jose's fixed-size coordinates: a key whose x (or y) starts with a
/// zero byte still publishes 32 bytes, and the published point is the
/// signing key's.
#[test]
fn jwks_coordinates_keep_leading_zeros() {
    let mut seen = 0;
    for _ in 0..20_000 {
        let c = RustCrypto::generate().unwrap();
        let (x, y) = c.public_xy();
        if x[0] != 0 && y[0] != 0 {
            continue;
        }
        let body = invite::jwks::jwks_body(b"k", &x, &y);
        let jwks: Value = serde_json::from_slice(&body).unwrap();
        let key = jwks_key(&jwks);
        let input = invite::oidc::signing_input(b"{}", b"{}");
        let sig = c.sign_es256(input.as_bytes()).unwrap();
        let jwt = format!(
            "{input}.{}",
            enroll::gocompat::base64::url_nopad_encode(&sig)
        );
        assert!(es256_verifies(&key, &jwt));
        seen += 1;
        if seen >= 2 {
            return;
        }
    }
    panic!("no leading-zero coordinate in 20000 keys ({seen})");
}

/// Production never runs on a fake: `RustCrypto` is the crate's only
/// `InviteCrypto` implementation.
#[test]
fn rust_crypto_is_the_only_implementation() {
    // Any path to the trait (`crate::invite::crypto::InviteCrypto`),
    // generics, blanket impls and `Box<…>` targets.
    let re = pattern(r"impl\b[^{]*\bInviteCrypto\s+for\s+(\S+)");
    fn walk(d: &std::path::Path, re: &enroll::gocompat::regexp::Pattern, out: &mut Vec<String>) {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, re, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let s = std::fs::read(&p).unwrap();
                let mut rest: &[u8] = &s;
                while let Some(m) = re.find_submatch(rest) {
                    out.push(String::from_utf8_lossy(m[1]).into_owned());
                    let end = m[0].as_ptr() as usize - rest.as_ptr() as usize + m[0].len();
                    rest = &rest[end..];
                }
            }
        }
    }
    let mut targets = vec![];
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &re,
        &mut targets,
    );
    assert_eq!(targets, vec!["RustCrypto".to_string()]);
    for probe in [
        "impl crate::invite::crypto::InviteCrypto for Fake {",
        "impl<T: Send + Sync> InviteCrypto for T {",
        "impl InviteCrypto for Box<dyn Fn()> {",
    ] {
        assert!(re.is_match(probe.as_bytes()), "{probe}");
    }
}

/// D23 at start: no key without the CSPRNG. A failing source, or one
/// that never yields a scalar in [1, n), makes no crypto (Go:
/// newInviteService's error stops main); a service whose RNG fails has
/// no key id either.
#[test]
fn keygen_rng_failure_is_deny_side() {
    assert!(RustCrypto::generate_with(&mut |_b: &mut [u8]| Err(RngError)).is_err());
    assert!(RustCrypto::generate_with(&mut |b: &mut [u8]| {
        b.fill(0);
        Ok(())
    })
    .is_err());
    assert!(RustCrypto::generate_with(&mut |b: &mut [u8]| {
        b.fill(0xff);
        Ok(())
    })
    .is_err());
    // One out-of-range draw, then a valid scalar: drawn again, accepted.
    let mut calls = 0;
    let c = RustCrypto::generate_with(&mut |b: &mut [u8]| {
        calls += 1;
        b.fill(if calls == 1 { 0 } else { 7 });
        Ok(())
    })
    .unwrap();
    assert_eq!(calls, 2);
    assert_eq!(
        c.public_xy(),
        RustCrypto::from_scalar(&[7u8; 32]).unwrap().public_xy()
    );
    assert!(RustCrypto::from_scalar(&[0u8; 32]).is_none());
    assert!(RustCrypto::from_scalar(&[0xffu8; 32]).is_none());

    let dir = Arc::new(FakeDir {
        groups: Mutex::new(default_groups()),
        group_calls: AtomicUsize::new(0),
    });
    let crypto = Arc::new(TestCrypto {
        real: RustCrypto::generate().unwrap(),
        fail_rng: AtomicBool::new(true),
        fail_sign: AtomicBool::new(false),
    });
    let r = InviteService::new(InviteDeps {
        domain: b"example.org".to_vec(),
        client_secret: Zeroizing::new(TEST_SECRET.as_bytes().to_vec()),
        api_secret: Zeroizing::new(TEST_API_SECRET.as_bytes().to_vec()),
        directory: dir,
        protected: Default::default(),
        keycloak: Arc::new(FakeKc::default()),
        crypto,
        clock: Arc::new(SystemTime::now),
    });
    assert!(matches!(r, Err(RngError)));
}

#[test]
fn invite_page_renders_from_the_go_template() {
    let (body, writes) = enroll::pages::render_invite(&enroll::pages::PageData {
        error: b"",
        user: b"a<b&'\"+\x00",
        domain: b"example.org",
        expires: b"2026-12-25 10:00 UTC",
        ..Default::default()
    })
    .unwrap();
    // What the page shows (ruling R5, html_view): the hostile user name is
    // text (escaped, so no element), NUL shown as U+FFFD.
    let s = String::from_utf8(body.clone()).unwrap();
    let v = html_view::project(&body);
    assert!(
        v.text
            .iter()
            .any(|t| t.starts_with("Hello a<b&'\"+\u{FFFD}. ")),
        "{:?}",
        v.text
    );
    assert!(!s.contains("{{"));
    assert_eq!(writes.iter().sum::<usize>(), body.len());
    let (body, writes) = enroll::pages::render_invite(&enroll::pages::PageData {
        error: b"x",
        ..Default::default()
    })
    .unwrap();
    let v = html_view::project(&body);
    assert!(v.text.iter().any(|t| t == "x"), "{:?}", v.text);
    assert_eq!(writes.iter().sum::<usize>(), body.len());
}

// ── the restyled pages (Plan 10c Task 4) ───────────────────────────────

/// A show page's invite, put in the state directly (any user name, with
/// or without the authenticator step); its token.
fn put_invite(t: &T, user: &[u8], authenticator: bool) -> String {
    let exp = *t.now.lock().unwrap() + Duration::from_secs(3600);
    let tok = t.svc.random_token(32).unwrap().to_string();
    let k = t.svc.hash_key(tok.as_bytes());
    t.svc.with_state(|s: &mut State| {
        s.invites.insert(
            k,
            Invite {
                user: user.to_vec(),
                landing: b"https://example.org/".to_vec(),
                expires: exp,
                api_created: true,
                authenticator,
            },
        )
    });
    tok
}

/// Every HTML page enroll answers, from a live server: the landing with
/// two and with three steps, and each refusal page. (name, answer, token
/// of the request — none for the gone page's made-up one).
fn every_page(t: &T) -> Vec<(&'static str, Resp, String)> {
    let mut out = Vec::new();
    let tok = put_invite(t, b"alice", false);
    out.push(("landing", t.show(&tok), tok));
    let tok = put_invite(t, b"alice", true);
    out.push(("landing+app", t.show(&tok), tok));
    let gone = "A".repeat(43);
    out.push(("gone", t.show(&gone), gone));
    let tok = put_invite(t, b"alice", false);
    t.set_groups(Box::new(|_| Ok(vec![b"lldap_admin".to_vec()])));
    out.push(("admin", t.redeem(&tok), tok));
    t.set_groups(Box::new(|_| Ok(vec![])));
    let tok = put_invite(t, b"a;b", false);
    out.push(("not eligible", t.redeem(&tok), tok));
    let tok = put_invite(t, b"alice", false);
    t.set_groups(Box::new(|_| Err(LdapError::Other(b"ldap down".to_vec()))));
    out.push(("directory down", t.redeem(&tok), tok));
    t.set_groups(default_groups());
    t.kc.passkey_fail.store(true, Ordering::SeqCst);
    let tok = put_invite(t, b"alice", false);
    out.push(("keycloak down", t.redeem(&tok), tok));
    t.kc.passkey_fail.store(false, Ordering::SeqCst);
    out
}

/// The `<li` elements inside `ol.pc-steps`, and the page's text.
fn steps_of(body: &str) -> (usize, String) {
    let (_, rest) = body
        .split_once("<ol class=\"pc-steps\">")
        .expect("ol.pc-steps");
    let (ol, _) = rest.split_once("</ol>").expect("</ol>");
    (ol.matches("<li").count(), ol.to_string())
}

/// TestInviteLandingSteps: without the authenticator step the landing
/// shows two steps numbered 1–2, with it three (1–3) and "Add an
/// authenticator app" second.
#[test]
fn invite_landing_steps() {
    let t = harness();
    let w = t.show(&put_invite(&t, b"alice", false));
    assert_eq!(w.code, 200);
    let (n, ol) = steps_of(&w.body_str());
    assert_eq!(n, 2, "{ol}");
    assert!(!ol.contains("Add an authenticator app"), "{ol}");
    assert!(ol.contains("<span class=\"n\">1</span>") && ol.contains("<span class=\"n\">2</span>"));
    assert!(!ol.contains("<span class=\"n\">3</span>"), "{ol}");
    let w = t.show(&put_invite(&t, b"alice", true));
    assert_eq!(w.code, 200);
    let (n, ol) = steps_of(&w.body_str());
    assert_eq!(n, 3, "{ol}");
    let at = |s: &str| ol.find(s).unwrap_or_else(|| panic!("{s} in {ol}"));
    assert!(at("Register your key") < at("Add an authenticator app"));
    assert!(at("Add an authenticator app") < at("You\u{2019}re signed in"));
    for i in 1..=3 {
        assert!(
            ol.contains(&format!("<span class=\"n\">{i}</span>")),
            "{ol}"
        );
    }
    assert_eq!(ol.matches("<li class=\"cur\">").count(), 1, "{ol}");
}

/// TestInvitePageKeepsHooks: the landing's form posts to the same URL
/// (method post, no action), its button is #invite-continue with
/// autofocus, as before the restyle.
#[test]
fn invite_page_keeps_hooks() {
    let t = harness();
    for auth in [false, true] {
        let w = t.show(&put_invite(&t, b"alice", auth));
        let b = w.body_str();
        assert_eq!(b.matches("<form ").count(), 1, "{b}");
        let (_, form) = b.split_once("<form ").unwrap();
        let (form_tag, _) = form.split_once('>').unwrap();
        assert_eq!(form_tag, "method=\"post\"", "no action attribute");
        assert_eq!(b.matches("id=\"invite-continue\"").count(), 1);
        let v = html_view::project(&w.body);
        assert_eq!(v.autofocus, ["invite-continue"]);
        assert_eq!(v.forms.len(), 1);
        assert_eq!(
            (v.forms[0].action.as_str(), v.forms[0].method.as_str()),
            ("", "post")
        );
        assert!(
            b.contains("<button class=\"pc-btn pc-btn--primary\" type=\"submit\" id=\"invite-continue\" autofocus>"),
            "{b}"
        );
    }
}

/// TestInvitePageNoInlineStyleOrScript, and the head every page keeps: no
/// `<style`, `style=`, `<script`, `on…=` handler or `javascript:`; the
/// referrer and colour-scheme metas; exactly the three shared sheets
/// under /invite/_assets/ and no other external URL; never the token.
#[test]
fn invite_pages_have_no_inline_style_or_script() {
    let t = harness();
    let pages = every_page(&t);
    assert_eq!(pages.len(), 7);
    let on_attr = enroll::gocompat::regexp::Pattern::new(r"(?i)\son[a-z]+\s*=").unwrap();
    for (name, w, tok) in &pages {
        let b = w.body_str();
        let low = b.to_ascii_lowercase();
        assert!(w.header("Content-Type").starts_with("text/html"), "{name}");
        for bad in ["<style", "style=", "<script", "javascript:"] {
            assert!(!low.contains(bad), "{name}: {bad}");
        }
        assert!(!on_attr.is_match(b.as_bytes()), "{name}: an on…= attribute");
        assert!(
            b.contains("<meta name=\"referrer\" content=\"no-referrer\">"),
            "{name}"
        );
        assert!(
            b.contains("<meta name=\"color-scheme\" content=\"dark light\">"),
            "{name}"
        );
        let links: Vec<&str> = b
            .match_indices("<link ")
            .map(|(i, _)| &b[i..i + b[i..].find('>').unwrap()])
            .collect();
        // R11/R14: the gate's mark, style-free, as a data: URI (img-src data:), then the
        // three sheets.
        let icon = gate_favicon_link();
        assert_eq!(links.first().copied(), icon.strip_suffix('>'), "{name}");
        assert!(
            links[0].starts_with(
                "<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml;base64,"
            ),
            "{name}"
        );
        let head = &b[..b.find("</head>").unwrap()];
        assert!(head.contains(&icon), "{name}: the icon in the head");
        let v = html_view::project(&w.body);
        assert_eq!(
            v.links.iter().filter(|l| l.starts_with("data:")).count(),
            1,
            "{name}: one data: icon link"
        );
        assert_eq!(
            links[1..],
            [
                "<link rel=\"stylesheet\" href=\"/invite/_assets/portcullis-tokens.css\"",
                "<link rel=\"stylesheet\" href=\"/invite/_assets/portcullis-base.css\"",
                "<link rel=\"stylesheet\" href=\"/invite/_assets/fonts/portcullis-fonts.css\"",
            ],
            "{name}"
        );
        // No URL but the sheets and the SVG namespace (never fetched).
        for scheme in ["http:", "https:", "//"] {
            let n = b.matches(scheme).count();
            let ns = b.matches("http://www.w3.org/2000/svg").count();
            let allowed = if scheme == "http:" || scheme == "//" {
                ns
            } else {
                0
            };
            assert_eq!(n, allowed, "{name}: {scheme}");
        }
        assert!(!b.contains(tok.as_str()), "{name}: the token in the body");
        assert!(!b.contains("{{"), "{name}");
    }
}

/// The invite pages' favicon (R11, R14): the gate's mark (`FAVICON_SVG` in
/// group-gate's pages.rs, the same two paths, checked below) with no
/// `<style>` — WebKit applies the page's `style-src 'self'` to a data: SVG
/// icon and refuses an inline sheet in it — in one colour, the light tabs'
/// brass, as the root's `fill`.
const INVITE_FAVICON_SVG: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\" width=\"32\" height=\"32\" fill=\"#c48a2c\">
  <title>Portcullis</title>
  <path d=\"M3 6h10v1H3z M3 9h10v1H3z M5 3h1v8H5z M7 2h2v9H7z M10 3h1v8h-1z\"/>
  <path d=\"M1 15V8a7 7 0 0 1 14 0v7h-2V8a5 5 0 0 0-10 0v7z\"/>
</svg>
";

/// `INVITE_FAVICON_SVG` as the gate builds its `FAVICON_LINK`: standard
/// base64 with padding in the `<link rel="icon" …>` shape. The invite page
/// must carry exactly this.
fn gate_favicon_link() -> String {
    // Same mark as the gate's: its two path `d` values, in order.
    let src = std::fs::read_to_string("../group-gate/src/pages.rs").unwrap();
    let start = "pub const FAVICON_SVG: &str = r##\"";
    let at = src.find(start).expect("FAVICON_SVG in group-gate") + start.len();
    let gate_svg = &src[at..at + src[at..].find("\"##;").unwrap()];
    let paths = |s: &str| -> Vec<String> {
        s.split(" d=\"")
            .skip(1)
            .map(|p| p[..p.find('"').unwrap()].to_string())
            .collect()
    };
    assert_eq!(
        paths(INVITE_FAVICON_SVG),
        paths(gate_svg),
        "the gate's mark"
    );
    assert_eq!(paths(INVITE_FAVICON_SVG).len(), 2);
    assert!(
        !INVITE_FAVICON_SVG.contains("style"),
        "no stylesheet or style attribute"
    );
    let svg = INVITE_FAVICON_SVG;
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in svg.as_bytes().chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (k, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            b64.push(if k <= c.len() {
                char::from(A[((n >> shift) & 63) as usize])
            } else {
                '='
            });
        }
    }
    format!("<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml;base64,{b64}\">")
}

/// TestInvitePageEscapes: a user name with `<b>"'&` is escaped in the
/// greeting and nowhere raw.
#[test]
fn invite_page_escapes() {
    let t = harness();
    let user = b"<b>\"'&x";
    let w = t.show(&put_invite(&t, user, false));
    assert_eq!(w.code, 200);
    let b = w.body_str();
    assert!(!b.contains("<b>\"'&x"), "raw user name");
    assert!(!b.contains("<b>\""));
    assert!(
        b.contains("Hello <strong class=\"pc-mono\">&lt;b&gt;&#34;&#39;&amp;x</strong>."),
        "{b}"
    );
    assert_eq!(
        b.matches("&lt;b&gt;&#34;&#39;&amp;x").count(),
        1,
        "only the greeting"
    );
    let v = html_view::project(&w.body);
    assert!(
        v.text
            .iter()
            .any(|r| r.starts_with("Hello <b>\"'&x. Register")),
        "{:?}",
        v.text
    );
    // The Domain: the brand bar (which the projection leaves out, R3) and
    // the greeting both escape it.
    let (body, _) = enroll::pages::render_invite(&enroll::pages::PageData {
        user: b"alice",
        domain: b"<b>\"'&x",
        expires: b"2026-12-25 10:00 UTC",
        ..Default::default()
    })
    .unwrap();
    let b = String::from_utf8(body).unwrap();
    assert!(!b.contains("<b>\"'&x"), "raw domain");
    assert_eq!(
        b.matches("&lt;b&gt;&#34;&#39;&amp;x").count(),
        2,
        "the brand bar and the greeting: {b}"
    );
    assert!(
        b.contains("</svg>&lt;b&gt;&#34;&#39;&amp;x</span></header>"),
        "the brand bar: {b}"
    );
    assert!(
        b.contains("for <strong>&lt;b&gt;&#34;&#39;&amp;x</strong>:"),
        "the greeting: {b}"
    );
    // An error page shows it once (the brand bar only).
    let (body, _) = enroll::pages::render_invite(&enroll::pages::PageData {
        domain: b"<b>\"'&x",
        ..enroll::pages::PageData::error(b"gone", enroll::pages::ErrorTone::Danger, false)
    })
    .unwrap();
    let b = String::from_utf8(body).unwrap();
    assert!(!b.contains("<b>\"'&x"), "raw domain on an error page");
    assert_eq!(b.matches("&lt;b&gt;&#34;&#39;&amp;x").count(), 1, "{b}");
}

/// The refusal table (Plan 10c Task 3/4): gone, administrator and not
/// eligible are danger alerts (role alert) without "Try again"; the two
/// 503s are warn alerts (role status) with #invite-retry → `href=""`.
#[test]
fn invite_refusal_tone_and_retry() {
    let t = harness();
    let want = [
        ("gone", 404, "danger", "alert", false),
        ("admin", 403, "danger", "alert", false),
        ("not eligible", 403, "danger", "alert", false),
        ("directory down", 503, "warn", "status", true),
        ("keycloak down", 503, "warn", "status", true),
    ];
    let pages = every_page(&t);
    for (name, code, tone, role, retry) in want {
        let (_, w, _) = pages.iter().find(|(n, _, _)| *n == name).unwrap();
        let b = w.body_str();
        assert_eq!(w.code, code, "{name}");
        assert_page_headers(w, name);
        assert_eq!(b.matches("class=\"pc-alert ").count(), 1, "{name}");
        assert!(
            b.contains(&format!(
                "<div class=\"pc-alert pc-alert--{tone}\" role=\"{role}\">"
            )),
            "{name}: {b}"
        );
        assert_eq!(b.contains("id=\"invite-retry\""), retry, "{name}");
        if retry {
            assert!(
                b.contains(
                    "<div class=\"pc-actions\"><a class=\"pc-btn\" id=\"invite-retry\" href=\"\">"
                ),
                "{name}: {b}"
            );
            assert!(b.contains("Try again</a>"), "{name}");
        }
        assert!(
            b.contains("<h1 class=\"pc-title\">Setup link not usable</h1>"),
            "{name}"
        );
    }
    for name in ["landing", "landing+app"] {
        let (_, w, _) = pages.iter().find(|(n, _, _)| *n == name).unwrap();
        assert_page_headers(w, name);
        assert!(!w.body_str().contains("pc-alert"), "{name}");
        assert!(!w.body_str().contains("invite-retry"), "{name}");
    }
}

/// Ruling R4: every page, whatever its size (the landings are over 2048
/// bytes now; a long user name makes one far bigger), is length-framed
/// with Content-Length where Go's server puts a computed one (right after
/// Date), never chunked.
#[test]
fn invite_pages_are_length_framed() {
    let t = harness();
    let mut pages = every_page(&t);
    let tok = put_invite(&t, "x".repeat(6000).as_bytes(), true);
    pages.push(("long name", t.show(&tok), tok));
    for (name, w, _) in pages {
        if name.starts_with("landing") || name == "long name" {
            assert!(w.body.len() > 2048, "{name}: {} bytes", w.body.len());
        }
        assert_eq!(w.header("Transfer-Encoding"), "", "{name}");
        assert_eq!(
            w.header("Content-Length"),
            w.body.len().to_string(),
            "{name}"
        );
        let names: Vec<&str> = w.headers.iter().map(|(k, _)| k.as_str()).collect();
        let date = names.iter().position(|n| *n == "Date").unwrap();
        assert_eq!(
            names.get(date + 1),
            Some(&"Content-Length"),
            "{name}: {names:?}"
        );
    }
}

/// A wire answer's status line, headers and (dechunked) body.
type Wire = (String, Vec<(String, String)>, Vec<u8>);

fn split_wire(resp: &[u8]) -> Option<Wire> {
    let at = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    // The head as latin-1 (every byte one char, as diff_fixed reads it).
    let head: String = resp[..at].iter().map(|&c| char::from(c)).collect();
    let mut lines = head.split("\r\n");
    let status = lines.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .map(|l| {
            let (k, v) = l.split_once(": ").unwrap_or((l, ""));
            (k.to_string(), v.to_string())
        })
        .collect();
    let raw = &resp[at + 4..];
    let chunked = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("Transfer-Encoding") && v == "chunked");
    let body = if chunked { dechunk(raw) } else { raw.to_vec() };
    Some((status, headers, body))
}

/// invite_flow's answer comparison (`want` and `mine` masked, `got` the
/// live answer as sent): a recorded HTML answer (html_view) by what it
/// shows and its headers by the rule (Content-Length = the live unmasked
/// body's length, the CSP per `expected_csp`); every other answer byte for
/// byte. Err: the differences, worded.
fn flow_answer(want: &[u8], mine: &[u8], got: &[u8], head: bool) -> Result<(), String> {
    let Some((ws, wh, wb)) = split_wire(want).filter(|(_, h, _)| html_view::is_html(h)) else {
        return if mine == want {
            Ok(())
        } else {
            Err("answer bytes differ".into())
        };
    };
    let (ms, mh, mb) = split_wire(mine).ok_or("no live head")?;
    let (_, _, raw_body) = split_wire(got).ok_or("no live head")?;
    let mut diff = Vec::new();
    if ms != ws {
        diff.push(format!("status {ms:?}, Go {ws:?}"));
    }
    let status: u16 = ws
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let csp = expected_csp();
    if let Err(e) =
        html_view::compare_html_headers(&wh, &mh, raw_body.len(), head, status, csp.as_deref())
    {
        diff.push(format!("headers: {e}"));
    }
    if let Err(e) = html_view::compare_bodies(&wh, &wb, &mb) {
        diff.push(e);
    }
    if diff.is_empty() {
        Ok(())
    } else {
        Err(diff.join("; "))
    }
}

// ---------------------------------------------------------------- the Go wire transcript

fn pattern(p: &'static str) -> enroll::gocompat::regexp::Pattern {
    enroll::gocompat::regexp::Pattern::new(p).unwrap()
}

/// oracle_invite_test.go `flowMask`, the same steps.
fn flow_mask(b: &[u8]) -> Vec<u8> {
    let mut s = b.to_vec();
    if let Some(i) = s.windows(8).position(|w| w == b"\r\nDate: ") {
        if let Some(j) = s[i + 2..].windows(2).position(|w| w == b"\r\n") {
            let mut n = s[..i + 2].to_vec();
            n.extend_from_slice(b"Date: *");
            n.extend_from_slice(&s[i + 2 + j..]);
            s = n;
        }
    }
    s = pattern(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
        .replace_all_literal(&s, b"<IDT>")
        .unwrap();
    s = pattern(r#""kid":"[A-Za-z0-9_-]{12}""#)
        .replace_all_literal(&s, br#""kid":"<KID>""#)
        .unwrap();
    s = pattern(r#""x":"[A-Za-z0-9_-]{43}","y":"[A-Za-z0-9_-]{43}""#)
        .replace_all_literal(&s, br#""x":"<X>","y":"<Y>""#)
        .unwrap();
    let b64 = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let mut out = Vec::new();
    let mut run = 0;
    for i in 0..=s.len() {
        if i < s.len() && b64(s[i]) {
            run += 1;
            continue;
        }
        if run == 43 {
            out.extend_from_slice(b"<T>");
        } else {
            out.extend_from_slice(&s[i - run..i]);
        }
        run = 0;
        if i < s.len() {
            out.push(s[i]);
        }
    }
    out
}

fn capture(p: &'static str, got: &[u8]) -> Option<String> {
    pattern(p)
        .find_submatch(got)
        .and_then(|m| m.get(1).map(|v| String::from_utf8_lossy(v).into_owned()))
}

/// Go's invite_flow transcript (real Go servers on loopback) replayed on
/// the Rust listeners: every answer byte for byte (Date and the random
/// values masked alike) but the HTML pages, compared by what they show
/// (`flow_answer`, rulings 4/5 of 2026-12-22), and every step's log lines.
#[test]
fn invite_flow_matches_go() {
    let v = vectors("invite_flow");
    let t = harness();
    *t.now.lock().unwrap() = UNIX_EPOCH + Duration::from_secs(v["now"].as_u64().unwrap());
    let overrides: GroupMap = Arc::new(Mutex::new(HashMap::new()));
    let ldap_down = Arc::new(AtomicBool::new(false));
    let (o2, d2) = (overrides.clone(), ldap_down.clone());
    let default = default_groups();
    t.set_groups(Box::new(move |u| {
        if d2.load(Ordering::SeqCst) {
            return Err(LdapError::Other(b"ldap down".to_vec()));
        }
        if let Some(g) = o2.lock().unwrap().get(u) {
            return Ok(g.clone());
        }
        default(u)
    }));
    *t.kc.passkey_err.lock().unwrap() = Some(b"keycloak down".to_vec());
    *t.kc.totp_err.lock().unwrap() = Some(b"totp down".to_vec());
    let redirect =
        String::from_utf8(enroll::gocompat::url::query_escape(&t.svc.redirect_uri())).unwrap();
    let mut vars: BTreeMap<&str, String> = BTreeMap::new();
    vars.insert("{api}", TEST_API_SECRET.into());
    vars.insert("{client}", TEST_SECRET.into());
    vars.insert("{verifier}", VERIFIER.into());
    vars.insert("{challenge}", challenge(VERIFIER));
    vars.insert("{redirect}", redirect);
    let mut bad = Vec::new();
    let steps = v["steps"].as_array().unwrap();
    for st in steps {
        let name = st["name"].as_str().unwrap();
        if let Some(g) = st["groups"].as_object() {
            let mut m = overrides.lock().unwrap();
            m.clear();
            for (u, gs) in g {
                m.insert(
                    u.as_bytes().to_vec(),
                    gs.as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_str().unwrap().as_bytes().to_vec())
                        .collect(),
                );
            }
        }
        if let Some(b) = st["ldap_down"].as_bool() {
            ldap_down.store(b, Ordering::SeqCst);
        }
        if let Some(b) = st["kc_down"].as_bool() {
            t.kc.passkey_fail.store(b, Ordering::SeqCst);
        }
        if let Some(b) = st["totp_down"].as_bool() {
            t.kc.totp_fail.store(b, Ordering::SeqCst);
        }
        if let Some(a) = st["advance"].as_u64() {
            t.advance(Duration::from_secs(a));
        }
        let subst = |x: &str| {
            let mut x = x.to_string();
            for (k, v) in &vars {
                x = x.replace(k, v);
            }
            x
        };
        let method = st["method"].as_str().unwrap();
        let mut req = format!(
            "{method} {} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n",
            subst(st["target"].as_str().unwrap())
        );
        for h in st["header"].as_array().into_iter().flatten() {
            req.push_str(&format!(
                "{}: {}\r\n",
                h[0].as_str().unwrap(),
                subst(h[1].as_str().unwrap())
            ));
        }
        let body = subst(st["body"].as_str().unwrap());
        if !body.is_empty() || method == "POST" {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        req.push_str(&body);
        let l = match st["listener"].as_str().unwrap() {
            "public" => L::Public,
            "internal" => L::Internal,
            "api" => L::Api,
            _ => L::Local,
        };
        let before = t.logs.0.lock().unwrap().len();
        let got = t.raw(l, req.as_bytes());
        let logs = t.logs.0.lock().unwrap()[before..].to_vec();
        match st["capture"].as_str().unwrap() {
            "tok" => {
                if let Some(tok) = capture(r#"/invite/([A-Za-z0-9_-]{43})""#, &got) {
                    vars.entry("{tok0}").or_insert_with(|| tok.clone());
                    vars.insert("{tok}", tok);
                }
            }
            "cookie" => {
                if let Some(c) =
                    capture(r"Set-Cookie: portcullis_invite=([A-Za-z0-9_-]{43});", &got)
                {
                    vars.insert("{cookie}", c);
                }
            }
            "code" => {
                if let Some(c) = capture(r"[?&]code=([A-Za-z0-9_-]{43})", &got) {
                    vars.insert("{code}", c);
                }
            }
            _ => {}
        }
        let want = hx(&st["response"]);
        let mine = flow_mask(&got);
        if let Err(e) = flow_answer(&want, &mine, &got, method == "HEAD") {
            bad.push(format!(
                "{name}: answer ({e})\n--- go\n{}\n--- rust\n{}",
                String::from_utf8_lossy(&want),
                String::from_utf8_lossy(&mine)
            ));
        }
        // The log lines without Go's timestamp prefix, the remote port masked.
        let mut lines = Vec::new();
        for l in logs.split_inclusive(|&b| b == b'\n') {
            lines.extend_from_slice(l.get(20..).unwrap_or_default());
        }
        let lines = pattern(r"remote=127\.0\.0\.1:[0-9]+")
            .replace_all_literal(&lines, b"remote=127.0.0.1:*")
            .unwrap();
        let want_log = hx(&st["log"]);
        if lines != want_log {
            bad.push(format!(
                "{name}: log\n--- go\n{}--- rust\n{}",
                String::from_utf8_lossy(&want_log),
                String::from_utf8_lossy(&lines)
            ));
        }
    }
    assert!(steps.len() > 80, "{}", steps.len());
    assert!(
        bad.is_empty(),
        "{} of {} steps differ:\n{}",
        bad.len(),
        steps.len(),
        bad.join("\n")
    );
}

/// invite_body.json: POST /internal/invites kept alive with bodies its
/// decoder (io.LimitReader(r.Body, 4096)) stops early in, Content-Length
/// and chunked, with and without Expect: 100-continue. After the handler
/// Go's server sees the body from where Go's decoder stopped (its unread
/// size, the expect-continue reader's EOF): every answer byte (and
/// whether the pipelined request was served) is Go's.
#[test]
fn invite_body_drain_matches_go() {
    let v = vectors("invite_body");
    let t = harness();
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() >= 32, "{}", steps.len());
    let mut bad = Vec::new();
    for st in steps {
        let name = st["name"].as_str().unwrap();
        let mut body = hx(&st["body"]);
        let n = st["pad_n"].as_u64().unwrap() as usize;
        body.extend(st["pad_char"].as_str().unwrap().as_bytes().repeat(n));
        body.extend(hx(&st["tail"]));
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: enroll.example.org\r\n",
            st["method"].as_str().unwrap(),
            st["target"].as_str().unwrap()
        )
        .into_bytes();
        assert!(st["keep_alive"].as_bool().unwrap());
        for h in st["header"].as_array().into_iter().flatten() {
            let val = h[1].as_str().unwrap().replace("{api}", TEST_API_SECRET);
            req.extend_from_slice(format!("{}: {val}\r\n", h[0].as_str().unwrap()).as_bytes());
        }
        if st["chunked"].as_bool().unwrap() {
            req.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
            if !body.is_empty() {
                req.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
                req.extend_from_slice(&body);
                req.extend_from_slice(b"\r\n");
            }
            req.extend_from_slice(b"0\r\n\r\n");
        } else {
            req.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            req.extend_from_slice(&body);
        }
        req.extend_from_slice(
            b"GET /next HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n",
        );
        let before = t.logs.0.lock().unwrap().len();
        let mut c = TcpStream::connect(t.addr(L::Api)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        // Go's client in the oracle ignores a refused write too.
        let _ = c.write_all(&req);
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got);
        let logs = t.logs.0.lock().unwrap()[before..].to_vec();
        let mine = pattern("\r\nDate: [^\r\n]*\r\n")
            .replace_all_literal(&got, b"\r\nDate: *\r\n")
            .unwrap();
        let want = hx(&st["response"]);
        if mine != want {
            bad.push(format!(
                "{name}: answer\n--- go\n{}\n--- rust\n{}",
                String::from_utf8_lossy(&want),
                String::from_utf8_lossy(&mine)
            ));
        }
        let mut lines = Vec::new();
        for l in logs.split_inclusive(|&b| b == b'\n') {
            lines.extend_from_slice(l.get(20..).unwrap_or_default());
        }
        let lines = pattern(r"127\.0\.0\.1:[0-9]+")
            .replace_all_literal(&lines, b"127.0.0.1:*")
            .unwrap();
        if lines != hx(&st["log"]) {
            bad.push(format!("{name}: log {}", String::from_utf8_lossy(&lines)));
        }
    }
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// invite_body.json's sweep: Go's own position after its decoder stops
/// (its bufio.Reader's short reads, the 4 KiB LimitReader), found per
/// header pad, error depth, framing and Expect by bisection in the
/// oracle, and the body lengths around it; every answer byte and whether
/// the pipelined request was served are Go's.
#[test]
fn invite_body_sweep_matches_go() {
    let v = vectors("invite_body");
    let secret = v["api_secret"].as_str().unwrap().to_string();
    let t = harness_secret_with(&secret, |s| s);
    let sweep = v["sweep"].as_array().unwrap();
    assert!(sweep.len() > 250, "{}", sweep.len());
    let mut bad = Vec::new();
    for st in sweep {
        let got = sweep_send(t.addr(L::Api), st, &secret);
        let mine = pattern("\r\nDate: [^\r\n]*\r\n")
            .replace_all_literal(&got, b"\r\nDate: *\r\n")
            .unwrap();
        if mine != hx(&st["response"]) {
            bad.push(format!(
                "{}: kept {} (Go {})",
                st["name"].as_str().unwrap(),
                got.windows(23)
                    .any(|w| w == b"\r\n\r\n404 page not found\n"),
                st["kept"]
            ));
        }
    }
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
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = c.write_all(&req);
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    got
}
