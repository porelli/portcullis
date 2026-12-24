//! Browser certificates and the PKCS#12 (src/browsercert's
//! `issue_browser_cert`, src/pkcs12): Go's browsercert_test.go ported over
//! real sockets against `FakePki` (the twin of Go's fakePKI), the browser
//! halves of the frame and YubiKey tests (TestCertAPIProtectedNames,
//! TestCertificatesBothMountsKinds, TestSignedKeyMatchesCSR,
//! TestSignOnRefusesVaultLies), and the Go oracle's vectors
//! (enroll's deleted oracle_browsercert_test.go, seed 1): go-pkcs12 v0.8.0
//! Modern2023's bytes for a fixed random stream and its ASN.1 tree
//! (`pkcs12_tree.json`), Go's CSR (`browser_csr.json`), the password
//! mapping (`browser_password.json`) and the file name
//! (`browser_filename.json`).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

mod support;

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use enroll::browsercert::{
    browser_chain, browser_csr_der, browser_filename, browser_password_from, issue_browser_cert,
    new_browser_password, parse_vault_duration, test_hooks, wire_browser, BrowserCertResult,
};
use enroll::certapi::{self, wire_yubikey, CertApi, CertConfig, CertOps, OpCtx, OpError};
use enroll::gocompat::gotime::{format_rfc3339, Time};
use enroll::gocompat::http::mux::Matched;
use enroll::gocompat::http::server::{Body, Ctx, HandlerFuture, Request};
use enroll::gocompat::x509::{parse_certificate, Cert};
use enroll::ldap::{BoxFut, LdapError, User, UserLookup};
use enroll::server::{bind, ListenerHandler, Routes, ServeOpts};
use enroll::vault_auth::{system_clock, VaultAuth};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::EncodePrivateKey;
use serde_json::Value;
use support::p12;
use support::pki::{self, hours, now, FakeCa, FakePki, MOUNT_BROWSER, MOUNT_YUBIKEY};
use zeroize::Zeroizing;

const API_SECRET: &str = "0123456789abcdef0123456789abcdef-api";
const BROWSER: &str = "/internal/browser-certificates";
const ALICE_5: &str = r#"{"user":"alice","days":5,"max_days":30,"max_active":3}"#;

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

/// The log, the one-slot lock and the test hooks are process-wide: one
/// test at a time.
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

fn listen_api(api: CertApi) -> String {
    let rt = runtime();
    let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let h =
        Arc::new(ListenerHandler::new(&certapi::ROUTES, false, ApiRoutes(Arc::new(api))).unwrap());
    rt.spawn(async move {
        let _ = enroll::server::serve(l, h, &ServeOpts::go()).await;
    });
    addr
}

/// newFakePKI's `lookupUser`.
struct Users;

impl UserLookup for Users {
    fn lookup_user<'a>(&'a self, u: &'a [u8]) -> BoxFut<'a, Result<User, LdapError>> {
        Box::pin(async move {
            match u {
                b"alice" | b"bob" | b"carol" => Ok(User {
                    username: u.to_vec(),
                    email: [u, b"@example.org"].concat(),
                    ..User::default()
                }),
                b"ldapdown" => Err(LdapError::Other(b"ldap dial: refused".to_vec())),
                _ => Err(LdapError::NoUser(u.to_vec())),
            }
        })
    }
    fn user_groups<'a>(&'a self, _u: &'a [u8]) -> BoxFut<'a, Result<Vec<Vec<u8>>, LdapError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

fn approle_files() -> (String, String) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "bc-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    let (r, s) = (d.join("role-id"), d.join("secret-id"));
    std::fs::write(&r, "role").unwrap();
    std::fs::write(&s, "secret").unwrap();
    (
        r.to_string_lossy().into_owned(),
        s.to_string_lossy().into_owned(),
    )
}

fn cert_config(addr: &str, cert_ttl: &str) -> Arc<CertConfig> {
    let (r, s) = approle_files();
    Arc::new(CertConfig {
        vault: Arc::new(VaultAuth::new(addr, "approle", &r, &s, system_clock())),
        users: Arc::new(Users),
        cert_ttl: cert_ttl.into(),
        pki_role: "client-cert".into(),
        clock: system_clock(),
    })
}

/// One test's world: FakePki, the operations' config, the captured log,
/// and (for the handler tests) the API's address.
struct T {
    fp: Arc<FakePki>,
    vault: String,
    cfg: Arc<CertConfig>,
    api: String,
    logs: Sink,
    _serial: MutexGuard<'static, ()>,
}

impl Drop for T {
    fn drop(&mut self) {
        test_hooks::set_issue_delay(Duration::ZERO);
        enroll::gocompat::log::set_output(None);
    }
}

/// Go's `newFakePKI` + `browserService`: every certificate operation
/// wired to the config (`timeout` = the API's operation timeout).
fn ops_for(cfg: &Arc<CertConfig>) -> CertOps {
    let mut ops = CertOps::default();
    wire_yubikey(cfg, &mut ops);
    wire_browser(cfg, &mut ops);
    ops.list_certificates = Some(certapi::list_op(cfg.vault.clone()));
    ops
}

/// A second certificate API on the same config with long deadlines, for
/// the "the slot is free after" requests of the deadline tests: the lock
/// is the process-wide semaphore, so what they prove is unchanged, and a
/// loaded debug build no longer has to finish a whole issue inside the
/// short deadline under test.
fn long_api(t: &T) -> String {
    listen_api(
        CertApi::new(
            Zeroizing::new(API_SECRET.as_bytes().to_vec()),
            ops_for(&t.cfg),
        )
        .with_timeouts(Duration::from_secs(30), Duration::from_secs(30)),
    )
}

fn world(timeout: Option<Duration>) -> T {
    let guard = serial();
    let logs = Sink(Arc::new(Mutex::new(Vec::new())));
    enroll::gocompat::log::set_output(Some(Box::new(logs.clone())));
    let fp = FakePki::new();
    let vault = fp.serve(runtime());
    let cfg = cert_config(&vault, "720h");
    let mut api = CertApi::new(
        Zeroizing::new(API_SECRET.as_bytes().to_vec()),
        ops_for(&cfg),
    );
    if let Some(d) = timeout {
        api = api.with_timeouts(d, d);
    }
    T {
        fp,
        vault,
        cfg,
        api: listen_api(api),
        logs,
        _serial: guard,
    }
}

#[derive(Debug)]
struct Resp {
    code: u16,
    head: String,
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
    fn header(&self, name: &str) -> Vec<String> {
        let p = format!("{}:", name.to_ascii_lowercase());
        self.head
            .split("\r\n")
            .filter(|l| l.to_ascii_lowercase().starts_with(&p))
            .map(|l| l[p.len()..].trim().to_string())
            .collect()
    }
}

fn raw(addr: &str, req: &[u8]) -> Resp {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = c.write_all(req);
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(&out)));
    let head = std::str::from_utf8(&out[..end]).unwrap().to_string();
    let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    let mut body = out[end + 4..].to_vec();
    if head
        .to_ascii_lowercase()
        .contains("\r\ntransfer-encoding: chunked")
    {
        body = dechunk(&body);
    }
    Resp { code, head, body }
}

/// A chunked body (Go chunks an answer past its 2048-byte buffer).
fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&b[..eol]).unwrap(), 16).unwrap();
        b = &b[eol + 2..];
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&b[..n]);
        assert_eq!(&b[n..n + 2], b"\r\n");
        b = &b[n + 2..];
    }
}

fn post(addr: &str, path: &str, body: &str) -> Resp {
    let mut r = format!(
        "POST {path} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\nAuthorization: Bearer {API_SECRET}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body.as_bytes());
    raw(addr, &r)
}

impl T {
    fn post(&self, path: &str, body: &str) -> Resp {
        post(&self.api, path, body)
    }
    fn get(&self, path: &str) -> Resp {
        let r = format!(
            "GET {path} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\nAuthorization: Bearer {API_SECRET}\r\n\r\n"
        );
        raw(&self.api, r.as_bytes())
    }
    fn logs(&self) -> String {
        String::from_utf8(log_mask(&self.logs.0.lock().unwrap())).unwrap()
    }
    fn raw_logs(&self) -> Vec<u8> {
        self.logs.0.lock().unwrap().clone()
    }
    /// The config with another CERT_TTL (Go's `cfg.CertTTL = …`).
    fn with_ttl(&self, ttl: &str) -> Arc<CertConfig> {
        cert_config(&self.vault, ttl)
    }
    fn browser_issued(&self) -> usize {
        self.fp
            .st
            .lock()
            .unwrap()
            .order
            .get(MOUNT_BROWSER)
            .map_or(0, Vec::len)
    }
}

/// The log lines without their timestamp.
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
    out
}

/// Go `context.Background()` for a direct call (a generous deadline;
/// made inside the runtime: its timer needs the reactor).
fn op() -> OpCtx {
    OpCtx::with_timeout(&Ctx::new(), Duration::from_secs(60))
}

fn issue(
    cfg: &CertConfig,
    user: &str,
    days: i64,
    max_days: i64,
    max_active: i64,
) -> Result<BrowserCertResult, OpError> {
    runtime()
        .block_on(async { issue_browser_cert(cfg, &op(), user, days, max_days, max_active).await })
}

/// Go `statusOf`: a refusal's status, else 0.
fn status_of<T>(r: &Result<T, OpError>) -> u16 {
    match r {
        Err(OpError::Refused { status, .. }) => *status,
        _ => 0,
    }
}

fn err_text<T>(r: &Result<T, OpError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => String::from_utf8_lossy(&e.text()).into_owned(),
    }
}

fn cert(der: &[u8]) -> Cert {
    parse_certificate(der).unwrap()
}

fn issued_by(c: &Cert, ca: &FakeCa) -> bool {
    enroll::csr::issued_by(c, &cert(&ca.der))
}

fn vector(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// The Hub's `hubFilename` / `hubPassword` (browsercert_test.go).
fn hub_filename(s: &str) -> bool {
    let Some(stem) = s.strip_suffix(".p12") else {
        return false;
    };
    let b = stem.as_bytes();
    !b.is_empty()
        && b.len() <= 201
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
}

fn hub_password(s: &str) -> bool {
    let alpha = |c: u8| c.is_ascii_digit() || (c.is_ascii_uppercase() && !b"ILOU".contains(&c));
    let g: Vec<&str> = s.split('-').collect();
    g.len() == 4 && g.iter().all(|g| g.len() == 5 && g.bytes().all(alpha))
}

fn p256_public(k: &p256::SecretKey) -> enroll::gocompat::x509::PublicKey {
    enroll::gocompat::x509::PublicKey::Ecdsa {
        curve: enroll::gocompat::x509::Curve::P256,
        point: k.public_key().to_sec1_point(false).as_bytes().to_vec(),
    }
}

// ---------------------------------------------------------------- Go's tests

/// TestBrowserCertP12Decodes.
#[test]
fn browser_cert_p12_decodes() {
    let t = world(None);
    let mut res = issue(&t.cfg, "alice", 30, 30, 3).unwrap();
    let d = p12::decode(res.p12.as_ref().unwrap(), &res.password).unwrap();
    assert_eq!(d.certs.len(), 3, "leaf + chain");
    let leaf = cert(&d.certs[0].0);
    assert_eq!(
        leaf.public_key.as_ref(),
        Some(&p256_public(&d.key)),
        "the key doesn't match the leaf"
    );
    assert_eq!(leaf.subject.common_name, "alice");
    assert!(issued_by(&leaf, &t.fp.file), "not issued by the browser CA");
    assert!(
        d.certs[1].0 == t.fp.file.der && d.certs[2].0 == t.fp.root.der,
        "chain != [browser CA, root]"
    );
    assert_eq!(res.serial, enroll::self_renew::cert_serial(&leaf));
    assert_eq!(res.not_after, leaf.not_after);
    let want = format!(
        "alice-browser-certificate-{}.p12",
        enroll::gocompat::gotime::format_20060102(Time::from_system_time(now()))
    );
    assert!(
        res.filename == want && hub_filename(&res.filename),
        "{}",
        res.filename
    );
    assert!(hub_password(&res.password), "{}", res.password.as_str());
    // go-pkcs12's DecodeChain: the leaf's and the key's localKeyId are
    // the leaf's SHA-1, the CA bags carry none; MAC 2048 iterations.
    use sha1::Digest as _;
    let id = sha1::Sha1::digest(&d.certs[0].0).to_vec();
    assert_eq!(d.certs[0].1.as_deref(), Some(id.as_slice()));
    assert_eq!(d.key_id.as_deref(), Some(id.as_slice()));
    assert!(d.certs[1].1.is_none() && d.certs[2].1.is_none());
    assert_eq!(d.mac_iterations, 2048);
    assert!(p12::decode(res.p12.as_ref().unwrap(), "wrong").is_err());

    let st = t.fp.st.lock().unwrap();
    assert_eq!(st.signs.len(), 1);
    let s = st.signs[0].as_object().unwrap().clone();
    drop(st);
    assert!(
        t.fp.has("PUT pki_file/sign/browser-cert")
            && s["common_name"] == "alice"
            && s["ttl"] == "720h"
            && s.len() == 3,
        "sign request {s:?} (calls {:?})",
        t.fp.calls()
    );
    assert_eq!(t.fp.count("PUT pki_int/"), 0, "touched pki_int");
    // The key never went to Vault: the CSR carries only the public key.
    let (blk, _) = enroll::gocompat::pem::decode(s["csr"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(blk.type_, b"CERTIFICATE REQUEST");
    res.clear();
    assert!(
        res.p12.is_none() && res.password.is_empty(),
        "clear left the secrets"
    );
}

/// TestBrowserCertPasswordShape.
#[test]
fn browser_cert_password_shape() {
    let mut seen = HashSet::new();
    for _ in 0..1000 {
        let p = new_browser_password().unwrap();
        assert!(hub_password(&p), "{}", p.as_str());
        assert!(seen.insert(p.to_string()), "drawn twice");
    }
}

/// TestBrowserCertTTLCeiling.
#[test]
fn browser_cert_ttl_ceiling() {
    let t = world(None);
    for (name, ttl, days, max_days, max_active, want) in [
        ("above max_days", "720h", 31, 30, 3, 400),
        ("above CERT_TTL", "720h", 31, 365, 3, 400),
        ("above CERT_TTL in days", "30d", 31, 0, 3, 400),
        ("zero days", "720h", 0, 30, 3, 400),
        ("negative days", "720h", -1, 30, 3, 400),
        ("negative max_days", "720h", 1, -1, 3, 400),
        ("max_active too high", "720h", 1, 30, 21, 400),
    ] {
        let r = issue(&t.with_ttl(ttl), "alice", days, max_days, max_active);
        assert_eq!(status_of(&r), want, "{name}: {}", err_text(&r));
    }
    assert!(t.fp.calls().is_empty(), "Vault called: {:?}", t.fp.calls());
    // Go's texts.
    let r = issue(&t.cfg, "alice", 31, 30, 3);
    assert_eq!(err_text(&r), "days must be 1 to 30");
    let r = issue(&t.with_ttl("48h"), "alice", 3, 0, 3);
    assert_eq!(err_text(&r), "days must be 1 to 2");
    let r = issue(&t.cfg, "alice", 1, 30, -1);
    assert_eq!(err_text(&r), "max_active must be 1 to 20");
    let r = issue(&t.with_ttl("1w"), "alice", 1, 30, 3);
    assert!(
        status_of(&r) == 0 && err_text(&r).starts_with("CERT_TTL: "),
        "{}",
        err_text(&r)
    );
    assert!(t.fp.calls().is_empty(), "Vault called: {:?}", t.fp.calls());
    // At the ceiling it works; unknown users are 404, LDAP down an error.
    assert!(issue(&t.cfg, "alice", 30, 30, 0).is_ok(), "30 days");
    assert_eq!(status_of(&issue(&t.cfg, "nobody", 1, 30, 3)), 404);
    let r = issue(&t.cfg, "ldapdown", 1, 30, 3);
    assert!(
        r.is_err() && status_of(&r) == 0,
        "ldap down: {}",
        err_text(&r)
    );
}

/// TestBrowserCertMaxActive.
#[test]
fn browser_cert_max_active() {
    let t = world(None);
    let future = hours(240);
    t.fp.issue(MOUNT_BROWSER, "alice", None, future, false);
    t.fp.issue(MOUNT_BROWSER, "alice", None, future, false);
    t.fp.issue(MOUNT_BROWSER, "alice", None, future, true); // revoked
    t.fp.issue(
        MOUNT_BROWSER,
        "alice",
        None,
        now() - Duration::from_secs(60),
        false,
    ); // expired
    t.fp.issue(MOUNT_BROWSER, "bob", None, future, false); // someone else's
    t.fp.issue(MOUNT_YUBIKEY, "alice", None, future, false); // a YubiKey one
    issue(&t.cfg, "alice", 7, 30, 3).expect("third active");
    let r = issue(&t.cfg, "alice", 7, 30, 3);
    assert!(
        status_of(&r) == 409
            && err_text(&r)
                == "you already have 3 browser certificates, the most allowed: revoke one first",
        "fourth: {}",
        err_text(&r)
    );
    // One unreadable certificate fails closed (never a guessed count).
    let (_, s) = t.fp.issue(MOUNT_BROWSER, "carol", None, future, false);
    t.fp.set_unreadable(MOUNT_BROWSER, &s);
    let r = issue(&t.cfg, "bob", 7, 30, 3);
    assert!(
        r.is_err() && status_of(&r) == 0,
        "unreadable: {}",
        err_text(&r)
    );
}

/// TestBrowserCertMaxActiveConcurrent.
#[test]
fn browser_cert_max_active_concurrent() {
    let t = world(None);
    t.fp.st.lock().unwrap().sign_delay = Duration::from_millis(20);
    let api = t.api.clone();
    let threads: Vec<_> = (0..10)
        .map(|_| {
            let a = api.clone();
            std::thread::spawn(move || post(&a, BROWSER, ALICE_5).code)
        })
        .collect();
    let mut got = BTreeMap::new();
    for h in threads {
        *got.entry(h.join().unwrap()).or_insert(0) += 1;
    }
    assert_eq!(got, BTreeMap::from([(201, 3), (409, 7)]));
    assert_eq!(t.browser_issued(), 3);
}

/// TestBrowserCertSecretsNeverLogged (plus: the raw `.p12` bytes, the
/// key's scalar, and the answer's strict shape).
#[test]
fn browser_cert_secrets_never_logged() {
    let t = world(None);
    let w = t.post(BROWSER, ALICE_5);
    assert_eq!(w.code, 201, "{}", w.body_str());
    assert_eq!(w.header("Cache-Control"), ["no-store"]);
    assert_eq!(w.header("Content-Type"), ["application/json"]);
    // The Hub's strict decode: these five fields, nothing after.
    let mut de = serde_json::Deserializer::from_slice(&w.body).into_iter::<Value>();
    let doc = de.next().unwrap().unwrap();
    assert!(de.next().is_none(), "trailing data");
    let o = doc.as_object().unwrap();
    let mut keys: Vec<&str> = o.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["filename", "not_after", "p12", "password", "serial"]);
    let p12b64 = o["p12"].as_str().unwrap();
    let p12_der = enroll::gocompat::base64::std_decode(p12b64.as_bytes()).unwrap();
    let password = o["password"].as_str().unwrap();
    let serial = o["serial"].as_str().unwrap();
    let d = p12::decode(&p12_der, password).unwrap();
    // 32 bytes from the middle of the key bag's ciphertext (not the
    // PFX header).
    let (ks, ke) = d.key_ct;
    assert!(ke - ks >= 64, "key bag ciphertext {ks}..{ke}");
    let m = ks + (ke - ks) / 2 - 16;
    let mid = &p12_der[m..m + 32];
    let pkcs8 = d.key.to_pkcs8_der().unwrap();
    let sec1 = d.key.to_sec1_der().unwrap();
    let b64 = |b: &[u8]| enroll::gocompat::base64::std_encode(b);
    let url = |b: &[u8]| enroll::gocompat::base64::url_nopad_encode(b);
    let scalar = d.key.to_bytes();
    let out = t.logs();
    let raw_out = t.raw_logs();
    assert!(
        out.contains(&format!("browser certificate {serial} for alice\n")),
        "{out}"
    );
    for (name, secret) in [
        ("password", password.as_bytes().to_vec()),
        ("p12 (base64)", p12b64.as_bytes()[..40].to_vec()),
        ("p12 (raw)", p12_der[..32].to_vec()),
        ("p12 (hex)", hex::encode(&p12_der[..32]).into_bytes()),
        ("key bag ciphertext (raw)", mid.to_vec()),
        ("key bag ciphertext (base64)", b64(mid).into_bytes()),
        ("key bag ciphertext (hex)", hex::encode(mid).into_bytes()),
        (
            "key (pkcs8)",
            b64(pkcs8.as_bytes()).as_bytes()[..40].to_vec(),
        ),
        ("key (sec1)", b64(&sec1).as_bytes()[..40].to_vec()),
        ("key (url b64)", url(&sec1).as_bytes()[..40].to_vec()),
        ("key (scalar hex)", hex::encode(scalar).into_bytes()),
        ("key (scalar raw)", scalar.to_vec()),
        ("private key", b"PRIVATE KEY".to_vec()),
        ("csr", b"CERTIFICATE REQUEST".to_vec()),
        ("pem of the p12", b"BEGIN".to_vec()),
    ] {
        assert!(
            !raw_out
                .windows(secret.len())
                .any(|w| w == secret.as_slice()),
            "the log carries the {name}"
        );
    }
}

/// TestParseVaultDuration.
#[test]
fn parse_vault_duration_like_go() {
    const S: i64 = 1_000_000_000;
    for (s, want) in [
        ("720h", 720 * 3600 * S),
        ("30d", 720 * 3600 * S),
        ("60", 60 * S),
        ("5m", 300 * S),
    ] {
        assert_eq!(parse_vault_duration(s), Ok(want), "{s}");
    }
    for s in ["", "1h30m", "-1h", "1w", "99999999999999999999d"] {
        assert!(parse_vault_duration(s).is_err(), "{s:?} accepted");
    }
}

/// TestBrowserFilename.
#[test]
fn browser_filename_like_go() {
    let day = Time::from_unix(1_794_438_000, 0); // 2026-11-11T23:00:00Z
    for (u, want) in [
        ("alice", "alice-browser-certificate-20261111.p12"),
        ("Bob.Smith", "bob.smith-browser-certificate-20261111.p12"),
        ("_x", "user_x-browser-certificate-20261111.p12"),
        ("al ice/../", "al-ice-..--browser-certificate-20261111.p12"),
    ] {
        let got = browser_filename(u.as_bytes(), day);
        assert!(got == want && hub_filename(&got), "{u:?} → {got:?}");
    }
}

// ---------------------------------------------------------------- the frame tests' browser halves

/// TestCertAPIProtectedNames, the browser half: no Vault call for a
/// protected name with the real operation.
#[test]
fn cert_api_protected_names_browser_no_vault_call() {
    let t = world(None);
    for user in [
        "admin",
        "Admin",
        "portcullis-hub",
        "Portcullis-X",
        " portcullis-enroll ",
    ] {
        let u = serde_json::to_string(user).unwrap();
        let w = t.post(BROWSER, &ALICE_5.replacen("\"alice\"", &u, 1));
        assert!(
            w.code == 409 && w.body_str().trim() == r#"{"error":"protected account"}"#,
            "{user:?}: {} {}",
            w.code,
            w.body_str()
        );
    }
    assert!(t.fp.calls().is_empty(), "Vault called: {:?}", t.fp.calls());
}

/// TestCertificatesBothMountsKinds against FakePki's issued certificates
/// (both mounts' LIST and reads, the CA itself not listed).
#[test]
fn certificates_both_mounts_kinds_fake_pki() {
    let t = world(None);
    let exp = hours(24);
    let (y, y_serial) = t.fp.issue(MOUNT_YUBIKEY, "Alice", None, exp, false);
    let (b, b_serial) = t.fp.issue(MOUNT_BROWSER, "alice", None, exp, false);
    let (_, r_serial) = t.fp.issue(MOUNT_BROWSER, "bob", None, exp, true);
    t.fp.add(MOUNT_YUBIKEY, &t.fp.int.der, false); // the CA itself
    let w = t.get("/internal/certificates");
    assert_eq!(w.code, 200, "{}", w.body_str());
    let doc: Value = serde_json::from_slice(&w.body).unwrap();
    let o = doc.as_object().unwrap();
    assert_eq!(o.len(), 1);
    let mut got = BTreeMap::new();
    for c in o["certificates"].as_array().unwrap() {
        let c = c.as_object().unwrap();
        let mut keys: Vec<&str> = c.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "kind",
                "not_after",
                "not_before",
                "revoked",
                "serial",
                "user"
            ]
        );
        let serial = c["serial"].as_str().unwrap().to_string();
        for (s, der) in [(&y_serial, &y), (&b_serial, &b)] {
            if *s == serial {
                let leaf = cert(der);
                assert_eq!(c["not_before"], format_rfc3339(leaf.not_before));
                assert_eq!(c["not_after"], format_rfc3339(leaf.not_after));
            }
        }
        got.insert(
            serial,
            format!(
                "{} {} {}",
                c["user"].as_str().unwrap(),
                c["kind"].as_str().unwrap(),
                if c["revoked"] == true {
                    "revoked"
                } else {
                    "valid"
                }
            ),
        );
    }
    let want = BTreeMap::from([
        (y_serial, "alice yubikey valid".to_string()),
        (b_serial, "alice browser valid".to_string()),
        (r_serial, "bob browser revoked".to_string()),
    ]);
    assert_eq!(got, want);
    assert!(
        t.fp.has("LIST pki_int/certs") && t.fp.has("LIST pki_file/certs"),
        "{:?}",
        t.fp.calls()
    );
}

/// TestSignedKeyMatchesCSR, the browser handler half: Vault certifying
/// another key is a 503 without a `.p12`.
#[test]
fn signed_key_matches_csr_browser() {
    let t = world(None);
    t.fp.st.lock().unwrap().swap_key = true;
    let w = t.post(BROWSER, ALICE_5);
    assert!(
        w.code == 503
            && w.error() == "the certificate authority is unavailable"
            && !w.body_str().contains("p12"),
        "{} {}",
        w.code,
        w.body_str()
    );
    assert!(
        t.logs().contains(
            "CERTIFICATES browser certificate for alice: vault sign on pki_file: the certificate is for another key than the CSR\n"
        ),
        "{}",
        t.logs()
    );
    t.fp.st.lock().unwrap().swap_key = false;
    assert_eq!(t.post(BROWSER, ALICE_5).code, 201, "matching key");
}

// ---------------------------------------------------------------- Vault's answers checked

struct SignLieCase {
    name: &'static str,
    lie: Option<pki::SignLie>,
    serial: Option<&'static str>,
    text: &'static str,
}

fn san_with_alice(extra: &[u8]) -> Vec<u8> {
    pki::seq(&[&pki::tlv(0x82, b"alice"), extra])
}

/// vaultlies_test.go's client-role lies, on the browser mount: the
/// impostor has the Browser CA's name, the other mount's CA is pki_int's.
fn sign_lies(fp: &FakePki) -> Vec<SignLieCase> {
    fn lie(f: impl Fn(&mut pki::SignTmpl) + Send + Sync + 'static) -> Option<pki::SignLie> {
        Some(Arc::new(f))
    }
    let elsewhere = FakeCa::new("Elsewhere CA", None);
    let impostor = FakeCa::new("example.org Browser Certificate CA", Some(&fp.root));
    assert_eq!(
        impostor.subject, fp.file.subject,
        "the impostor's DN differs"
    );
    let signer = |ca: &FakeCa| (ca.subject.clone(), ca.key.clone());
    let (else_s, imp_s, int_s) = (signer(&elsewhere), signer(&impostor), signer(&fp.int));
    let eku = |e: &[&[u64]]| Some(e.iter().map(|o| o.to_vec()).collect::<Vec<_>>());
    let other_name = pki::tlv(
        0xa0,
        &[
            pki::oid(&[1, 2, 3, 4]),
            pki::tlv(0xa0, &pki::tlv(0x0c, b"alice")),
        ]
        .concat(),
    );
    const CA: &str = "the certificate isn't issued by pki_file's CA";
    const CLIENT: &str = "the certificate isn't a client certificate";
    const SAN: &str = "the certificate names other alternative names";
    const VALIDITY: &str = "the certificate's validity isn't the one asked for";
    const SERIAL: &str = "serial_number isn't the certificate's";
    let c = |name, lie, text| SignLieCase {
        name,
        lie,
        serial: None,
        text,
    };
    let (e1, e2, e3) = (
        eku(&[pki::EKU_SERVER]),
        eku(&[pki::EKU_CLIENT, pki::EKU_SERVER]),
        eku(&[pki::EKU_CLIENT, pki::EKU_ANY]),
    );
    let on = other_name.clone();
    vec![
        c(
            "another CA",
            lie(move |t| t.signer = Some(else_s.clone())),
            CA,
        ),
        c(
            "an impostor with the mount CA's name",
            lie(move |t| t.signer = Some(imp_s.clone())),
            CA,
        ),
        c(
            "the other mount's CA",
            lie(move |t| t.signer = Some(int_s.clone())),
            CA,
        ),
        c(
            "server auth only",
            lie(move |t| t.opts.eku = e1.clone()),
            CLIENT,
        ),
        c(
            "client and server auth",
            lie(move |t| t.opts.eku = e2.clone()),
            CLIENT,
        ),
        c(
            "any extended key usage",
            lie(move |t| t.opts.eku = e3.clone()),
            CLIENT,
        ),
        c("no extended key usage", lie(|t| t.opts.eku = None), CLIENT),
        c("a CA certificate", lie(|t| t.opts.leaf_ca = true), CLIENT),
    ]
    .into_iter()
    .chain(
        pki::client_shape_lies()
            .into_iter()
            .map(|(name, l)| c(name, Some(l), CLIENT)),
    )
    .chain(vec![
        c(
            "an extra DNS name",
            lie(|t| t.dns.push("evil.example.org".into())),
            SAN,
        ),
        c(
            "another DNS name only",
            lie(|t| t.dns = vec!["bob".into()]),
            SAN,
        ),
        c(
            "no DNS name where Vault adds the CN",
            lie(|t| t.dns.clear()),
            SAN,
        ),
        c(
            "an email name",
            lie(|t| {
                t.opts.san = Some((false, san_with_alice(&pki::tlv(0x81, b"alice@example.org"))))
            }),
            SAN,
        ),
        c(
            "an IP name",
            lie(|t| t.opts.san = Some((false, san_with_alice(&pki::tlv(0x87, &[127, 0, 0, 1]))))),
            SAN,
        ),
        c(
            "a URI name",
            lie(|t| {
                t.opts.san = Some((false, san_with_alice(&pki::tlv(0x86, b"spiffe://x/alice"))))
            }),
            SAN,
        ),
        c(
            "an otherName beside the CN",
            lie(move |t| t.opts.san = Some((false, san_with_alice(&on)))),
            SAN,
        ),
        c(
            "a critical SAN extension",
            lie(|t| t.opts.san = Some((true, pki::dns_names(&["alice"])))),
            SAN,
        ),
        c(
            "not valid for 10 more minutes",
            lie(|t| t.not_before = now() + Duration::from_secs(600)),
            VALIDITY,
        ),
        c(
            "expired",
            lie(|t| {
                t.not_before = hours(-2);
                t.not_after = hours(-1);
            }),
            VALIDITY,
        ),
        c(
            "10 minutes longer than asked",
            lie(|t| t.not_after += Duration::from_secs(600)),
            VALIDITY,
        ),
        SignLieCase {
            name: "serial_number of another certificate",
            lie: None,
            serial: Some("01:02"),
            text: SERIAL,
        },
        SignLieCase {
            name: "no serial_number",
            lie: None,
            serial: Some("-"),
            text: SERIAL,
        },
    ])
    .collect()
}

/// TestSignOnRefusesVaultLies, the browser half: every client-role lie on
/// a browser certificate is the 503 with its fixed pki_file text (logged,
/// never Vault's body), Vault signed (the fake stores it), and nothing
/// was handed out, logged as issued, or left holding the lock.
#[test]
fn browser_cert_vault_lies() {
    let t = world(None);
    let lies = sign_lies(&t.fp);
    assert_eq!(lies.len(), 29);
    for c in &lies {
        {
            let mut st = t.fp.st.lock().unwrap();
            st.sign_lie = c.lie.clone();
            st.lie_serial = c.serial.map(str::to_string);
        }
        t.logs.0.lock().unwrap().clear();
        let before = t.browser_issued();
        let w = t.post(BROWSER, ALICE_5);
        assert!(
            w.code == 503
                && w.error() == "the certificate authority is unavailable"
                && !w.body_str().contains("p12"),
            "{}: {} {}",
            c.name,
            w.code,
            w.body_str()
        );
        let want = format!(
            "CERTIFICATES browser certificate for alice: vault sign on pki_file: {}\n",
            c.text
        );
        let logs = t.logs();
        assert!(logs.contains(&want), "{}: {logs}", c.name);
        assert!(
            !logs.lines().any(|l| l.starts_with("browser certificate ")),
            "{}: a lie was logged as issued: {logs}",
            c.name
        );
        assert_eq!(t.browser_issued() - before, 1, "{}: signs", c.name);
        // What the lie left in Vault stops counting (max_active).
        for ic in
            t.fp.st
                .lock()
                .unwrap()
                .certs
                .get_mut(MOUNT_BROWSER)
                .unwrap()
                .values_mut()
        {
            ic.revoked = true;
        }
    }
    // The lies stored certificates that count as active; with the lie
    // gone and room for them, the next one is issued (the lock is free).
    {
        let mut st = t.fp.st.lock().unwrap();
        st.sign_lie = None;
        st.lie_serial = None;
    }
    let w = t.post(
        BROWSER,
        r#"{"user":"bob","days":5,"max_days":30,"max_active":3}"#,
    );
    assert_eq!(w.code, 201, "{}", w.body_str());
}

/// browserChain: [browser CA, root] by position; the texts of the two
/// refusals.
#[test]
fn browser_chain_like_go() {
    let fp = FakePki::new();
    let leaf = cert(
        &fp.file
            .leaf("alice", &pki::spki(&pki::key()), hours(-1), hours(24)),
    );
    let (ca, root, int) = (cert(&fp.file.der), cert(&fp.root.der), cert(&fp.int.der));
    let ok = |chain: &[Cert]| {
        browser_chain(&leaf, chain)
            .map(|[a, b]| (a.raw.clone(), b.raw.clone()))
            .map_err(|e| String::from_utf8_lossy(&e.text()).into_owned())
    };
    let want = Ok((ca.raw.clone(), root.raw.clone()));
    assert_eq!(ok(&[ca.clone(), root.clone()]), want);
    assert_eq!(ok(&[root.clone(), int.clone(), ca.clone()]), want);
    let no_ca = Err("pki_file's answer has no issuing CA".to_string());
    let no_root = Err("pki_file's answer has no root CA".to_string());
    assert_eq!(ok(&[root.clone(), int.clone()]), no_ca);
    assert_eq!(ok(&[]), no_ca);
    assert_eq!(ok(std::slice::from_ref(&ca)), no_root);
    assert_eq!(ok(&[ca.clone(), int.clone()]), no_root);
    // The same certificate twice is two entries (Go compares pointers):
    // the CA isn't its own root.
    assert_eq!(ok(&[ca.clone(), ca.clone()]), no_root);
}

// ---------------------------------------------------------------- the deadline

/// A deadline racing a successful issue: the Hub gets Go's 503, the
/// late result (its `.p12`) is discarded and zeroised, the lock is given
/// back, and the active count stays consistent (the late certificate is
/// in Vault and counts).
#[test]
fn deadline_races_successful_issue() {
    let t = world(Some(Duration::from_millis(300)));
    test_hooks::set_issue_delay(Duration::from_millis(800));
    let discards = test_hooks::discards();
    let cleared = test_hooks::cleared_discards();
    let w = t.post(BROWSER, ALICE_5);
    assert!(
        w.code == 503 && w.error() == "the certificate authority did not answer in time",
        "{} {}",
        w.code,
        w.body_str()
    );
    assert!(
        t.logs()
            .contains("CERTIFICATES browser certificate for alice: context deadline exceeded\n"),
        "{}",
        t.logs()
    );
    let start = Instant::now();
    while test_hooks::discards() == discards && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(test_hooks::discards(), discards + 1, "the late result");
    assert_eq!(
        test_hooks::cleared_discards(),
        cleared + 1,
        "the late result's .p12 and password weren't cleared"
    );
    assert_eq!(t.browser_issued(), 1);
    assert!(
        t.logs()
            .lines()
            .any(|l| l.starts_with("browser certificate ") && l.ends_with(" for alice")),
        "{}",
        t.logs()
    );
    test_hooks::set_issue_delay(Duration::ZERO);
    let two = r#"{"user":"alice","days":5,"max_days":30,"max_active":2}"#;
    let long = long_api(&t);
    let w = post(&long, BROWSER, two);
    assert_eq!(w.code, 201, "the lock wasn't given back: {}", w.body_str());
    let w = post(&long, BROWSER, two);
    assert!(
        w.code == 409
            && w.error()
                == "you already have 2 browser certificates, the most allowed: revoke one first",
        "{} {}",
        w.code,
        w.body_str()
    );
    assert_eq!(t.browser_issued(), 2);
}

/// Waiting for the one-slot lock honours the request's deadline (Go's
/// `acquire`): a second request behind a slow one is the 503 at its own
/// deadline, never reaches LDAP or Vault, and the slot is free after.
#[test]
fn lock_honours_the_deadline() {
    // Wide margins for a loaded debug build (the review's stress runs
    // failed 3 of 5 at 400 ms / 1.5 s / 1.1 s): alice gets 500 ms to take
    // the slot, holds it 4 s, and bob's 1.5 s deadline must end his wait
    // well before alice is done (< 3 s), so a 503 can only be the lock's.
    let t = world(Some(Duration::from_millis(1500)));
    test_hooks::set_issue_delay(Duration::from_secs(4));
    let api = t.api.clone();
    let first = std::thread::spawn(move || post(&api, BROWSER, ALICE_5));
    std::thread::sleep(Duration::from_millis(500));
    let start = Instant::now();
    let w = t.post(
        BROWSER,
        r#"{"user":"bob","days":5,"max_days":30,"max_active":3}"#,
    );
    let took = start.elapsed();
    assert!(
        w.code == 503 && w.error() == "the certificate authority did not answer in time",
        "{} {}",
        w.code,
        w.body_str()
    );
    assert!(took < Duration::from_secs(3), "waited {took:?}");
    assert_eq!(first.join().unwrap().code, 503);
    assert!(
        t.logs()
            .contains("CERTIFICATES browser certificate for bob: context deadline exceeded\n"),
        "{}",
        t.logs()
    );
    // alice's late issue ends; bob's request never asked Vault to sign.
    let start = Instant::now();
    while t.browser_issued() == 0 && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(t.fp.count("PUT pki_file/sign/"), 1, "{:?}", t.fp.calls());
    assert!(
        t.fp.st
            .lock()
            .unwrap()
            .signs
            .iter()
            .all(|s| s["common_name"] == "alice"),
        "bob was signed"
    );
    test_hooks::set_issue_delay(Duration::ZERO);
    let w = post(
        &long_api(&t),
        BROWSER,
        r#"{"user":"bob","days":5,"max_days":30,"max_active":3}"#,
    );
    assert_eq!(w.code, 201, "{}", w.body_str());

    // The operation itself (not only the handler's deadline) stops
    // waiting for the slot at its context's deadline: Go's `acquire`
    // answers ctx.Err() while another issue holds the lock.
    test_hooks::set_issue_delay(Duration::from_millis(1500));
    let issued = t.browser_issued();
    let cfg = t.cfg.clone();
    let holder = std::thread::spawn(move || issue(&cfg, "alice", 5, 30, 20).is_ok());
    let start = Instant::now();
    while t.browser_issued() == issued && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let start = Instant::now();
    let r = runtime().block_on(async {
        let ctx = OpCtx::with_timeout(&Ctx::new(), Duration::from_millis(300));
        issue_browser_cert(&t.cfg, &ctx, "bob", 5, 30, 20).await
    });
    let took = start.elapsed();
    assert!(
        status_of(&r) == 0 && err_text(&r) == "context deadline exceeded",
        "{}",
        err_text(&r)
    );
    assert!(took < Duration::from_millis(1000), "waited {took:?}");
    assert!(holder.join().unwrap(), "the holder's issue");
    test_hooks::set_issue_delay(Duration::ZERO);
    let r = issue(&t.cfg, "bob", 5, 30, 20);
    assert!(r.is_ok(), "the slot after: {}", err_text(&r));
}

// ---------------------------------------------------------------- the vectors

/// go-pkcs12 v0.8.0 Modern2023 (pkcs12_tree.json): with go-pkcs12's own
/// random stream replayed, the Rust encoder's bytes are Go's, byte for
/// byte; with the OS CSPRNG, the ASN.1 tree is Go's with the salts, IVs,
/// ciphertexts and the MAC masked (Go's paths); both decode to the key,
/// the leaf and the chain.
#[test]
fn pkcs12_tree_matches_go() {
    let v = vector("pkcs12_tree.json");
    assert_eq!(v["encoder"]["name"], "go-pkcs12 v0.8.0 Modern2023");
    let d: [u8; 32] = hx(&v["key_d"]).try_into().unwrap();
    let key = p256::SecretKey::from_bytes(&d.into()).unwrap();
    let leaf = hx(&v["leaf"]);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let password = c["password"].as_str().unwrap();
        let chain: Vec<Vec<u8>> = c["chain"].as_array().unwrap().iter().map(hx).collect();
        let chain_refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        let rand = hx(&c["rand"]);
        let mut off = 0usize;
        let mut fill = |b: &mut [u8]| {
            let end = off + b.len();
            let Some(src) = rand.get(off..end) else {
                return Err(enroll::pkcs12::Pkcs12Error);
            };
            b.copy_from_slice(src);
            off = end;
            Ok(())
        };
        let fixed =
            enroll::pkcs12::encode_modern2023_with(&mut fill, &key, &leaf, &chain_refs, password)
                .unwrap();
        assert_eq!(off, rand.len(), "{name}: random bytes read");
        assert_eq!(hex::encode(&*fixed), c["p12"].as_str().unwrap(), "{name}");

        let masked: Vec<String> = c["masked"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect();
        let random = enroll::pkcs12::encode_modern2023(&key, &leaf, &chain_refs, password).unwrap();
        assert_ne!(
            *random, *fixed,
            "{name}: the OS CSPRNG gave the fixed stream"
        );
        let mut tree = p12::tree(&random, &masked);
        p12::mask(&mut tree, &masked);
        assert_eq!(tree, c["tree"], "{name}: masked tree");
        let mut fixed_tree = p12::tree(&fixed, &masked);
        p12::mask(&mut fixed_tree, &masked);
        assert_eq!(fixed_tree, c["tree"], "{name}: fixed masked tree");

        for b in [&fixed, &random] {
            let got = p12::decode(b, password).unwrap();
            assert_eq!(got.key.to_bytes(), key.to_bytes(), "{name}: key");
            let certs: Vec<Vec<u8>> = got.certs.into_iter().map(|(c, _)| c).collect();
            let want: Vec<Vec<u8>> = std::iter::once(leaf.clone()).chain(chain.clone()).collect();
            assert_eq!(certs, want, "{name}: certificates");
            if !password.is_empty() {
                assert!(p12::decode(b, "x").is_err(), "{name}: a wrong password");
            }
        }
    }
}

/// Go's `x509.CreateCertificateRequest` for the browser key
/// (browser_csr.json): the tbs and the algorithm are Go's bytes, the
/// signature verifies under the key (its nonce is RFC 6979's here).
#[test]
fn browser_csr_matches_go() {
    let v = vector("browser_csr.json");
    let d: [u8; 32] = hx(&v["key_d"]).try_into().unwrap();
    let key = p256::SecretKey::from_bytes(&d.into()).unwrap();
    let vk = p256::ecdsa::VerifyingKey::from(key.public_key());
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 14);
    for c in cases {
        let user = c["user"].as_str().unwrap();
        let der = browser_csr_der(user, &key).unwrap();
        let (_, outer, rest) = p12::parse(&der).unwrap();
        assert!(rest.is_empty());
        let parts = p12::items(outer);
        assert_eq!(parts.len(), 3, "{user:?}");
        let tbs = &outer[..outer.len() - p12::parse(outer).unwrap().2.len()];
        assert_eq!(
            hex::encode(tbs),
            c["tbs"].as_str().unwrap(),
            "{user:?}: tbs"
        );
        let after = p12::parse(outer).unwrap().2;
        let alg = &after[..after.len() - p12::parse(after).unwrap().2.len()];
        assert_eq!(hex::encode(alg), c["sig_alg"].as_str().unwrap(), "{user:?}");
        let bits = parts[2].1;
        assert_eq!(bits[0], 0);
        let sig = p256::ecdsa::Signature::from_der(&bits[1..]).unwrap();
        use p256::ecdsa::signature::Verifier as _;
        vk.verify(tbs, &sig).unwrap();
        // And Go's parser takes it.
        let csr = enroll::gocompat::x509::parse_csr(&der).unwrap();
        csr.check_signature().unwrap();
    }
}

/// The password from 20 raw bytes (browser_password.json: every byte
/// value, Go's `newBrowserPassword` under a fixed crypto/rand).
#[test]
fn browser_password_matches_go() {
    let v = vector("browser_password.json");
    assert_eq!(v["alphabet"], "0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    assert_eq!(
        enroll::browsercert::CROCKFORD.as_slice(),
        v["alphabet"].as_str().unwrap().as_bytes()
    );
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 256);
    for c in cases {
        let raw: [u8; 20] = hx(&c["raw"]).try_into().unwrap();
        assert_eq!(
            browser_password_from(&raw).as_str(),
            c["password"].as_str().unwrap()
        );
    }
}

/// `browserFilename` (browser_filename.json).
#[test]
fn browser_filename_matches_go() {
    let v = vector("browser_filename.json");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 100);
    for c in cases {
        let user = hx(&c["user"]);
        let at = Time::from_unix(c["unix"].as_i64().unwrap(), 0);
        assert_eq!(
            browser_filename(&user, at),
            c["name"].as_str().unwrap(),
            "{:?}",
            String::from_utf8_lossy(&user)
        );
    }
}
