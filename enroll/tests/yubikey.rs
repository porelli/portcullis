//! YubiKey certificates and revocation (src/certapi's operations,
//! src/self_renew, src/browsercert `sign_on`): Go's certapi_test.go /
//! self_test.go tests ported over real sockets against `FakePki` (the
//! twin of Go's fakePKI), the halves of the frame tests that need the
//! real operations, and the Go oracle's vectors (yubikey.json,
//! enroll/oracle_yubikey_test.go, seed 1): per scenario the Vault
//! requests (method, URI, body), the whole answer and the log, byte for
//! byte.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enroll::browsercert::BrowserCertResult;
use enroll::certapi::{self, wire_yubikey, CertApi, CertConfig, CertOps, OpError};
use enroll::gocompat::gotime::{format_rfc3339, Time};
use enroll::gocompat::http::mux::Matched;
use enroll::gocompat::http::server::{self as gserver, Body, Handler, HandlerFuture, Request};
use enroll::gocompat::http::{Answer, Body as AnswerBody, Header};
use enroll::ldap::{BoxFut, LdapError, User, UserLookup};
use enroll::self_renew::{check_renewal, vault_serial, IssuedCert};
use enroll::server::{bind, ListenerHandler, Routes, ServeOpts};
use enroll::vault_auth::{system_clock, Clock, VaultAuth};
use serde_json::{json, Value};
use support::pki::{
    self, csr_pem, hours, key, now, pem, serial_of, spki, FakeCa, FakePki, MOUNT_BROWSER,
    MOUNT_YUBIKEY,
};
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

struct T {
    api: String,
    logs: Sink,
    _serial: MutexGuard<'static, ()>,
}

impl Drop for T {
    fn drop(&mut self) {
        enroll::gocompat::log::set_output(None);
    }
}

fn harness_timeout(ops: CertOps, timeout: Option<Duration>) -> T {
    let guard = serial();
    let logs = Sink(Arc::new(Mutex::new(Vec::new())));
    enroll::gocompat::log::set_output(Some(Box::new(logs.clone())));
    let mut api = CertApi::new(Zeroizing::new(API_SECRET.as_bytes().to_vec()), ops);
    if let Some(d) = timeout {
        api = api.with_timeouts(d, d);
    }
    T {
        api: listen_api(api),
        logs,
        _serial: guard,
    }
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

fn parse_resp(out: &[u8]) -> Resp {
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(out)));
    let head = std::str::from_utf8(&out[..end]).unwrap();
    let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    assert!(
        !head.to_ascii_lowercase().contains("transfer-encoding"),
        "{head}"
    );
    Resp {
        code,
        body: out[end + 4..].to_vec(),
    }
}

fn raw(addr: &str, req: &[u8]) -> Vec<u8> {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = c.write_all(req);
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    out
}

/// oracle_certapi_test.go `capiReq.bytes` for a POST with the Hub's
/// bearer.
fn post_bytes(path: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "POST {path} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\nAuthorization: Bearer {API_SECRET}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

impl T {
    fn post(&self, path: &str, body: &str) -> Resp {
        parse_resp(&raw(&self.api, &post_bytes(path, body.as_bytes())))
    }
    fn logs(&self) -> String {
        String::from_utf8_lossy(&self.logs.0.lock().unwrap()).into_owned()
    }
}

/// newFakePKI's `lookupUser` (and the oracle's `ykUsers`).
struct Users;

impl UserLookup for Users {
    fn lookup_user<'a>(&'a self, u: &'a [u8]) -> BoxFut<'a, Result<User, LdapError>> {
        Box::pin(async move {
            match u {
                b"alice" | b"bob" => Ok(User {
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

/// The AppRole files (role-id "role", secret-id "secret").
fn approle_files() -> (String, String) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "yk-{}-{}",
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

fn cert_config(addr: &str, cert_ttl: &str, clock: Clock) -> Arc<CertConfig> {
    let (r, s) = approle_files();
    Arc::new(CertConfig {
        vault: Arc::new(VaultAuth::new(addr, "approle", &r, &s, system_clock())),
        users: Arc::new(Users),
        cert_ttl: cert_ttl.into(),
        pki_role: "client-cert".into(),
        clock,
    })
}

/// A browser-certificate stub (Task 15's operation) that counts calls.
fn browser_stub(n: Arc<AtomicUsize>) -> certapi::BrowserOp {
    Arc::new(move |_ctx, _u, _d, _m, _a| {
        n.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(BrowserCertResult {
                p12: Some(Zeroizing::new(vec![1])),
                password: Zeroizing::new("P".into()),
                serial: "01".into(),
                filename: "a.p12".into(),
                not_after: Time::from_unix(1_798_855_445, 0),
            })
        })
    })
}

/// Go's `browserService(t, cfg)` for the YubiKey operations on `fp`.
struct Svc {
    t: T,
    fp: Arc<FakePki>,
    browser_calls: Arc<AtomicUsize>,
}

fn service_ttl(cert_ttl: &str, timeout: Option<Duration>) -> Svc {
    let fp = FakePki::new();
    let addr = fp.serve(runtime());
    let cfg = cert_config(&addr, cert_ttl, system_clock());
    let mut ops = CertOps::default();
    wire_yubikey(&cfg, &mut ops);
    let browser_calls = Arc::new(AtomicUsize::new(0));
    ops.issue_browser = Some(browser_stub(browser_calls.clone()));
    Svc {
        t: harness_timeout(ops, timeout),
        fp,
        browser_calls,
    }
}

fn service() -> Svc {
    service_ttl("720h", None)
}

const ISSUE: &str = "/internal/yubikey-certificates";
const RENEW: &str = "/internal/yubikey-certificates/renew";
const REVOKE: &str = "/internal/certificates/revoke";

fn jbody(v: Value) -> String {
    serde_json::to_string(&v).unwrap()
}

fn issue_body(user: &str, csr: &str) -> String {
    jbody(json!({"user": user, "csr": csr}))
}

fn renew_body(user: &str, presented: &[u8], csr: &str) -> String {
    jbody(json!({"user": user, "presented": pem("CERTIFICATE", presented), "csr": csr}))
}

fn revoke_body(user: &str, serial: &str) -> String {
    jbody(json!({"user": user, "serial": serial}))
}

/// Go's `issuedDoc`: the {certificate, serial, not_after} answer, its
/// certificate one PEM block whose serial and NotAfter are the answer's.
fn issued_doc(body: &[u8]) -> (enroll::gocompat::x509::Cert, String) {
    let v: Value = serde_json::from_slice(body).unwrap();
    let o = v.as_object().unwrap();
    assert_eq!(o.len(), 3, "{v}");
    let c = o["certificate"].as_str().unwrap();
    let (blk, rest) = enroll::gocompat::pem::decode(c.as_bytes()).unwrap();
    assert!(
        blk.type_ == b"CERTIFICATE" && rest.trim_ascii().is_empty(),
        "{c}"
    );
    let cert = enroll::gocompat::x509::parse_certificate(&blk.bytes).unwrap();
    let serial = o["serial"].as_str().unwrap().to_string();
    assert_eq!(serial, serial_of(&blk.bytes));
    assert_eq!(
        o["not_after"].as_str().unwrap(),
        format_rfc3339(cert.not_after)
    );
    (cert, serial)
}

fn issued_by(der: &[u8], ca: &FakeCa) -> bool {
    let c = enroll::gocompat::x509::parse_certificate(der).unwrap();
    let ca = enroll::gocompat::x509::parse_certificate(&ca.der).unwrap();
    enroll::csr::issued_by(&c, &ca)
}

// ---------------------------------------------------------------- Go's tests

/// TestVaultSerial (plus Go's `n.Text(16)` of zero and of negatives).
#[test]
fn vault_serial_matches_go() {
    for (mag, want) in [
        (&[0x01][..], "01"),
        (&[0x0a, 0xbc][..], "0a:bc"),
        (&[0x1a, 0x2b, 0x3c][..], "1a:2b:3c"),
        (&[0x00, 0x00, 0xff][..], "ff"),
        (&[][..], "00"),
        (&[0x00][..], "00"),
        (&[0x80, 0x00][..], "80:00"),
    ] {
        assert_eq!(vault_serial(1, mag), want, "{mag:x?}");
    }
    assert_eq!(vault_serial(0, &[]), "00");
    // big.Int.Text(16) of -0xabc is "-abc", of -0xa "-a", of -0xab "-ab".
    assert_eq!(vault_serial(-1, &[0x0a, 0xbc]), "-a:bc");
    assert_eq!(vault_serial(-1, &[0x0a]), "-a");
    assert_eq!(vault_serial(-1, &[0xab]), "0-:ab");
}

/// TestYubiKeyIssueValidatesCSR.
#[test]
fn yubikey_issue_validates_csr() {
    let s = service();
    let k = key();
    let w = s.t.post(ISSUE, &issue_body("alice", &csr_pem("bob", &k)));
    assert!(
        w.code == 400 && w.error() == "csr common name does not match username",
        "wrong CN: {} {}",
        w.code,
        w.body_str()
    );
    assert_eq!(s.t.post(ISSUE, &issue_body("alice", "garbage")).code, 400);
    assert_eq!(
        s.t.post(ISSUE, &issue_body("nobody", &csr_pem("nobody", &k)))
            .code,
        404
    );
    assert!(
        s.fp.st.lock().unwrap().signs.is_empty(),
        "signed a refused CSR"
    );
    let w = s.t.post(ISSUE, &issue_body("alice", &csr_pem("alice", &k)));
    assert_eq!(w.code, 201, "good CSR: {}", w.body_str());
    let (c, serial) = issued_doc(&w.body);
    assert!(c.subject.common_name == "alice" && issued_by(&c.raw, &s.fp.int));
    assert!(s.fp.st.lock().unwrap().certs[MOUNT_YUBIKEY].contains_key(&serial));
    let sign = s.fp.st.lock().unwrap().signs[0].clone();
    assert!(
        s.fp.has("PUT pki_int/sign/client-cert")
            && sign["common_name"] == "alice"
            && sign["ttl"] == "720h"
            && sign.as_object().unwrap().len() == 3,
        "sign request {sign}"
    );
    assert!(s
        .t
        .logs()
        .contains(&format!("yubikey certificate {serial} for alice\n")));
}

/// TestRenewRefusesBrowserLeaf.
#[test]
fn renew_refuses_browser_leaf() {
    let s = service();
    let k = key();
    let future = hours(10 * 24);
    let csr = csr_pem("alice", &k);
    let (browser_leaf, _) =
        s.fp.issue(MOUNT_BROWSER, "alice", Some(&spki(&k)), future, false);
    // A leaf whose issuer DN is pki_int's, signed by another key.
    let impostor = FakeCa::new("example.org Intermediate CA", None);
    let forged = impostor.leaf("alice", &spki(&k), hours(-1), future);
    let fc = enroll::gocompat::x509::parse_certificate(&forged).unwrap();
    let ic = enroll::gocompat::x509::parse_certificate(&s.fp.int.der).unwrap();
    assert_eq!(
        fc.raw_issuer, ic.raw_subject,
        "the forged leaf's issuer DN isn't pki_int's"
    );
    // Stored under pki_int as well: only the signature check can refuse it.
    s.fp.add(MOUNT_YUBIKEY, &forged, false);
    let other = FakeCa::new("Elsewhere CA", None);
    let foreign = other.leaf("alice", &spki(&k), hours(-1), future);
    for (name, c) in [
        ("browser leaf", &browser_leaf),
        ("forged pki_int issuer", &forged),
        ("foreign CA", &foreign),
    ] {
        let w = s.t.post(RENEW, &renew_body("alice", c, &csr));
        assert!(
            w.code == 403 && w.error().contains("not a YubiKey certificate"),
            "{name}: {} {}",
            w.code,
            w.body_str()
        );
    }
    assert_eq!(
        s.fp.count("PUT pki_int/sign/") + s.fp.count("PUT pki_file/sign/"),
        0
    );
    assert_eq!(s.fp.count("GET pki_file/"), 0, "{:?}", s.fp.calls());
}

/// TestRenewUsesPresentedCert.
#[test]
fn renew_uses_presented_cert() {
    let s = service_ttl("240h", None);
    let (k, other) = (key(), key());
    let future = hours(10 * 24);
    let cur_serial_n = pki::next_serial();
    let cur =
        s.fp.int
            .leaf_serial(cur_serial_n, "alice", &spki(&k), hours(-48), future, &[]);
    let cur_serial = s.fp.add(MOUNT_YUBIKEY, &cur, false);
    s.fp.issue(MOUNT_YUBIKEY, "alice", Some(&spki(&other)), future, false); // never used
    let (bobs, _) =
        s.fp.issue(MOUNT_YUBIKEY, "bob", Some(&spki(&k)), future, false);
    let (revoked, _) =
        s.fp.issue(MOUNT_YUBIKEY, "alice", Some(&spki(&k)), future, true);
    // Same serial as a stored pki_int certificate, different bytes.
    let twin =
        s.fp.int
            .leaf_serial(cur_serial_n, "alice", &spki(&k), hours(-1), future, &[]);
    assert_eq!(serial_of(&twin), cur_serial);

    let w =
        s.t.post(RENEW, &renew_body("alice", &cur, &csr_pem("alice", &k)));
    assert_eq!(w.code, 201, "renew: {}", w.body_str());
    let (c, new_serial) = issued_doc(&w.body);
    assert!(c.subject.common_name == "alice" && issued_by(&c.raw, &s.fp.int));
    assert_eq!(
        enroll::gocompat::x509::marshal_pkix_public_key(c.public_key.as_ref()).unwrap(),
        spki(&k),
        "the renewed certificate has another key"
    );
    // The lookup was exactly the presented serial, on pki_int only.
    assert!(
        s.fp.has(&format!("GET pki_int/cert/{cur_serial}"))
            && s.fp.count("GET pki_file/") == 0
            && s.fp.count("GET pki_int/cert/") == 2,
        "lookups: {:?}",
        s.fp.calls()
    );
    let sign = s.fp.st.lock().unwrap().signs.last().unwrap().clone();
    assert!(
        s.fp.has("PUT pki_int/sign/client-cert")
            && sign["common_name"] == "alice"
            && sign["ttl"] == "240h"
            && sign.as_object().unwrap().len() == 3,
        "sign request {sign}"
    );
    assert!(s.t.logs().contains(&format!(
        "yubikey certificate {new_serial} for alice (renewing {cur_serial})\n"
    )));

    for (name, body) in [
        (
            "csr for another key",
            renew_body("alice", &cur, &csr_pem("alice", &other)),
        ),
        (
            "csr for another cn",
            renew_body("alice", &cur, &csr_pem("bob", &k)),
        ),
        (
            "bob's certificate",
            renew_body("alice", &bobs, &csr_pem("alice", &k)),
        ),
        (
            "revoked",
            renew_body("alice", &revoked, &csr_pem("alice", &k)),
        ),
        (
            "not what vault has",
            renew_body("alice", &twin, &csr_pem("alice", &k)),
        ),
    ] {
        let before = s.fp.st.lock().unwrap().signs.len();
        let w = s.t.post(RENEW, &body);
        assert!(
            w.code == 403 && s.fp.st.lock().unwrap().signs.len() == before,
            "{name}: {} {}",
            w.code,
            w.body_str()
        );
    }
    // An unknown user is 404; Vault down is a 503.
    let w =
        s.t.post(RENEW, &renew_body("carol", &cur, &csr_pem("carol", &k)));
    assert_eq!(w.code, 404, "unknown user: {}", w.body_str());
    s.fp.set_unreadable(MOUNT_YUBIKEY, &cur_serial);
    let w =
        s.t.post(RENEW, &renew_body("alice", &cur, &csr_pem("alice", &k)));
    assert_eq!(w.code, 503, "unreadable lookup: {}", w.body_str());
}

/// TestRenewChecksPresented: the handler's presented checks (no Vault
/// call), then checkRenewal itself.
#[test]
fn renew_checks_presented() {
    let s = service();
    let k = key();
    let (cur, _) =
        s.fp.issue(MOUNT_YUBIKEY, "alice", Some(&spki(&k)), hours(1), false);
    let csr = csr_pem("alice", &k);
    let cur_pem = pem("CERTIFICATE", &cur);
    let lines: Vec<&str> = cur_pem.trim().split('\n').collect();
    for (name, presented) in [
        ("empty", String::new()),
        ("base64 only", lines[1..3].join("")),
        ("a csr", csr.clone()),
        ("two blocks", format!("{cur_pem}{cur_pem}")),
        ("bad der", pem("CERTIFICATE", b"nope")),
        ("trailing", format!("{cur_pem}x")),
    ] {
        let b = jbody(json!({"user": "alice", "presented": presented, "csr": csr}));
        let w = s.t.post(RENEW, &b);
        assert_eq!(w.code, 400, "{name}: {}", w.body_str());
        assert_eq!(w.error(), "presented must be one PEM CERTIFICATE block");
    }
    assert!(s.fp.calls().is_empty(), "Vault called: {:?}", s.fp.calls());
    drop(s);

    // checkRenewal (self_test.go's newTestPKI).
    let p = FakeCa::new("Test CA", None);
    let issue = |cn: &str, serial: u64, k: &p256::ecdsa::SigningKey, not_after: SystemTime| {
        let der = p.leaf_serial(serial, cn, &spki(k), hours(-1), not_after, &[]);
        enroll::gocompat::x509::parse_certificate(&der).unwrap()
    };
    let other_key = key();
    let good = issue("alice", 0x10, &k, hours(48));
    let expired = issue("alice", 0x11, &k, now() - Duration::from_secs(60));
    let bobs = issue("bob", 0x12, &k, hours(48));
    let forged = issue("alice", 0x10, &k, hours(72)); // same serial, different bytes
    let vault_data: Mutex<HashMap<String, Option<IssuedCert>>> = Mutex::new(HashMap::from([
        (
            "10".into(),
            Some(IssuedCert {
                der: good.raw.clone(),
                revoked: false,
            }),
        ),
        (
            "11".into(),
            Some(IssuedCert {
                der: expired.raw.clone(),
                revoked: false,
            }),
        ),
        (
            "12".into(),
            Some(IssuedCert {
                der: bobs.raw.clone(),
                revoked: false,
            }),
        ),
    ]));
    let tnow = Time::from_system_time(now());
    let good_csr = csr_pem("alice", &k);
    let rt = runtime();
    let check = |user: &str, cert: Option<&enroll::gocompat::x509::Cert>, csr: &str| {
        rt.block_on(check_renewal(
            user,
            cert,
            csr.as_bytes(),
            b"",
            tnow,
            |s: String| {
                let r = vault_data.lock().unwrap().get(&s).cloned().flatten();
                async move { Ok::<_, OpError>(r) }
            },
        ))
    };
    assert_eq!(
        check("alice", Some(&good), &good_csr),
        Ok(()),
        "valid renewal refused"
    );
    let mut cases: Vec<(&str, Result<(), Vec<u8>>)> = vec![
        ("not signed in", check("", Some(&good), &good_csr)),
        ("no cert", check("alice", None, &good_csr)),
        ("foreign cert", check("alice", Some(&bobs), &good_csr)),
        ("expired", check("alice", Some(&expired), &good_csr)),
        ("not from vault", check("alice", Some(&forged), &good_csr)),
        (
            "other key",
            check("alice", Some(&good), &csr_pem("alice", &other_key)),
        ),
        (
            "csr wrong cn",
            check("alice", Some(&good), &csr_pem("bob", &k)),
        ),
        (
            "vault down",
            rt.block_on(check_renewal(
                "alice",
                Some(&good),
                good_csr.as_bytes(),
                b"",
                tnow,
                |_s: String| async { Err(OpError::failed("sealed")) },
            )),
        ),
    ];
    vault_data.lock().unwrap().insert(
        "10".into(),
        Some(IssuedCert {
            der: good.raw.clone(),
            revoked: true,
        }),
    );
    cases.push(("revoked", check("alice", Some(&good), &good_csr)));
    vault_data.lock().unwrap().insert("10".into(), None);
    cases.push(("unknown serial", check("alice", Some(&good), &good_csr)));
    for (name, r) in &cases {
        assert!(r.is_err(), "{name}: renewal accepted");
    }
    let text = |r: &Result<(), Vec<u8>>| String::from_utf8(r.clone().unwrap_err()).unwrap();
    assert_eq!(text(&cases[0].1), "not signed in");
    assert_eq!(
        text(&cases[7].1),
        "cannot check the certificate with Vault: sealed"
    );
}

/// TestRevokeFindsMountAndOwner.
#[test]
fn revoke_finds_mount_and_owner() {
    let s = service();
    let future = hours(24);
    let (_, browser_serial) = s.fp.issue(MOUNT_BROWSER, "alice", None, future, false);
    let (_, yubi_serial) = s.fp.issue(MOUNT_YUBIKEY, "alice", None, future, false);
    let (_, revoked_serial) = s.fp.issue(MOUNT_BROWSER, "alice", None, future, true);
    let revoke = |user: &str, serial: &str| {
        let w = s.t.post(REVOKE, &revoke_body(user, serial));
        if w.code == 204 {
            assert!(w.body.is_empty(), "204 with a body: {}", w.body_str());
        }
        w.code
    };
    assert_eq!(revoke("bob", &browser_serial), 404, "bob revoking alice's");
    for serial in ["de:ad:be:ef", "not-a-serial", "../ca", ""] {
        assert_eq!(revoke("alice", serial), 404, "serial {serial:?}");
    }
    assert_eq!(
        s.fp.count("PUT "),
        0,
        "revoked something: {:?}",
        s.fp.calls()
    );

    assert_eq!(revoke("alice", &browser_serial.to_uppercase()), 204);
    assert!(
        s.fp.revoked(MOUNT_BROWSER, &browser_serial)
            && s.fp.has("PUT pki_file/revoke")
            && s.fp.has("GET pki_file/crl/rotate"),
        "pki_file revoke: {:?}",
        s.fp.calls()
    );
    // Looked up in pki_int first, then pki_file.
    let calls = s.fp.calls();
    let i_int = calls
        .iter()
        .position(|c| *c == format!("GET pki_int/cert/{browser_serial}"));
    let i_file = calls
        .iter()
        .position(|c| *c == format!("GET pki_file/cert/{browser_serial}"));
    assert!(i_int.is_some() && i_file > i_int, "lookup order: {calls:?}");

    // A YubiKey certificate: pki_int's revoke + rotate; a failed rotate is still 204.
    s.fp.st.lock().unwrap().fail_rotate = true;
    assert_eq!(revoke("alice", &yubi_serial), 204);
    assert!(
        s.fp.revoked(MOUNT_YUBIKEY, &yubi_serial)
            && s.fp.has("PUT pki_int/revoke")
            && s.fp.has("GET pki_int/crl/rotate"),
        "pki_int revoke: {:?}",
        s.fp.calls()
    );

    // Already revoked: 204 and no second revoke.
    let before = s.fp.count("PUT ");
    assert_eq!(revoke("alice", &revoked_serial), 204, "already revoked");
    assert_eq!(revoke("alice", &browser_serial), 204, "revoked twice");
    assert_eq!(
        s.fp.count("PUT "),
        before,
        "a second revoke: {:?}",
        s.fp.calls()
    );

    // An unreadable lookup is a 503, never a guess.
    let (_, bad) = s.fp.issue(MOUNT_YUBIKEY, "alice", None, future, false);
    s.fp.set_unreadable(MOUNT_YUBIKEY, &bad);
    assert_eq!(revoke("alice", &bad), 503, "unreadable");
}

/// TestRenewRefusalNoEcho.
#[test]
fn renew_refusal_no_echo() {
    let s = service();
    let k = key();
    let (bobs, _) = s.fp.issue(
        MOUNT_YUBIKEY,
        "bob-secret-cn",
        Some(&spki(&k)),
        hours(24),
        false,
    );
    let w =
        s.t.post(RENEW, &renew_body("alice", &bobs, &csr_pem("alice", &k)));
    assert!(
        w.code == 403 && !w.body_str().contains("bob-secret-cn"),
        "foreign certificate: {} {}",
        w.code,
        w.body_str()
    );
    assert!(!s.t.logs().contains("bob-secret-cn"));
}

/// certapi_test.go `certRoutes`.
const CERT_ROUTES: &[(&str, &str)] = &[
    (
        "/internal/browser-certificates",
        r#"{"user":"alice","days":5,"max_days":30,"max_active":3}"#,
    ),
    (ISSUE, r#"{"user":"alice","csr":"x"}"#),
    (RENEW, r#"{"user":"alice","presented":"x","csr":"x"}"#),
    (REVOKE, r#"{"user":"alice","serial":"01:02"}"#),
];

/// TestCertAPIProtectedNames, the Vault half: the real YubiKey
/// operations on FakePki (the browser certificate is a counting stub
/// until Task 15) never reach Vault for a protected name.
#[test]
fn cert_api_protected_names_no_vault_call() {
    let s = service();
    for user in [
        "admin",
        "Admin",
        "portcullis-hub",
        "Portcullis-X",
        " portcullis-enroll ",
    ] {
        let u = serde_json::to_string(user).unwrap();
        for (path, body) in CERT_ROUTES {
            let w = s.t.post(path, &body.replacen("\"alice\"", &u, 1));
            assert!(
                w.code == 409 && w.body_str().trim() == r#"{"error":"protected account"}"#,
                "{path} for {user:?}: {} {}",
                w.code,
                w.body_str()
            );
        }
    }
    assert!(s.fp.calls().is_empty(), "Vault called: {:?}", s.fp.calls());
    assert_eq!(s.browser_calls.load(Ordering::SeqCst), 0);
}

/// TestCertAPIUserGrammar, the operation halves: no Vault call for a
/// refused name (the revoke naming a stored serial), and the revoke's CN
/// is compared exactly (alice can't revoke a CN "Alice").
#[test]
fn cert_api_user_grammar_operations() {
    let s = service();
    let future = hours(24);
    let (_, hub_serial) =
        s.fp.issue(MOUNT_YUBIKEY, "portcullis-hub", None, future, false);
    let (_, upper_serial) = s.fp.issue(MOUNT_BROWSER, "Alice", None, future, false);
    let before = s.fp.calls().len();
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
            let mut body = body.replacen("\"alice\"", &u, 1);
            if *path == REVOKE {
                body = body.replacen("\"01:02\"", &format!("\"{hub_serial}\""), 1);
            }
            let w = s.t.post(path, &body);
            assert!(
                w.code == 400 || w.code == 409,
                "{path} for {user:?}: {} {}",
                w.code,
                w.body_str()
            );
        }
    }
    let calls = s.fp.calls();
    assert!(
        calls[before..].is_empty(),
        "Vault called: {:?}",
        &calls[before..]
    );
    let w = s.t.post(REVOKE, &revoke_body("alice", &upper_serial));
    assert_eq!(w.code, 404, "alice revoking CN Alice");
    assert!(
        !s.fp.revoked(MOUNT_YUBIKEY, &hub_serial)
            && !s.fp.revoked(MOUNT_BROWSER, &upper_serial)
            && s.fp.count("PUT ") == 0,
        "something was revoked: {:?}",
        s.fp.calls()
    );
}

/// TestSignedKeyMatchesCSR, the issue and renew halves (the browser
/// half is Task 15's).
#[test]
fn signed_key_matches_csr_issue_and_renew() {
    let s = service();
    s.fp.st.lock().unwrap().swap_key = true;
    let k = key();
    let b = issue_body("alice", &csr_pem("alice", &k));
    let w = s.t.post(ISSUE, &b);
    assert!(
        w.code == 503 && !w.body_str().contains("BEGIN"),
        "yubikey issue with another key: {} {}",
        w.code,
        w.body_str()
    );
    let (cur, _) =
        s.fp.issue(MOUNT_YUBIKEY, "alice", Some(&spki(&k)), hours(24), false);
    let w =
        s.t.post(RENEW, &renew_body("alice", &cur, &csr_pem("alice", &k)));
    assert_eq!(w.code, 503, "renewal with another key: {}", w.body_str());
    assert_eq!(
        s.t.logs()
            .matches("vault sign on pki_int: the certificate is for another key than the CSR\n")
            .count(),
        2
    );
    s.fp.st.lock().unwrap().swap_key = false;
    assert_eq!(s.t.post(ISSUE, &b).code, 201, "matching key");
}

/// The oracle's P-224 and ML-DSA-44 CSRs for alice (Rust can't sign
/// them).
fn oracle_csr(scenario: &str) -> String {
    let sc = scenarios()
        .iter()
        .find(|s| s["name"] == scenario)
        .unwrap_or_else(|| panic!("{scenario}"));
    let b: Value = serde_json::from_slice(&hx(&sc["body"])).unwrap();
    b["csr"].as_str().unwrap().to_string()
}

/// TestCSRKeyTypes, the issue and renew halves: Vault is never asked to
/// sign a P-224 or ML-DSA CSR (ruling A: validateCSR's refusal).
#[test]
fn csr_key_types_never_signed() {
    let s = service();
    let k = key();
    let (cur, _) =
        s.fp.issue(MOUNT_YUBIKEY, "alice", Some(&spki(&k)), hours(24), false);
    for name in ["p224", "mldsa44"] {
        let csr = oracle_csr(&format!("issue_{name}"));
        let w = s.t.post(ISSUE, &issue_body("alice", &csr));
        assert!(
            w.code == 400 && w.error() == "csr key type is not supported",
            "issue {name}: {} {}",
            w.code,
            w.body_str()
        );
        let w = s.t.post(RENEW, &renew_body("alice", &cur, &csr));
        assert!(
            w.code == 403 && w.error() == "csr key type is not supported",
            "renew {name}: {} {}",
            w.code,
            w.body_str()
        );
    }
    assert_eq!(s.fp.count("PUT "), 0, "{:?}", s.fp.calls());
    assert!(s.fp.st.lock().unwrap().signs.is_empty());
}

/// The operations run under certOpTimeout: a sign past it is Go's 503.
#[test]
fn yubikey_ops_honour_the_deadline() {
    let s = service_ttl("720h", Some(Duration::from_millis(200)));
    s.fp.st.lock().unwrap().sign_delay = Duration::from_millis(600);
    let w =
        s.t.post(ISSUE, &issue_body("alice", &csr_pem("alice", &key())));
    assert!(
        w.code == 503 && w.error() == "the certificate authority did not answer in time",
        "{} {}",
        w.code,
        w.body_str()
    );
    std::thread::sleep(Duration::from_millis(700));
}

// ---------------------------------------------------------------- Vault lies

/// A hostile Vault answer is refused with Go's text, never trusted:
/// sign answers with another CN, another key, no / garbage / mistyped /
/// undecodable certificate; a cert/ca of the browser CA or none; a
/// cert/<serial> whose revocation state is missing or unreadable, or
/// with no certificate. The lies Go accepts today (a leaf of another
/// issuer from sign, a cert/<serial> answer for another serial on
/// revoke) are pinned as Go's (yubikey.json: issue_sign_foreign_issuer,
/// issue_sign_server_leaf, issue_sign_ca_leaf, issue_sign_extra_san,
/// revoke_lookup_other_serial) and reported (task-14-report.md).
#[test]
fn vault_lies_are_refused() {
    let s = service();
    let k = key();
    let csr = csr_pem("alice", &k);
    let lie = |key: &str, status: u16, body: Value| {
        let mut st = s.fp.st.lock().unwrap();
        st.lies.clear();
        st.lies
            .insert(key.into(), (status, serde_json::to_vec(&body).unwrap()));
    };
    let sign_key = "PUT /v1/pki_int/sign/client-cert";
    let leaf = |cn: &str, spki_der: &[u8]| {
        pem(
            "CERTIFICATE",
            &s.fp.int.leaf(cn, spki_der, hours(-1), hours(24)),
        )
    };
    let sign_lies: Vec<(&str, Value, &str)> = vec![
        (
            "wrong cn",
            json!({"data": {"certificate": leaf("mallory", &spki(&k))}}),
            "vault sign on pki_int: the certificate names \"mallory\"",
        ),
        (
            "another key",
            json!({"data": {"certificate": leaf("alice", &spki(&key()))}}),
            "vault sign on pki_int: the certificate is for another key than the CSR",
        ),
        (
            "no certificate",
            json!({"data": {"serial_number": "01"}}),
            "vault sign on pki_int: response missing certificate",
        ),
        (
            "garbage",
            json!({"data": {"certificate": "garbage"}}),
            "vault sign on pki_int: response missing certificate",
        ),
        (
            "typed",
            json!({"data": {"certificate": leaf("alice", &spki(&k)).replace("CERTIFICATE", "FOO")}}),
            "vault sign on pki_int: response missing certificate",
        ),
        (
            "bad der",
            json!({"data": {"certificate": pem("CERTIFICATE", &[0x30, 0x03, 0x02, 0x01, 0x01])}}),
            "vault sign on pki_int: x509: malformed tbs certificate",
        ),
        ("empty", json!({}), "vault sign on pki_int: empty response"),
    ];
    for (name, body, text) in sign_lies {
        lie(sign_key, 200, body);
        s.t.logs.0.lock().unwrap().clear();
        let w = s.t.post(ISSUE, &issue_body("alice", &csr));
        assert!(
            w.code == 503 && w.error() == "the certificate authority is unavailable",
            "sign lie {name}: {} {}",
            w.code,
            w.body_str()
        );
        assert_eq!(
            String::from_utf8(log_mask(s.t.logs().as_bytes())).unwrap(),
            format!("CERTIFICATES yubikey certificate for alice: {text}\n"),
            "sign lie {name}"
        );
    }

    let (cur, cur_serial) =
        s.fp.issue(MOUNT_YUBIKEY, "alice", Some(&spki(&k)), hours(24), false);
    let renew = |what: &str, code: u16, text: &str| {
        s.t.logs.0.lock().unwrap().clear();
        let w = s.t.post(RENEW, &renew_body("alice", &cur, &csr));
        assert_eq!(w.code, code, "{what}: {}", w.body_str());
        assert!(s.t.logs().contains(text), "{what}: {}", s.t.logs());
        assert!(
            !s.t.logs().contains("yubikey certificate 0") && w.code != 201,
            "{what}"
        );
    };
    let ca_key = "GET /v1/pki_int/cert/ca";
    lie(
        ca_key,
        200,
        json!({"data": {"certificate": pem("CERTIFICATE", &s.fp.file.der)}}),
    );
    renew(
        "cert/ca is the browser CA",
        403,
        "not a YubiKey certificate of this Portcullis",
    );
    lie(ca_key, 404, json!({"errors": []}));
    renew("cert/ca missing", 503, "read pki_int/cert/ca: no data");
    lie(ca_key, 200, json!({"data": {"certificate": "garbage"}}));
    renew(
        "cert/ca garbage",
        503,
        "read pki_int/cert/ca: no certificate",
    );
    let lookup_key = format!("GET /v1/pki_int/cert/{cur_serial}");
    let cur_pem = pem("CERTIFICATE", &cur);
    lie(&lookup_key, 200, json!({"data": {"certificate": cur_pem}}));
    renew(
        "revocation_time missing",
        503,
        &format!("renewal lookup: pki_int/cert/{cur_serial}: revocation_time missing or unreadable (<nil>)"),
    );
    lie(
        &lookup_key,
        200,
        json!({"data": {"certificate": cur_pem, "revocation_time": "0"}}),
    );
    renew(
        "revocation_time a string",
        503,
        "revocation_time missing or unreadable (string)",
    );
    lie(&lookup_key, 200, json!({"data": {"revocation_time": 0}}));
    renew(
        "no certificate",
        503,
        "renewal lookup: vault returned no certificate",
    );
    lie(
        &lookup_key,
        200,
        json!({"data": {"certificate": leaf("alice", &spki(&k)), "revocation_time": 0}}),
    );
    renew(
        "another certificate under the serial",
        403,
        "the presented certificate was not issued by this Portcullis",
    );

    // Revoke: an unreadable revocation state, or a certificate of
    // someone else under alice's serial, revokes nothing.
    lie(&lookup_key, 200, json!({"data": {"certificate": cur_pem}}));
    assert_eq!(
        s.t.post(REVOKE, &revoke_body("alice", &cur_serial)).code,
        503
    );
    lie(
        &lookup_key,
        200,
        json!({"data": {"certificate": leaf("bob", &spki(&k)), "revocation_time": 0}}),
    );
    assert_eq!(
        s.t.post(REVOKE, &revoke_body("alice", &cur_serial)).code,
        404
    );
    assert_eq!(s.fp.count("PUT pki_int/revoke"), 0, "{:?}", s.fp.calls());
    assert!(!s.fp.revoked(MOUNT_YUBIKEY, &cur_serial));
    s.fp.st.lock().unwrap().lies.clear();

    // The lies Go accepts are pinned as Go's in yubikey.json.
    let pinned: Vec<&str> = vec![
        "issue_sign_foreign_issuer",
        "issue_sign_server_leaf",
        "issue_sign_ca_leaf",
        "issue_sign_extra_san",
        "issue_sign_expired_leaf",
        "issue_sign_serial_mismatch",
        "revoke_lookup_other_serial",
    ];
    drop(s);
    let bad = replay(|n| pinned.contains(&n), pinned.len());
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

// ---------------------------------------------------------------- the vectors

fn scenarios() -> &'static Vec<Value> {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/yubikey.json");
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
    })["scenarios"]
        .as_array()
        .unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn pattern(p: &'static str) -> enroll::gocompat::regexp::Pattern {
    enroll::gocompat::regexp::Pattern::new(p).unwrap()
}

fn date_mask(b: &[u8]) -> Vec<u8> {
    pattern("\r\nDate: [^\r\n]*\r\n")
        .replace_all_literal(b, b"\r\nDate: *\r\n")
        .unwrap()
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

/// oracle_yubikey_test.go's canned Vault: answers by "<method> <request
/// URI>" in turn (the last repeats), else 404 {"errors":[]}; records
/// (method, URI, body), the login's body left out.
struct Canned {
    answers: HashMap<String, Vec<(u16, Vec<u8>)>>,
    seen: Mutex<HashMap<String, usize>>,
    reqs: Mutex<Vec<(String, String, Vec<u8>)>>,
}

const LOGIN: &str = "PUT /v1/auth/approle/login";

impl Handler for Canned {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let (b, _) = gserver::read_all(&mut *body).await;
            let method = String::from_utf8_lossy(&req.method).into_owned();
            let uri = String::from_utf8_lossy(&req.request_uri).into_owned();
            let k = format!("{method} {uri}");
            let n = {
                let mut seen = self.seen.lock().unwrap();
                let e = seen.entry(k.clone()).or_insert(0);
                *e += 1;
                *e - 1
            };
            self.reqs.lock().unwrap().push((
                method,
                uri,
                if k == LOGIN { Vec::new() } else { b.to_vec() },
            ));
            let (status, out) = match self.answers.get(&k) {
                Some(l) if !l.is_empty() => l[n.min(l.len() - 1)].clone(),
                _ => (404, br#"{"errors":[]}"#.to_vec()),
            };
            let mut header = Header::new();
            header.set(b"Content-Type", b"application/json");
            Answer {
                status,
                header,
                body: AnswerBody::Plain(out),
            }
            .into()
        })
    }
}

/// The vectors' clock: 2027-01-01T12:00:00Z.
fn vector_clock() -> Clock {
    Arc::new(|| UNIX_EPOCH + Duration::from_secs(1_798_804_800))
}

/// Replays the scenarios `pick` selects (`want` of them); the
/// differences.
fn replay(pick: impl Fn(&str) -> bool, want: usize) -> Vec<String> {
    let rt = runtime();
    let mut bad = Vec::new();
    let mut n = 0;
    for sc in scenarios() {
        let name = sc["name"].as_str().unwrap();
        if !pick(name) {
            continue;
        }
        n += 1;
        let answers: HashMap<String, Vec<(u16, Vec<u8>)>> = sc["answers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, l)| {
                let l = l
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| (a["status"].as_u64().unwrap() as u16, hx(&a["body"])))
                    .collect();
                (k.clone(), l)
            })
            .collect();
        let canned = Arc::new(Canned {
            answers,
            seen: Mutex::new(HashMap::new()),
            reqs: Mutex::new(Vec::new()),
        });
        let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
        let addr = format!("http://{}", l.local_addr().unwrap());
        let h: Arc<dyn Handler> = canned.clone();
        let srv = rt.spawn(async move {
            let _ = enroll::server::serve(l, h, &ServeOpts::go()).await;
        });
        let cfg = cert_config(&addr, "720h", vector_clock());
        let mut ops = CertOps::default();
        wire_yubikey(&cfg, &mut ops);
        let t = harness_timeout(ops, None);
        let got = raw(
            &t.api,
            &post_bytes(sc["target"].as_str().unwrap(), &hx(&sc["body"])),
        );
        let mine = date_mask(&got);
        let want_resp = hx(&sc["response"]);
        if mine != want_resp {
            bad.push(format!(
                "{name}: answer\n--- go\n{}\n--- rust\n{}",
                String::from_utf8_lossy(&want_resp),
                String::from_utf8_lossy(&mine)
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
        let reqs = canned.reqs.lock().unwrap().clone();
        let want_reqs: Vec<(String, String, Vec<u8>)> = sc["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["method"].as_str().unwrap().to_string(),
                    r["uri"].as_str().unwrap().to_string(),
                    hx(&r["body"]),
                )
            })
            .collect();
        if reqs != want_reqs {
            let show = |v: &[(String, String, Vec<u8>)]| {
                v.iter()
                    .map(|(m, u, b)| format!("{m} {u} {}", String::from_utf8_lossy(b)))
                    .collect::<Vec<_>>()
                    .join("\n    ")
            };
            bad.push(format!(
                "{name}: Vault requests\n  go:\n    {}\n  rust:\n    {}",
                show(&want_reqs),
                show(&reqs)
            ));
        }
        drop(t);
        srv.abort();
    }
    assert_eq!(n, want, "scenarios replayed");
    bad
}

/// yubikey.json: every scenario's Vault requests, answer and log are
/// Go's, byte for byte.
#[test]
fn yubikey_vectors() {
    let all = scenarios().len();
    assert!(all > 140, "{all}");
    let bad = replay(|_| true, all);
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// Already revoked: 204 and a log line, no second revoke (Go's
/// revokeCert); on FakePki and in the vectors.
#[test]
fn revoke_already_revoked_matches_go() {
    {
        let s = service();
        let (_, serial) = s.fp.issue(MOUNT_BROWSER, "alice", None, hours(24), true);
        let w = s.t.post(REVOKE, &revoke_body("alice", &serial));
        assert!(
            w.code == 204 && w.body.is_empty(),
            "{} {}",
            w.code,
            w.body_str()
        );
        assert_eq!(s.fp.count("PUT "), 0, "{:?}", s.fp.calls());
        assert!(
            s.t.logs().ends_with(&format!(
                "browser certificate {serial} of alice: already revoked\n"
            )),
            "{}",
            s.t.logs()
        );
        assert_eq!(s.fp.count("GET pki_file/crl/rotate"), 0);
    }
    let bad = replay(|n| n.starts_with("revoke_already_revoked"), 2);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A failed CRL rotate is only a WARNING: still 204, the revoke done
/// (Go's revokeCert); on FakePki and in the vectors.
#[test]
fn crl_rotate_failure_matches_go() {
    {
        let s = service();
        s.fp.st.lock().unwrap().fail_rotate = true;
        let (_, serial) = s.fp.issue(MOUNT_YUBIKEY, "alice", None, hours(24), false);
        let w = s.t.post(REVOKE, &revoke_body("alice", &serial));
        assert!(
            w.code == 204 && w.body.is_empty(),
            "{} {}",
            w.code,
            w.body_str()
        );
        assert!(s.fp.revoked(MOUNT_YUBIKEY, &serial));
        let logs = s.t.logs();
        assert!(
            logs.contains(&format!("revoked yubikey certificate {serial} of alice\n"))
                && logs.contains(&format!(
                    "WARNING: pki_int/crl/rotate after revoking {serial} failed (the delta CRL catches up within 2 min): Error making API request.\n"
                ))
                && logs.contains("* rotate failed"),
            "{logs}"
        );
    }
    let bad = replay(|n| n.starts_with("revoke_rotate_"), 5);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
