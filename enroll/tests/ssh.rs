//! SSH roles and certificates (src/ssh): Go's ssh_test.go ported over real
//! sockets (a fake backend for the HTTP checks, a fake SSH Vault that signs
//! with a fresh Ed25519 CA for the Vault-side ones), the Hub's shared
//! vectors (testdata/ssh_vectors.json, a byte copy), and the Go oracle's
//! vectors (tests/vectors/ssh.json, enroll's deleted oracle_ssh_test.go, seed 1):
//! `sshRoundRoleTTL`'s edges, `verifyEd25519Strict`, `checkSignedCert`
//! and per route scenario the raw request, Vault's requests, the whole
//! answer and the log, byte for byte.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enroll::certapi::{CertConfig, OpCtx, OpError, OpFuture};
use enroll::gocompat::http::mux::Matched;
use enroll::gocompat::http::server::{self as gserver, Body, Ctx, Handler, HandlerFuture, Request};
use enroll::gocompat::http::{Answer, Body as AnswerBody, Header};
use enroll::gocompat::json::Value as GoValue;
use enroll::gocompat::ssh::ed25519_dalek::{Signer, SigningKey};
use enroll::gocompat::ssh::{self as gssh, Certificate, PublicKey, Signature};
use enroll::ldap::{BoxFut, LdapError, User, UserLookup};
use enroll::server::{bind, ListenerHandler, Routes, ServeOpts};
use enroll::ssh::{
    self, check_role, check_signed_cert, delete_ssh_role, list_ssh_roles, put_ssh_role, ssh_ca,
    ssh_role_read, ssh_round_role_ttl, valid_ssh_extensions, valid_ssh_host_group,
    valid_ssh_host_principal, wire_ssh, CaView, HostSign, RoleSpec, RoleSpecReq, Roles, Signed,
    SshApi, SshBackend, SshOps, UserSign, VaultSsh,
};
use enroll::vault_auth::{system_clock, Clock, VaultAuth};
use serde_json::{json, Value};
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

struct SshRoutes(Arc<SshApi>);

impl Routes for SshRoutes {
    fn call<'a, 'c: 'a>(
        &'a self,
        m: &'a Matched<'a, usize>,
        req: &'a Request,
        body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.0
                .dispatch(m.pattern, m.path_value("hg"), req, body)
                .await
                .unwrap_or_else(|| enroll::gocompat::http::not_found().into())
        })
    }
}

/// The loopback listener's table: its invite route only (never reached).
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
    logs: Sink,
    _serial: MutexGuard<'static, ()>,
}

impl Drop for T {
    fn drop(&mut self) {
        enroll::gocompat::log::set_output(None);
    }
}

fn harness(ops: SshOps) -> T {
    let guard = serial();
    let logs = Sink(Arc::new(Mutex::new(Vec::new())));
    enroll::gocompat::log::set_output(Some(Box::new(logs.clone())));
    let api = SshApi::new(Zeroizing::new(API_SECRET.as_bytes().to_vec()), ops);
    T {
        api: listen(&ssh::ROUTES, SshRoutes(Arc::new(api))),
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
}

fn parse_resp(out: &[u8]) -> Resp {
    let end = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(out)));
    let head = std::str::from_utf8(&out[..end]).unwrap();
    let code: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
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

fn req_bytes(method: &str, path: &str, auth: Option<&str>, body: &[u8]) -> Vec<u8> {
    let mut r =
        format!("{method} {path} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n");
    if let Some(a) = auth {
        r.push_str(&format!("Authorization: {a}\r\n"));
    }
    r.push_str(&format!(
        "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    ));
    let mut r = r.into_bytes();
    r.extend_from_slice(body);
    r
}

fn send(addr: &str, method: &str, path: &str, auth: Option<&str>, body: &str) -> Resp {
    parse_resp(&raw(addr, &req_bytes(method, path, auth, body.as_bytes())))
}

impl T {
    /// Go's `sshDo`: the right bearer.
    fn ssh_do(&self, method: &str, path: &str, body: &str) -> Resp {
        send(
            &self.api,
            method,
            path,
            Some(&format!("Bearer {API_SECRET}")),
            body,
        )
    }
    fn logs(&self) -> String {
        String::from_utf8_lossy(&self.logs.0.lock().unwrap()).into_owned()
    }
}

/// ykUsers: alice, bob and a_b exist, ldapdown fails, anyone else is none.
struct Users;

impl UserLookup for Users {
    fn lookup_user<'a>(&'a self, u: &'a [u8]) -> BoxFut<'a, Result<User, LdapError>> {
        Box::pin(async move {
            match u {
                b"alice" | b"bob" | b"a_b" => Ok(User {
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
        "ssh-{}-{}",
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

fn cert_config(addr: &str, clock: Clock) -> Arc<CertConfig> {
    let (r, s) = approle_files();
    Arc::new(CertConfig {
        vault: Arc::new(VaultAuth::new(addr, "approle", &r, &s, system_clock())),
        users: Arc::new(Users),
        cert_ttl: "720h".into(),
        pki_role: "client-cert".into(),
        clock,
    })
}

fn op_ctx() -> OpCtx {
    let _rt = runtime().enter();
    OpCtx::with_timeout(&Ctx::new(), Duration::from_secs(30))
}

/// A fresh Ed25519 key line (Go's `testKey`).
fn test_key() -> (PublicKey, String, SigningKey) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let sk = SigningKey::from_bytes(&seed);
    let k = PublicKey::Ed25519(sk.verifying_key().to_bytes().to_vec());
    let line = String::from_utf8(gssh::marshal_authorized_key(&k)).unwrap();
    (k, line.trim().to_string(), sk)
}

fn key_line(k: &PublicKey) -> String {
    String::from_utf8(gssh::marshal_authorized_key(k))
        .unwrap()
        .trim()
        .to_string()
}

// ---------------------------------------------------------------- fake backend

#[derive(Default)]
struct FakeSsh {
    calls: Mutex<Vec<String>>,
    err: Mutex<Option<OpError>>,
}

impl FakeSsh {
    fn rec(&self, s: String) {
        self.calls.lock().unwrap().push(s);
    }
    fn n(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
    fn res<T>(&self, v: T) -> Result<T, OpError> {
        match self.err.lock().unwrap().clone() {
            Some(e) => Err(e),
            None => Ok(v),
        }
    }
}

struct FakeRef(Arc<FakeSsh>);

impl SshBackend for FakeRef {
    fn put_role(&self, _ctx: OpCtx, hg: String, spec: RoleSpec) -> OpFuture<RoleSpec> {
        self.0.rec(format!("put {hg}"));
        let r = self.0.res(spec);
        Box::pin(async move { r })
    }
    fn delete_role(&self, _ctx: OpCtx, hg: String) -> OpFuture<()> {
        self.0.rec(format!("delete {hg}"));
        let r = self.0.res(());
        Box::pin(async move { r })
    }
    fn list_roles(&self, _ctx: OpCtx) -> OpFuture<Roles> {
        self.0.rec("list".into());
        let r = self.0.res(Roles(vec!["hg-web".into()]));
        Box::pin(async move { r })
    }
    fn sign_user(&self, _ctx: OpCtx, r: UserSign, _k: PublicKey, _n: String) -> OpFuture<Signed> {
        self.0.rec(format!("sign {}", r.user));
        let r = self.0.res(Signed {
            certificate: "ssh-ed25519-cert-v01@openssh.com AAAA".into(),
            serial: "7".into(),
            valid_before: "2026-11-17T20:00:00Z".into(),
        });
        Box::pin(async move { r })
    }
    fn sign_host(&self, _ctx: OpCtx, r: HostSign, _k: PublicKey, _n: String) -> OpFuture<Signed> {
        self.0.rec(format!("host {}", r.host_id));
        let r = self.0.res(Signed {
            certificate: "x".into(),
            serial: "8".into(),
            valid_before: "2026-11-17T20:00:00Z".into(),
        });
        Box::pin(async move { r })
    }
    fn ca(&self, _ctx: OpCtx) -> OpFuture<CaView> {
        self.0.rec("ca".into());
        let r = self.0.res(CaView::default());
        Box::pin(async move { r })
    }
}

/// Go's `sshUserExists` stub: alice and bob exist, ldapdown fails, anyone
/// else is a 404 refusal.
fn user_exists_stub() -> ssh::UserExistsOp {
    Arc::new(|u: String| {
        Box::pin(async move {
            match u.as_str() {
                "alice" | "bob" => Ok(()),
                "ldapdown" => Err(OpError::failed("ldap dial: refused")),
                _ => Err(OpError::refuse(404, "no such user")),
            }
        })
    })
}

/// Go's `sshTestService`: the fake backend, the stubbed existence.
fn ssh_test_service() -> (T, Arc<FakeSsh>) {
    let f = Arc::new(FakeSsh::default());
    let ops = SshOps {
        backend: Some(Arc::new(FakeRef(f.clone()))),
        user_exists: Some(user_exists_stub()),
    };
    (harness(ops), f)
}

/// Go's `roleBody`: a nil CIDR list marshals as null.
fn role_body(principals: &[&str], ext: &str, cidrs: &[&str], ttl: i64) -> String {
    let c = if cidrs.is_empty() {
        Value::Null
    } else {
        json!(cidrs)
    };
    serde_json::to_string(&json!({
        "principals": principals, "extensions": ext, "source_address": c, "max_ttl_s": ttl,
    }))
    .unwrap()
}

fn role_body_owned(principals: &[String], ext: &str, cidrs: &[String], ttl: i64) -> String {
    let c = if cidrs.is_empty() {
        Value::Null
    } else {
        json!(cidrs)
    };
    serde_json::to_string(&json!({
        "principals": principals, "extensions": ext, "source_address": c, "max_ttl_s": ttl,
    }))
    .unwrap()
}

/// Go's sshUserSign as JSON, from a base the closure changes.
fn sign_body(line: &str, mut_: impl FnOnce(&mut Value)) -> String {
    let mut v = json!({
        "user": "alice", "host_group": "web", "public_key": line,
        "principals": ["u:alice@web", "s:deploy@web"], "valid_seconds": 28800,
        "extensions": ["permit-pty"], "key_id": "pc:alice:web:0123456789abcdef",
    });
    mut_(&mut v);
    serde_json::to_string(&v).unwrap()
}

// ---------------------------------------------------------------- shared vectors

fn pattern(p: &'static str) -> enroll::gocompat::regexp::Pattern {
    enroll::gocompat::regexp::Pattern::new(p).unwrap()
}

/// TestSSHVectors: the Hub's grammars, sets, TTLs, host names, key types
/// and role encodings (testdata/ssh_vectors.json).
#[test]
fn ssh_vectors() {
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string("testdata/ssh_vectors.json").unwrap())
            .unwrap();
    let mut bad = Vec::new();
    for c in v["principals"].as_array().unwrap() {
        let s = c["in"].as_str().unwrap();
        if ssh::principal_ok(s.as_bytes()) != c["ok"].as_bool().unwrap() {
            bad.push(format!("principal {s:?}"));
        }
    }
    let hg = pattern(ssh::SSH_HOST_GROUP_RE);
    for c in v["host_group_ids"].as_array().unwrap() {
        let s = c["in"].as_str().unwrap();
        let ok = c["ok"].as_bool().unwrap();
        if hg.is_match(s.as_bytes()) != ok {
            bad.push(format!("host group {s:?}"));
        }
        if ok && valid_ssh_host_group(s.as_bytes()) == c["reserved"].as_bool().unwrap_or(false) {
            bad.push(format!("host group {s:?} reserved"));
        }
    }
    for c in v["usernames"].as_array().unwrap() {
        let s = c["in"].as_str().unwrap();
        if enroll::certapi::username_ok(s.as_bytes()) != c["ok"].as_bool().unwrap() {
            bad.push(format!("username {s:?}"));
        }
    }
    let kid = pattern(ssh::SSH_KEY_ID_RE);
    for c in v["key_ids"].as_array().unwrap() {
        let s = c["in"].as_str().unwrap();
        let m = kid.find_submatch(s.as_bytes());
        let ok = c["ok"].as_bool().unwrap();
        let fine = match &m {
            None => !ok,
            Some(m) => {
                ok && m[1] == c["user"].as_str().unwrap().as_bytes()
                    && m[2] == c["host_group"].as_str().unwrap().as_bytes()
            }
        };
        if !fine {
            bad.push(format!("key id {s:?}"));
        }
    }
    let ext = v["extensions"].as_array().unwrap();
    assert_eq!(ext.len(), ssh::SSH_EXTENSION_SETS.len());
    for c in ext {
        let s = c["value"].as_str().unwrap();
        if !valid_ssh_extensions(s.as_bytes()) {
            bad.push(format!("extensions {s:?}"));
        }
    }
    for c in v["role_ttls"].as_array().unwrap() {
        let (got, ok) = ssh_round_role_ttl(c["in"].as_i64().unwrap());
        if ok != c["ok"].as_bool().unwrap() || (ok && got != c["out"].as_i64().unwrap()) {
            bad.push(format!("ttl {}", c["in"]));
        }
    }
    for c in v["host_patterns"].as_array().unwrap() {
        let s = c["in"].as_str().unwrap();
        if valid_ssh_host_principal(s) != c["name"].as_bool().unwrap() {
            bad.push(format!("host name {s:?}"));
        }
    }
    for c in v["key_types"].as_array().unwrap() {
        let t = c["type"].as_str().unwrap();
        let ok = ssh::SSH_USER_KEY_LENGTHS.iter().any(|(k, _)| *k == t);
        if ok != c["accepted"].as_bool().unwrap() {
            bad.push(format!("key type {t}"));
        }
    }
    for c in v["roles"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let mut spec = RoleSpecReq::default();
        enroll::gocompat::json::unmarshal_bytes(c["body"].as_str().unwrap().as_bytes(), &mut spec)
            .unwrap();
        let want = &c["spec"];
        let strs = |v: &Value| -> Vec<String> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().to_string())
                .collect()
        };
        if spec.principals.as_slice() != strs(&want["principals"]).as_slice()
            || spec.extensions != want["extensions"].as_str().unwrap()
            || spec.source_address.as_slice() != strs(&want["source_address"]).as_slice()
            || spec.max_ttl_s != want["max_ttl_s"].as_i64().unwrap()
        {
            bad.push(format!("{name}: body"));
        }
        let hgv = c["host_group"].as_str().unwrap();
        match check_role(hgv.as_bytes(), &spec) {
            Err(e) => bad.push(format!("{name}: {:?}", e)),
            Ok(r) => {
                let got: Value =
                    serde_json::from_slice(&enroll::gocompat::json::marshal(&ssh::RoleWrite(&r)))
                        .unwrap();
                if got != c["vault"] {
                    bad.push(format!("{name}: vault write {got}"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

// ---------------------------------------------------------------- HTTP checks

const ROUTE_LIST: [(&str, &str); 6] = [
    ("PUT", "/internal/ssh-roles/web"),
    ("DELETE", "/internal/ssh-roles/web"),
    ("GET", "/internal/ssh-roles"),
    ("POST", "/internal/ssh-certificates"),
    ("POST", "/internal/ssh-host-certificates"),
    ("GET", "/internal/ssh-ca"),
];

/// TestSSHRoutesNeedBearer.
#[test]
fn routes_need_bearer() {
    let (t, f) = ssh_test_service();
    let local = listen(LOOPBACK, NoRoutes);
    for (m, p) in ROUTE_LIST {
        let w = send(&t.api, m, p, Some("Bearer wrong"), "{}");
        assert_eq!(w.code, 401, "{m} {p}");
        let w = send(&local, m, p, None, "{}");
        assert!(
            w.code == 404 || w.code == 405,
            "{m} {p} loopback: {}",
            w.code
        );
    }
    assert_eq!(
        f.n(),
        0,
        "calls without the bearer: {:?}",
        f.calls.lock().unwrap()
    );
    drop(t);
    let t = harness(SshOps::default());
    assert_eq!(t.ssh_do("GET", "/internal/ssh-ca", "").code, 503, "unwired");
}

/// TestSSHRoleBodyChecks.
#[test]
fn role_body_checks() {
    let (t, f) = ssh_test_service();
    let many: Vec<String> = (0..4097).map(|i| format!("u:a{i}@web")).collect();
    let cidrs: Vec<String> = (0..17).map(|i| format!("192.0.2.{i}/32")).collect();
    let a = ["u:alice@web"];
    let bad: Vec<(&str, &str, String)> = vec![
        ("id grammar", "/internal/ssh-roles/Web", role_body(&["u:alice@Web"], "permit-pty", &[], 3600)),
        (
            "reserved id",
            "/internal/ssh-roles/portcullis-servers",
            role_body(&["u:alice@portcullis-servers"], "permit-pty", &[], 3600),
        ),
        ("principal grammar", "/internal/ssh-roles/web", role_body(&["alice@web"], "permit-pty", &[], 3600)),
        ("principal other group", "/internal/ssh-roles/web", role_body(&["u:alice@all"], "permit-pty", &[], 3600)),
        (
            "principal twice",
            "/internal/ssh-roles/web",
            role_body(&["u:alice@web", "u:alice@web"], "permit-pty", &[], 3600),
        ),
        ("4097 principals", "/internal/ssh-roles/web", role_body_owned(&many, "permit-pty", &[], 3600)),
        (
            "extension set",
            "/internal/ssh-roles/web",
            role_body(&a, "permit-pty,permit-X11-forwarding", &[], 3600),
        ),
        (
            "extension order",
            "/internal/ssh-roles/web",
            role_body(&a, "permit-port-forwarding,permit-pty", &[], 3600),
        ),
        ("no pty", "/internal/ssh-roles/web", role_body(&a, "", &[], 3600)),
        (
            "17 CIDRs",
            "/internal/ssh-roles/web",
            role_body_owned(&["u:alice@web".to_string()], "permit-pty", &cidrs, 3600),
        ),
        ("bad CIDR", "/internal/ssh-roles/web", role_body(&a, "permit-pty", &["192.0.2.1/24"], 3600)),
        ("43201 s", "/internal/ssh-roles/web", role_body(&a, "permit-pty", &[], 43201)),
        ("0 s", "/internal/ssh-roles/web", role_body(&a, "permit-pty", &[], 0)),
        ("-1 s", "/internal/ssh-roles/web", role_body(&a, "permit-pty", &[], -1)),
        ("MinInt64 s", "/internal/ssh-roles/web", role_body(&a, "permit-pty", &[], i64::MIN)),
        (
            "first wrapping s",
            "/internal/ssh-roles/web",
            role_body(&a, "permit-pty", &[], 9_223_372_036_854_772_209),
        ),
        ("MaxInt64 s", "/internal/ssh-roles/web", role_body(&a, "permit-pty", &[], i64::MAX)),
        (
            "unknown field",
            "/internal/ssh-roles/web",
            r#"{"principals":[],"extensions":"permit-pty","source_address":[],"max_ttl_s":3600,"ttl":"99h"}"#.into(),
        ),
    ];
    for (name, path, body) in &bad {
        let w = t.ssh_do("PUT", path, body);
        assert_eq!(w.code, 400, "{name}: {}", w.body_str());
    }
    assert_eq!(f.n(), 0, "Vault called on a refused role");
    let w = t.ssh_do(
        "PUT",
        "/internal/ssh-roles/web",
        &role_body(
            &["s:deploy@web", "u:alice@web"],
            "permit-pty",
            &["192.0.2.0/24"],
            3601,
        ),
    );
    let back: Value = serde_json::from_slice(&w.body).unwrap_or_default();
    assert!(
        w.code == 200 && back["max_ttl_s"] == 7200,
        "good role: {} {}",
        w.code,
        w.body_str()
    );
    assert_eq!(t.ssh_do("DELETE", "/internal/ssh-roles/Web", "").code, 400);
    assert_eq!(t.ssh_do("DELETE", "/internal/ssh-roles/web", "").code, 204);
    let w = t.ssh_do("GET", "/internal/ssh-roles", "");
    assert!(
        w.code == 200 && w.body_str().trim() == r#"{"roles":["hg-web"]}"#,
        "list: {} {}",
        w.code,
        w.body_str()
    );
}

/// TestSSHSignRefusals.
#[test]
fn sign_refusals() {
    let (t, f) = ssh_test_service();
    let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7";
    type Mut = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Mut, u16)> = vec![
        (
            "protected admin",
            Box::new(|r| {
                r["user"] = json!("admin");
                r["principals"] = json!(["s:deploy@web"]);
                r["key_id"] = json!("pc:admin:web:0123456789abcdef");
            }),
            409,
        ),
        (
            "protected hub",
            Box::new(|r| r["user"] = json!("portcullis-hub")),
            409,
        ),
        (
            "protected prefix",
            Box::new(|r| r["user"] = json!("Portcullis-x")),
            409,
        ),
        (
            "not in LLDAP",
            Box::new(|r| {
                r["user"] = json!("carol");
                r["principals"] = json!(["u:carol@web"]);
                r["key_id"] = json!("pc:carol:web:0123456789abcdef");
            }),
            409,
        ),
        (
            "user grammar",
            Box::new(|r| r["user"] = json!("Al ice")),
            400,
        ),
        (
            "rsa key",
            Box::new(move |r| r["public_key"] = json!(rsa)),
            400,
        ),
        (
            "two lines",
            Box::new(|r| {
                let k = r["public_key"].as_str().unwrap().to_string();
                r["public_key"] = json!(k + "\nssh-ed25519 AAAA");
            }),
            400,
        ),
        (
            "options",
            Box::new(|r| {
                let k = r["public_key"].as_str().unwrap().to_string();
                r["public_key"] = json!(format!("command=\"x\" {k}"));
            }),
            400,
        ),
        (
            "principal grammar",
            Box::new(|r| r["principals"] = json!(["alice@web"])),
            400,
        ),
        (
            "principal other group",
            Box::new(|r| r["principals"] = json!(["u:alice@all"])),
            400,
        ),
        (
            "another person",
            Box::new(|r| r["principals"] = json!(["u:bob@web"])),
            400,
        ),
        (
            "no principals",
            Box::new(|r| r["principals"] = Value::Null),
            400,
        ),
        ("299 s", Box::new(|r| r["valid_seconds"] = json!(299)), 400),
        (
            "43201 s",
            Box::new(|r| r["valid_seconds"] = json!(43201)),
            400,
        ),
        (
            "extension",
            Box::new(|r| r["extensions"] = json!(["permit-pty", "permit-user-rc"])),
            400,
        ),
        (
            "no extensions",
            Box::new(|r| r["extensions"] = Value::Null),
            400,
        ),
        (
            "key id form",
            Box::new(|r| r["key_id"] = json!("pc:alice:web:0123")),
            400,
        ),
        (
            "key id other user",
            Box::new(|r| r["key_id"] = json!("pc:bob:web:0123456789abcdef")),
            400,
        ),
        (
            "key id other group",
            Box::new(|r| r["key_id"] = json!("pc:alice:all:0123456789abcdef")),
            400,
        ),
        (
            "reserved group",
            Box::new(|r| {
                r["host_group"] = json!("portcullis-servers");
                r["principals"] = json!(["u:alice@portcullis-servers"]);
            }),
            400,
        ),
        (
            "ldap down",
            Box::new(|r| {
                r["user"] = json!("ldapdown");
                r["principals"] = json!(["s:deploy@web"]);
                r["key_id"] = json!("pc:ldapdown:web:0123456789abcdef");
            }),
            503,
        ),
    ];
    for (name, m, want) in &cases {
        let (_, line, _) = test_key();
        let w = t.ssh_do(
            "POST",
            "/internal/ssh-certificates",
            &sign_body(&line, |v| m(v)),
        );
        assert_eq!(w.code, *want, "{name}: {}", w.body_str());
    }
    assert_eq!(
        f.n(),
        0,
        "Vault called on a refused sign: {:?}",
        f.calls.lock().unwrap()
    );
    let (_, line, _) = test_key();
    let w = t.ssh_do(
        "POST",
        "/internal/ssh-certificates",
        &sign_body(&line, |_| {}),
    );
    assert_eq!(w.code, 201, "good sign: {}", w.body_str());
    // Host certificates: ed25519 only, 1–64 names, DNS names or IPs.
    let host = |m: &dyn Fn(&mut Value)| {
        let mut v = json!({"public_key": line, "principals": ["web-1.example.com", "192.0.2.11"],
            "host_group": "web", "host_id": "web-1"});
        m(&mut v);
        serde_json::to_string(&v).unwrap()
    };
    let names: Vec<String> = (0..65).map(|i| format!("h{i}.example.com")).collect();
    let hcases: Vec<(&str, Mut)> = vec![
        (
            "ecdsa key",
            Box::new(|r| {
                r["public_key"] = json!(
                    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEm"
                )
            }),
        ),
        ("no names", Box::new(|r| r["principals"] = Value::Null)),
        (
            "65 names",
            Box::new(move |r| r["principals"] = json!(names)),
        ),
        (
            "wildcard",
            Box::new(|r| r["principals"] = json!(["*.example.com"])),
        ),
        (
            "zone",
            Box::new(|r| r["principals"] = json!(["fe80::1%eth0"])),
        ),
        ("host id", Box::new(|r| r["host_id"] = json!("Web 1"))),
    ];
    for (name, m) in &hcases {
        let w = t.ssh_do("POST", "/internal/ssh-host-certificates", &host(m.as_ref()));
        assert_eq!(w.code, 400, "host {name}: {}", w.body_str());
    }
    let w = t.ssh_do("POST", "/internal/ssh-host-certificates", &host(&|_| {}));
    assert_eq!(w.code, 201, "good host sign: {}", w.body_str());
}

/// TestSSHRoleMaxPrincipalsFits (L-A2): a role of 4096 principals of the
/// longest grammar fits the role PUT's 512 KiB cap.
#[test]
fn role_max_principals_fits() {
    let (t, _) = ssh_test_service();
    let ps: Vec<String> = (0..ssh::SSH_MAX_PRINCIPALS)
        .map(|i| format!("u:{}{i:05}@{}", "a".repeat(27), "w".repeat(31)))
        .collect();
    let body = role_body_owned(&ps, "permit-pty", &[], 3600);
    assert!(
        body.len() as u64 > enroll::certapi::MAX_ACTION_BODY,
        "the body ({}) doesn't exceed the general cap",
        body.len()
    );
    let w = t.ssh_do(
        "PUT",
        &format!("/internal/ssh-roles/{}", "w".repeat(31)),
        &body,
    );
    assert_ne!(w.code, 413, "a full role is refused as too large");
}

// ---------------------------------------------------------------- fake SSH Vault

type CertMut = Box<dyn Fn(&mut Certificate) + Send + Sync>;

/// Go's fakeSSHVault: role writes read back in Vault's shape, signs with
/// its CA (or `signer`), `mutate` before signing and `mutate_signed`
/// after.
struct FakeVault {
    writes: Mutex<HashMap<String, Value>>,
    reads: Mutex<HashMap<String, Value>>,
    ca: SigningKey,
    signer: Mutex<Option<SigningKey>>,
    mutate: Mutex<Option<CertMut>>,
    mutate_signed: Mutex<Option<CertMut>>,
    nonce: AtomicUsize,
}

fn reply(status: u16, body: Vec<u8>) -> enroll::gocompat::http::server::Reply {
    let mut header = Header::new();
    header.set(b"Content-Type", b"application/json");
    Answer {
        status,
        header,
        body: AnswerBody::Plain(body),
    }
    .into()
}

fn list_keys() -> Vec<u8> {
    serde_json::to_vec(&json!({"data": {"keys": ["hg-web", "hg-all", "other", "hg-Bad"]}})).unwrap()
}

impl FakeVault {
    fn sign(&self, path: &str, body: &Value) -> (u16, Vec<u8>) {
        let Ok(a) =
            gssh::parse_authorized_key(body["public_key"].as_str().unwrap_or("").as_bytes())
        else {
            return (400, Vec::new());
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let n = self.nonce.fetch_add(1, Ordering::SeqCst);
        let mut c = Certificate {
            nonce: format!("nonce-{n:026}").into_bytes(),
            key: a.key,
            serial: 1_234_567_890_123,
            cert_type: gssh::USER_CERT,
            key_id: body["key_id"].as_str().unwrap_or("").as_bytes().to_vec(),
            valid_principals: body["valid_principals"]
                .as_str()
                .unwrap_or("")
                .split(',')
                .map(|s| s.as_bytes().to_vec())
                .collect(),
            valid_after: now - 30,
            valid_before: 0,
            critical_options: BTreeMap::new(),
            extensions: BTreeMap::new(),
            reserved: Vec::new(),
            signature_key: PublicKey::Ed25519(Vec::new()),
            signature: Signature {
                format: b"ssh-ed25519".to_vec(),
                blob: Vec::new(),
                rest: Vec::new(),
            },
        };
        if path.starts_with("ssh_host/") {
            c.cert_type = if body["cert_type"] == "host" {
                gssh::HOST_CERT
            } else {
                gssh::USER_CERT // Vault's default
            };
            c.valid_before = now + 2160 * 3600;
        } else {
            let secs: u64 = body["ttl"]
                .as_str()
                .unwrap_or("0s")
                .trim_end_matches('s')
                .parse()
                .unwrap_or(0);
            c.valid_before = now + secs;
            if let Some(m) = body["extensions"].as_object() {
                for k in m.keys() {
                    c.extensions.insert(k.as_bytes().to_vec(), Vec::new());
                }
            }
        }
        if let Some(m) = self.mutate.lock().unwrap().as_ref() {
            m(&mut c);
        }
        let signer = self
            .signer
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| self.ca.clone());
        c.signature_key = PublicKey::Ed25519(signer.verifying_key().to_bytes().to_vec());
        let sig = signer.sign(&c.bytes_for_signing());
        c.signature.blob = sig.to_bytes().to_vec();
        if let Some(m) = self.mutate_signed.lock().unwrap().as_ref() {
            m(&mut c);
        }
        let line =
            String::from_utf8(gssh::marshal_authorized_key(&PublicKey::Cert(Box::new(c)))).unwrap();
        (
            200,
            serde_json::to_vec(
                &json!({"data": {"signed_key": line, "serial_number": "11f71fb0447"}}),
            )
            .unwrap(),
        )
    }

    fn ca_line(&self) -> String {
        key_line(&PublicKey::Ed25519(
            self.ca.verifying_key().to_bytes().to_vec(),
        ))
    }
}

struct VaultRef(Arc<FakeVault>);

impl Handler for VaultRef {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let (b, _) = gserver::read_all(&mut *body).await;
            let fv = &self.0;
            let method = String::from_utf8_lossy(&req.method).into_owned();
            let uri = String::from_utf8_lossy(&req.request_uri).into_owned();
            let (p, q) = uri.split_once('?').unwrap_or((&uri, ""));
            let path = p.trim_start_matches("/v1/").to_string();
            if path == "auth/approle/login" {
                return reply(
                    200,
                    br#"{"auth":{"client_token":"tok","lease_duration":3600,"renewable":true}}"#
                        .to_vec(),
                );
            }
            let (status, out) = match method.as_str() {
                "PUT" | "POST" => {
                    let v: Value = serde_json::from_slice(&b).unwrap_or(Value::Null);
                    fv.writes.lock().unwrap().insert(path.clone(), v.clone());
                    if path.starts_with("ssh_user/roles/") {
                        let ttl: i64 = v["max_ttl"].as_str().unwrap_or("0").parse().unwrap_or(0);
                        fv.reads.lock().unwrap().insert(
                            path,
                            json!({"key_type": "ca", "allow_host_certificates": false,
                                "allowed_users": v["allowed_users"], "allowed_extensions": v["allowed_extensions"],
                                "default_critical_options": v["default_critical_options"],
                                "max_ttl": ttl, "ttl": ttl}),
                        );
                        (204, Vec::new())
                    } else if path.contains("/sign/") {
                        fv.sign(&path, &v)
                    } else {
                        (204, Vec::new())
                    }
                }
                "DELETE" => {
                    fv.reads.lock().unwrap().remove(&path);
                    (204, Vec::new())
                }
                "LIST" => (200, list_keys()),
                _ if q.contains("list=true") => (200, list_keys()),
                _ => match fv.reads.lock().unwrap().get(&path) {
                    None => (404, br#"{"errors":[]}"#.to_vec()),
                    Some(d) => (200, serde_json::to_vec(&json!({ "data": d })).unwrap()),
                },
            };
            reply(status, out)
        })
    }
}

struct VaultSvc {
    fv: Arc<FakeVault>,
    cfg: Arc<CertConfig>,
}

fn fake_vault_with(clock: Clock) -> VaultSvc {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let fv = Arc::new(FakeVault {
        writes: Mutex::new(HashMap::new()),
        reads: Mutex::new(HashMap::new()),
        ca: SigningKey::from_bytes(&seed),
        signer: Mutex::new(None),
        mutate: Mutex::new(None),
        mutate_signed: Mutex::new(None),
        nonce: AtomicUsize::new(0),
    });
    let ca = fv.ca_line();
    {
        let mut r = fv.reads.lock().unwrap();
        r.insert(
            "ssh_user/config/ca".into(),
            json!({"public_key": format!("{ca}\n")}),
        );
        r.insert(
            "ssh_host/config/ca".into(),
            json!({"public_key": format!("{ca}\n")}),
        );
    }
    let rt = runtime();
    let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
    let addr = format!("http://{}", l.local_addr().unwrap());
    let h: Arc<dyn Handler> = Arc::new(VaultRef(fv.clone()));
    rt.spawn(async move {
        let _ = enroll::server::serve(l, h, &ServeOpts::go()).await;
    });
    VaultSvc {
        fv,
        cfg: cert_config(&addr, clock),
    }
}

fn fake_vault() -> VaultSvc {
    fake_vault_with(system_clock())
}

impl VaultSvc {
    fn backend(&self) -> VaultSsh {
        VaultSsh {
            vault: self.cfg.vault.clone(),
            clock: self.cfg.clock.clone(),
        }
    }
    fn set_mutate(&self, m: Option<CertMut>) {
        *self.fv.mutate.lock().unwrap() = m;
    }
    fn set_mutate_signed(&self, m: Option<CertMut>) {
        *self.fv.mutate_signed.lock().unwrap() = m;
    }
    fn sign_user(&self, r: &UserSign, k: &PublicKey, line: &str) -> Result<Signed, OpError> {
        let b = self.backend();
        runtime().block_on(b.sign_user(op_ctx(), r.clone(), k.clone(), line.to_string()))
    }
    fn sign_host(&self, r: &HostSign, k: &PublicKey, line: &str) -> Result<Signed, OpError> {
        let b = self.backend();
        runtime().block_on(b.sign_host(op_ctx(), r.clone(), k.clone(), line.to_string()))
    }
}

fn user_sign(line: &str) -> UserSign {
    UserSign {
        user: "alice".into(),
        host_group: "web".into(),
        public_key: line.into(),
        principals: vec!["u:alice@web".into()],
        valid_seconds: 3600,
        extensions: vec!["permit-pty".into()],
        key_id: "pc:alice:web:0123456789abcdef".into(),
    }
}

fn host_sign(line: &str) -> HostSign {
    HostSign {
        public_key: line.into(),
        principals: vec!["web-1.example.com".into()],
        host_group: "web".into(),
        host_id: "web-1".into(),
    }
}

fn err_text(e: &OpError) -> String {
    String::from_utf8_lossy(&e.text()).into_owned()
}

fn go_map(v: Value) -> BTreeMap<String, GoValue> {
    let mut out = GoValue::Null;
    enroll::gocompat::json::unmarshal_bytes(&serde_json::to_vec(&v).unwrap(), &mut out).unwrap();
    match &mut out {
        GoValue::Object(m) => std::mem::take(m),
        _ => panic!("not an object"),
    }
}

/// TestSSHRoleStringEncoding: every scalar of the role write is a string,
/// the three maps are maps, the read-back is normalised; a tampered
/// read-back is refused.
#[test]
fn role_string_encoding() {
    let _g = serial();
    let s = fake_vault();
    let auth = s.cfg.vault.clone();
    let spec = RoleSpec {
        principals: vec!["s:deploy@web".into(), "u:alice@web".into()],
        extensions: "permit-pty,permit-port-forwarding".into(),
        source_address: vec!["192.0.2.0/24".into()],
        max_ttl_seconds: 14400,
    };
    let back = runtime()
        .block_on(put_ssh_role(&auth, &op_ctx(), "web", &spec))
        .unwrap();
    assert_eq!(back, spec, "read-back");
    let body = s.fv.writes.lock().unwrap()["ssh_user/roles/hg-web"].clone();
    for (k, v) in body.as_object().unwrap() {
        match k.as_str() {
            "default_extensions" | "default_critical_options" | "allowed_user_key_lengths" => {
                assert!(v.is_object(), "{k} = {v}")
            }
            _ => assert!(v.is_string(), "{k} = {v}: not a string"),
        }
    }
    assert!(
        body["ttl"] == "14400"
            && body["max_ttl"] == "14400"
            && body["allowed_critical_options"] == "source-address",
        "write {body}"
    );
    for (name, d) in [
        (
            "wildcard",
            json!({"key_type": "ca", "allowed_users": "u:alice@web,*", "allowed_extensions": "permit-pty", "max_ttl": 3600}),
        ),
        (
            "default extension",
            json!({"key_type": "ca", "allowed_users": "u:alice@web", "allowed_extensions": "permit-pty", "max_ttl": 3600, "default_extensions": {"permit-pty": ""}}),
        ),
        (
            "template",
            json!({"key_type": "ca", "allowed_users": "u:alice@web", "allowed_extensions": "permit-pty", "max_ttl": 3600, "allowed_users_template": true}),
        ),
        (
            "host certs",
            json!({"key_type": "ca", "allowed_users": "u:alice@web", "allowed_extensions": "permit-pty", "max_ttl": 3600, "allow_host_certificates": true}),
        ),
    ] {
        assert!(
            ssh_role_read(Some(&go_map(d))).is_err(),
            "read-back {name} accepted"
        );
    }
    let roles = runtime()
        .block_on(list_ssh_roles(&auth, &op_ctx()))
        .unwrap();
    assert_eq!(roles, vec!["hg-all".to_string(), "hg-web".to_string()]);
    runtime()
        .block_on(delete_ssh_role(&auth, &op_ctx(), "web"))
        .unwrap();
}

/// TestSSHUserSignChecksVaultsAnswer.
#[test]
fn user_sign_checks_vaults_answer() {
    let _g = serial();
    let s = fake_vault();
    let (k, line, _) = test_key();
    let r = user_sign(&line);
    let got = s.sign_user(&r, &k, &line).unwrap();
    assert!(
        got.serial == "1234567890123"
            && got
                .certificate
                .starts_with("ssh-ed25519-cert-v01@openssh.com "),
        "answer {got:?}"
    );
    let body = s.fv.writes.lock().unwrap()["ssh_user/sign/hg-web"].clone();
    assert!(
        body.get("cert_type").is_none(),
        "cert_type sent on a user sign"
    );
    assert!(
        body.get("critical_options").is_none(),
        "critical_options sent"
    );
    assert_eq!(body["extensions"], json!({"permit-pty": ""}));
    let (k2, _, _) = test_key();
    let muts: Vec<(&str, CertMut)> = vec![
        (
            "other principal",
            Box::new(|c| c.valid_principals = vec![b"u:bob@web".to_vec()]),
        ),
        ("host type", Box::new(|c| c.cert_type = gssh::HOST_CERT)),
        (
            "other key id",
            Box::new(|c| c.key_id = b"vault-approle-x".to_vec()),
        ),
        (
            "extra extension",
            Box::new(|c| {
                c.extensions.insert(b"permit-user-rc".to_vec(), Vec::new());
            }),
        ),
        (
            "force-command",
            Box::new(|c| {
                c.critical_options
                    .insert(b"force-command".to_vec(), b"sh".to_vec());
            }),
        ),
        ("too long", Box::new(|c| c.valid_before += 3600)),
        (
            "valid before infinity",
            Box::new(|c| c.valid_before = gssh::CERT_TIME_INFINITY),
        ),
        ("valid before 1<<63", Box::new(|c| c.valid_before = 1 << 63)),
        (
            "not yet valid",
            Box::new(|c| {
                c.valid_after = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 360
            }),
        ),
        ("empty window", Box::new(|c| c.valid_after = c.valid_before)),
        (
            "window backwards",
            Box::new(|c| std::mem::swap(&mut c.valid_after, &mut c.valid_before)),
        ),
        ("other key", Box::new(move |c| c.key = k2.clone())),
    ];
    for (name, m) in muts {
        s.set_mutate(Some(m));
        assert!(s.sign_user(&r, &k, &line).is_err(), "{name}: accepted");
    }
}

/// TestSSHSignedCertLifetimeEdges: the bounds' edges on a fixed clock.
#[test]
fn signed_cert_lifetime_edges() {
    let _g = serial();
    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = UNIX_EPOCH + Duration::from_secs(base) + Duration::from_millis(400);
    let s = fake_vault_with(Arc::new(move || now));
    let (k, line, _) = test_key();
    let n = base;
    let max = ssh::SSH_HOST_ROLE_MAX_TTL as u64;
    let r = user_sign(&line);
    let h = host_sign(&line);
    let cases: Vec<(&str, bool, Option<CertMut>, bool)> = vec![
        (
            "user at the limit",
            false,
            Some(Box::new(move |c| c.valid_before = n + 3600 + 60)),
            true,
        ),
        (
            "user one second past",
            false,
            Some(Box::new(move |c| c.valid_before = n + 3600 + 61)),
            false,
        ),
        (
            "user valid after at the skew",
            false,
            Some(Box::new(move |c| c.valid_after = n + 300)),
            true,
        ),
        (
            "user valid after past the skew",
            false,
            Some(Box::new(move |c| c.valid_after = n + 301)),
            false,
        ),
        (
            "user window of one second",
            false,
            Some(Box::new(move |c| {
                c.valid_after = n + 300;
                c.valid_before = n + 301;
            })),
            true,
        ),
        (
            "user infinity",
            false,
            Some(Box::new(|c| c.valid_before = gssh::CERT_TIME_INFINITY)),
            false,
        ),
        (
            "host at the limit",
            true,
            Some(Box::new(move |c| c.valid_before = n + max + 60)),
            true,
        ),
        (
            "host one second past",
            true,
            Some(Box::new(move |c| c.valid_before = n + max + 61)),
            false,
        ),
        (
            "host infinity",
            true,
            Some(Box::new(|c| c.valid_before = gssh::CERT_TIME_INFINITY)),
            false,
        ),
        (
            "host 1<<63",
            true,
            Some(Box::new(|c| c.valid_before = 1 << 63)),
            false,
        ),
        (
            "host valid after past the skew",
            true,
            Some(Box::new(move |c| c.valid_after = n + 301)),
            false,
        ),
        (
            "host empty window",
            true,
            Some(Box::new(|c| c.valid_after = c.valid_before)),
            false,
        ),
        (
            "user empty window in the past",
            false,
            Some(Box::new(move |c| {
                c.valid_after = n - 30;
                c.valid_before = n - 30;
            })),
            false,
        ),
        (
            "user window backwards in the past",
            false,
            Some(Box::new(move |c| {
                c.valid_after = n - 30;
                c.valid_before = n - 31;
            })),
            false,
        ),
        (
            "host empty window in the past",
            true,
            Some(Box::new(move |c| {
                c.valid_after = n;
                c.valid_before = n;
            })),
            false,
        ),
        ("host as Vault signs", true, None, true),
        ("user as Vault signs", false, None, true),
    ];
    for (name, host, m, ok) in cases {
        s.set_mutate(m);
        let res = if host {
            s.sign_host(&h, &k, &line)
        } else {
            s.sign_user(&r, &k, &line)
        };
        assert_eq!(res.is_ok(), ok, "{name}: {res:?}");
    }
}

/// TestSSHSignedCertSigner: signed by enroll's own CA for its kind.
#[test]
fn signed_cert_signer() {
    let _g = serial();
    let s = fake_vault();
    let (k, line, _) = test_key();
    let r = user_sign(&line);
    let h = host_sign(&line);
    let (other_pub, other_line, other) = test_key();
    let ca_pub = s.fv.reads.lock().unwrap()["ssh_user/config/ca"]["public_key"].clone();
    struct Case {
        name: &'static str,
        signer: Option<SigningKey>,
        post: Option<CertMut>,
        ca_read: Option<Value>,
        want: &'static str,
        host: bool,
    }
    let c = |name, want| Case {
        name,
        signer: None,
        post: None,
        ca_read: None,
        want,
        host: false,
    };
    let cases = vec![
        c("user as Vault signs", ""),
        Case {
            host: true,
            ..c("host as Vault signs", "")
        },
        Case {
            signer: Some(other.clone()),
            ..c("user: another CA", "isn't signed by enroll's CA")
        },
        Case {
            signer: Some(other.clone()),
            host: true,
            ..c("host: another CA", "isn't signed by enroll's CA")
        },
        Case {
            ca_read: Some(json!({ "public_key": other_line })),
            ..c("user: the other mount's CA", "isn't signed by enroll's CA")
        },
        Case {
            post: Some(Box::new(move |c| c.signature_key = other_pub.clone())),
            ..c(
                "signature key changed after signing",
                "isn't signed by enroll's CA",
            )
        },
        Case {
            post: Some(Box::new(|c| c.signature.format = b"rsa-sha2-256".to_vec())),
            ..c("format rsa-sha2-256", "isn't signed with ed25519")
        },
        Case {
            post: Some(Box::new(|c| {
                c.signature.format = b"sk-ssh-ed25519@openssh.com".to_vec()
            })),
            ..c("format sk-ssh-ed25519", "isn't signed with ed25519")
        },
        Case {
            post: Some(Box::new(|c| c.signature.blob[5] ^= 1)),
            ..c("bad signature", "signature doesn't verify")
        },
        Case {
            post: Some(Box::new(|c| c.signature.blob[40] ^= 1)),
            host: true,
            ..c("host bad signature", "signature doesn't verify")
        },
        Case {
            post: Some(Box::new(|c| c.signature.blob.truncate(63))),
            ..c("short signature", "signature doesn't verify")
        },
        Case {
            post: Some(Box::new(|c| c.serial += 1)),
            ..c("changed after signing", "signature doesn't verify")
        },
        Case {
            ca_read: Some(json!({})),
            ..c("no CA", "no CA")
        },
        Case {
            ca_read: Some(json!({"public_key": "ssh-ed25519 AAAA"})),
            ..c("CA doesn't parse", "the CA key doesn't parse")
        },
    ];
    for cs in cases {
        *s.fv.signer.lock().unwrap() = cs.signer;
        s.set_mutate_signed(cs.post);
        {
            let mut reads = s.fv.reads.lock().unwrap();
            let ca = cs
                .ca_read
                .unwrap_or_else(|| json!({ "public_key": ca_pub }));
            reads.insert("ssh_user/config/ca".into(), ca.clone());
            reads.insert("ssh_host/config/ca".into(), ca);
        }
        let res = if cs.host {
            s.sign_host(&h, &k, &line).map(|_| ())
        } else {
            s.sign_user(&r, &k, &line).map(|_| ())
        };
        match (&res, cs.want) {
            (Ok(()), "") => {}
            (Err(e), w) if !w.is_empty() && err_text(e).contains(w) => {}
            _ => panic!("{}: {res:?}, want {:?}", cs.name, cs.want),
        }
    }
    // No CA readable: nothing is signed.
    *s.fv.signer.lock().unwrap() = None;
    s.set_mutate_signed(None);
    s.fv.reads.lock().unwrap().remove("ssh_user/config/ca");
    s.fv.writes.lock().unwrap().remove("ssh_user/sign/hg-web");
    assert!(s.sign_user(&r, &k, &line).is_err(), "signed without a CA");
    assert!(
        !s.fv
            .writes
            .lock()
            .unwrap()
            .contains_key("ssh_user/sign/hg-web"),
        "Vault asked to sign before its CA was read"
    );
}

fn non_canonical(k: u8, sign: u8) -> [u8; 32] {
    let mut b = [0xffu8; 32];
    b[0] = 0xed + k;
    b[31] = 0x7f | sign;
    b
}

fn add_l(s: &mut [u8]) {
    let mut carry = 0u16;
    for (b, l) in s.iter_mut().zip(gssh::ED25519_L) {
        let v = u16::from(*b) + u16::from(l) + carry;
        *b = v as u8;
        carry = v >> 8;
    }
}

/// TestVerifyEd25519Strict: the refusals made explicit; a good signature
/// verifies. The signatures crypto/ed25519 itself accepts although A or R
/// is of small order are Go's (ssh.json `ed25519`, `go_valid_*`).
#[test]
fn verify_ed25519_strict() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let public = sk.verifying_key().to_bytes();
    let msg = b"certificate bytes";
    let sig = sk.sign(msg).to_bytes();
    assert!(
        gssh::verify_ed25519_strict(&public, msg, &sig),
        "a good signature refused"
    );
    let with = |f: &dyn Fn(&mut [u8; 64])| {
        let mut s = sig;
        f(&mut s);
        s.to_vec()
    };
    let mut refused: Vec<(String, Vec<u8>, Vec<u8>)> = vec![
        ("bad bit".into(), public.to_vec(), with(&|s| s[0] ^= 1)),
        (
            "other message".into(),
            public.to_vec(),
            sk.sign(b"x").to_bytes().to_vec(),
        ),
        ("short".into(), public.to_vec(), sig[..63].to_vec()),
        ("long".into(), public.to_vec(), [&sig[..], &[0]].concat()),
        ("short key".into(), public[..31].to_vec(), sig.to_vec()),
        (
            "S + L".into(),
            public.to_vec(),
            with(&|s| add_l(&mut s[32..])),
        ),
        (
            "S = L".into(),
            public.to_vec(),
            with(&|s| s[32..].copy_from_slice(&gssh::ED25519_L)),
        ),
        (
            "S high bit".into(),
            public.to_vec(),
            with(&|s| s[63] |= 0x80),
        ),
    ];
    for (i, p) in gssh::ED25519_SMALL_ORDER.iter().enumerate() {
        refused.push((format!("small-order A {i}"), p.to_vec(), sig.to_vec()));
        refused.push((
            format!("small-order R {i}"),
            public.to_vec(),
            with(&|s| s[..32].copy_from_slice(p)),
        ));
    }
    for k in 0..=18u8 {
        for sign in [0u8, 0x80] {
            let nc = non_canonical(k, sign);
            refused.push((
                format!("non-canonical A p+{k} {sign:x}"),
                nc.to_vec(),
                sig.to_vec(),
            ));
            refused.push((
                format!("non-canonical R p+{k} {sign:x}"),
                public.to_vec(),
                with(&|s| s[..32].copy_from_slice(&nc)),
            ));
        }
    }
    for y in [gssh::ED25519_SMALL_ORDER[0], gssh::ED25519_SMALL_ORDER[1]] {
        let mut neg = y;
        neg[31] |= 0x80;
        refused.push((
            format!("negative zero A {:x}", y[0]),
            neg.to_vec(),
            sig.to_vec(),
        ));
        refused.push((
            format!("negative zero R {:x}", y[0]),
            public.to_vec(),
            with(&|s| s[..32].copy_from_slice(&neg)),
        ));
    }
    for (name, p, s) in &refused {
        assert!(!gssh::verify_ed25519_strict(p, msg, s), "{name}: accepted");
    }
    let mut edges = 0;
    for v in vectors()["ed25519"].as_array().unwrap() {
        if v["name"].as_str().unwrap().starts_with("go_valid_") {
            edges += 1;
            assert!(
                v["go"].as_bool().unwrap(),
                "{}: not a Go-valid edge",
                v["name"]
            );
            assert!(
                !gssh::verify_ed25519_strict(&hx(&v["pub"]), &hx(&v["msg"]), &hx(&v["sig"])),
                "{}: accepted",
                v["name"]
            );
        }
    }
    assert_eq!(edges, 10, "Go-valid edges");
}

/// TestSSHHostRoleMaxTTLMatchesPKI: the constant is pki.sh's max_ttl on
/// ssh_host/roles/host, and Go's (ssh.json).
#[test]
fn host_role_max_ttl_matches_pki() {
    let raw = std::fs::read_to_string("../scripts/lib/pki.sh").unwrap();
    let src = raw.replace("\\\n", " ");
    let re = regex_lite_find(&src);
    assert_eq!(
        re.len(),
        1,
        "pki.sh: {} ssh_host/roles/host writes",
        re.len()
    );
    assert_eq!(re[0] * 3600, ssh::SSH_HOST_ROLE_MAX_TTL);
    assert_eq!(
        vectors()["host_role_max_ttl"].as_i64().unwrap(),
        ssh::SSH_HOST_ROLE_MAX_TTL
    );
    assert_eq!(
        vectors()["sign_skew_s"].as_u64().unwrap(),
        ssh::SIGN_SKEW_SECS
    );
    assert_eq!(
        vectors()["clock_slack_s"].as_u64().unwrap(),
        ssh::SSH_CLOCK_SLACK_SECS
    );
}

/// `vault write ssh_host/roles/host [^\n]*?\bmax_ttl=([0-9]+)h\b`'s hours.
fn regex_lite_find(src: &str) -> Vec<i64> {
    let p = pattern(r"vault write ssh_host/roles/host [^\n]*?\bmax_ttl=([0-9]+)h\b");
    let mut out = Vec::new();
    let mut rest = src.as_bytes();
    while let Some(m) = p.find_submatch(rest) {
        let all = m[0];
        out.push(std::str::from_utf8(m[1]).unwrap().parse().unwrap());
        let at = rest.windows(all.len()).position(|w| w == all).unwrap() + all.len();
        rest = &rest[at..];
    }
    out
}

/// TestSSHHostSignCertType: cert_type=host and key_id pc-host:<id>; a
/// user certificate back is refused.
#[test]
fn host_sign_cert_type() {
    let _g = serial();
    let s = fake_vault();
    let (k, line, _) = test_key();
    let r = host_sign(&line);
    s.sign_host(&r, &k, &line).unwrap();
    let b = s.fv.writes.lock().unwrap()["ssh_host/sign/host"].clone();
    assert!(
        b["cert_type"] == "host"
            && b["key_id"] == "pc-host:web-1"
            && b["valid_principals"] == "web-1.example.com",
        "host sign body {b}"
    );
    assert!(b.get("ttl").is_none(), "ttl sent on a host sign");
    s.set_mutate(Some(Box::new(|c| c.cert_type = gssh::USER_CERT)));
    assert!(
        s.sign_host(&r, &k, &line).is_err(),
        "a user certificate accepted"
    );
}

/// TestSSHCAProblems.
#[test]
fn ca_problems() {
    let _g = serial();
    let s = fake_vault();
    let ed = s.fv.ca_line();
    let good = || {
        let mut r = s.fv.reads.lock().unwrap();
        r.clear();
        r.insert(
            "sys/mounts/ssh_user/tune".into(),
            json!({"max_lease_ttl": 43200}),
        );
        r.insert(
            "sys/mounts/ssh_host/tune".into(),
            json!({"max_lease_ttl": 7776000}),
        );
        r.insert(
            "ssh_user/config/ca".into(),
            json!({"public_key": format!("{ed}\n")}),
        );
        r.insert(
            "ssh_host/config/ca".into(),
            json!({"public_key": format!("{ed}\n")}),
        );
        r.insert(
            "ssh_host/roles/host".into(),
            json!({"key_type": "ca", "allow_host_certificates": true, "allow_user_certificates": false, "allow_user_key_ids": true}),
        );
    };
    let auth = s.cfg.vault.clone();
    good();
    let v = runtime().block_on(ssh_ca(&auth, &op_ctx())).unwrap();
    assert!(
        v.problems.is_empty() && v.user_cas == vec![ed.clone()] && v.host_cas.len() == 1,
        "good: {v:?}"
    );
    let set = |p: &str, k: &str, val: Value| {
        s.fv.reads.lock().unwrap().get_mut(p).unwrap()[k] = val;
    };
    let del = |p: &str| {
        s.fv.reads.lock().unwrap().remove(p);
    };
    type F<'a> = Box<dyn Fn() + 'a>;
    let cases: Vec<(&str, F, &str)> = vec![
        (
            "user cap",
            Box::new(|| set("sys/mounts/ssh_user/tune", "max_lease_ttl", json!(86400))),
            "ssh_user: max_lease_ttl is 86400 s, not 12h",
        ),
        (
            "host cap",
            Box::new(|| set("sys/mounts/ssh_host/tune", "max_lease_ttl", json!(2764800))),
            "ssh_host: max_lease_ttl",
        ),
        (
            "no mount",
            Box::new(|| del("sys/mounts/ssh_user/tune")),
            "ssh_user: the mount is missing",
        ),
        (
            "no CA",
            Box::new(|| del("ssh_host/config/ca")),
            "ssh_host: no CA",
        ),
        (
            "rsa CA",
            Box::new(|| {
                set("ssh_user/config/ca", "public_key", json!("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDMaQ7b2jbNpk1VbLM84Tv0J5vQKX7XpZxS1lkQHkE+2W8BMbZqFSaNzV8jC1Cr+Sb3K0Md7m0Ae4p1eGBQqTGEGl8V/4s4OaLP0Gf3eoRwhETc7Oge2JxzVQc4mRh+o5KTgUJjWbRxrH4PGh9Y2ZTA5LLZWuRZ3A7AnMP2AO6AnQ=="))
            }),
            "ssh_user: the CA key is ssh-rsa, not ed25519",
        ),
        (
            "host role allows users",
            Box::new(|| {
                set(
                    "ssh_host/roles/host",
                    "allow_user_certificates",
                    json!(true),
                )
            }),
            "allow_user_certificates isn't false",
        ),
        (
            "host role no host",
            Box::new(|| {
                set(
                    "ssh_host/roles/host",
                    "allow_host_certificates",
                    json!(false),
                )
            }),
            "allow_host_certificates isn't true",
        ),
        (
            "no host role",
            Box::new(|| del("ssh_host/roles/host")),
            "ssh_host/roles/host: missing",
        ),
        (
            "host role no key ids",
            Box::new(|| set("ssh_host/roles/host", "allow_user_key_ids", json!(false))),
            "allow_user_key_ids isn't true",
        ),
    ];
    for (name, m, want) in cases {
        good();
        m();
        let v = runtime().block_on(ssh_ca(&auth, &op_ctx())).unwrap();
        assert!(
            v.problems.join("\n").contains(want),
            "{name}: {:?}",
            v.problems
        );
    }
}

/// TestSSHSignLogsNoKey: the sign logs name the user, host group,
/// principals, serial and fingerprint, never the key or certificate.
#[test]
fn sign_logs_no_key() {
    let s = fake_vault();
    let ops = SshOps {
        backend: Some(Arc::new(s.backend())),
        user_exists: Some(user_exists_stub()),
    };
    let t = harness(ops);
    let (k, line, _) = test_key();
    let body = sign_body(&line, |v| {
        v["principals"] = json!(["u:alice@web"]);
        v["valid_seconds"] = json!(3600);
    });
    let w = t.ssh_do("POST", "/internal/ssh-certificates", &body);
    assert_eq!(w.code, 201, "{}", w.body_str());
    let ans: Value = serde_json::from_slice(&w.body).unwrap();
    let bad = sign_body(&line, |v| {
        v["principals"] = json!(["u:bob@web"]);
        v["valid_seconds"] = json!(3600);
    });
    t.ssh_do("POST", "/internal/ssh-certificates", &bad);
    let out = t.logs();
    let b64 = line.split_whitespace().nth(1).unwrap();
    let cert_b64 = ans["certificate"]
        .as_str()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap();
    assert!(
        !out.contains(b64) && !out.contains(cert_b64),
        "a key reached the log:\n{out}"
    );
    assert!(
        out.contains(&gssh::fingerprint_sha256(&k))
            && out.contains("alice")
            && out.contains(ans["serial"].as_str().unwrap()),
        "the log lacks fingerprint / user / serial:\n{out}"
    );
    assert!(
        !w.body_str().contains(b64),
        "the answer echoes the public key"
    );
}

/// TestSSHRoundRoleTTLWrap and ssh.json `role_ttls`: a TTL outside
/// 1..43200 is refused before it is rounded.
#[test]
fn round_role_ttl_wrap() {
    for (input, out, ok) in [
        (0, 0, false),
        (-1, 0, false),
        (i64::MIN, 0, false),
        (1, 3600, true),
        (43199, 43200, true),
        (43200, 43200, true),
        (43201, 0, false),
        (9_223_372_036_854_772_208, 0, false),
        (9_223_372_036_854_772_209, 0, false),
        (i64::MAX, 0, false),
    ] {
        let (g, k) = ssh_round_role_ttl(input);
        assert!(
            k == ok && (!ok || g == out),
            "ssh_round_role_ttl({input}) = {g}, {k}"
        );
    }
    for c in vectors()["role_ttls"].as_array().unwrap() {
        let (g, k) = ssh_round_role_ttl(c["in"].as_i64().unwrap());
        assert!(
            k == c["ok"].as_bool().unwrap() && g == c["out"].as_i64().unwrap(),
            "{c}: {g} {k}"
        );
    }
}

// ---------------------------------------------------------------- Go's vectors

fn vectors() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        serde_json::from_str(&std::fs::read_to_string("tests/vectors/ssh.json").unwrap()).unwrap()
    })
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// ssh.json `ed25519`: verify_ed25519_strict's answer is Go's
/// verifyEd25519Strict's on every vector (no allow / deny difference).
#[test]
fn ed25519_strict_vectors() {
    let all = vectors()["ed25519"].as_array().unwrap();
    assert!(all.len() > 250, "{}", all.len());
    let mut bad = Vec::new();
    for v in all {
        let got = gssh::verify_ed25519_strict(&hx(&v["pub"]), &hx(&v["msg"]), &hx(&v["sig"]));
        if got != v["strict"].as_bool().unwrap() {
            bad.push(v["name"].as_str().unwrap().to_string());
        }
    }
    assert!(bad.is_empty(), "differences: {bad:?}");
    let small: Vec<String> = gssh::ED25519_SMALL_ORDER.iter().map(hex::encode).collect();
    let want: Vec<String> = vectors()["small_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    assert_eq!(small, want, "the small-order list is Go's");
}

/// ssh.json `signed_checks`: check_signed_cert answers as Go's
/// checkSignedCert (the error text, or the same answer).
#[test]
fn signed_check_vectors() {
    let all = vectors()["signed_checks"].as_array().unwrap();
    assert!(all.len() > 90, "{}", all.len());
    let mut bad = Vec::new();
    let (mut oks, mut refused) = (0, 0);
    for c in all {
        let name = c["name"].as_str().unwrap();
        let ca_line = c["ca"].as_str().unwrap();
        let ca = (!ca_line.is_empty())
            .then(|| gssh::parse_authorized_key(ca_line.as_bytes()).unwrap().key);
        let want = gssh::parse_authorized_key(c["want"].as_str().unwrap().as_bytes())
            .unwrap()
            .key;
        let principals: Vec<String> = c["principals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        let ext: Option<BTreeMap<Vec<u8>, Vec<u8>>> = c["ext"].as_object().map(|m| {
            m.iter()
                .map(|(k, v)| {
                    (
                        k.as_bytes().to_vec(),
                        v.as_str().unwrap().as_bytes().to_vec(),
                    )
                })
                .collect()
        });
        let now = UNIX_EPOCH
            + Duration::from_secs(c["now_sec"].as_u64().unwrap())
            + Duration::from_nanos(c["now_nsec"].as_u64().unwrap());
        let got = check_signed_cert(
            c["signed"].as_str().unwrap().as_bytes(),
            ca.as_ref(),
            &want,
            c["cert_type"].as_u64().unwrap() as u32,
            &principals,
            c["key_id"].as_str().unwrap(),
            ext.as_ref(),
            c["valid_seconds"].as_i64().unwrap(),
            now,
        );
        let werr = c["err"].as_str().unwrap();
        match got {
            Err(e) => {
                refused += 1;
                let t = err_text(&e);
                if werr.is_empty() || t != werr {
                    bad.push(format!("{name}: rust {t:?}, go {werr:?}"));
                }
            }
            Ok(cert) => {
                oks += 1;
                let a = ssh::signed_answer(&cert);
                let wa = &c["answer"];
                if !werr.is_empty()
                    || a.certificate != wa["certificate"]
                    || a.serial != wa["serial"]
                    || a.valid_before != wa["valid_before"]
                {
                    bad.push(format!("{name}: rust ok {a:?}, go {werr:?} {wa}"));
                }
            }
        }
    }
    assert!(
        oks >= 10 && refused > 70,
        "{oks} accepted, {refused} refused"
    );
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

fn date_mask(b: &[u8]) -> Vec<u8> {
    pattern("\r\nDate: [^\r\n]*\r\n")
        .replace_all_literal(b, b"\r\nDate: *\r\n")
        .unwrap()
}

/// The log lines without the timestamp prefix, 127.0.0.1 ports masked.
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

/// oracle_ssh_test.go's canned Vault (oracle_yubikey_test.go's).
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
            reply(status, out)
        })
    }
}

/// The vectors' clock: 2027-01-01T12:00:00Z.
fn vector_clock() -> Clock {
    Arc::new(|| UNIX_EPOCH + Duration::from_secs(1_798_804_800))
}

type Reqs = Vec<(String, String, Vec<u8>)>;

/// ssh.json `scenarios`: every route's Vault requests, answer and log are
/// Go's, byte for byte.
#[test]
fn ssh_route_vectors() {
    let rt = runtime();
    let all = vectors()["scenarios"].as_array().unwrap();
    assert!(all.len() > 250, "{}", all.len());
    let mut bad = Vec::new();
    let mut status: HashMap<u16, usize> = HashMap::new();
    for sc in all {
        let name = sc["name"].as_str().unwrap();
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
        let cfg = cert_config(&addr, vector_clock());
        let mut ops = SshOps::default();
        wire_ssh(&cfg, &mut ops);
        if sc["unwired"].as_bool().unwrap() {
            ops.backend = None;
        }
        if sc["no_users"].as_bool().unwrap() {
            ops.user_exists = None;
        }
        let t = harness(ops);
        let got = raw(&t.api, &hx(&sc["request"]));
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
        let reqs: Reqs = canned.reqs.lock().unwrap().clone();
        let want_reqs: Reqs = sc["requests"]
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
            let show = |v: &Reqs| {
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
        *status.entry(parse_resp(&got).code).or_default() += 1;
        drop(t);
        srv.abort();
    }
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
    for s in [200, 201, 204, 400, 401, 404, 405, 409, 413, 503] {
        assert!(
            status.contains_key(&s),
            "no {s} answer in the vectors: {status:?}"
        );
    }
}

/// Every refusal comes before any Vault call: each scenario answered 4xx
/// asked Vault nothing (Go's vectors and the replay agree on the requests).
#[test]
fn refusals_before_vault() {
    let mut n = 0;
    for sc in vectors()["scenarios"].as_array().unwrap() {
        let resp = hx(&sc["response"]);
        let code = parse_resp(&resp).code;
        if (400..500).contains(&code) {
            n += 1;
            let reqs = sc["requests"].as_array().unwrap();
            assert!(
                reqs.is_empty(),
                "{}: {code} after Vault calls {reqs:?}",
                sc["name"]
            );
        }
    }
    assert!(n > 120, "{n} refusals");
}

/// A lifetime bound that can't be computed refuses (fail closed): a
/// negative valid_seconds (no caller passes one: the sign checks refuse it
/// first) and a clock so far ahead that now + valid seconds + 60 s
/// overflows u64. Go's uint64 sums would wrap there; unreachable from the
/// routes, recorded in PORTING.
#[test]
fn lifetime_bound_overflow_refuses() {
    let c = vectors()["signed_checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "user_good")
        .unwrap();
    let ca = gssh::parse_authorized_key(c["ca"].as_str().unwrap().as_bytes())
        .unwrap()
        .key;
    let want = gssh::parse_authorized_key(c["want"].as_str().unwrap().as_bytes())
        .unwrap()
        .key;
    let principals: Vec<String> = c["principals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    let ext: BTreeMap<Vec<u8>, Vec<u8>> = [(b"permit-pty".to_vec(), Vec::new())].into();
    let now = UNIX_EPOCH + Duration::from_secs(c["now_sec"].as_u64().unwrap());
    let run = |valid: i64, now: SystemTime| {
        check_signed_cert(
            c["signed"].as_str().unwrap().as_bytes(),
            Some(&ca),
            &want,
            gssh::USER_CERT,
            &principals,
            c["key_id"].as_str().unwrap(),
            Some(&ext),
            valid,
            now,
        )
    };
    assert!(
        run(c["valid_seconds"].as_i64().unwrap(), now).is_ok(),
        "the base case"
    );
    for (name, valid, at) in [
        ("negative valid seconds", -1, now),
        ("MinInt64 valid seconds", i64::MIN, now),
        (
            "now + valid seconds + 60 past u64",
            i64::MAX,
            UNIX_EPOCH + Duration::from_secs(i64::MAX as u64),
        ),
    ] {
        match run(valid, at) {
            Ok(_) => panic!("{name}: accepted"),
            Err(e) => assert_eq!(
                err_text(&e),
                "vault's certificate lives longer than asked",
                "{name}"
            ),
        }
    }
}

/// The two strict layers each refuse the whole set on their own:
/// ed25519-dalek's `verify_strict` alone answers Go's verifyEd25519Strict
/// on every ssh.json vector (the explicit checks in front of it are the
/// other layer, Go's; dropping both is what `verify_ed25519_strict`'s
/// mutation check kills).
#[test]
fn dalek_verify_strict_alone_matches_go() {
    use gssh::ed25519_dalek::{Signature as DSig, VerifyingKey};
    let all = vectors()["ed25519"].as_array().unwrap();
    // The user's acceptance of the strict-Ed25519 mutation survivors rests
    // on this test seeing every vector, the accepted ones included.
    assert_eq!(all.len(), 312, "ssh.json's ed25519 vectors");
    let accepted = all.iter().filter(|v| v["strict"] == true).count();
    assert!(accepted >= 1, "no vector the strict rules accept");
    let mut bad = Vec::new();
    for v in all {
        let (p, m, s) = (hx(&v["pub"]), hx(&v["msg"]), hx(&v["sig"]));
        let got = match (
            <[u8; 32]>::try_from(p.as_slice()),
            <[u8; 64]>::try_from(s.as_slice()),
        ) {
            (Ok(p), Ok(s)) => VerifyingKey::from_bytes(&p)
                .is_ok_and(|k| k.verify_strict(&m, &DSig::from_bytes(&s)).is_ok()),
            _ => false,
        };
        if got != v["strict"].as_bool().unwrap() {
            bad.push(v["name"].as_str().unwrap().to_string());
        }
    }
    assert!(bad.is_empty(), "dalek alone differs on {bad:?}");
}
