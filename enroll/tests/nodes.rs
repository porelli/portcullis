//! Node certificates (src/nodes): Go's nodes_test.go and the node halves
//! of vaultlies_test.go ported over real sockets against `FakePki` (with
//! pki_node, its own self-signed root), and the Go oracle's vectors
//! (nodes.json, enroll's deleted oracle_nodes_test.go, seed 1): `checkNodeRequest`
//! over every role × common name × bearer × CSR shape, and per handler
//! scenario the raw request, the Vault requests (method, URI, body), the
//! whole answer and the log, byte for byte.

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

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use enroll::certapi::{self, CertApi, CertConfig, CertOps, OpCtx, OpError};
use enroll::gocompat::http::mux::Matched;
use enroll::gocompat::http::server::{self as gserver, Body, Ctx, Handler, HandlerFuture, Request};
use enroll::gocompat::http::{Answer, Body as AnswerBody, Header};
use enroll::ldap::{BoxFut, LdapError, User, UserLookup};
use enroll::nodes::{
    self, check_node_request, revoke_node_cert, sign_node_cert, wire_nodes, NodeApi, NodeOps,
    MOUNT_NODE,
};
use enroll::server::{bind, ListenerHandler, Routes, ServeOpts};
use enroll::vault_auth::{system_clock, Clock, VaultAuth};
use serde_json::{json, Value};
use support::pki::{
    self, hours, key, node_csr_pem, node_proof, now, CsrOpts, FakeCa, FakePki, MOUNT_YUBIKEY,
};
use zeroize::Zeroizing;

const API_SECRET: &str = "0123456789abcdef0123456789abcdef-api";
const NODEADM_SECRET: &str = "fedcba9876543210fedcba9876543210-nodeadm";
const SIGN: &str = "/internal/nodes/sign";
const REVOKE: &str = "/internal/nodes/revoke";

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

struct NodeRoutes(Arc<NodeApi>);

impl Routes for NodeRoutes {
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

struct CertRoutes(Arc<CertApi>);

impl Routes for CertRoutes {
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

fn harness(nodeadm: &str, ops: NodeOps) -> T {
    let guard = serial();
    let logs = Sink(Arc::new(Mutex::new(Vec::new())));
    enroll::gocompat::log::set_output(Some(Box::new(logs.clone())));
    let api = NodeApi::new(
        Zeroizing::new(API_SECRET.as_bytes().to_vec()),
        Zeroizing::new(nodeadm.as_bytes().to_vec()),
        ops,
    );
    T {
        api: listen(&nodes::ROUTES, NodeRoutes(Arc::new(api))),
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
        v["error"].as_str().unwrap().to_string()
    }
    fn json(&self) -> HashMap<String, String> {
        serde_json::from_slice(&self.body).unwrap_or_default()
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

/// A request as oracle_certapi_test.go's `capiReq.bytes` writes it.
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

fn hub() -> String {
    format!("Bearer {API_SECRET}")
}

fn nadm() -> String {
    format!("Bearer {NODEADM_SECRET}")
}

impl T {
    fn send(&self, method: &str, path: &str, auth: Option<&str>, body: &str) -> Resp {
        parse_resp(&raw(
            &self.api,
            &req_bytes(method, path, auth, body.as_bytes()),
        ))
    }
    fn post(&self, path: &str, body: &str) -> Resp {
        self.send("POST", path, Some(&hub()), body)
    }
    fn post_nodeadm(&self, path: &str, body: &str) -> Resp {
        self.send("POST", path, Some(&nadm()), body)
    }
    fn logs(&self) -> String {
        String::from_utf8_lossy(&self.logs.0.lock().unwrap()).into_owned()
    }
}

/// No LLDAP is read on the node paths.
struct Users;

impl UserLookup for Users {
    fn lookup_user<'a>(&'a self, u: &'a [u8]) -> BoxFut<'a, Result<User, LdapError>> {
        Box::pin(async move { Err(LdapError::NoUser(u.to_vec())) })
    }
    fn user_groups<'a>(&'a self, _u: &'a [u8]) -> BoxFut<'a, Result<Vec<Vec<u8>>, LdapError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// The AppRole files (role-id "role", secret-id "secret").
fn approle_files() -> (String, String) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "nodes-{}-{}",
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

/// Go's `nodePKI(t)`: FakePki with pki_node and the node operations wired.
struct Svc {
    t: T,
    fp: Arc<FakePki>,
    cfg: Arc<CertConfig>,
}

fn service_with(nodeadm: &str, clock: Clock) -> Svc {
    let fp = FakePki::new();
    let addr = fp.serve(runtime());
    let cfg = cert_config(&addr, clock);
    let mut ops = NodeOps::default();
    wire_nodes(&cfg, &mut ops);
    Svc {
        t: harness(nodeadm, ops),
        fp,
        cfg,
    }
}

fn service() -> Svc {
    service_with("", system_clock())
}

fn sign_body(role: &str, cn: &str, csr: &str) -> String {
    serde_json::to_string(&json!({"role": role, "common_name": cn, "csr": csr})).unwrap()
}

fn revoke_body(serial: &str) -> String {
    serde_json::to_string(&json!({ "serial": serial })).unwrap()
}

fn csr(o: CsrOpts) -> String {
    node_csr_pem(&o, &key())
}

fn csr_cn(cn: &str) -> String {
    csr(CsrOpts::cn(cn))
}

fn leaf_of(pem_text: &str) -> enroll::gocompat::x509::Cert {
    let (b, _) = enroll::gocompat::pem::decode(pem_text.as_bytes()).unwrap();
    enroll::gocompat::x509::parse_certificate(&b.bytes).unwrap()
}

fn op() -> OpCtx {
    OpCtx::with_timeout(&Ctx::new(), Duration::from_secs(30))
}

fn vectors() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/nodes.json");
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
    })
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// A CSR of nodes.json (Go's builders: the RSA key comes from there).
fn vector_csr(name: &str) -> String {
    String::from_utf8(hx(&vectors()["csrs"][name])).unwrap()
}

// ---------------------------------------------------------------- Go's tests

/// TestNodeSignRoleAndCN: node-worker and node-control sign under
/// pki_node's own root (never the Portcullis root); every other role, CN
/// or CSR shape is refused (403 / 400) before Vault; the strict body;
/// the bearer and the listener; Vault saw exactly the two good signs,
/// with csr / common_name / ttl only (ttl 720h); no CSR in the log.
#[test]
fn node_sign_role_and_cn() {
    let s = service();
    let mut csrs: Vec<String> = Vec::new();
    let mut sign = |role: &str, cn: &str, csr: String| {
        let w = s.t.post(SIGN, &sign_body(role, cn, &csr));
        csrs.push(csr);
        w
    };
    let w = sign(
        nodes::ROLE_NODE_WORKER,
        "w1.node.portcullis.internal",
        csr_cn("w1.node.portcullis.internal"),
    );
    assert_eq!(w.code, 201, "node-worker: {}", w.body_str());
    let out = w.json();
    for k in ["certificate", "serial", "not_after", "ca"] {
        assert!(
            out.get(k).is_some_and(|v| !v.is_empty()),
            "answer lacks {k}: {out:?}"
        );
    }
    let leaf = leaf_of(&out["certificate"]);
    let ca = leaf_of(&out["ca"]);
    assert_eq!(leaf.subject.common_name, "w1.node.portcullis.internal");
    assert_eq!(ca.raw, s.fp.node.der);
    assert!(
        enroll::csr::issued_by(&ca, &ca),
        "the node CA isn't self-signed"
    );
    let root = enroll::gocompat::x509::parse_certificate(&s.fp.root.der).unwrap();
    assert!(
        ca.check_signature_from(&root).is_err(),
        "the node CA is signed by the Portcullis root"
    );
    let w = sign(
        nodes::ROLE_NODE_CONTROL,
        "hub.control",
        csr_cn("hub.control"),
    );
    assert_eq!(w.code, 201, "node-control: {}", w.body_str());

    let w1 = "w1.node.portcullis.internal";
    let cases: Vec<(&str, &str, &str, CsrOpts, u16)> = vec![
        (
            "node-link",
            "node-link",
            "link.control",
            CsrOpts::cn("link.control"),
            403,
        ),
        (
            "another mount's role",
            "client-cert",
            "alice",
            CsrOpts::cn("alice"),
            403,
        ),
        (
            "empty role",
            "",
            "hub.control",
            CsrOpts::cn("hub.control"),
            403,
        ),
        (
            "worker role, control CN",
            "node-worker",
            "hub.control",
            CsrOpts::cn("hub.control"),
            400,
        ),
        (
            "control role, worker CN",
            "node-control",
            w1,
            CsrOpts::cn(w1),
            400,
        ),
        (
            "control role, link CN",
            "node-control",
            "link.control",
            CsrOpts::cn("link.control"),
            400,
        ),
        (
            "reserved primary",
            "node-worker",
            "primary.node.portcullis.internal",
            CsrOpts::cn("primary.node.portcullis.internal"),
            400,
        ),
        (
            "two labels",
            "node-worker",
            "a.b.node.portcullis.internal",
            CsrOpts::cn("a.b.node.portcullis.internal"),
            400,
        ),
        (
            "uppercase",
            "node-worker",
            "W1.node.portcullis.internal",
            CsrOpts::cn("W1.node.portcullis.internal"),
            400,
        ),
        (
            "bare domain",
            "node-worker",
            "node.portcullis.internal",
            CsrOpts::cn("node.portcullis.internal"),
            400,
        ),
        (
            "trailing dot",
            "node-worker",
            "w1.node.portcullis.internal.",
            CsrOpts::cn("w1.node.portcullis.internal."),
            400,
        ),
        (
            "csr names another CN",
            "node-worker",
            w1,
            CsrOpts::cn("w2.node.portcullis.internal"),
            400,
        ),
        (
            "csr subject has more",
            "node-control",
            "hub.control",
            CsrOpts {
                org: true,
                ..CsrOpts::cn("hub.control")
            },
            400,
        ),
        (
            "dns alt name",
            "node-worker",
            w1,
            CsrOpts {
                dns: vec![w1.into()],
                ..CsrOpts::cn(w1)
            },
            400,
        ),
        (
            "other dns alt name",
            "node-control",
            "hub.control",
            CsrOpts {
                dns: vec!["hub.example.org".into()],
                ..CsrOpts::cn("hub.control")
            },
            400,
        ),
        (
            "ip alt name",
            "node-worker",
            w1,
            CsrOpts {
                ips: vec![[10, 214, 0, 10]],
                ..CsrOpts::cn(w1)
            },
            400,
        ),
        (
            "email alt name",
            "node-control",
            "hub.control",
            CsrOpts {
                email: vec!["a@example.org".into()],
                ..CsrOpts::cn("hub.control")
            },
            400,
        ),
        (
            "uri alt name",
            "node-control",
            "hub.control",
            CsrOpts {
                uris: vec!["spiffe://x".into()],
                ..CsrOpts::cn("hub.control")
            },
            400,
        ),
    ];
    for (name, role, cn, o, want) in cases {
        let w = sign(role, cn, csr(o));
        assert_eq!(w.code, want, "{name}: {}", w.body_str());
    }
    // Go's rsa key case (the key from the oracle's RSA builder).
    let w = sign(
        "node-control",
        "hub.control",
        vector_csr("rsa2048:hub.control"),
    );
    assert_eq!(w.code, 400, "rsa key: {}", w.body_str());
    assert_eq!(w.error(), "the csr's key must be ECDSA P-256");

    let good = csr_cn("hub.control");
    let body = sign_body("node-control", "hub.control", &good);
    let bodies: Vec<(&str, String, u16)> = vec![
        (
            "two csr blocks",
            sign_body("node-control", "hub.control", &format!("{good}{good}")),
            400,
        ),
        (
            "not a csr",
            sign_body(
                "node-control",
                "hub.control",
                "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
            ),
            400,
        ),
        (
            "unknown field",
            format!("{},\"alt_names\":\"x\"}}", body.trim_end_matches('}')),
            400,
        ),
        (
            "ttl field",
            format!("{},\"ttl\":\"87600h\"}}", body.trim_end_matches('}')),
            400,
        ),
        (
            "too large",
            sign_body(
                "node-control",
                "hub.control",
                &format!("{good}{}", "A".repeat(64 << 10)),
            ),
            413,
        ),
    ];
    for (name, b, want) in bodies {
        csrs.push(good.clone());
        let w = s.t.post(SIGN, &b);
        assert_eq!(w.code, want, "{name}: {}", w.body_str());
    }
    // Bearer and listener.
    assert_eq!(s.t.send("POST", SIGN, None, &body).code, 401, "no bearer");
    let local = listen(LOOPBACK, NoRoutes);
    let w = parse_resp(&raw(
        &local,
        &req_bytes("POST", SIGN, Some(&hub()), body.as_bytes()),
    ));
    assert_eq!(w.code, 404, "loopback listener");
    assert_eq!(s.t.send("GET", SIGN, Some(&hub()), "").code, 405, "GET");

    // Vault saw exactly the two good signs, on pki_node's two roles.
    let calls = s.fp.calls();
    assert_eq!(
        s.fp.count("PUT pki_node/sign/") + s.fp.count("POST pki_node/sign/"),
        2,
        "{calls:?}"
    );
    for c in &calls {
        assert!(
            !c.contains("node-link") && !c.contains("pki_int/sign") && !c.contains("pki_file/sign"),
            "unexpected Vault call {c}"
        );
    }
    for body in &s.fp.st.lock().unwrap().signs {
        for k in body.as_object().unwrap().keys() {
            assert!(
                k == "csr" || k == "common_name" || k == "ttl",
                "sign parameter {k}"
            );
        }
        assert_eq!(body["ttl"], "720h");
    }
    // No CSR (or any part of one) in the log.
    let l = s.t.logs();
    assert!(!l.contains("-----BEGIN"), "PEM in the log:\n{l}");
    for c in &csrs {
        let Some((_, rest)) = c.split_once('\n') else {
            continue;
        };
        let b = rest.replace('\n', "");
        assert!(
            b.len() <= 40 || !l.contains(&b[10..40]),
            "CSR bytes in the log:\n{l}"
        );
    }
}

/// TestNodeRevoke: a pki_node serial (any case) is revoked and pki_node's
/// CRL rotated; again: 204 with no second revoke; unknown / not a serial
/// / empty / a pki_int serial: 404 (nothing revoked on pki_int); the
/// strict body; the bearer and the listener; unwired: 503.
#[test]
fn node_revoke() {
    let s = service();
    let (_, serial) = s.fp.issue(
        MOUNT_NODE,
        "w1.node.portcullis.internal",
        None,
        hours(365 * 24),
        false,
    );
    let (_, int_serial) = s.fp.issue(MOUNT_YUBIKEY, "alice", None, hours(24), false);
    let w = s.t.post(REVOKE, &revoke_body(&serial.to_uppercase()));
    assert_eq!(w.code, 204, "revoke: {}", w.body_str());
    assert!(
        s.fp.revoked(MOUNT_NODE, &serial) && s.fp.has("GET pki_node/crl/rotate"),
        "not revoked / no rotate: {:?}",
        s.fp.calls()
    );
    let before = s.fp.count("PUT pki_node/revoke") + s.fp.count("POST pki_node/revoke");
    assert_eq!(
        s.t.post(REVOKE, &revoke_body(&serial)).code,
        204,
        "second revoke"
    );
    assert_eq!(
        s.fp.count("PUT pki_node/revoke") + s.fp.count("POST pki_node/revoke"),
        before,
        "revoked twice"
    );
    for (name, sr) in [
        ("unknown", "0a:0b"),
        ("not a serial", "../crl"),
        ("empty", ""),
        ("a pki_int serial", int_serial.as_str()),
    ] {
        assert_eq!(s.t.post(REVOKE, &revoke_body(sr)).code, 404, "{name}");
    }
    assert!(
        !s.fp.revoked(MOUNT_YUBIKEY, &int_serial),
        "a pki_int certificate was revoked through the node route"
    );
    assert_eq!(
        s.t.post(REVOKE, r#"{"serial":"0a","user":"x"}"#).code,
        400,
        "unknown field"
    );
    assert_eq!(
        s.t.send("POST", REVOKE, None, r#"{"serial":"0a"}"#).code,
        401,
        "no bearer"
    );
    let local = listen(LOOPBACK, NoRoutes);
    let w = parse_resp(&raw(
        &local,
        &req_bytes("POST", REVOKE, Some(&hub()), br#"{"serial":"0a"}"#),
    ));
    assert_eq!(w.code, 404, "loopback listener");
    // Unwired: 503 (the old harness goes first: it holds the log lock).
    drop(s);
    let t = harness("", NodeOps::default());
    assert_eq!(
        t.post(REVOKE, &revoke_body(&serial)).code,
        503,
        "unwired revoke"
    );
    let w = t.post(
        SIGN,
        &sign_body("node-control", "hub.control", &csr_cn("hub.control")),
    );
    assert_eq!(w.code, 503, "unwired sign");
    assert_eq!(w.error(), "node certificates unavailable");
}

/// TestNodeadmBearer (contract §17.5, HA): nodeadm's own bearer signs
/// node-cluster, node-frontdoor and node-nodeadm (its one SAN) and
/// nothing else; the invites' bearer signs none of the three; nodeadm
/// revokes only those certificates; it reaches no other route; a bearer
/// equal to the invites' one is no nodeadm bearer.
#[test]
fn nodeadm_bearer() {
    let s = service_with(NODEADM_SECRET, system_clock());
    let sign = |nodeadm: bool, role: &str, cn: &str| {
        let b = sign_body(role, cn, &csr_cn(cn));
        let w = if nodeadm {
            s.t.post_nodeadm(SIGN, &b)
        } else {
            s.t.post(SIGN, &b)
        };
        let out = w.json();
        let leaf = out.get("certificate").map(|c| leaf_of(c));
        (w.code, leaf, out.get("serial").cloned().unwrap_or_default())
    };
    let (code, leaf, cluster_serial) = sign(true, "node-cluster", "n4.cluster.portcullis.internal");
    assert!(
        code == 201 && leaf.unwrap().subject.common_name == "n4.cluster.portcullis.internal",
        "node-cluster: {code}"
    );
    assert_eq!(sign(true, "node-frontdoor", "frontdoor.control").0, 201);
    let (code, leaf, _) = sign(true, "node-nodeadm", "nodeadm.control");
    let leaf = leaf.unwrap();
    assert!(
        code == 201 && leaf.dns_names == vec![nodes::NODEADM_SAN.to_string()],
        "node-nodeadm: {code} {:?}",
        leaf.dns_names
    );
    // Only node-nodeadm's sign carried the two extra parameters.
    let extras: Vec<Value> =
        s.fp.st
            .lock()
            .unwrap()
            .signs
            .iter()
            .filter(|b| b.get("alt_names").is_some() || b.get("exclude_cn_from_sans").is_some())
            .cloned()
            .collect();
    assert_eq!(extras.len(), 1, "{extras:?}");
    assert_eq!(extras[0]["alt_names"], nodes::NODEADM_SAN);
    assert_eq!(extras[0]["exclude_cn_from_sans"], "true");
    assert_eq!(extras[0]["common_name"], "nodeadm.control");
    for (nodeadm, role, cn, want) in [
        (true, "node-worker", "w1.node.portcullis.internal", 403),
        (true, "node-control", "hub.control", 403),
        (true, "node-link", "link.control", 403),
        (true, "node-cluster", "n4.node.portcullis.internal", 400),
        (true, "node-cluster", "N4.cluster.portcullis.internal", 400),
        (true, "node-frontdoor", "hub.control", 400),
        (true, "node-nodeadm", "frontdoor.control", 400),
        (false, "node-cluster", "n4.cluster.portcullis.internal", 403),
        (false, "node-frontdoor", "frontdoor.control", 403),
        (false, "node-nodeadm", "nodeadm.control", 403),
    ] {
        assert_eq!(
            sign(nodeadm, role, cn).0,
            want,
            "{role} {cn} (nodeadm {nodeadm})"
        );
    }
    // Revocation: its own certificates only.
    let (_, worker) = s.fp.issue(
        MOUNT_NODE,
        "w1.node.portcullis.internal",
        None,
        hours(365 * 24),
        false,
    );
    let w = s.t.post_nodeadm(REVOKE, &revoke_body(&worker));
    assert!(
        w.code == 403 && !s.fp.revoked(MOUNT_NODE, &worker),
        "nodeadm revoked a worker certificate: {}",
        w.code
    );
    assert_eq!(
        s.t.post_nodeadm(REVOKE, &revoke_body(&cluster_serial)).code,
        204,
        "revoke node-cluster"
    );
    // No other route: the certificate API (api_authorized, the invites'
    // check too) refuses nodeadm's bearer.
    let capi = CertApi::new(
        Zeroizing::new(API_SECRET.as_bytes().to_vec()),
        CertOps::default(),
    );
    let addr = listen(&certapi::ROUTES, CertRoutes(Arc::new(capi)));
    for path in [
        "/internal/certificates/revoke",
        "/internal/yubikey-certificates",
    ] {
        let w = parse_resp(&raw(
            &addr,
            &req_bytes("POST", path, Some(&nadm()), br#"{"user":"alice"}"#),
        ));
        assert_eq!(w.code, 401, "nodeadm's bearer on {path}");
    }
    drop(s);
    // A nodeadm secret equal to the invites' one is no nodeadm bearer.
    let s = service_with(API_SECRET, system_clock());
    let w = s.t.post(
        SIGN,
        &sign_body(
            "node-cluster",
            "n5.cluster.portcullis.internal",
            &csr_cn("n5.cluster.portcullis.internal"),
        ),
    );
    assert_eq!(
        w.code,
        403,
        "the invites' bearer as nodeadm's: {}",
        w.body_str()
    );
}

struct Lie {
    name: &'static str,
    lie: Option<pki::SignLie>,
    serial: Option<&'static str>,
    text: &'static str,
}

/// TestNodeSignRefusesVaultLies' roles: the five roles enroll signs, a
/// CN each may hold, whether nodeadm's bearer signs it, and whether
/// scripts/lib/pki.sh gives it server auth beside client auth.
const NODE_ROLES: [(&str, &str, bool, bool); 5] = [
    ("node-worker", "w1.node.portcullis.internal", false, true),
    ("node-control", "hub.control", false, false),
    ("node-cluster", "c1.cluster.portcullis.internal", true, true),
    ("node-frontdoor", "frontdoor.control", true, false),
    ("node-nodeadm", "nodeadm.control", true, true),
];

fn sign_lie(f: impl Fn(&mut pki::SignTmpl) + Send + Sync + 'static) -> Option<pki::SignLie> {
    Some(Arc::new(f))
}

/// vaultlies_test.go's `nodeShapeLies`: a CA, or other extended key
/// usages than exactly the role's (`server`: server and client auth,
/// else client auth only).
fn node_shape_lies(server: bool) -> Vec<Lie> {
    let ca = "vault returned a CA certificate";
    let usage = "vault returned a certificate with the wrong key usage";
    let client = || pki::EKU_CLIENT.to_vec();
    let srv = || pki::EKU_SERVER.to_vec();
    let own: Vec<Vec<u64>> = if server {
        vec![srv(), client()]
    } else {
        vec![client()]
    };
    let other: Vec<Vec<u64>> = if server {
        vec![client()]
    } else {
        vec![srv(), client()]
    };
    let with = move |extra: &[u64]| {
        let mut v = own.clone();
        v.push(extra.to_vec());
        Some(v)
    };
    let eku = |e: Option<Vec<Vec<u64>>>| sign_lie(move |t| t.opts.eku = e.clone());
    let lie = |name: &'static str, l: Option<pki::SignLie>, text: &'static str| Lie {
        name,
        lie: l,
        serial: None,
        text,
    };
    let bc_ca = pki::seq(&[&pki::tlv(0x01, &[0xff])]);
    let bc_pl0 = pki::seq(&[&pki::tlv(0x01, &[0xff]), &pki::tlv(0x02, &[0x00])]);
    vec![
        lie("a CA certificate", sign_lie(|t| t.opts.leaf_ca = true), ca),
        lie(
            "a CA certificate with path length 0",
            sign_lie(move |t| t.opts.basic_constraints = Some((true, bc_pl0.clone()))),
            ca,
        ),
        lie(
            "a non-critical CA:true",
            sign_lie(move |t| t.opts.basic_constraints = Some((false, bc_ca.clone()))),
            ca,
        ),
        // BIT STRING: digitalSignature (bit 0) | keyCertSign (bit 5).
        lie(
            "keyCertSign",
            sign_lie(|t| t.opts.key_usage = Some(vec![0x02, 0x84])),
            ca,
        ),
        lie(
            "keyCertSign and CA:false",
            sign_lie(|t| {
                t.opts.key_usage = Some(vec![0x02, 0x84]);
                t.opts.basic_constraints = Some((true, pki::seq(&[])));
            }),
            ca,
        ),
        // BIT STRING: digitalSignature | cRLSign.
        lie(
            "cRLSign",
            sign_lie(|t| t.opts.key_usage = Some(vec![0x01, 0x82])),
            ca,
        ),
        lie("server auth only", eku(Some(vec![srv()])), usage),
        lie("the other role shape", eku(Some(other)), usage),
        lie(
            "an extra extended key usage",
            eku(with(&[1, 3, 6, 1, 5, 5, 7, 3, 3])),
            usage,
        ),
        lie("any extended key usage", eku(with(pki::EKU_ANY)), usage),
        lie(
            "any extended key usage only",
            eku(Some(vec![pki::EKU_ANY.to_vec()])),
            usage,
        ),
        lie(
            "an unknown extended key usage",
            eku(with(&[1, 2, 3, 4])),
            usage,
        ),
        lie("client auth twice", eku(with(pki::EKU_CLIENT)), usage),
        lie("no extended key usage", eku(None), usage),
        lie("an empty extended key usage", eku(Some(vec![])), usage),
    ]
}

/// vaultlies_test.go's `nodeSANLies`: anything but one non-critical SAN
/// extension holding only DNS:<san> (the CN, or node-nodeadm's alt name).
fn node_san_lies(cn: &'static str, san: &'static str) -> Vec<Lie> {
    let text = "the certificate names other alternative names";
    let dns = |n: &str| pki::tlv(0x82, n.as_bytes());
    let names = |parts: &[Vec<u8>]| {
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        pki::seq(&refs)
    };
    let other = pki::tlv(
        0xa0,
        &[
            pki::oid(&[1, 2, 3, 4]),
            pki::tlv(0xa0, &pki::tlv(0x0c, b"x")),
        ]
        .concat(),
    );
    let raw =
        |critical: bool, v: Vec<u8>| sign_lie(move |t| t.opts.san = Some((critical, v.clone())));
    let lie = |name: &'static str, l: Option<pki::SignLie>| Lie {
        name,
        lie: l,
        serial: None,
        text,
    };
    vec![
        lie("no SAN", sign_lie(|t| t.dns.clear())),
        lie(
            "an extra DNS name",
            sign_lie(|t| t.dns.push("evil.example.org".into())),
        ),
        lie(
            "another DNS name only",
            sign_lie(|t| t.dns = vec!["evil.example.org".into()]),
        ),
        lie(
            "the CN beside",
            sign_lie(move |t| t.dns = vec![san.into(), cn.into()]),
        ),
        lie(
            "the name in upper case",
            sign_lie(move |t| t.dns = vec![san.to_uppercase()]),
        ),
        lie(
            "an IP name beside",
            raw(false, names(&[dns(san), pki::tlv(0x87, &[10, 0, 0, 1])])),
        ),
        lie(
            "a URI name beside",
            raw(false, names(&[dns(san), pki::tlv(0x86, b"spiffe://x")])),
        ),
        lie(
            "an email name beside",
            raw(false, names(&[dns(san), pki::tlv(0x81, b"a@example.org")])),
        ),
        lie(
            "an otherName only",
            raw(false, names(std::slice::from_ref(&other))),
        ),
        lie("an otherName beside", raw(false, names(&[dns(san), other]))),
        lie("a critical SAN extension", raw(true, names(&[dns(san)]))),
    ]
}

/// The generic lies (issuer, validity, serial).
fn node_generic_lies(s: &Svc) -> Vec<Lie> {
    let elsewhere = FakeCa::new("Elsewhere CA", None);
    let impostor = FakeCa::new("example.org Node CA", None);
    assert_eq!(
        impostor.subject, s.fp.node.subject,
        "the impostor's DN differs"
    );
    let (es, ek) = (elsewhere.subject.clone(), elsewhere.key.clone());
    let (is, ik) = (impostor.subject.clone(), impostor.key.clone());
    let issuer = "the certificate isn't issued by pki_node's CA";
    let validity = "the certificate's validity isn't the one asked for";
    let serial = "serial_number isn't the certificate's";
    vec![
        Lie {
            name: "another CA",
            lie: sign_lie(move |t| t.signer = Some((es.clone(), ek.clone()))),
            serial: None,
            text: issuer,
        },
        Lie {
            name: "an impostor with the mount CA's name",
            lie: sign_lie(move |t| t.signer = Some((is.clone(), ik.clone()))),
            serial: None,
            text: issuer,
        },
        Lie {
            name: "not valid for 10 more minutes",
            lie: sign_lie(|t| t.not_before = now() + Duration::from_secs(600)),
            serial: None,
            text: validity,
        },
        Lie {
            name: "expired",
            lie: sign_lie(|t| {
                t.not_before = hours(-2);
                t.not_after = hours(-1);
            }),
            serial: None,
            text: validity,
        },
        Lie {
            name: "10 minutes longer than asked",
            lie: sign_lie(|t| t.not_after += Duration::from_secs(600)),
            serial: None,
            text: validity,
        },
        Lie {
            name: "serial_number of another certificate",
            lie: None,
            serial: Some("01:02"),
            text: serial,
        },
        Lie {
            name: "no serial_number",
            lie: None,
            serial: Some("-"),
            text: serial,
        },
    ]
}

/// TestNodeSignRefusesVaultLies: on every role, the shape lies (a CA,
/// other usages than the role's) and the generic ones (issuer, validity,
/// serial) are refused with signOn's fixed text, a plain error (503),
/// nothing logged as issued.
#[test]
fn node_sign_refuses_vault_lies() {
    let s = service();
    let rt = runtime();
    for (role, cn, nodeadm, server) in NODE_ROLES {
        let san = if role == "node-nodeadm" {
            "nodeadm.portcullis-nodeadm.svc"
        } else {
            cn
        };
        let mut lies = node_shape_lies(server);
        lies.extend(node_san_lies(cn, san));
        lies.extend(node_generic_lies(&s));
        for l in &lies {
            {
                let mut st = s.fp.st.lock().unwrap();
                st.sign_lie = l.lie.clone();
                st.lie_serial = l.serial.map(str::to_string);
            }
            s.t.logs.0.lock().unwrap().clear();
            let csr = csr_cn(cn);
            let r = rt.block_on(async {
                sign_node_cert(&s.cfg, &op(), role, cn, &csr, &node_proof(nodeadm)).await
            });
            let want = format!("vault sign on pki_node: {}", l.text);
            match r {
                Err(OpError::Failed { text, ctx: None }) => {
                    assert_eq!(String::from_utf8_lossy(&text), want, "{role}, {}", l.name)
                }
                other => panic!("{role}, {}: {other:?}, want {want:?} (503)", l.name),
            }
            assert!(
                !s.t.logs().contains("node certificate "),
                "{role}, {}: logged as issued: {}",
                l.name,
                s.t.logs()
            );
        }
    }
    let mut st = s.fp.st.lock().unwrap();
    st.sign_lie = None;
    st.lie_serial = None;
}

/// TestNodeSignShapes: what a node role takes — the role's usages in
/// either order (a set), CA:false spelled out, key agreement beside
/// digital signature — and FakePki's own leaf; nodeRoleEKU has no usages
/// for any other role.
#[test]
fn node_sign_shapes() {
    let s = service();
    let rt = runtime();
    for (role, cn, nodeadm, server) in NODE_ROLES {
        let shapes: Vec<(&str, Option<pki::SignLie>)> = vec![
            ("Vault's shape", None),
            (
                "client auth before server auth",
                sign_lie(move |t| {
                    if server {
                        t.opts.eku = Some(vec![pki::EKU_CLIENT.to_vec(), pki::EKU_SERVER.to_vec()]);
                    }
                }),
            ),
            (
                "CA:false",
                sign_lie(|t| t.opts.basic_constraints = Some((true, pki::seq(&[])))),
            ),
            // digitalSignature (bit 0) | keyAgreement (bit 4).
            (
                "key agreement",
                sign_lie(|t| t.opts.key_usage = Some(vec![0x03, 0x88])),
            ),
        ];
        for (name, l) in shapes {
            {
                let mut st = s.fp.st.lock().unwrap();
                st.sign_lie = l;
                st.lie_serial = None;
            }
            let csr = csr_cn(cn);
            let r = rt.block_on(async {
                sign_node_cert(&s.cfg, &op(), role, cn, &csr, &node_proof(nodeadm)).await
            });
            let res = r.unwrap_or_else(|e| panic!("{role}, {name}: {e:?}"));
            let leaf = leaf_of(&res.pem);
            assert!(
                !nodes::ca_leaf(&leaf)
                    && nodes::exact_eku(&leaf, nodes::node_role_eku(role).unwrap()),
                "{role}, {name}: {:?} {:?}",
                leaf.ext_key_usage,
                leaf.is_ca
            );
        }
    }
    s.fp.st.lock().unwrap().sign_lie = None;
    for role in ["node-link", "client-cert", "browser-cert", ""] {
        assert!(nodes::node_role_eku(role).is_none(), "{role}");
    }
}

/// TestLookupIssuedRefusesOtherSerial, the node revoke half: a cert/<s>
/// answer holding another serial's certificate is an error, never a
/// revoke.
#[test]
fn lookup_issued_refuses_other_serial_node() {
    let s = service();
    let k = key();
    let (_, n1) = s.fp.issue(
        MOUNT_NODE,
        "w1.node.portcullis.internal",
        Some(&pki::spki(&k)),
        hours(365 * 24),
        false,
    );
    let (n2c, _) = s.fp.issue(
        MOUNT_NODE,
        "w2.node.portcullis.internal",
        Some(&pki::spki(&k)),
        hours(365 * 24),
        false,
    );
    s.fp.st
        .lock()
        .unwrap()
        .certs
        .get_mut(MOUNT_NODE)
        .unwrap()
        .get_mut(&n1)
        .unwrap()
        .der = n2c;
    let r = runtime()
        .block_on(async { revoke_node_cert(&s.cfg, &op(), &n1, &node_proof(false)).await });
    let want = format!("pki_node/cert/{n1}: vault returned another certificate");
    assert!(
        matches!(&r, Err(OpError::Failed { text, .. }) if *text == want.as_bytes()),
        "node revoke: {r:?}"
    );
    assert_eq!(s.fp.count("PUT pki_node/revoke"), 0, "{:?}", s.fp.calls());
    // Over the route: 503 with the full error in the log only.
    let w = s.t.post(REVOKE, &revoke_body(&n1));
    assert_eq!(w.code, 503, "{}", w.body_str());
    assert!(
        s.t.logs()
            .contains(&format!("CERTIFICATES node revoke for a node: {want}\n")),
        "{}",
        s.t.logs()
    );
}

/// TestRevokeNeedsVaultsConfirmation, the node revoke half: a revoke
/// counts only when Vault's answer confirms it; else 503 "revocation not
/// confirmed by Vault; try again", no rotate, no "revoked" line. A rotate
/// without success true is only the WARNING (node's own text).
#[test]
fn revoke_needs_vaults_confirmation_node() {
    let s = service();
    let lie = |k: &str, body: &str| {
        let mut st = s.fp.st.lock().unwrap();
        st.lies.clear();
        st.lies.insert(k.into(), (200, body.as_bytes().to_vec()));
    };
    for body in [
        r#"{"data":{"revocation_time":1767225600}}"#,
        r#"{"data":{"revocation_time":1767225600,"state":"active"}}"#,
        r#"{"data":{"revocation_time":0,"state":"revoked"}}"#,
        r#"{"data":{"revocation_time":-5,"state":"revoked"}}"#,
        r#"{"data":{"revocation_time":"1767225600","state":"revoked"}}"#,
        r#"{"data":{"revocation_time":1.5,"state":"revoked"}}"#,
        r#"{"data":{"state":"revoked"}}"#,
        r#"{"data":null}"#,
        r#"{}"#,
    ] {
        let (_, serial) = s.fp.issue(
            MOUNT_NODE,
            "w1.node.portcullis.internal",
            None,
            hours(365 * 24),
            false,
        );
        lie("PUT /v1/pki_node/revoke", body);
        s.t.logs.0.lock().unwrap().clear();
        let rotates = s.fp.count("GET pki_node/crl/rotate");
        let w = s.t.post(REVOKE, &revoke_body(&serial));
        assert!(
            w.code == 503 && w.error() == "revocation not confirmed by Vault; try again",
            "node revoke answer {body}: {} {}",
            w.code,
            w.body_str()
        );
        assert!(
            !s.t.logs().contains("revoked ") && s.fp.count("GET pki_node/crl/rotate") == rotates,
            "node revoke answer {body}: {}",
            s.t.logs()
        );
    }
    for body in [
        r#"{"data":{"success":false}}"#,
        r#"{"data":{"success":"true"}}"#,
        r#"{"data":{}}"#,
        r#"{"data":null}"#,
    ] {
        let (_, serial) = s.fp.issue(
            MOUNT_NODE,
            "w1.node.portcullis.internal",
            None,
            hours(365 * 24),
            false,
        );
        lie("GET /v1/pki_node/crl/rotate", body);
        s.t.logs.0.lock().unwrap().clear();
        let w = s.t.post(REVOKE, &revoke_body(&serial));
        assert_eq!(w.code, 204, "rotate answer {body}: {}", w.body_str());
        let lg = s.t.logs();
        let i = lg.find(&format!("revoked node certificate {serial}\n"));
        let j = lg.find(&format!(
            "WARNING: pki_node/crl/rotate after revoking {serial} failed: vault did not confirm the rotation\n"
        ));
        assert!(i.is_some() && j > i, "rotate answer {body}: log\n{lg}");
    }
}

/// TestRevokeExpiredIs409, the node revoke half: every clock edge (409
/// without Vault only past NotAfter + 5 min; within it Vault is asked,
/// its expired answer 409 only within 5 min of the end, else 503), and
/// the node race shapes (two warnings: 503; a valid certificate Vault
/// calls expired: 503).
#[test]
fn revoke_expired_is_409_node() {
    let at = Arc::new(Mutex::new(now()));
    let a = at.clone();
    let s = service_with("", Arc::new(move || *a.lock().unwrap()));
    let expired_answer = |serial: &str| {
        format!(
            r#"{{"data":null,"warnings":["certificate with serial {serial} already expired; refusing to add to CRL"]}}"#
        )
    };
    let secs = now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 3600;
    let not_after = UNIX_EPOCH + Duration::from_secs(secs);
    let (skew, ns, min) = (
        Duration::from_secs(300),
        Duration::from_nanos(1),
        Duration::from_secs(60),
    );
    // (name, after NotAfter, |now − NotAfter|, Vault says expired, asked, status)
    let edges: Vec<(&str, bool, Duration, bool, bool, u16)> = vec![
        ("NotAfter − 6 min, expired", false, 6 * min, true, true, 503),
        (
            "NotAfter − 5 min − 1 ns, expired",
            false,
            skew + ns,
            true,
            true,
            503,
        ),
        ("NotAfter − 5 min, expired", false, skew, true, true, 409),
        ("NotAfter − 1 min", false, min, false, true, 204),
        ("NotAfter − 1 min, expired", false, min, true, true, 409),
        ("NotAfter", true, Duration::ZERO, false, true, 204),
        ("NotAfter + 1 min", true, min, false, true, 204),
        ("NotAfter + 1 min, expired", true, min, true, true, 409),
        ("NotAfter + 5 min, expired", true, skew, true, true, 409),
        (
            "NotAfter + 5 min + 1 ns",
            true,
            skew + ns,
            false,
            false,
            409,
        ),
        ("NotAfter + 6 min", true, 6 * min, false, false, 409),
    ];
    for (name, after, d, vault_expired, asked, code) in &edges {
        let (_, serial) = s.fp.issue(
            MOUNT_NODE,
            "w1.node.portcullis.internal",
            None,
            not_after,
            false,
        );
        {
            let mut st = s.fp.st.lock().unwrap();
            st.lies.clear();
            if *vault_expired {
                st.lies.insert(
                    "PUT /v1/pki_node/revoke".into(),
                    (200, expired_answer(&serial).into_bytes()),
                );
            }
        }
        *at.lock().unwrap() = if *after {
            not_after + *d
        } else {
            not_after - *d
        };
        s.t.logs.0.lock().unwrap().clear();
        let (puts, rotates) = (s.fp.count("PUT "), s.fp.count("GET pki_node/crl/rotate"));
        let w = s.t.post(REVOKE, &revoke_body(&serial));
        assert_eq!(w.code, *code, "{name}: {}", w.body_str());
        assert_eq!(
            s.fp.count("PUT ") - puts,
            usize::from(*asked),
            "{name}: revoke asked"
        );
        let ok = *code == 204;
        assert_eq!(
            s.fp.count("GET pki_node/crl/rotate") - rotates,
            usize::from(ok),
            "{name}: rotated"
        );
        assert_eq!(
            s.t.logs().contains("revoked "),
            ok,
            "{name}: {}",
            s.t.logs()
        );
    }
    *at.lock().unwrap() = now();
    let (_, nr) = s.fp.issue(
        MOUNT_NODE,
        "w2.node.portcullis.internal",
        None,
        hours(0) + min,
        false,
    );
    s.fp.st.lock().unwrap().lies.insert(
        "PUT /v1/pki_node/revoke".into(),
        (
            200,
            format!(
                r#"{{"data":null,"warnings":["certificate with serial {nr} already expired; refusing to add to CRL","x"]}}"#
            )
            .into_bytes(),
        ),
    );
    let w = s.t.post(REVOKE, &revoke_body(&nr));
    assert!(
        w.code == 503 && w.error() == "revocation not confirmed by Vault; try again",
        "node, two warnings: {}",
        w.body_str()
    );
    let (_, nv) = s.fp.issue(
        MOUNT_NODE,
        "w3.node.portcullis.internal",
        None,
        hours(30 * 24),
        false,
    );
    s.fp.st.lock().unwrap().lies.insert(
        "PUT /v1/pki_node/revoke".into(),
        (200, expired_answer(&nv).into_bytes()),
    );
    let w = s.t.post(REVOKE, &revoke_body(&nv));
    assert!(
        w.code == 503,
        "node, a valid certificate Vault calls expired: {}",
        w.body_str()
    );
}

/// TestCSRKeyTypes, the node-sign handler half: Vault is never asked to
/// sign a P-224 or ML-DSA-44 / -65 / -87 CSR (a broken signature included:
/// the key is judged first), answered 400 "the csr's key must be ECDSA
/// P-256". The CSRs are the oracles' (Rust can't make them): nodes.json's
/// for the node's own name, yubikey.json's ML-DSA-65 / -87 ones for alice
/// (the key is judged before the CSR's name).
#[test]
fn csr_key_types_never_signed_node() {
    let s = service();
    let yk: Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/yubikey.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let yk_csr = |name: &str| {
        let sc = yk["scenarios"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("{name}"));
        let b: Value = serde_json::from_slice(&hx(&sc["body"])).unwrap();
        b["csr"].as_str().unwrap().to_string()
    };
    let cn = "w1.node.portcullis.internal";
    let mut csrs: Vec<(String, String)> = ["p224", "p224_bad_signature", "mldsa44"]
        .iter()
        .map(|n| (n.to_string(), vector_csr(&format!("{n}:{cn}"))))
        .collect();
    for n in ["mldsa65", "mldsa87", "mldsa65_bad_signature"] {
        csrs.push((n.to_string(), yk_csr(&format!("issue_{n}"))));
    }
    for (name, csr) in &csrs {
        let w = s.t.post(SIGN, &sign_body("node-worker", cn, csr));
        assert!(
            w.code == 400 && w.error() == "the csr's key must be ECDSA P-256",
            "{name}: {} {}",
            w.code,
            w.body_str()
        );
    }
    assert!(
        !s.fp.calls().iter().any(|c| c.contains("/sign/")),
        "Vault asked to sign a refused key: {:?}",
        s.fp.calls()
    );
    assert!(s.fp.st.lock().unwrap().signs.is_empty());
}

// ---------------------------------------------------------------- the vectors

/// nodes.json `checks`: `check_node_request` answers as Go's
/// `checkNodeRequest` for every role × common name × bearer (a good CSR
/// for that name) and every CSR shape (P-256 / P-384 / P-521 / P-224 /
/// Ed25519 / RSA / ML-DSA keys, broken signatures, subjects, SANs — a raw
/// SAN extension with only an otherName, a critical one, a malformed one —,
/// other extensions, PEM framings) for each role's own name, and the
/// order of the refusals.
#[test]
fn node_request_vectors() {
    let checks = vectors()["checks"].as_array().unwrap();
    assert!(checks.len() > 800, "{}", checks.len());
    let mut bad = Vec::new();
    let mut ok = 0;
    for c in checks {
        let name = c["name"].as_str().unwrap();
        let csr = hx(&vectors()["csrs"][c["csr"].as_str().unwrap()]);
        let got = check_node_request(
            c["role"].as_str().unwrap(),
            c["cn"].as_str().unwrap(),
            &csr,
            &node_proof(c["nodeadm"].as_bool().unwrap()),
        );
        let want_status = c["status"].as_u64().unwrap() as u16;
        let want_msg = c["msg"].as_str().unwrap();
        let same = match &got {
            Ok(()) => {
                ok += 1;
                want_status == 0
            }
            Err(OpError::Refused { status, msg }) => {
                *status == want_status && msg == want_msg.as_bytes()
            }
            Err(_) => false,
        };
        if !same {
            bad.push(format!(
                "{name}: rust {got:?}, go {want_status} {want_msg:?}"
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
    assert!(ok > 50, "accepted {ok}");
    for shape in [
        "rsa2048",
        "san_other_name",
        "san_critical_other_name",
        "san_malformed",
    ] {
        assert!(
            checks
                .iter()
                .any(|c| c["csr"].as_str().unwrap().starts_with(&format!("{shape}:"))),
            "no {shape} case"
        );
    }
}

fn pattern(p: &'static str) -> enroll::gocompat::regexp::Pattern {
    enroll::gocompat::regexp::Pattern::new(p).unwrap()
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

/// oracle_nodes_test.go's canned Vault (oracle_yubikey_test.go's).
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

type Reqs = Vec<(String, String, Vec<u8>)>;

/// Replays the scenarios `pick` selects (`want` of them, or any number
/// when None); the differences, and each scenario's (name, status, Rust's
/// Vault requests).
fn replay(
    pick: impl Fn(&str) -> bool,
    want: Option<usize>,
) -> (Vec<String>, Vec<(String, u16, Reqs)>) {
    let rt = runtime();
    let mut bad = Vec::new();
    let mut seen = Vec::new();
    for sc in vectors()["scenarios"].as_array().unwrap() {
        let name = sc["name"].as_str().unwrap();
        if !pick(name) {
            continue;
        }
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
        let mut ops = NodeOps::default();
        if !sc["unwired"].as_bool().unwrap() {
            wire_nodes(&cfg, &mut ops);
        }
        let t = harness(sc["nodeadm"].as_str().unwrap(), ops);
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
        let reqs = canned.reqs.lock().unwrap().clone();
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
        seen.push((name.to_string(), parse_resp(&got).code, reqs));
        drop(t);
        srv.abort();
    }
    if let Some(w) = want {
        assert_eq!(seen.len(), w, "scenarios replayed");
    }
    (bad, seen)
}

/// nodes.json `scenarios`: every one's Vault requests, answer and log are
/// Go's, byte for byte.
#[test]
fn node_vectors() {
    let all = vectors()["scenarios"].as_array().unwrap().len();
    assert!(all > 300, "{all}");
    let (bad, _) = replay(|_| true, Some(all));
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

/// The bearer matrix: every Authorization shape × nodeadm's secret (set,
/// unset, the invites' one) × a sign and a revoke for a role each bearer
/// may and may not use, as Go answers (nodes.json); every refusal (401,
/// and the sign's 403 for a role the bearer may not sign) with zero Vault
/// calls, in Go's transcript and in Rust's. The same against FakePki:
/// its transcript stays empty for every refused request.
#[test]
fn bearer_matrix_before_vault() {
    let (bad, seen) = replay(|n| n.starts_with("bearer_"), None);
    assert!(seen.len() >= 200, "{}", seen.len());
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
    let mut refused = 0;
    for (name, code, reqs) in &seen {
        let sign = name.contains("_sign_");
        if *code == 401 || (sign && *code == 403) {
            refused += 1;
            assert!(reqs.is_empty(), "{name}: {code} after Vault calls {reqs:?}");
        }
    }
    assert!(refused > 150, "{refused}");
    // Against FakePki, with every shape the matrix has.
    let s = service_with(NODEADM_SECRET, system_clock());
    let cn_w = "w1.node.portcullis.internal";
    let cn_c = "n4.cluster.portcullis.internal";
    let (_, wserial) = s.fp.issue(MOUNT_NODE, cn_w, None, hours(365 * 24), false);
    let bad_auths: Vec<Option<String>> = vec![
        None,
        Some("Bearer ".into()),
        Some("Bearer".into()),
        Some(format!("Basic {API_SECRET}")),
        Some(format!("bearer {API_SECRET}")),
        Some(format!("Bearer  {API_SECRET}")),
        Some("Bearer wrong".into()),
        Some(format!("Bearer {}", &API_SECRET[..API_SECRET.len() - 1])),
        Some(format!("Bearer {API_SECRET}x")),
        Some(format!(
            "Bearer {}",
            &NODEADM_SECRET[..NODEADM_SECRET.len() - 1]
        )),
        Some(format!("Bearer {NODEADM_SECRET}x")),
    ];
    for a in &bad_auths {
        for (path, body) in [
            (SIGN, sign_body("node-worker", cn_w, &csr_cn(cn_w))),
            (SIGN, sign_body("node-cluster", cn_c, &csr_cn(cn_c))),
            (REVOKE, revoke_body(&wserial)),
        ] {
            let w = s.t.send("POST", path, a.as_deref(), &body);
            assert_eq!(w.code, 401, "{a:?} {path}");
            assert_eq!(w.error(), "invalid invite API secret");
        }
    }
    for (auth, role, cn) in [
        (hub(), "node-cluster", cn_c),
        (hub(), "node-frontdoor", "frontdoor.control"),
        (hub(), "node-nodeadm", "nodeadm.control"),
        (hub(), "node-link", "link.control"),
        (nadm(), "node-worker", cn_w),
        (nadm(), "node-control", "hub.control"),
        (nadm(), "node-link", "link.control"),
        (hub(), "node-worker", "primary.node.portcullis.internal"),
        (nadm(), "node-cluster", "n4.node.portcullis.internal"),
    ] {
        let w =
            s.t.send("POST", SIGN, Some(&auth), &sign_body(role, cn, &csr_cn(cn)));
        assert!(w.code == 403 || w.code == 400, "{role} {cn}: {}", w.code);
    }
    assert!(
        s.fp.calls().is_empty(),
        "Vault called on a refusal: {:?}",
        s.fp.calls()
    );
    let logs = s.t.logs();
    assert!(
        !logs.contains(API_SECRET) && !logs.contains(NODEADM_SECRET),
        "a bearer in the log"
    );
}
