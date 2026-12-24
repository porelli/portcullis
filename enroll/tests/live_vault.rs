//! Go's `TestLiveCertVault` (certs_live_test.go): the Rust certificate
//! operations (src/certapi, src/browsercert, src/nodes,
//! src/self_renew `lookup_issued`) against a real Vault (the compose pin,
//! dev mode is fine) with the real vault/policies/enroll.hcl and the real
//! roles of scripts/lib/pki.sh, opt-in like Go's:
//!
//! ```text
//! PORTCULLIS_VAULT_LIVE_ADDR=http://127.0.0.1:8200 PORTCULLIS_VAULT_LIVE_TOKEN=<root> \
//!   cargo test --locked --test live_vault -- --nocapture
//! ```
//!
//! It makes the CAs the way pki_setup does (root, pki_int and pki_file
//! signed by it, pki_node its own root), writes the roles by running
//! pki.sh's own `_pki_write_client_role` / `_pki_write_browser_role` /
//! `_pki_write_node_roles` with a `vault` shim that records each call (so
//! the roles are pki.sh's, verbatim), and then works as enroll — an
//! AppRole token of enroll.hcl, never root —: YubiKey issue for every
//! username shape (the SANs measured, `vault_cn_san`), renewal, revoke
//! (again, of another user's, Vault's revoke answers, an expired one
//! within the clock-skew margin through a proxy that counts the revoke
//! writes), the CRL rotate on both mounts, and a browser certificate
//! (`issue_browser_cert`, its `.p12` decoded) and its revoke (then
//! `lookup_issued` on pki_file says revoked), and the node signs for
//! node-worker, node-control, node-cluster, node-frontdoor and
//! node-nodeadm (`sign_node_cert`; each leaf's CA flag, key usage and
//! EKUs measured against pki.sh's flags; node-link refused before Vault)
//! and the node-worker one's revoke
//! (`revoke_node_cert`, then `lookup_issued` on pki_node says revoked) —
//! every answer through
//! `sign_on`'s and `lookup_issued`'s checks, so a check that refuses what
//! the real roles make fails here. It changes the Vault it is pointed at:
//! use a throwaway one. The root token is only ever in a [`Token`] (never
//! printed, never on argv, never in an assert message).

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

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use enroll::browsercert::{
    issue_browser_cert, vault_cn_san, vault_dns_san, MOUNT_BROWSER, MOUNT_YUBIKEY,
    VAULT_HOSTNAME_RE,
};
use enroll::certapi::{
    issue_yubikey_cert, parse_presented, renew_yubikey_cert, revoke_cert, revoke_confirmed,
    revoke_refused_expired, rotate_crl, CertConfig, OpCtx, OpError,
};
use enroll::gocompat::gotime::format_rfc3339;
use enroll::gocompat::http::server::Ctx;
use enroll::gocompat::json::{Number, Value};
use enroll::gocompat::x509::{
    parse_certificate, EXT_KEY_USAGE_CLIENT_AUTH, EXT_KEY_USAGE_SERVER_AUTH, KEY_USAGE_CERT_SIGN,
};
use enroll::ldap::{BoxFut, LdapError, User, UserLookup};
use enroll::nodes::{
    ca_leaf, client_role_leaf, exact_eku, node_role_eku, revoke_node_cert, sign_node_cert,
    MOUNT_NODE,
};
use enroll::self_renew::lookup_issued;
use enroll::vault::{Secret, Token, Vault};
use enroll::vault_auth::{system_clock, VaultAuth};
use support::pki::{csr_pem, key};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// pki.sh's PKI_TTL_ROOT / PKI_TTL_INTERMEDIATE.
const LIVE_ROOT_TTL: &str = "87600h";
const LIVE_INT_TTL: &str = "43800h";

/// The usernames Go's test issues for (every shape of the grammar).
const USERS: [&str; 5] = ["alice", "a_b", "a.b", "bob-1", "x-"];

/// The marker CI looks for: printed only after every check ran.
const RAN: &str = "live_cert_vault: PASS against a live Vault";

type Params = BTreeMap<String, Value>;

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}

fn params(kv: &[(&str, Value)]) -> Params {
    let mut p = Params::new();
    for (k, v) in kv {
        let v = match v {
            Value::String(x) => Value::String(x.clone()),
            Value::Number(n) => Value::Number(n.clone()),
            _ => panic!("params: strings and numbers only"),
        };
        p.insert((*k).to_string(), v);
    }
    p
}

/// The root client (Go's `rc`): the token stays in a `Token`.
struct Root {
    v: Vault,
    t: Token,
}

impl Root {
    async fn write(&self, path: &str, body: &Params) -> Option<Secret> {
        match self.v.write(&self.t, path.as_bytes(), body, None).await {
            Ok(s) => s,
            Err(e) => panic!("{path}: {}", e.text()),
        }
    }

    async fn read(&self, path: &str) -> Result<Option<Secret>, String> {
        self.v
            .read(&self.t, path.as_bytes(), None)
            .await
            .map_err(|e| e.text())
    }
}

fn data_str(sec: &Option<Secret>, k: &str, what: &str) -> String {
    match sec
        .as_ref()
        .and_then(|s| s.data.0.as_ref())
        .and_then(|d| d.get(k))
    {
        Some(Value::String(v)) => v.clone(),
        _ => panic!("{what}: no {k} in Vault's answer"),
    }
}

fn data_keys(sec: &Option<Secret>) -> Vec<String> {
    sec.as_ref()
        .and_then(|s| s.data.0.as_ref())
        .map(|d| d.keys().cloned().collect())
        .unwrap_or_default()
}

/// A scratch directory removed at the end (Go's `t.TempDir`).
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "live-vault-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Go's `pkiShRoleWrites`: pki.sh's role writers run with a recording
/// `vault`; each `vault write <path> k=v...` as (path, params).
fn pki_sh_role_writes() -> Vec<(String, Params)> {
    let dir = TempDir::new("rec");
    let rec = dir.0.join("calls");
    let script = r#"set -euo pipefail
info() { :; }; ok() { :; }; warn() { :; }; fail() { echo "fail: $*" >&2; exit 1; }
vault() { local a; for a in "$@"; do printf '%s\0' "$a"; done >> "$REC"; printf '\0' >> "$REC"; }
source ../scripts/lib/pki.sh
_pki_write_client_role example.org
_pki_write_browser_role example.org
_pki_write_node_roles
"#;
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(script)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        // The root token never reaches the shell.
        .env_remove("PORTCULLIS_VAULT_LIVE_TOKEN")
        .env("REC", &rec)
        .env("CLIENT_CERT_TTL", "720h")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pki.sh role writers: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // Each call: its args, each ending in a NUL, then one more NUL.
    let raw = std::fs::read(&rec).unwrap();
    let mut calls: Vec<Vec<String>> = Vec::new();
    let mut args: Vec<String> = Vec::new();
    for piece in raw.split(|b| *b == 0) {
        if piece.is_empty() {
            if !args.is_empty() {
                calls.push(std::mem::take(&mut args));
            }
            continue;
        }
        args.push(String::from_utf8(piece.to_vec()).unwrap());
    }
    assert!(args.is_empty(), "pki.sh's last vault call is unterminated");
    let mut writes = Vec::new();
    for args in calls {
        if args.len() < 2 || args[0] != "write" {
            panic!("pki.sh called vault {args:?}");
        }
        let mut p = Params::new();
        for kv in &args[2..] {
            let Some((k, v)) = kv.split_once('=') else {
                panic!("pki.sh vault write {}: {kv:?}", args[1]);
            };
            p.insert(k.to_string(), s(v));
        }
        writes.push((args[1].clone(), p));
    }
    writes
}

/// Go's `lookupUser` in the test: the five usernames exist.
struct Users;

impl UserLookup for Users {
    fn lookup_user<'a>(&'a self, u: &'a [u8]) -> BoxFut<'a, Result<User, LdapError>> {
        Box::pin(async move {
            if USERS.iter().any(|x| x.as_bytes() == u) {
                Ok(User {
                    username: u.to_vec(),
                    email: [u, b"@example.org"].concat(),
                    ..User::default()
                })
            } else {
                Err(LdapError::NoUser(u.to_vec()))
            }
        })
    }
    fn user_groups<'a>(&'a self, _u: &'a [u8]) -> BoxFut<'a, Result<Vec<Vec<u8>>, LdapError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

// ---------------------------------------------------------------- the counting proxy

/// Go's `httputil.NewSingleHostReverseProxy` behind a handler that counts
/// the revoke writes on pki_int: a TCP relay that reads each request head
/// (and its Content-Length body) on the way to Vault, counts `PUT` /
/// `POST /v1/pki_int/revoke`, and copies the answers back unread. A
/// request it can't frame (chunked, no end of head) is counted in `bad`
/// and the connection dropped, so the test fails rather than miscount.
struct Proxy {
    addr: String,
    revokes: Arc<AtomicUsize>,
    bad: Arc<AtomicUsize>,
}

fn head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

async fn relay_requests(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    revokes: Arc<AtomicUsize>,
    bad: Arc<AtomicUsize>,
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 16 << 10];
    loop {
        // One request head.
        let end = loop {
            if let Some(e) = head_end(&buf) {
                break e;
            }
            if buf.len() > 64 << 10 {
                bad.fetch_add(1, Ordering::SeqCst);
                return;
            }
            match from.read(&mut chunk).await {
                Ok(0) | Err(_) => {
                    if !buf.is_empty() {
                        bad.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = to.shutdown().await;
                    return;
                }
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let mut lines = head.split("\r\n");
        let mut req = lines.next().unwrap_or_default().split(' ');
        let (method, target) = (req.next().unwrap_or(""), req.next().unwrap_or(""));
        let path = target.split('?').next().unwrap_or("");
        let mut length = 0usize;
        for l in lines {
            let Some((k, v)) = l.split_once(':') else {
                continue;
            };
            let k = k.trim().to_ascii_lowercase();
            if k == "transfer-encoding" {
                bad.fetch_add(1, Ordering::SeqCst);
                return;
            }
            if k == "content-length" {
                let Ok(n) = v.trim().parse() else {
                    bad.fetch_add(1, Ordering::SeqCst);
                    return;
                };
                length = n;
            }
        }
        if path == "/v1/pki_int/revoke" && (method == "PUT" || method == "POST") {
            revokes.fetch_add(1, Ordering::SeqCst);
        }
        // The head and its body, as they came.
        let want = end + length;
        while buf.len() < want {
            match from.read(&mut chunk).await {
                Ok(0) | Err(_) => {
                    bad.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        if to.write_all(&buf[..want]).await.is_err() {
            return;
        }
        buf.drain(..want);
    }
}

async fn start_proxy(vault_addr: &str) -> Proxy {
    let upstream = vault_addr
        .strip_prefix("http://")
        .unwrap_or_else(|| panic!("PORTCULLIS_VAULT_LIVE_ADDR must be an http:// address"))
        .trim_end_matches('/')
        .to_string();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", l.local_addr().unwrap());
    let revokes = Arc::new(AtomicUsize::new(0));
    let bad = Arc::new(AtomicUsize::new(0));
    let (r, b) = (revokes.clone(), bad.clone());
    tokio::spawn(async move {
        while let Ok((client, _)) = l.accept().await {
            let Ok(server) = TcpStream::connect(&upstream).await else {
                b.fetch_add(1, Ordering::SeqCst);
                continue;
            };
            let (cr, mut cw) = client.into_split();
            let (mut sr, sw) = server.into_split();
            tokio::spawn(relay_requests(cr, sw, r.clone(), b.clone()));
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut sr, &mut cw).await;
                let _ = cw.shutdown().await;
            });
        }
    });
    Proxy { addr, revokes, bad }
}

// ---------------------------------------------------------------- the test

/// Go `context.Background()` for an operation (a generous deadline so a
/// hung Vault fails the test instead of hanging it).
fn op() -> OpCtx {
    OpCtx::with_timeout(&Ctx::new(), Duration::from_secs(60))
}

fn status(r: &Result<impl Sized, OpError>) -> Option<u16> {
    match r {
        Err(OpError::Refused { status, .. }) => Some(*status),
        _ => None,
    }
}

fn op_text<T>(r: &Result<T, OpError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => String::from_utf8_lossy(&e.text()).into_owned(),
    }
}

fn must<T>(r: Result<T, OpError>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what}: {}", String::from_utf8_lossy(&e.text())),
    }
}

fn revocation_time(sec: &Option<Secret>) -> Option<Number> {
    match sec
        .as_ref()
        .and_then(|s| s.data.0.as_ref())
        .and_then(|d| d.get("revocation_time"))
    {
        Some(Value::Number(n)) => Some(n.clone()),
        _ => None,
    }
}

#[test]
fn live_cert_vault() {
    let (Some(addr), Some(tok)) = (
        std::env::var_os("PORTCULLIS_VAULT_LIVE_ADDR").filter(|v| !v.is_empty()),
        std::env::var_os("PORTCULLIS_VAULT_LIVE_TOKEN").filter(|v| !v.is_empty()),
    ) else {
        println!(
            "live_cert_vault: SKIPPED (PORTCULLIS_VAULT_LIVE_ADDR / PORTCULLIS_VAULT_LIVE_TOKEN not set)"
        );
        return;
    };
    let addr = addr
        .into_string()
        .expect("PORTCULLIS_VAULT_LIVE_ADDR is not UTF-8");
    let tok = Token::new(std::os::unix::ffi::OsStringExt::into_vec(tok));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(live(addr, tok));
    println!("{RAN}");
}

async fn live(addr: String, tok: Token) {
    let rc = Root {
        v: Vault::new(&addr).unwrap_or_else(|e| panic!("vault address: {}", e.text())),
        t: tok,
    };
    let empty = Params::new();

    // The CAs as pki_setup makes them (scripts/lib/pki.sh).
    let mounts = rc
        .read("sys/mounts")
        .await
        .unwrap_or_else(|e| panic!("list mounts: {e}"));
    let mounted = data_keys(&mounts);
    for (m, ttl) in [
        ("pki", LIVE_ROOT_TTL),
        ("pki_int", LIVE_INT_TTL),
        ("pki_file", LIVE_INT_TTL),
        ("pki_node", LIVE_ROOT_TTL),
    ] {
        assert!(
            !mounted.contains(&format!("{m}/")),
            "{m} is already mounted: point the test at a fresh Vault"
        );
        rc.write(&format!("sys/mounts/{m}"), &params(&[("type", s("pki"))]))
            .await;
        rc.write(
            &format!("sys/mounts/{m}/tune"),
            &params(&[("max_lease_ttl", s(ttl))]),
        )
        .await;
    }
    rc.write(
        "pki/root/generate/internal",
        &params(&[
            ("common_name", s("example.org Root CA")),
            ("ttl", s(LIVE_ROOT_TTL)),
        ]),
    )
    .await;
    for (mount, cn) in [
        ("pki_int", "example.org Intermediate CA"),
        ("pki_file", "example.org Browser Certificate CA"),
    ] {
        let path = format!("{mount}/intermediate/generate/internal");
        let csr = data_str(
            &rc.write(&path, &params(&[("common_name", s(cn))])).await,
            "csr",
            &path,
        );
        let signed = data_str(
            &rc.write(
                "pki/root/sign-intermediate",
                &params(&[
                    ("csr", s(&csr)),
                    ("format", s("pem_bundle")),
                    ("ttl", s(LIVE_INT_TTL)),
                ]),
            )
            .await,
            "certificate",
            "pki/root/sign-intermediate",
        );
        rc.write(
            &format!("{mount}/intermediate/set-signed"),
            &params(&[("certificate", s(&signed))]),
        )
        .await;
    }
    rc.write(
        "pki_node/root/generate/internal",
        &params(&[
            ("common_name", s("example.org Node CA")),
            ("ttl", s(LIVE_ROOT_TTL)),
            ("key_type", s("ec")),
            ("key_bits", Value::Number(Number::new("256").unwrap())),
        ]),
    )
    .await;
    let roles = pki_sh_role_writes();
    let mut names = Vec::new();
    for (path, p) in &roles {
        rc.write(path, p).await;
        names.push(path.clone());
    }
    for want in [
        "pki_int/roles/client-cert",
        "pki_file/roles/browser-cert",
        "pki_node/roles/node-worker",
        "pki_node/roles/node-control",
        "pki_node/roles/node-nodeadm",
    ] {
        assert!(
            names.iter().any(|n| n == want),
            "pki.sh wrote {names:?}, no {want}"
        );
    }

    // enroll's AppRole with the real policy.
    let pol = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vault/policies/enroll.hcl"),
    )
    .unwrap();
    rc.write(
        "sys/policies/acl/portcullis-enroll-cert-live",
        &params(&[("policy", s(&pol))]),
    )
    .await;
    // Go ignores ListAuth's error (`auths, _ := sys.ListAuth()`).
    let auths = rc.read("sys/auth").await.unwrap_or(None);
    if !data_keys(&auths).iter().any(|k| k == "approle/") {
        rc.write("sys/auth/approle", &params(&[("type", s("approle"))]))
            .await;
    }
    rc.write(
        "auth/approle/role/enroll-cert-live",
        &params(&[
            ("token_policies", s("portcullis-enroll-cert-live")),
            ("token_ttl", s("1h")),
        ]),
    )
    .await;
    let rid = rc
        .read("auth/approle/role/enroll-cert-live/role-id")
        .await
        .unwrap_or_else(|e| panic!("role id: {e}"));
    let sid = rc
        .write("auth/approle/role/enroll-cert-live/secret-id", &empty)
        .await;
    let dir = TempDir::new("approle");
    let (rid_file, sid_file) = (dir.0.join("role-id"), dir.0.join("secret-id"));
    for (f, sec, k) in [(&rid_file, &rid, "role_id"), (&sid_file, &sid, "secret_id")] {
        use std::os::unix::fs::OpenOptionsExt;
        let mut w = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(f)
            .unwrap();
        std::io::Write::write_all(&mut w, data_str(sec, k, k).as_bytes()).unwrap();
    }

    // enroll talks to Vault through a proxy that counts its revoke
    // writes on pki_int.
    let proxy = start_proxy(&addr).await;
    let auth = Arc::new(VaultAuth::new(
        &proxy.addr,
        "approle",
        &rid_file.to_string_lossy(),
        &sid_file.to_string_lossy(),
        system_clock(),
    ));
    let config = |ttl: &str| CertConfig {
        vault: auth.clone(),
        users: Arc::new(Users),
        cert_ttl: ttl.into(),
        pki_role: "client-cert".into(),
        clock: system_clock(),
    };
    let cfg = config("720h");

    // YubiKey certificates: issue for every username shape (the SANs
    // Vault adds are what vault_cn_san expects, or sign_on would refuse).
    let k = key();
    let hostname = enroll::gocompat::regexp::Pattern::new(VAULT_HOSTNAME_RE).unwrap();
    for u in USERS {
        let res = must(
            issue_yubikey_cert(&cfg, &op(), u, &csr_pem(u, &k)).await,
            &format!("issue for {u}"),
        );
        let leaf = parse_presented(res.pem.as_bytes())
            .unwrap_or_else(|e| panic!("issued PEM for {u}: {e}"));
        let want_dns: Vec<String> = if hostname.is_match(u.as_bytes()) {
            vec![u.to_string()]
        } else {
            Vec::new()
        };
        assert!(
            leaf.dns_names == want_dns
                && leaf.email_addresses.is_empty()
                && leaf.ip_addresses.is_empty()
                && leaf.uris.is_empty(),
            "{u}: SANs dns {:?} email {:?} ip {:?} uri {:?}, want dns {want_dns:?}",
            leaf.dns_names,
            leaf.email_addresses,
            leaf.ip_addresses,
            leaf.uris
        );
        assert!(
            vault_cn_san(&leaf, u),
            "{u}: vault_cn_san refuses Vault's SANs"
        );
        assert!(
            client_role_leaf(&leaf) && !leaf.basic_constraints_valid,
            "{u}: basicConstraints {} CA {}, key usage {:#x}, EKU {:?}",
            leaf.basic_constraints_valid,
            leaf.is_ca,
            leaf.key_usage,
            leaf.ext_key_usage
        );
        println!(
            "issued {} for {u}: DNS SANs {:?}, {} – {}; basicConstraints {}, key usage {:#x}, EKU {:?}",
            res.serial,
            leaf.dns_names,
            format_rfc3339(leaf.not_before),
            format_rfc3339(leaf.not_after),
            leaf.basic_constraints_valid,
            leaf.key_usage,
            leaf.ext_key_usage
        );
    }
    let cur = must(
        issue_yubikey_cert(&cfg, &op(), "alice", &csr_pem("alice", &k)).await,
        "issue",
    );
    let renewed = must(
        renew_yubikey_cert(&cfg, &op(), "alice", &cur.pem, &csr_pem("alice", &k)).await,
        "renew",
    );
    let rl = parse_presented(renewed.pem.as_bytes()).unwrap_or_else(|e| panic!("renewed PEM: {e}"));
    assert!(
        client_role_leaf(&rl) && vault_cn_san(&rl, "alice"),
        "renewed leaf: {:?} {:?}",
        rl.ext_key_usage,
        rl.dns_names
    );
    let ic = must(
        lookup_issued(&auth, &op(), MOUNT_YUBIKEY, &cur.serial).await,
        "lookup",
    );
    assert!(
        ic.as_ref().is_some_and(|ic| !ic.revoked),
        "lookup {}: {ic:?}",
        cur.serial
    );
    must(
        revoke_cert(&cfg, &op(), "alice", &cur.serial).await,
        "revoke",
    );
    // Already revoked: confirmed from the lookup, no second revoke write.
    let before = proxy.revokes.load(Ordering::SeqCst);
    must(
        revoke_cert(&cfg, &op(), "alice", &cur.serial).await,
        "revoke again (already revoked)",
    );
    assert_eq!(
        proxy.revokes.load(Ordering::SeqCst),
        before,
        "revoking an already revoked certificate asked Vault again"
    );
    let after = lookup_issued(&auth, &op(), MOUNT_YUBIKEY, &cur.serial).await;
    assert!(
        matches!(&after, Ok(Some(ic)) if ic.revoked),
        "after revoke: {after:?}"
    );
    let r = renew_yubikey_cert(&cfg, &op(), "alice", &cur.pem, &csr_pem("alice", &k)).await;
    assert_eq!(
        status(&r),
        Some(403),
        "renewal with a revoked certificate: {}",
        op_text(&r)
    );
    let r = revoke_cert(&cfg, &op(), "bob-1", &renewed.serial).await;
    assert_eq!(
        status(&r),
        Some(404),
        "bob-1 revoking alice's: {}",
        op_text(&r)
    );

    // Vault's revoke answer (revoke_confirmed): a revoke, and a revoke of
    // a serial already revoked, both confirm with the original time.
    let again = must(
        issue_yubikey_cert(&cfg, &op(), "alice", &csr_pem("alice", &k)).await,
        "issue",
    );
    let revoke_body = |serial: &str| params(&[("serial_number", s(serial))]);
    let first = rc
        .write("pki_int/revoke", &revoke_body(&again.serial))
        .await;
    let second = rc
        .write("pki_int/revoke", &revoke_body(&again.serial))
        .await;
    let (t1, t2) = (revocation_time(&first), revocation_time(&second));
    assert!(
        revoke_confirmed(first.as_ref()) && revoke_confirmed(second.as_ref()) && t1 == t2,
        "revoke answers: keys {:?} time {t1:?} then keys {:?} time {t2:?}",
        data_keys(&first),
        data_keys(&second)
    );

    // An expired certificate within the clock-skew margin: Vault is still
    // asked, and its answer (it refuses to put an expired certificate on
    // the CRL) is the shape revoke_refused_expired matches, so the revoke
    // is 409, not 503; the certificate stays unrevoked.
    let short = must(
        issue_yubikey_cert(&config("2s"), &op(), "alice", &csr_pem("alice", &k)).await,
        "issue for 2 s",
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    let before = proxy.revokes.load(Ordering::SeqCst);
    let r = revoke_cert(&cfg, &op(), "alice", &short.serial).await;
    assert_eq!(
        status(&r),
        Some(409),
        "revoking an expired certificate: {}",
        op_text(&r)
    );
    assert_eq!(
        proxy.revokes.load(Ordering::SeqCst),
        before + 1,
        "revoking an expired certificate within the margin didn't ask Vault"
    );
    let after = lookup_issued(&auth, &op(), MOUNT_YUBIKEY, &short.serial).await;
    assert!(
        matches!(&after, Ok(Some(ic)) if !ic.revoked),
        "the expired certificate after the 409: {after:?}"
    );
    let late = rc
        .write("pki_int/revoke", &revoke_body(&short.serial))
        .await;
    assert!(
        revoke_refused_expired(late.as_ref(), &short.serial) && !revoke_confirmed(late.as_ref()),
        "Vault's answer to revoking an expired certificate: keys {:?} warnings {:?}",
        data_keys(&late),
        late.as_ref().map(|s| s.warnings.clone())
    );

    // enroll's own rotate is confirmed (success true) on both mounts.
    for m in [MOUNT_YUBIKEY, MOUNT_BROWSER] {
        if let Err(e) = rotate_crl(&auth, &op(), m).await {
            panic!("rotate {m}: {}", String::from_utf8_lossy(&e));
        }
    }

    // A browser certificate and its revoke (Go's `issueBrowserCert(ctx,
    // "alice", 5, 30, 0)`, `revokeCert`, `lookupIssued(mountBrowser, …)`).
    let mut b = must(
        issue_browser_cert(&cfg, &op(), "alice", 5, 30, 0).await,
        "browser certificate",
    );
    let d = support::p12::decode(b.p12.as_ref().unwrap(), &b.password)
        .unwrap_or_else(|e| panic!("the browser .p12 doesn't decode: {e}"));
    assert_eq!(d.certs.len(), 3, "the .p12's certificates");
    let bic = must(
        lookup_issued(&auth, &op(), MOUNT_BROWSER, &b.serial).await,
        "browser lookup",
    )
    .expect("the browser certificate is stored");
    let bl = parse_certificate(&bic.der).expect("the browser leaf parses");
    assert!(
        client_role_leaf(&bl) && vault_cn_san(&bl, "alice") && !bl.basic_constraints_valid,
        "browser leaf: basicConstraints {} key usage {:#x} EKU {:?} DNS {:?}",
        bl.basic_constraints_valid,
        bl.key_usage,
        bl.ext_key_usage,
        bl.dns_names
    );
    println!(
        "browser leaf: DNS SANs {:?}, basicConstraints {}, key usage {:#x}, EKU {:?}",
        bl.dns_names, bl.basic_constraints_valid, bl.key_usage, bl.ext_key_usage
    );
    must(
        revoke_cert(&cfg, &op(), "alice", &b.serial).await,
        "browser revoke",
    );
    let after = lookup_issued(&auth, &op(), MOUNT_BROWSER, &b.serial).await;
    assert!(
        matches!(&after, Ok(Some(ic)) if ic.revoked),
        "browser after revoke: {after:?}"
    );
    b.clear();

    // Node certificates (sign_on's issuer, not-a-CA, exact-EKU, validity
    // and serial checks; the node roles' own SAN checks in
    // sign_node_cert), every role enroll signs, and the revoke of the
    // node-worker one (Go's loop). Each leaf is measured: CA:false or no
    // basicConstraints, no keyCertSign, and the EKUs pki.sh's flags give
    // (client_flag=true; server_flag for worker, cluster and nodeadm) in
    // Vault's own order, server auth first.
    const SRV_CLI: &[i32] = &[EXT_KEY_USAGE_SERVER_AUTH, EXT_KEY_USAGE_CLIENT_AUTH];
    const CLI: &[i32] = &[EXT_KEY_USAGE_CLIENT_AUTH];
    for (role, cn, nodeadm, eku) in [
        ("node-worker", "w1.node.portcullis.internal", false, SRV_CLI),
        ("node-control", "hub.control", false, CLI),
        (
            "node-cluster",
            "c1.cluster.portcullis.internal",
            true,
            SRV_CLI,
        ),
        ("node-frontdoor", "frontdoor.control", true, CLI),
        ("node-nodeadm", "nodeadm.control", true, SRV_CLI),
    ] {
        let csr = support::pki::node_csr_pem(&support::pki::CsrOpts::cn(cn), &k);
        let res = must(
            sign_node_cert(
                &cfg,
                &op(),
                role,
                cn,
                &csr,
                &support::pki::node_proof(nodeadm),
            )
            .await,
            &format!("node sign {role}"),
        );
        let leaf = parse_presented(res.pem.as_bytes())
            .unwrap_or_else(|e| panic!("node PEM for {role}: {e}"));
        assert_eq!(leaf.subject.common_name, cn, "node {role}'s CN");
        assert!(
            !leaf.is_ca
                && leaf.key_usage & KEY_USAGE_CERT_SIGN == 0
                && leaf.ext_key_usage == eku
                && leaf.unknown_ext_key_usage.is_empty()
                && !ca_leaf(&leaf)
                && exact_eku(&leaf, node_role_eku(role).unwrap()),
            "node {role}: basicConstraints {} CA {}, key usage {:#x}, EKU {:?}, unknown {}, want EKU {eku:?}",
            leaf.basic_constraints_valid,
            leaf.is_ca,
            leaf.key_usage,
            leaf.ext_key_usage,
            leaf.unknown_ext_key_usage.len()
        );
        let want_san = if role == "node-nodeadm" {
            "nodeadm.portcullis-nodeadm.svc"
        } else {
            cn
        };
        assert!(
            vault_dns_san(&leaf, want_san)
                && leaf.dns_names == [want_san]
                && leaf.ip_addresses.is_empty()
                && leaf.uris.is_empty()
                && leaf.email_addresses.is_empty()
                && !leaf.basic_constraints_valid,
            "node {role}: SANs dns {:?} ip {:?} uri {:?} email {:?}, want only DNS:{want_san}",
            leaf.dns_names,
            leaf.ip_addresses,
            leaf.uris,
            leaf.email_addresses
        );
        println!(
            "node {role}: DNS SANs {:?}, basicConstraints {} CA {}, key usage {:#x}, EKU {:?}",
            leaf.dns_names,
            leaf.basic_constraints_valid,
            leaf.is_ca,
            leaf.key_usage,
            leaf.ext_key_usage
        );
        if role == "node-worker" {
            must(
                revoke_node_cert(&cfg, &op(), &res.serial, &support::pki::node_proof(false)).await,
                "node revoke",
            );
            let after = lookup_issued(&auth, &op(), MOUNT_NODE, &res.serial).await;
            assert!(
                matches!(&after, Ok(Some(ic)) if ic.revoked),
                "node-worker after revoke: {after:?}"
            );
        }
    }

    // node-link is the CLI's (root token), never enroll's: refused
    // before Vault.
    let csr = support::pki::node_csr_pem(&support::pki::CsrOpts::cn("link.control"), &k);
    let r = sign_node_cert(
        &cfg,
        &op(),
        "node-link",
        "link.control",
        &csr,
        &support::pki::node_proof(false),
    )
    .await;
    assert!(
        matches!(&r, Err(OpError::Refused { status: 403, .. })),
        "node-link through sign_node_cert: {r:?}"
    );
    // ... and enroll's policy has no path for it: its AppRole token
    // writing pki_node/sign/node-link directly gets Vault's 403 (Go's
    // direct write in TestLiveCertVault).
    let link_body = params(&[
        ("csr", Value::String(csr.clone())),
        ("common_name", Value::String("link.control".into())),
    ]);
    let w =
        enroll::certapi::vault_write(&auth, &op(), b"pki_node/sign/node-link", &link_body).await;
    assert!(
        matches!(&w, Err(e) if e.status() == 403),
        "enroll's token signing node-link: {:?}",
        w.as_ref().err().map(|e| e.text())
    );

    assert_eq!(
        proxy.bad.load(Ordering::SeqCst),
        0,
        "the counting proxy saw a request it couldn't frame"
    );
}
