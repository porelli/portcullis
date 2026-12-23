//! Go's `TestLiveSSHVault` (ssh_live_test.go): the Rust SSH operations
//! (src/ssh) against a real Vault (the compose pin, dev mode is fine)
//! with the real vault/policies/enroll.hcl, opt-in like Go's:
//!
//! ```text
//! PORTCULLIS_VAULT_LIVE_ADDR=http://127.0.0.1:8200 PORTCULLIS_VAULT_LIVE_TOKEN=<root> \
//!   cargo test --locked --test live_ssh_vault -- --nocapture
//! ```
//!
//! It sets the mounts up like ssh_setup, attaches the policy to an AppRole
//! and then works as enroll — an AppRole token of enroll.hcl, never root
//! —: the role through `put_ssh_role` / `list_ssh_roles`, every refusal
//! of spikes S1 / S4 (the policy's role and sign fences), the four key
//! types, approved principals, the embedded `*` and `u:*` that are no
//! wildcard, the `allowed_users` prefix finding (security review 2), an
//! empty role, source-address from the role, the host sign's cert_type
//! and lifetime, `ssh_ca`, and each mount's certificate signed by its own
//! CA under the strict rules. Every answer goes through
//! `check_signed_cert`, so a check that refuses what the real Vault makes
//! fails here. It changes the Vault it is pointed at: use a throwaway one.
//! The root token is only ever in a [`Token`] (never printed, never on
//! argv, never in an assert message).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enroll::certapi::{OpCtx, OpError};
use enroll::gocompat::http::server::Ctx;
use enroll::gocompat::json::Value;
use enroll::gocompat::ssh::{self as gssh, PublicKey};
use enroll::ssh::{
    delete_ssh_role, list_ssh_roles, number_of, put_ssh_role, sign_ssh_host, sign_ssh_user, ssh_ca,
    ssh_ca_key, HostSign, RoleSpec, RoleWrite, UserSign, SSH_HOST_MOUNT, SSH_HOST_ROLE_MAX_TTL,
    SSH_USER_MOUNT,
};
use enroll::vault::{Secret, Token, Vault};
use enroll::vault_auth::{system_clock, Clock, VaultAuth};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde_json::json;

/// The marker CI looks for: printed only after every check ran.
const RAN: &str = "live_ssh_vault: PASS against a live Vault";

type Map = BTreeMap<String, Value>;

/// A Go `map[string]any` literal: serde_json's value through Go's decoder.
fn gmap(v: serde_json::Value) -> Map {
    let mut out = Value::Null;
    enroll::gocompat::json::unmarshal_bytes(&serde_json::to_vec(&v).unwrap(), &mut out).unwrap();
    match &mut out {
        Value::Object(m) => std::mem::take(m),
        _ => panic!("not an object"),
    }
}

fn gval(v: serde_json::Value) -> Value {
    let mut out = Value::Null;
    enroll::gocompat::json::unmarshal_bytes(&serde_json::to_vec(&v).unwrap(), &mut out).unwrap();
    out
}

/// Go `sshRoleWrite(spec)` as a map the test can change.
fn role_write(spec: &RoleSpec) -> Map {
    let b = enroll::gocompat::json::marshal(&RoleWrite(spec));
    let mut out = Value::Null;
    enroll::gocompat::json::unmarshal_bytes(&b, &mut out).unwrap();
    match &mut out {
        Value::Object(m) => std::mem::take(m),
        _ => panic!("the role write isn't an object"),
    }
}

fn spec(principals: &[&str], cidrs: &[&str], ttl: i64) -> RoleSpec {
    RoleSpec {
        principals: principals.iter().map(|s| s.to_string()).collect(),
        extensions: "permit-pty".into(),
        source_address: cidrs.iter().map(|s| s.to_string()).collect(),
        max_ttl_seconds: ttl,
    }
}

/// The root client (Go's `rc`): the token stays in a `Token`.
struct Root {
    v: Vault,
    t: Token,
}

impl Root {
    async fn write(&self, path: &str, body: &Map) -> Option<Secret> {
        match self.v.write(&self.t, path.as_bytes(), body, None).await {
            Ok(s) => s,
            Err(e) => panic!("{path}: {}", e.text()),
        }
    }
    async fn read(&self, path: &str) -> Option<Secret> {
        match self.v.read(&self.t, path.as_bytes(), None).await {
            Ok(s) => s,
            Err(e) => panic!("{path}: {}", e.text()),
        }
    }
}

fn data(sec: &Option<Secret>) -> Option<&Map> {
    sec.as_ref().and_then(|s| s.data.0.as_ref())
}

fn data_str(sec: &Option<Secret>, k: &str, what: &str) -> String {
    match data(sec).and_then(|d| d.get(k)) {
        Some(Value::String(v)) => v.clone(),
        _ => panic!("{what}: no {k} in Vault's answer"),
    }
}

fn data_keys(sec: &Option<Secret>) -> Vec<String> {
    data(sec)
        .map(|d| d.keys().cloned().collect())
        .unwrap_or_default()
}

/// A scratch directory removed at the end (Go's `t.TempDir`).
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "live-ssh-{tag}-{}-{}",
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

fn op() -> OpCtx {
    OpCtx::with_timeout(&Ctx::new(), Duration::from_secs(60))
}

fn must<T>(r: Result<T, OpError>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what}: {}", String::from_utf8_lossy(&e.text())),
    }
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).unwrap();
    b
}

fn wire(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&u32::try_from(p.len()).unwrap().to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn line_of(k: &PublicKey) -> String {
    String::from_utf8(gssh::marshal_authorized_key(k))
        .unwrap()
        .trim()
        .to_string()
}

fn key_of(blob: &[u8]) -> (PublicKey, String) {
    let k = gssh::parse_public_key(blob).unwrap();
    let l = line_of(&k);
    (k, l)
}

fn p256_point() -> Vec<u8> {
    loop {
        if let Ok(sk) = p256::SecretKey::from_slice(&random::<32>()) {
            return sk.public_key().to_encoded_point(false).as_bytes().to_vec();
        }
    }
}

fn ed_key() -> (PublicKey, String) {
    let sk = gssh::ed25519_dalek::SigningKey::from_bytes(&random::<32>());
    key_of(&wire(&[b"ssh-ed25519", &sk.verifying_key().to_bytes()]))
}

/// Go's `skKey`: a security-key type line (Vault signs the public key
/// only; no device needed).
fn sk_key(ecdsa: bool) -> (PublicKey, String) {
    if ecdsa {
        key_of(&wire(&[
            b"sk-ecdsa-sha2-nistp256@openssh.com",
            b"nistp256",
            &p256_point(),
            b"ssh:",
        ]))
    } else {
        let sk = gssh::ed25519_dalek::SigningKey::from_bytes(&random::<32>());
        key_of(&wire(&[
            b"sk-ssh-ed25519@openssh.com",
            &sk.verifying_key().to_bytes(),
            b"ssh:",
        ]))
    }
}

fn cert_of(line: &str) -> gssh::Certificate {
    match gssh::parse_authorized_key(line.as_bytes()).unwrap().key {
        PublicKey::Cert(c) => *c,
        _ => panic!("not a certificate"),
    }
}

#[test]
fn live_ssh_vault() {
    let (Some(addr), Some(tok)) = (
        std::env::var_os("PORTCULLIS_VAULT_LIVE_ADDR").filter(|v| !v.is_empty()),
        std::env::var_os("PORTCULLIS_VAULT_LIVE_TOKEN").filter(|v| !v.is_empty()),
    ) else {
        println!(
            "live_ssh_vault: SKIPPED (PORTCULLIS_VAULT_LIVE_ADDR / PORTCULLIS_VAULT_LIVE_TOKEN not set)"
        );
        return;
    };
    let addr = addr
        .into_string()
        .expect("PORTCULLIS_VAULT_LIVE_ADDR is not UTF-8");
    let tok = Token::new(std::os::unix::ffi::OsStringExt::into_vec(tok));
    let errs = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(live(addr, tok));
    assert!(
        errs.is_empty(),
        "{} failures:\n{}",
        errs.len(),
        errs.join("\n")
    );
    println!("{RAN}");
}

async fn live(addr: String, tok: Token) -> Vec<String> {
    let mut errs: Vec<String> = Vec::new();
    let rc = Root {
        v: Vault::new(&addr).unwrap_or_else(|e| panic!("vault address: {}", e.text())),
        t: tok,
    };
    let mounts = rc.read("sys/mounts").await;
    let mounted = data_keys(&mounts);
    for (m, ttl) in [("ssh_user", "12h"), ("ssh_host", "2160h")] {
        if !mounted.contains(&format!("{m}/")) {
            rc.write(&format!("sys/mounts/{m}"), &gmap(json!({"type": "ssh"})))
                .await;
            rc.write(
                &format!("sys/mounts/{m}/tune"),
                &gmap(json!({ "max_lease_ttl": ttl })),
            )
            .await;
            rc.write(
                &format!("{m}/config/ca"),
                &gmap(json!({"generate_signing_key": true, "key_type": "ed25519"})),
            )
            .await;
        }
    }
    rc.write(
        "ssh_host/roles/host",
        &gmap(json!({"key_type": "ca", "allow_host_certificates": true, "allow_user_certificates": false,
            "allow_user_key_ids": true, "allowed_domains": "*", "allow_subdomains": true, "allow_bare_domains": true,
            "ttl": "2160h", "max_ttl": "2160h"})),
    )
    .await;
    let pol = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vault/policies/enroll.hcl"),
    )
    .unwrap();
    rc.write(
        "sys/policies/acl/portcullis-enroll-live",
        &gmap(json!({ "policy": pol })),
    )
    .await;
    // Go ignores ListAuth's error.
    let auths = rc.v.read(&rc.t, b"sys/auth", None).await.unwrap_or(None);
    if !data_keys(&auths).iter().any(|k| k == "approle/") {
        rc.write("sys/auth/approle", &gmap(json!({"type": "approle"})))
            .await;
    }
    rc.write(
        "auth/approle/role/enroll-live",
        &gmap(json!({"token_policies": "portcullis-enroll-live", "token_ttl": "1h"})),
    )
    .await;
    let rid = rc.read("auth/approle/role/enroll-live/role-id").await;
    let sid = rc
        .write("auth/approle/role/enroll-live/secret-id", &Map::new())
        .await;
    let dir = TempDir::new("approle");
    let (rid_file, sid_file) = (dir.0.join("role-id"), dir.0.join("secret-id"));
    for (f, sec, k) in [(&rid_file, &rid, "role_id"), (&sid_file, &sid, "secret_id")] {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut w = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(f)
            .unwrap();
        w.write_all(data_str(sec, k, k).as_bytes()).unwrap();
    }
    let auth = Arc::new(VaultAuth::new(
        &addr,
        "approle",
        &rid_file.to_string_lossy(),
        &sid_file.to_string_lossy(),
        system_clock(),
    ));
    let clock: Clock = system_clock();
    let (ev, et) = match auth.client(true).await {
        Ok(c) => c,
        Err(e) => panic!("enroll login: {}", e.text()),
    };
    // Go's `refused`: enroll's token may not write it.
    macro_rules! refused {
        ($name:expr, $path:expr, $body:expr) => {{
            let body: Map = $body;
            if ev.write(&et, $path.as_bytes(), &body, None).await.is_ok() {
                errs.push(format!("{}: accepted", $name));
            }
        }};
    }

    // The role through enroll's own code: written, read back equal.
    let live_spec = spec(&["s:deploy@live", "u:alice@live"], &[], 14400);
    let back = must(
        put_ssh_role(&auth, &op(), "live", &live_spec).await,
        "put role",
    );
    if back.max_ttl_seconds != 14400
        || back.principals.join(",") != "s:deploy@live,u:alice@live"
        || back.extensions != "permit-pty"
    {
        errs.push(format!("read-back {back:?}"));
    }
    let roles = must(list_ssh_roles(&auth, &op()).await, "list roles");
    if !roles.join(",").contains("hg-live") {
        errs.push(format!("list {roles:?}"));
    }

    // S4 / S4c: the policy refuses every role shape outside §18.7.
    let with = |k: &str, v: serde_json::Value| {
        let mut m = role_write(&live_spec);
        m.insert(k.to_string(), gval(v));
        m
    };
    let r = "ssh_user/roles/hg-live";
    refused!(
        "role max_ttl 86400 (S4c: no role above 12 h)",
        r,
        with("max_ttl", json!("86400"))
    );
    refused!("role ttl 86400", r, with("ttl", json!("86400")));
    refused!(
        "role ttl 1800 (not a whole hour)",
        r,
        with("ttl", json!("1800"))
    );
    refused!(
        "role allow_host_certificates",
        r,
        with("allow_host_certificates", json!("true"))
    );
    refused!(
        "role JSON boolean (S4)",
        r,
        with("allow_user_certificates", json!(true))
    );
    refused!(
        "role X11",
        r,
        with(
            "allowed_extensions",
            json!("permit-pty,permit-X11-forwarding")
        )
    );
    refused!(
        "role user-rc",
        r,
        with("allowed_extensions", json!("permit-pty,permit-user-rc"))
    );
    refused!(
        "role force-command",
        r,
        with("allowed_critical_options", json!("force-command"))
    );
    refused!("role key_type otp", r, with("key_type", json!("otp")));
    refused!(
        "a role outside hg-*",
        "ssh_user/roles/web",
        role_write(&live_spec)
    );
    refused!("role allowed_users *", r, with("allowed_users", json!("*")));
    refused!("role allowed_users * with a permit-pty default", r, {
        let mut m = with("allowed_users", json!("*"));
        m.insert("default_extensions".into(), gval(json!({"permit-pty": ""})));
        m
    });
    refused!(
        "role default_extensions permit-pty",
        r,
        with("default_extensions", json!({"permit-pty": ""}))
    );
    refused!(
        "role default_extensions X11",
        r,
        with("default_extensions", json!({"permit-X11-forwarding": ""}))
    );
    refused!(
        "role allowed_users_template",
        r,
        with("allowed_users_template", json!("true"))
    );
    refused!(
        "role allowed_users not s:/u:",
        r,
        with("allowed_users", json!("root"))
    );
    refused!(
        "the host role",
        "ssh_host/roles/host",
        gmap(json!({"key_type": "ca", "allow_user_certificates": "true"}))
    );
    refused!(
        "a new user CA",
        "ssh_user/config/ca",
        gmap(json!({"generate_signing_key": "true"}))
    );
    match ev.read(&et, r.as_bytes(), None).await {
        Ok(Some(b)) => {
            let n = number_of(b.data.0.as_ref().and_then(|d| d.get("max_ttl")));
            if n != Some(14400) {
                errs.push(format!("a refused write changed the role: max_ttl {n:?}"));
            }
        }
        Ok(None) => errs.push("role read: missing".into()),
        Err(e) => errs.push(format!("role read: {}", e.text())),
    }

    // S1: the four key types sign; RSA doesn't.
    let (ed_k, ed_line) = ed_key();
    let (ec_k, ec_line) = key_of(&wire(&[b"ecdsa-sha2-nistp256", b"nistp256", &p256_point()]));
    let (sk_ed_k, sk_ed_line) = sk_key(false);
    let (sk_ec_k, sk_ec_line) = sk_key(true);
    let req = UserSign {
        user: "alice".into(),
        host_group: "live".into(),
        public_key: String::new(),
        principals: vec!["u:alice@live".into()],
        valid_seconds: 3600,
        extensions: vec!["permit-pty".into()],
        key_id: "pc:alice:live:0123456789abcdef".into(),
    };
    for (name, k, line) in [
        ("ed25519", &ed_k, &ed_line),
        ("ecdsa p256", &ec_k, &ec_line),
        ("sk ed25519", &sk_ed_k, &sk_ed_line),
        ("sk ecdsa", &sk_ec_k, &sk_ec_line),
    ] {
        let mut r = req.clone();
        r.public_key = line.clone();
        let got = match sign_ssh_user(&auth, &clock, &op(), &r, k, line).await {
            Ok(g) => g,
            Err(e) => {
                errs.push(format!("S1 {name}: {}", String::from_utf8_lossy(&e.text())));
                continue;
            }
        };
        let c = cert_of(&got.certificate);
        if c.key_id != req.key_id.as_bytes()
            || c.extensions
                .get(b"permit-pty".as_slice())
                .map(Vec::as_slice)
                != Some(b"".as_slice())
            || c.extensions.len() != 1
        {
            errs.push(format!("S1 {name}: certificate {c:?}"));
        }
        if c.valid_before > now_s() + 3600 + 60 {
            errs.push(format!("S1 {name}: lives until {}", c.valid_before));
        }
        // Ruling A: Vault backdates ValidAfter (signSkew is never needed).
        if c.valid_after > now_s() || c.valid_before <= c.valid_after {
            errs.push(format!(
                "S1 {name}: valid {}–{}",
                c.valid_after, c.valid_before
            ));
        }
    }
    let rsa_pub = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDMaQ7b2jbNpk1VbLM84Tv0J5vQKX7XpZxS1lkQHkE+2W8BMbZqFSaNzV8jC1Cr+Sb3K0Md7m0Ae4p1eGBQqTGEGl8V/4s4OaLP0Gf3eoRwhETc7Oge2JxzVQc4mRh+o5KTgUJjWbRxrH4PGh9Y2ZTA5LLZWuRZ3A7AnMP2AO6AnQ==";
    let sign_body = |k: &str, v: serde_json::Value| {
        let mut m = json!({"public_key": ed_line, "valid_principals": "u:alice@live", "ttl": "3600s",
            "extensions": {"permit-pty": ""}, "key_id": req.key_id});
        if !k.is_empty() {
            m[k] = v;
        }
        gmap(m)
    };
    let us = "ssh_user/sign/hg-live";
    refused!("RSA key", us, sign_body("public_key", json!(rsa_pub)));
    refused!(
        "user sign with cert_type",
        us,
        sign_body("cert_type", json!("user"))
    );
    refused!(
        "user sign as host",
        us,
        sign_body("cert_type", json!("host"))
    );
    refused!(
        "user sign with critical_options",
        us,
        sign_body("critical_options", json!({"force-command": "sh"}))
    );
    refused!("ttl over the role", us, sign_body("ttl", json!("43200s")));
    refused!(
        "a principal outside the role",
        us,
        sign_body("valid_principals", json!("u:bob@live"))
    );
    refused!(
        "an extension outside the role",
        us,
        sign_body(
            "extensions",
            json!({"permit-pty": "", "permit-port-forwarding": ""})
        )
    );
    refused!(
        "a role without hg-",
        "ssh_user/sign/web",
        sign_body("", json!(null))
    );

    // Ruling RR3: a role of approved principals only (sp:/up:) passes the
    // policy, and Vault signs one.
    must(
        put_ssh_role(
            &auth,
            &op(),
            "appr",
            &spec(&["sp:deploy@appr", "up:alice@appr"], &[], 3600),
        )
        .await,
        "a role of sp:/up: principals",
    );
    {
        let r = UserSign {
            host_group: "appr".into(),
            principals: vec!["sp:deploy@appr".into(), "up:alice@appr".into()],
            key_id: "pc:alice:appr:0123456789abcdef".into(),
            public_key: ed_line.clone(),
            ..req.clone()
        };
        match sign_ssh_user(&auth, &clock, &op(), &r, &ed_k, &ed_line).await {
            Err(e) => errs.push(format!(
                "RR3: signing sp:/up: principals: {}",
                String::from_utf8_lossy(&e.text())
            )),
            Ok(got) => {
                let ps: Vec<String> = cert_of(&got.certificate)
                    .valid_principals
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect();
                if ps.join(",") != "sp:deploy@appr,up:alice@appr" {
                    errs.push(format!("RR3: certificate principals {ps:?}"));
                }
            }
        }
        let _ = ev.delete(&et, b"ssh_user/roles/hg-appr", None).await;
    }

    // An embedded "*" passes the policy (s:/u: prefix) but is no wildcard
    // in Vault, and an exact entry is no glob.
    let star = role_write(&spec(&["u:alice@star", "*"], &[], 3600));
    if ev
        .write(&et, b"ssh_user/roles/hg-star", &star, None)
        .await
        .is_ok()
    {
        refused!(
            "the embedded * signs root",
            "ssh_user/sign/hg-star",
            sign_body("valid_principals", json!("root"))
        );
        refused!(
            "the embedded * signs u:bob",
            "ssh_user/sign/hg-star",
            sign_body("valid_principals", json!("u:bob@star"))
        );
        let _ = ev.delete(&et, b"ssh_user/roles/hg-star", None).await;
    }
    let glob = role_write(&spec(&["u:*"], &[], 3600));
    if let Err(e) = ev.write(&et, b"ssh_user/roles/hg-glob", &glob, None).await {
        panic!("glob role (passes the policy): {}", e.text());
    }
    refused!(
        "u:* isn't a glob in Vault",
        "ssh_user/sign/hg-glob",
        sign_body("valid_principals", json!("u:bob@glob"))
    );
    let _ = ev.delete(&et, b"ssh_user/roles/hg-glob", None).await;

    // Security review 2: allowed_users is one comma-joined string and the
    // policy's s:* / u:* globs see only its start (the host's
    // AuthorizedPrincipalsFile is the fence).
    for list in ["u:a@sneak,root", "s:x@sneak,*"] {
        let mut m = role_write(&spec(&["u:a@sneak"], &[], 3600));
        m.insert("allowed_users".into(), Value::String(list.into()));
        if let Err(e) = ev.write(&et, b"ssh_user/roles/hg-sneak", &m, None).await {
            println!(
                "allowed_users {list:?}: the policy refused the write ({})",
                e.text()
            );
            continue;
        }
        let mut b = sign_body("valid_principals", json!("root"));
        b.insert(
            "key_id".into(),
            Value::String("pc:a:sneak:0123456789abcdef".into()),
        );
        let signed = ev
            .write(&et, b"ssh_user/sign/hg-sneak", &b, None)
            .await
            .is_ok();
        match (list, signed) {
            ("u:a@sneak,root", false) => errs.push(format!(
                "allowed_users {list:?}: Vault refused root; the contract says it signs — update §18.7"
            )),
            ("s:x@sneak,*", true) => errs.push(format!(
                "allowed_users {list:?}: Vault signed root (an embedded * would be a wildcard)"
            )),
            _ => {}
        }
        println!(
            "allowed_users {list:?}: the policy admits the write; signing root: {}",
            if signed {
                "SIGNED (the host's AuthorizedPrincipalsFile is the fence)"
            } else {
                "refused"
            }
        );
        let _ = ev.delete(&et, b"ssh_user/roles/hg-sneak", None).await;
    }

    // An empty principal list signs nothing.
    must(
        put_ssh_role(&auth, &op(), "empty", &spec(&[], &[], 3600)).await,
        "empty role",
    );
    refused!(
        "a role with no principals",
        "ssh_user/sign/hg-empty",
        sign_body("", json!(null))
    );
    refused!(
        "a role with no principals, none asked",
        "ssh_user/sign/hg-empty",
        sign_body("valid_principals", json!(""))
    );
    must(
        delete_ssh_role(&auth, &op(), "empty").await,
        "delete empty role",
    );

    // source-address comes from the role.
    must(
        put_ssh_role(
            &auth,
            &op(),
            "vpn",
            &spec(&["u:alice@vpn"], &["192.0.2.0/24"], 3600),
        )
        .await,
        "vpn role",
    );
    let r = UserSign {
        host_group: "vpn".into(),
        principals: vec!["u:alice@vpn".into()],
        key_id: "pc:alice:vpn:0123456789abcdef".into(),
        public_key: ed_line.clone(),
        ..req.clone()
    };
    let got = must(
        sign_ssh_user(&auth, &clock, &op(), &r, &ed_k, &ed_line).await,
        "vpn sign",
    );
    let c = cert_of(&got.certificate);
    if c.critical_options
        .get(b"source-address".as_slice())
        .map(Vec::as_slice)
        != Some(b"192.0.2.0/24".as_slice())
    {
        errs.push(format!("source-address {:?}", c.critical_options));
    }
    must(
        delete_ssh_role(&auth, &op(), "vpn").await,
        "delete vpn role",
    );

    // S4b: host certificates only with cert_type=host.
    refused!(
        "host sign without cert_type",
        "ssh_host/sign/host",
        gmap(json!({"public_key": ed_line, "valid_principals": "web-1.example.com"}))
    );
    refused!(
        "host sign as user",
        "ssh_host/sign/host",
        gmap(
            json!({"public_key": ed_line, "valid_principals": "web-1.example.com", "cert_type": "user"})
        )
    );
    let h = HostSign {
        public_key: ed_line.clone(),
        principals: vec!["web-1.example.com".into(), "192.0.2.11".into()],
        host_group: "live".into(),
        host_id: "web-1".into(),
    };
    let hs = must(
        sign_ssh_host(&auth, &clock, &op(), &h, &ed_k, &ed_line).await,
        "host sign",
    );
    let hc = cert_of(&hs.certificate);
    if hc.cert_type != gssh::HOST_CERT || hc.key_id != b"pc-host:web-1" {
        errs.push(format!("host certificate {hc:?}"));
    }
    // Ruling A: the host role's lifetime is exactly SSH_HOST_ROLE_MAX_TTL
    // and Vault backdates ValidAfter.
    let max = SSH_HOST_ROLE_MAX_TTL as u64;
    let n = now_s();
    if hc.valid_after > n || hc.valid_before > n + max + 60 || hc.valid_before + 3600 < n + max {
        errs.push(format!(
            "host certificate valid {}–{} (now {n}, role {max} s)",
            hc.valid_after, hc.valid_before
        ));
    }

    // S4d–S4f: the CA keys and checks without sudo.
    let ca = must(ssh_ca(&auth, &op()).await, "ssh CA");
    if !ca.problems.is_empty()
        || ca.user_cas.len() != 1
        || ca.host_cas.len() != 1
        || !ca.user_cas[0].starts_with("ssh-ed25519 ")
    {
        errs.push(format!("CA view {ca:?}"));
    }
    // The CA-signature follow-up: each mount's real certificate is signed
    // by that mount's own CA (config/ca), ssh-ed25519, strict.
    for (mount, cert) in [
        (SSH_USER_MOUNT, &got.certificate),
        (SSH_HOST_MOUNT, &hs.certificate),
    ] {
        let ca_key = must(
            ssh_ca_key(&auth, &op(), mount).await,
            &format!("{mount} CA key"),
        );
        let c = cert_of(cert);
        let PublicKey::Ed25519(ed) = &ca_key else {
            errs.push(format!("{mount}: the CA key isn't ed25519"));
            continue;
        };
        if c.signature_key.marshal() != ca_key.marshal()
            || c.signature.format != b"ssh-ed25519"
            || !gssh::verify_ed25519_strict(ed, &c.bytes_for_signing(), &c.signature.blob)
        {
            errs.push(format!(
                "{mount}: the certificate isn't signed by its CA under the strict rules"
            ));
        }
    }
    if ca.user_cas.first() == ca.host_cas.first() {
        errs.push("the user and host CAs are the same key".into());
    }
    must(
        delete_ssh_role(&auth, &op(), "live").await,
        "delete live role",
    );
    errs
}
