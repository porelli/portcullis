//! Shadow mode (Task 21; branch shadow/enroll-rust only, never merged):
//! the client always gets Go's exact bytes, Rust never makes a mutating
//! backend call, the diff lines hold no secret, and an invite flow against
//! a Go stand-in adopts Go's values and shows no difference.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

mod support;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use enroll::config;
use enroll::invite::crypto::RustCrypto;
use enroll::keycloak::{BoxFut, KeycloakError, RequireActions};
use enroll::server::{self, Listener, Listeners, Overrides, Tuning};
use enroll::shadow::{self, Options, Running};
use sha2::{Digest, Sha256};
use support::fake_ldap::{FakeLdap, Mode};
use support::pki::FakePki;
use support::world::{
    exchange, parse, request, runtime, scratch, serial, test_env, Sink, API_SECRET, BASE_DN,
    BIND_DN, CLIENT_SECRET, LDAP_PW,
};

const BEARER: &str = "Bearer 0123456789abcdef0123456789abcdef-api";

/// A Go stand-in: one request per connection, `answer` writes the bytes.
struct FakeGo {
    addr: String,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

type Answerer = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

fn read_request(c: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let mut want: Option<usize> = None;
    loop {
        if want.is_none() {
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let n: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map(|v| v.trim().parse().unwrap())
                    .unwrap_or(0);
                want = Some(end + 4 + n);
            }
        }
        if want.is_some_and(|w| buf.len() >= w) {
            return buf;
        }
        match c.read(&mut chunk) {
            Ok(0) | Err(_) => return buf,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

impl FakeGo {
    fn start(answer: Answerer) -> FakeGo {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { return };
                let answer = answer.clone();
                let s = s.clone();
                std::thread::spawn(move || {
                    let req = read_request(&mut c);
                    let out = answer(&req);
                    s.lock().unwrap().push(req);
                    let _ = c.write_all(&out);
                });
            }
        });
        FakeGo { addr, seen }
    }
}

/// A Keycloak that records every request line and answers 500.
fn recording_keycloak() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let c2 = calls.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            let req = read_request(&mut c);
            let line = String::from_utf8_lossy(&req)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            c2.lock().unwrap().push(line);
            let _ = c.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    (format!("http://{addr}"), calls)
}

/// The shadow's backends and its lines.
struct Rig {
    fp: Arc<FakePki>,
    _ldap: FakeLdap,
    keycloak_calls: Arc<Mutex<Vec<String>>>,
    lines: Arc<Mutex<Vec<String>>>,
    logs: Sink,
    env: HashMap<String, Vec<u8>>,
    dir: std::path::PathBuf,
    /// The shadow's observation budget.
    budget: usize,
}

impl Drop for Rig {
    fn drop(&mut self) {
        enroll::gocompat::log::set_output(None);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Rig {
    fn new() -> Rig {
        let rt = runtime();
        let fp = FakePki::new();
        let vault = fp.serve(rt);
        let ldap = FakeLdap::tcp(
            Mode::Directory {
                bind_dn: BIND_DN.as_bytes().to_vec(),
                bind_pw: LDAP_PW.as_bytes().to_vec(),
                base: BASE_DN.as_bytes().to_vec(),
            },
            Duration::from_secs(30),
        );
        let dir = scratch("shadow");
        let mut env = test_env(&dir, &vault, &ldap.addr);
        let (kc, keycloak_calls) = recording_keycloak();
        env.insert("KEYCLOAK_URL".into(), kc.into_bytes());
        Rig {
            fp,
            _ldap: ldap,
            keycloak_calls,
            lines: Arc::new(Mutex::new(Vec::new())),
            logs: Sink(Arc::new(Mutex::new(Vec::new()))),
            env,
            dir,
            budget: shadow::tee::DEFAULT_BUDGET,
        }
    }

    fn config(&self) -> config::Config {
        let get = |k: &str| self.env.get(k).cloned();
        config::load(&get, &config::read_file).unwrap().0
    }

    /// The shadow in front of `upstream` (public, oidc, api).
    fn shadow(&self, upstream: [&str; 3]) -> Running {
        let lines = self.lines.clone();
        let opts = Options {
            listen: shadow::LISTENERS
                .iter()
                .map(|l| (*l, "127.0.0.1:0".to_string()))
                .collect(),
            upstream: shadow::LISTENERS
                .iter()
                .zip(upstream)
                .map(|(l, u)| (*l, u.to_string()))
                .collect(),
            sink: Arc::new(move |l: &str| lines.lock().unwrap().push(l.to_string())),
            rust_log: Some(Box::new(self.logs.clone())),
            tuning: Tuning::go(),
            budget: self.budget,
            upstream_local_ok: true,
        };
        let cfg = self.config();
        runtime().block_on(shadow::start(cfg, opts)).unwrap()
    }

    fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    fn diffs(&self) -> Vec<String> {
        self.lines()
            .into_iter()
            .filter(|l| l.starts_with("SHADOW-DIFF "))
            .collect()
    }

    fn logs(&self) -> String {
        String::from_utf8_lossy(&self.logs.0.lock().unwrap()).into_owned()
    }
}

fn addr(r: &Running, l: Listener) -> String {
    r.addrs
        .iter()
        .find(|(x, _)| *x == l)
        .map(|(_, a)| a.to_string())
        .unwrap()
}

/// Waits until `n` requests were compared.
fn settle(r: &Running, n: u64) {
    let start = Instant::now();
    while r.compared.load(Ordering::SeqCst) < n {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "compared {} of {n}",
            r.compared.load(Ordering::SeqCst)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn b64(b: &[u8]) -> String {
    enroll::gocompat::base64::url_nopad_encode(b)
}

fn rfc3339(t: SystemTime) -> String {
    enroll::gocompat::gotime::format_rfc3339(enroll::gocompat::gotime::Time::from_system_time(t))
}

// ---------------------------------------------------------------- 1

/// The client gets exactly the upstream's bytes: odd header case and
/// order, repeated headers, chunk extensions, trailers, a reason phrase
/// of its own; a second answer on a kept-alive connection; and a 502 with
/// one `shadow: upstream unreachable` line (no diff line) when Go is gone.
#[test]
fn shadow_returns_upstream_answer() {
    let _g = serial();
    let rig = Rig::new();
    const ODD: &[u8] = b"HTTP/1.1 418 Short And Stout\r\nx-b: 2\r\nX-A:  1 \r\nX-Dup: a\r\nX-Dup: b\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;ext=1\r\nde\r\n0\r\nTrailer-X: t\r\n\r\n";
    let go = FakeGo::start(Arc::new(|_| ODD.to_vec()));
    let r = rig.shadow([&go.addr, &go.addr, &go.addr]);
    for l in shadow::LISTENERS {
        let req = request("GET", "/healthz", "", &[]);
        let got = exchange(&addr(&r, l), &req);
        assert_eq!(got, ODD, "{l:?}");
    }
    // Exactly the client's bytes reached Go.
    assert!(go
        .seen
        .lock()
        .unwrap()
        .iter()
        .all(|s| s.as_slice() == request("GET", "/healthz", "", &[]).as_slice()));
    settle(&r, 3);
    // Keep-alive: two answers on one connection, byte for byte.
    const KA: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n";
    let ka = TcpListener::bind("127.0.0.1:0").unwrap();
    let ka_addr = ka.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut c, _) = ka.accept().unwrap();
        for _ in 0..2 {
            read_request(&mut c);
            c.write_all(KA).unwrap();
        }
    });
    let r2 = rig.shadow([&ka_addr, &ka_addr, &ka_addr]);
    let mut c = TcpStream::connect(addr(&r2, Listener::Public)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let get = b"GET /healthz HTTP/1.1\r\nHost: enroll.example.org\r\n\r\n";
    for _ in 0..2 {
        c.write_all(get).unwrap();
        let mut got = vec![0u8; KA.len()];
        c.read_exact(&mut got).unwrap();
        assert_eq!(got, KA);
    }
    drop(c);
    settle(&r2, 2);
    // Go unreachable: 502, one line, no diff.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap().to_string();
    drop(dead);
    let before = rig.diffs().len();
    let r3 = rig.shadow([&dead_addr, &dead_addr, &dead_addr]);
    let got = exchange(
        &addr(&r3, Listener::Api),
        &request("GET", "/internal/ssh-ca", "", &[]),
    );
    assert_eq!(got, shadow::tee::UNREACHABLE);
    assert!(rig
        .lines()
        .iter()
        .any(|l| l.starts_with("shadow: upstream unreachable")));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(rig.diffs().len(), before);
}

// ---------------------------------------------------------------- 2

/// Every mutating endpoint driven with the bearer and plausible bodies:
/// the fake Vault sees only reads and the AppRole login, the recording
/// Keycloak sees nothing, and Rust did get as far as the backend.
#[test]
fn shadow_never_calls_a_mutating_backend() {
    let _g = serial();
    let rig = Rig::new();
    let token = b64(&[7u8; 32]);
    let cookie = b64(&[9u8; 32]);
    let exp = rfc3339(SystemTime::now() + Duration::from_secs(72 * 3600));
    let (t2, c2) = (token.clone(), cookie.clone());
    let go = FakeGo::start(Arc::new(move |req: &[u8]| {
        let line = String::from_utf8_lossy(req)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        if line.starts_with("POST /internal/invites ") {
            let body = format!(
                "{{\"expires_at\":\"{exp}\",\"url\":\"https://enroll.example.org/invite/{t2}\"}}\n"
            );
            format!("HTTP/1.1 201 Created\r\nCache-Control: no-store\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
        } else if line.starts_with(&format!("POST /invite/{t2} ")) {
            format!("HTTP/1.1 303 See Other\r\nLocation: https://auth.example.org/oauth2/start\r\nSet-Cookie: portcullis_invite={c2}; Path=/invite/; Max-Age=600; HttpOnly; Secure; SameSite=Lax\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 3\r\nConnection: close\r\n\r\n{}\n".to_vec()
        }
    }));
    let r = rig.shadow([&go.addr, &go.addr, &go.addr]);
    let api = addr(&r, Listener::Api);
    let public = addr(&r, Listener::Public);
    let auth = [
        ("Authorization", BEARER),
        ("Content-Type", "application/json"),
    ];
    let reached_before = shadow::backend::reached();
    let csr = support::pki::csr_pem("alice", &support::pki::key());
    let node_csr = support::pki::csr_pem("node-1", &support::pki::key());
    let calls: Vec<(&str, &str, String)> = vec![
        ("POST", "/internal/browser-certificates", r#"{"user":"alice","days":5,"max_days":30,"max_active":20}"#.into()),
        ("POST", "/internal/yubikey-certificates", serde_json::json!({"user": "alice", "csr": csr}).to_string()),
        ("POST", "/internal/yubikey-certificates/renew", serde_json::json!({"user": "alice", "csr": csr}).to_string()),
        ("POST", "/internal/certificates/revoke", r#"{"user":"alice","serial":"01:02"}"#.into()),
        ("PUT", "/internal/ssh-roles/hg-web", r#"{"principals":["u:alice@web"],"extensions":"permit-pty","source_address":null,"max_ttl_s":3600}"#.into()),
        ("DELETE", "/internal/ssh-roles/hg-web", String::new()),
        ("POST", "/internal/ssh-certificates", r#"{"user":"alice","host_group":"web","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBVf5dN5gBnmS0GyRr2uPkdxW+2o8Lmcz5YvnrC3G4o0","principals":["u:alice@web"],"valid_seconds":28800,"extensions":["permit-pty"],"key_id":"pc:alice:web:0123456789abcdef"}"#.into()),
        ("POST", "/internal/ssh-host-certificates", r#"{"host_group":"web","host_id":"h1","public_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBVf5dN5gBnmS0GyRr2uPkdxW+2o8Lmcz5YvnrC3G4o0","hostnames":["h1.example.org"],"valid_seconds":3600}"#.into()),
        ("POST", "/internal/nodes/sign", serde_json::json!({"node": "node-1", "csr": node_csr}).to_string()),
        ("POST", "/internal/nodes/revoke", r#"{"serial":"01:02"}"#.into()),
        ("POST", "/internal/invites", r#"{"username":"bob"}"#.into()),
    ];
    for (m, p, b) in &calls {
        exchange(&api, &request(m, p, b, &auth));
    }
    // The invite Go made, redeemed: Rust adopts the token and Go's
    // Keycloak outcome, and never calls Keycloak.
    settle(&r, calls.len() as u64);
    exchange(
        &public,
        &request(
            "POST",
            &format!("/invite/{token}"),
            "",
            &[
                ("X-Forwarded-For", "203.0.113.7"),
                ("Sec-Fetch-Site", "same-origin"),
            ],
        ),
    );
    settle(&r, calls.len() as u64 + 1);
    let writes: Vec<String> = rig
        .fp
        .calls()
        .into_iter()
        // The fake records `GET ?list=true` as LIST and never the login.
        .filter(|c| !c.starts_with("GET ") && !c.starts_with("LIST "))
        .collect();
    assert!(writes.is_empty(), "mutating Vault calls: {writes:?}");
    assert!(
        rig.keycloak_calls.lock().unwrap().is_empty(),
        "Keycloak calls: {:?}",
        rig.keycloak_calls.lock().unwrap()
    );
    let reached = shadow::backend::reached() - reached_before;
    assert!(reached >= 2, "Rust reached the backend {reached} times");
    // The redeem was adopted: Rust's answer is Go's 303 (no diff for it).
    let lines = rig.diffs();
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("\"endpoint\":\"POST /invite/<token>\"")),
        "{lines:?}"
    );
    // A validate-only route whose check Rust passed agrees with Go's
    // success: no allow-side line for the browser certificate.
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("/internal/browser-certificates") && l.contains("allow-side")),
        "{lines:?}"
    );
}

// ---------------------------------------------------------------- 3

fn sha_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Planted `RDSECRET` tokens, cookies, codes, bearers and bodies, Go's
/// answers made to differ from Rust's: the diff lines hold the redacted
/// endpoint, statuses, header names and keyed hashes only — never a
/// planted value, nor a plain sha256 of one — and so do Rust's own lines.
#[test]
fn shadow_diff_line_has_no_secrets() {
    let _g = serial();
    let rig = Rig::new();
    let go = FakeGo::start(Arc::new(|_| {
        let body = "{\"access_token\":\"RDSECRET-access\",\"secret\":\"RDSECRET-body\"}\n";
        format!("HTTP/1.1 200 OK\r\nSet-Cookie: portcullis_invite=RDSECRET-cookie; Path=/invite/\r\nLocation: https://auth.example.org/cb?code=RDSECRET-code&state=x\r\nX-Token: RDSECRET-header\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
    }));
    let r = rig.shadow([&go.addr, &go.addr, &go.addr]);
    let public = addr(&r, Listener::Public);
    let oidc = addr(&r, Listener::Oidc);
    let api = addr(&r, Listener::Api);
    let xff = ("X-Forwarded-For", "203.0.113.9");
    exchange(
        &public,
        &request("GET", "/invite/RDSECRET-token-in-the-path", "", &[xff]),
    );
    exchange(
        &public,
        &request("POST", "/invite/RDSECRET-token-in-the-path", "", &[xff]),
    );
    exchange(
        &public,
        &request(
            "GET",
            "/invite/authorize?code=RDSECRET-q&state=RDSECRET-state",
            "",
            &[xff, ("Cookie", "portcullis_invite=RDSECRET-cookie")],
        ),
    );
    exchange(
        &oidc,
        &request(
            "POST",
            "/oidc/token",
            "grant_type=authorization_code&code=RDSECRET-code&client_secret=RDSECRET-client",
            &[("Content-Type", "application/x-www-form-urlencoded")],
        ),
    );
    exchange(
        &api,
        &request(
            "GET",
            "/internal/certificates?user=RDSECRET-q",
            "",
            &[("Authorization", "Bearer RDSECRET-bearer")],
        ),
    );
    exchange(
        &api,
        &request(
            "POST",
            "/internal/yubikey-certificates",
            r#"{"user":"alice","csr":"-----BEGIN CERTIFICATE REQUEST-----RDSECRET-csr"}"#,
            &[("Authorization", BEARER)],
        ),
    );
    exchange(&api, &request("GET", "/RDSECRET-unrouted", "", &[]));
    settle(&r, 7);
    let diffs = rig.diffs();
    assert!(diffs.len() >= 6, "{diffs:?}");
    let planted = [
        "RDSECRET-access",
        "RDSECRET-body",
        "RDSECRET-cookie",
        "RDSECRET-code",
        "RDSECRET-header",
        "RDSECRET-token-in-the-path",
        "RDSECRET-q",
        "RDSECRET-state",
        "RDSECRET-client",
        "RDSECRET-bearer",
        "RDSECRET-csr",
        "RDSECRET-unrouted",
    ];
    let everything = format!("{}\n{}", rig.lines().join("\n"), rig.logs());
    assert!(!everything.contains("RDSECRET"), "{everything}");
    assert!(!everything.contains(API_SECRET) && !everything.contains(CLIENT_SECRET));
    // No plain sha256 of a planted value, a header value or a body.
    let mut forms: Vec<String> = planted.iter().map(|p| sha_hex(p.as_bytes())).collect();
    for s in go.seen.lock().unwrap().iter() {
        forms.push(sha_hex(s));
    }
    forms.push(sha_hex(
        b"{\"access_token\":\"RDSECRET-access\",\"secret\":\"RDSECRET-body\"}\n",
    ));
    forms.push(sha_hex(b"portcullis_invite=RDSECRET-cookie; Path=/invite/"));
    for f in &forms {
        assert!(
            !everything.contains(f.as_str()),
            "a plain sha256 in the lines"
        );
    }
    // Each line: endpoint placeholders, statuses, classes; JSON.
    for d in &diffs {
        let v: serde_json::Value =
            serde_json::from_str(d.strip_prefix("SHADOW-DIFF ").unwrap()).unwrap();
        assert!(v["go_status"].is_u64() && v["rust_status"].is_u64(), "{d}");
        assert!(v["replay_lag_ms"].is_u64(), "{d}");
        assert!(["allow-side", "deny-side"].contains(&v["class"].as_str().unwrap()));
    }
    let eps: Vec<String> = diffs
        .iter()
        .map(|d| {
            let v: serde_json::Value =
                serde_json::from_str(d.strip_prefix("SHADOW-DIFF ").unwrap()).unwrap();
            v["endpoint"].as_str().unwrap().to_string()
        })
        .collect();
    for want in [
        "GET /invite/<token>",
        "POST /invite/<token>",
        "GET /invite/authorize",
        "POST /oidc/token",
        "GET /internal/certificates",
        "GET <unrouted>",
    ] {
        assert!(eps.iter().any(|e| e == want), "{want} in {eps:?}");
    }
    // Go allowed (200) where Rust refused: allow-side.
    assert!(diffs.iter().all(|d| d.contains("\"class\":\"allow-side\"")));
}

// ---------------------------------------------------------------- 4

/// The Keycloak actions of the Go stand-in: always done.
struct Done;

impl RequireActions for Done {
    fn require_passkey<'a>(&'a self, _u: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>> {
        Box::pin(async { Ok(()) })
    }
    fn require_totp<'a>(&'a self, _u: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>> {
        Box::pin(async { Ok(()) })
    }
}

fn query_value(loc: &str, k: &str) -> String {
    let q = loc.split_once('?').unwrap().1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{k}=")))
        .unwrap()
        .to_string()
}

/// One invite flow, create → show → redeem → authorize → token (and the
/// JWKS), through the shadow in front of a Go stand-in (the port's own
/// server with its own key, RNG and a Keycloak that always succeeds):
/// Rust adopts Go's token (it holds the invite under it, with Go's
/// expiry), cookie and code, and every answer matches (no diff line).
#[test]
fn shadow_invite_flow_adopts_and_agrees() {
    let _g = serial();
    let rig = Rig::new();
    let rt = runtime();
    // The Go stand-in.
    let go_state = server::start_state_with(
        rig.config(),
        Tuning::go(),
        Some(Overrides {
            crypto: Arc::new(RustCrypto::generate().unwrap()),
            actions: Arc::new(Done),
        }),
    )
    .unwrap();
    let ls = rt.block_on(async {
        let b = || server::bind("127.0.0.1:0").unwrap();
        Listeners {
            public: b(),
            oidc: b(),
            api: b(),
            local: b(),
        }
    });
    let ga = |t: &tokio::net::TcpListener| t.local_addr().unwrap().to_string();
    let (gp, go_, gapi) = (ga(&ls.public), ga(&ls.oidc), ga(&ls.api));
    let st = go_state.clone();
    rt.block_on(async move {
        server::serve_with(st, ls);
    });
    let r = rig.shadow([&gp, &go_, &gapi]);
    let public = addr(&r, Listener::Public);
    let oidc = addr(&r, Listener::Oidc);
    let api = addr(&r, Listener::Api);
    let xff = ("X-Forwarded-For", "203.0.113.20");
    let same = ("Sec-Fetch-Site", "same-origin");

    // create
    let c = parse(&exchange(
        &api,
        &request(
            "POST",
            "/internal/invites",
            r#"{"username":"bob"}"#,
            &[
                ("Authorization", BEARER),
                ("Content-Type", "application/json"),
            ],
        ),
    ));
    assert_eq!(c.code, 201, "{}", c.body_str());
    let v: serde_json::Value = serde_json::from_slice(&c.body).unwrap();
    let url = v["url"].as_str().unwrap();
    let token = url.rsplit('/').next().unwrap().to_string();
    settle(&r, 1);
    // Rust holds the invite under Go's token, with Go's expiry.
    let inv = r
        .state
        .invite()
        .peek(token.as_bytes())
        .expect("adopted token");
    assert_eq!(rfc3339(inv.expires), v["expires_at"].as_str().unwrap());
    assert!(go_state.invite().peek(token.as_bytes()).is_some());

    // show
    let s = parse(&exchange(
        &public,
        &request("GET", &format!("/invite/{token}"), "", &[xff]),
    ));
    assert_eq!(s.code, 200);
    // redeem
    let d = parse(&exchange(
        &public,
        &request("POST", &format!("/invite/{token}"), "", &[xff, same]),
    ));
    assert_eq!(d.code, 303, "{}", d.body_str());
    let set = String::from_utf8_lossy(d.header("Set-Cookie").unwrap()).into_owned();
    let cookie = set
        .strip_prefix("portcullis_invite=")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    // authorize
    let verifier = "a-verifier-of-at-least-43-characters-0123456789";
    let challenge = b64(&Sha256::digest(verifier.as_bytes()));
    let redirect = String::from_utf8(r.state.invite().redirect_uri()).unwrap();
    let redirect = redirect.as_str();
    let enc =
        |s: &str| String::from_utf8(enroll::gocompat::url::query_escape(s.as_bytes())).unwrap();
    let q = format!(
        "client_id=keycloak&redirect_uri={}&response_type=code&state=st1&code_challenge={challenge}&code_challenge_method=S256&nonce=n1",
        enc(redirect)
    );
    let cookie_hdr = format!("portcullis_invite={cookie}");
    let a = parse(&exchange(
        &public,
        &request(
            "GET",
            &format!("/invite/authorize?{q}"),
            "",
            &[xff, ("Cookie", cookie_hdr.as_str())],
        ),
    ));
    assert_eq!(a.code, 302, "{}", a.body_str());
    let loc = String::from_utf8_lossy(a.header("Location").unwrap()).into_owned();
    let code = query_value(&loc, "code");
    // token
    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={verifier}&client_id=keycloak&client_secret={}",
        enc(redirect),
        enc(CLIENT_SECRET)
    );
    let t = parse(&exchange(
        &oidc,
        &request(
            "POST",
            "/oidc/token",
            &form,
            &[("Content-Type", "application/x-www-form-urlencoded")],
        ),
    ));
    assert_eq!(t.code, 200, "{}", t.body_str());
    // jwks
    let j = parse(&exchange(&oidc, &request("GET", "/oidc/jwks", "", &[])));
    assert_eq!(j.code, 200);
    // A used token again: both refuse alike.
    let again = parse(&exchange(
        &public,
        &request("POST", &format!("/invite/{token}"), "", &[xff, same]),
    ));
    assert_eq!(again.code, 404);
    settle(&r, 7);
    // Every step compared, none differs.
    assert_eq!(
        rig.diffs(),
        Vec::<String>::new(),
        "lines: {:?}",
        rig.lines()
    );
    // The redemption and the code went through Rust's own state (adopted):
    // nothing is left of them in either.
    assert!(r.state.invite().peek(token.as_bytes()).is_none());
    assert!(r
        .state
        .invite()
        .with_state(|s| s.redemptions.is_empty() && s.codes.is_empty()));
}

// ---------------------------------------------------------------- 5

/// Waits until the observation holds no bytes (the worker drained).
fn drained(r: &Running) {
    let start = Instant::now();
    while r.budget.held() != 0 {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "still held: {}",
            r.budget.held()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A request or an answer over its cap is never buffered: it is counted
/// "not compared" (one `shadow:` line, no request data), the observation
/// holds a few KiB at most, and the client still gets Go's exact bytes.
#[test]
fn shadow_oversize_is_not_buffered() {
    let _g = serial();
    let rig = Rig::new();
    const ANS: &[u8] =
        b"HTTP/1.1 413 Request Entity Too Large\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbig\n";
    let go = FakeGo::start(Arc::new(|_| ANS.to_vec()));
    let r = rig.shadow([&go.addr, &go.addr, &go.addr]);
    // One byte over: head + body > REQ_CAP.
    let body = "RDSECRET".repeat(shadow::tee::REQ_CAP / 8 + 1);
    let got = exchange(
        &addr(&r, Listener::Api),
        &request(
            "PUT",
            "/internal/ssh-roles/hg-web",
            &body,
            &[
                ("Authorization", BEARER),
                ("Content-Type", "application/json"),
            ],
        ),
    );
    assert_eq!(got, ANS);
    assert!(go.seen.lock().unwrap()[0].len() > shadow::tee::REQ_CAP);
    assert_eq!(r.budget.counts().oversize, 1);
    assert!(r.budget.peak() < 64 << 10, "peak {}", r.budget.peak());
    drained(&r);

    // An answer over RESP_CAP: forwarded whole, not compared.
    let big = vec![b'x'; shadow::tee::RESP_CAP];
    let mut ans = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        big.len()
    )
    .into_bytes();
    ans.extend_from_slice(&big);
    let ans = Arc::new(ans);
    let a2 = ans.clone();
    let go2 = FakeGo::start(Arc::new(move |_| a2.to_vec()));
    let r2 = rig.shadow([&go2.addr, &go2.addr, &go2.addr]);
    let got = exchange(
        &addr(&r2, Listener::Api),
        &request("GET", "/internal/ssh-ca", "", &[]),
    );
    assert!(got == *ans, "{} bytes", got.len());
    assert_eq!(r2.budget.counts().oversize, 1);
    assert!(r2.budget.peak() < 64 << 10, "peak {}", r2.budget.peak());
    drained(&r2);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(r.compared.load(Ordering::SeqCst), 0);
    assert_eq!(r2.compared.load(Ordering::SeqCst), 0);
    assert!(rig.diffs().is_empty(), "{:?}", rig.diffs());
    let lines = rig.lines();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("shadow: not compared: a request or answer over the size caps")),
        "{lines:?}"
    );
    assert!(!lines.join("\n").contains("RDSECRET"));
}

/// 64 clients at once, each with a 400 KiB body, through a 1 MiB budget:
/// the held bytes never pass the budget (sampled, and the peak gauge),
/// observations over it are dropped and counted, every client gets Go's
/// exact answer, and none waits much longer than it does without the
/// shadow.
#[test]
fn shadow_flood_stays_within_budget() {
    let _g = serial();
    let mut rig = Rig::new();
    rig.budget = 1 << 20;
    const ANS: &[u8] = b"HTTP/1.1 204 No Content\r\nX-Go: 1\r\nConnection: close\r\n\r\n";
    let go = FakeGo::start(Arc::new(|_| ANS.to_vec()));
    let body = Arc::new("x".repeat(400 << 10));
    let flood = |target: String| -> Duration {
        let threads: Vec<_> = (0..64)
            .map(|i| {
                let target = target.clone();
                let body = body.clone();
                std::thread::spawn(move || {
                    let t = Instant::now();
                    let got = exchange(
                        &target,
                        &request(
                            "PUT",
                            &format!("/internal/ssh-roles/hg-{i}"),
                            &body,
                            &[("Content-Type", "application/json")],
                        ),
                    );
                    assert_eq!(got, ANS);
                    t.elapsed()
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .max()
            .unwrap()
    };
    let direct = flood(go.addr.clone());
    let r = rig.shadow([&go.addr, &go.addr, &go.addr]);
    let b = r.budget.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let s2 = stop.clone();
    let sampler = std::thread::spawn(move || {
        let mut most = 0;
        while !s2.load(Ordering::SeqCst) {
            most = most.max(b.held());
            std::thread::sleep(Duration::from_micros(200));
        }
        most
    });
    let shadowed = flood(addr(&r, Listener::Api));
    stop.store(true, Ordering::SeqCst);
    let sampled = sampler.join().unwrap();
    assert!(sampled <= 1 << 20, "sampled {sampled}");
    assert!(r.budget.peak() <= 1 << 20, "peak {}", r.budget.peak());
    assert!(
        r.budget.peak() > 400 << 10,
        "the flood never filled the budget"
    );
    let c = r.budget.counts();
    assert!(c.over_budget > 0, "{c:?}");
    assert!(
        shadowed < direct + Duration::from_secs(2),
        "slowest client {shadowed:?} through the shadow, {direct:?} direct"
    );
    drained(&r);
    assert!(rig
        .lines()
        .iter()
        .any(|l| l.starts_with("shadow: not compared: the memory budget is full")));
}

// ---------------------------------------------------------------- 6

/// ~200K tiny header lines inside Go's 1 MiB head: the client gets Go's
/// exact bytes, the observation holds about one copy of the request (no
/// per-line copies: the framing scan copies nothing), and every lease is
/// given back.
#[test]
fn shadow_many_tiny_headers_stay_bounded() {
    let _g = serial();
    let rig = Rig::new();
    const ANS: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n431 Request Header Fields Too Large";
    let go = FakeGo::start(Arc::new(|_| ANS.to_vec()));
    let r = rig.shadow([&go.addr, &go.addr, &go.addr]);
    let mut req = b"GET /healthz HTTP/1.1\r\nHost: enroll.example.org\r\n".to_vec();
    while req.len() < (1 << 20) - 8 {
        req.extend_from_slice(b"a:\r\n");
    }
    req.extend_from_slice(b"\r\n");
    assert!((req.len() - 50) / 4 > 200_000);
    let got = exchange(&addr(&r, Listener::Public), &req);
    assert_eq!(got, ANS);
    assert_eq!(go.seen.lock().unwrap()[0], req);
    settle(&r, 1);
    drained(&r);
    assert!(
        r.budget.peak() <= shadow::tee::REQ_CAP + (64 << 10),
        "peak {}",
        r.budget.peak()
    );
    assert_eq!(r.budget.counts().unframed, 0);
}

/// Go answers 413 after 10 KiB of a 1 MiB body and closes: the client
/// still reads the whole 413 (no reset), because the shadow reads and
/// drops the rest of the body for a while after Go's end (Go's
/// closeWriteAndWait).
#[test]
fn shadow_early_answer_reaches_client() {
    let _g = serial();
    let rig = Rig::new();
    const ANS: &[u8] = b"HTTP/1.1 413 Request Entity Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n413 Request Entity Too Large";
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let go = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while buf.len() < 10 << 10 {
                    match c.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = c.write_all(ANS);
                // Closed with the body's rest unread: a reset to the shadow.
            });
        }
    });
    let r = rig.shadow([&go, &go, &go]);
    for _ in 0..5 {
        let mut c = TcpStream::connect(addr(&r, Listener::Api)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut w = c.try_clone().unwrap();
        let writer = std::thread::spawn(move || {
            let body = vec![b'x'; 1 << 20];
            let mut req = format!(
                "PUT /internal/ssh-roles/hg-a HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            req.extend_from_slice(&body);
            let _ = w.write_all(&req);
        });
        // The client reads late, as a busy one does: a reset arriving
        // first would throw the 413 away.
        std::thread::sleep(Duration::from_millis(200));
        let mut got = Vec::new();
        c.read_to_end(&mut got).expect("the 413 without a reset");
        assert_eq!(got, ANS);
        writer.join().unwrap();
    }
}

/// Two requests in one write: Go gets exactly those bytes, the client
/// exactly Go's two answers, and both pairs are compared.
#[test]
fn shadow_pipelined_requests_are_both_compared() {
    let _g = serial();
    let rig = Rig::new();
    const ANS: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 3\r\n\r\nok\n";
    let a = b"GET /healthz HTTP/1.1\r\nHost: enroll.example.org\r\n\r\n";
    let b = b"GET /healthz HTTP/1.1\r\nHost: enroll.example.org\r\nX-Second: 1\r\n\r\n";
    let mut both = a.to_vec();
    both.extend_from_slice(b);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let go = l.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let want = both.len();
    std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while buf.len() < want {
            match c.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        *s2.lock().unwrap() = buf;
        let mut out = ANS.to_vec();
        out.extend_from_slice(ANS);
        c.write_all(&out).unwrap();
    });
    let r = rig.shadow([&go, &go, &go]);
    let before = r.compared.load(Ordering::SeqCst);
    let mut c = TcpStream::connect(addr(&r, Listener::Public)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c.write_all(&both).unwrap();
    let mut got = vec![0u8; ANS.len() * 2];
    c.read_exact(&mut got).unwrap();
    assert_eq!(&got[..ANS.len()], ANS);
    assert_eq!(&got[ANS.len()..], ANS);
    assert_eq!(*seen.lock().unwrap(), both);
    drop(c);
    settle(&r, before + 2);
    let n = r.budget.counts();
    assert_eq!((n.unframed, n.over_budget, n.queue_full), (0, 0, 0));
}

/// A client that half-closes after its request still gets Go's whole
/// answer, and Go sees the client's end.
#[test]
fn shadow_half_close_gets_whole_answer() {
    let _g = serial();
    let rig = Rig::new();
    const ANS: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n";
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let go = l.local_addr().unwrap().to_string();
    let saw_eof = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let e2 = saw_eof.clone();
    std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).unwrap();
        e2.store(true, Ordering::SeqCst);
        // Answered after the client's end, slowly.
        for part in ANS.chunks(5) {
            c.write_all(part).unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let r = rig.shadow([&go, &go, &go]);
    let mut c = TcpStream::connect(addr(&r, Listener::Public)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c.write_all(b"GET /healthz HTTP/1.1\r\nHost: enroll.example.org\r\n\r\n")
        .unwrap();
    c.shutdown(std::net::Shutdown::Write).unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap();
    assert_eq!(got, ANS);
    assert!(saw_eof.load(Ordering::SeqCst));
}
