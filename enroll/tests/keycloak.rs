//! keycloak_transcript_vectors: enroll's Keycloak client (`RequirePasskey`,
//! `RequireTotp`, the token cache) replayed on Go's own transcripts
//! (tests/vectors/keycloak_transcript.json, oracle_keycloak_test.go
//! `generateKeycloakTranscript`, gocloak v14.0.4 over resty v2.17.2).
//! One client per case against the recording server (the oracle's
//! `vtServer`, support/fake_vault.rs), a fake clock moved by each op,
//! the secret file as the case says; every request must reach the socket
//! byte for byte as Go's did (head and body), over the same number of
//! connections, and every result must be the same error text (or the
//! same recovered panic). Differences are only the pinned ones in
//! tests/vectors/accepted/keycloak_transcript.json.
//!
//! Plus the Go tests of keycloak_test.go (`fakeKeycloak`): the action is
//! added once with only id + requiredActions, the token is cached, the
//! username matches exactly, a wrong secret fails without the secret in
//! the error, a missing secret file fails, and CONFIGURE_TOTP is added
//! after the passkey action.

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

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enroll::keycloak::{Keycloak, KeycloakError, PASSKEY_ACTION};
use enroll::vault_auth::Clock;
use serde_json::{json, Value};
use support::fake_vault::{Answer, FakeVault};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_KC_SECRET: &str = "0123456789abcdef0123456789abcdef-kc";

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "enroll-kc-{}-{tag}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

// ---- keycloak_test.go's fakeKeycloak

#[derive(Default)]
struct FakeState {
    tokens: usize,
    /// The token answer's expires_in (None: 300).
    expires_in: Option<i64>,
    actions: Vec<String>,
    puts: Vec<serde_json::Map<String, Value>>,
    got_query: String,
    problems: Vec<String>,
}

struct FakeKeycloak {
    url: String,
    st: Arc<Mutex<FakeState>>,
}

async fn fake_keycloak(actions: &[&str]) -> FakeKeycloak {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", ln.local_addr().unwrap());
    let st = Arc::new(Mutex::new(FakeState {
        actions: actions.iter().map(|s| s.to_string()).collect(),
        ..FakeState::default()
    }));
    let s2 = st.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = ln.accept().await {
            tokio::spawn(fake_conn(c, s2.clone()));
        }
    });
    FakeKeycloak { url, st }
}

fn unescape_query(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_get(q: &str, key: &str) -> String {
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| unescape_query(k) == key)
        .map(|(_, v)| unescape_query(v))
        .unwrap_or_default()
}

/// The handler of fakeKeycloak, one HTTP/1.1 connection (keep-alive).
async fn fake_conn(mut c: TcpStream, st: Arc<Mutex<FakeState>>) {
    let mut buf = Vec::new();
    loop {
        let end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let mut chunk = [0u8; 4096];
            match c.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end);
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or_default().to_string();
        let mut parts = first.split(' ');
        let method = parts.next().unwrap_or_default().to_string();
        let target = parts.next().unwrap_or_default().to_string();
        let mut headers = Vec::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let hdr = |k: &str| {
            headers
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let cl: usize = hdr("content-length").parse().unwrap_or(0);
        while buf.len() < cl {
            let mut chunk = [0u8; 4096];
            match c.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let body: Vec<u8> = buf.drain(..cl).collect();
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (target.clone(), String::new()),
        };
        let (status, out): (u16, Vec<u8>) = {
            let mut f = st.lock().unwrap();
            let auth = hdr("authorization");
            if method == "POST" && path == "/realms/portcullis/protocol/openid-connect/token" {
                let form = String::from_utf8_lossy(&body).into_owned();
                let (id, secret) = match auth.strip_prefix("Basic ") {
                    Some(b) => {
                        let dec =
                            enroll::gocompat::base64::std_decode(b.as_bytes()).unwrap_or_default();
                        let dec = String::from_utf8_lossy(&dec).into_owned();
                        let (i, s) = dec.split_once(':').unwrap_or_default();
                        (unescape_query(i), unescape_query(s))
                    }
                    None => (
                        query_get(&form, "client_id"),
                        query_get(&form, "client_secret"),
                    ),
                };
                if query_get(&form, "grant_type") != "client_credentials"
                    || id != "portcullis-enroll"
                    || secret != TEST_KC_SECRET
                {
                    (401, br#"{"error":"unauthorized_client"}"#.to_vec())
                } else {
                    f.tokens += 1;
                    let exp = f.expires_in.unwrap_or(300);
                    (
                        200,
                        format!(
                            r#"{{"access_token":"tok","expires_in":{exp},"token_type":"Bearer"}}"#
                        )
                        .into_bytes(),
                    )
                }
            } else if auth != "Bearer tok" {
                (401, Vec::new())
            } else if method == "GET" && path == "/admin/realms/portcullis/users" {
                f.got_query = query.clone();
                if query_get(&query, "username") == "bob" {
                    (200, br#"[{"id":"u1","username":"bob"}]"#.to_vec())
                } else {
                    (200, br#"[{"id":"u2","username":"bobby"}]"#.to_vec())
                }
            } else if method == "GET" && path == "/admin/realms/portcullis/users/u1" {
                let mut b = serde_json::to_vec(
                    &json!({"id": "u1", "username": "bob", "requiredActions": f.actions}),
                )
                .unwrap();
                b.push(b'\n');
                (200, b)
            } else if method == "PUT" && path == "/admin/realms/portcullis/users/u1" {
                let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let m = v.as_object().cloned().unwrap_or_default();
                f.actions = m
                    .get("requiredActions")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                f.puts.push(m);
                (204, Vec::new())
            } else {
                f.problems.push(format!("unexpected {method} {target}"));
                (404, Vec::new())
            }
        };
        let reason = match status {
            200 => "OK",
            204 => "No Content",
            401 => "Unauthorized",
            _ => "Not Found",
        };
        let mut resp = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n");
        if status != 204 {
            resp.push_str(&format!("Content-Length: {}\r\n", out.len()));
        }
        resp.push_str("\r\n");
        let mut bytes = resp.into_bytes();
        bytes.extend_from_slice(&out);
        if c.write_all(&bytes).await.is_err() {
            return;
        }
    }
}

fn secret_file(dir: &Path, contents: &[u8]) -> PathBuf {
    let p = dir.join("secret");
    fs::write(&p, contents).unwrap();
    p
}

/// TestKeycloakRequirePasskey.
#[test]
fn keycloak_require_passkey() {
    rt().block_on(async {
        let f = fake_keycloak(&["VERIFY_EMAIL"]).await;
        let dir = tmpdir("passkey");
        let secret = secret_file(&dir, format!("{TEST_KC_SECRET}\n").as_bytes());
        let k = Keycloak::with_system_clock(
            format!("{}/", f.url).as_bytes(),
            b"portcullis",
            b"portcullis-enroll",
            secret,
        );
        k.require_passkey(b"bob").await.unwrap();
        {
            let s = f.st.lock().unwrap();
            assert!(
                s.got_query.contains("exact=true") && s.got_query.contains("username=bob"),
                "user search query {:?}",
                s.got_query
            );
            assert_eq!(s.puts.len(), 1, "PUTs: {:?}", s.puts);
            // Only id + requiredActions are sent (Keycloak keeps the rest).
            assert!(
                s.puts[0].len() == 2 && s.puts[0]["id"] == "u1",
                "PUT body {:?}",
                s.puts[0]
            );
            assert_eq!(
                s.actions.join(","),
                format!("VERIFY_EMAIL,{}", String::from_utf8_lossy(PASSKEY_ACTION))
            );
        }
        // Idempotent; the token is cached.
        k.require_passkey(b"bob").await.unwrap();
        {
            let s = f.st.lock().unwrap();
            assert!(
                s.puts.len() == 1 && s.tokens == 1,
                "second call: {} PUTs, {} tokens",
                s.puts.len(),
                s.tokens
            );
        }
        // Exact match only.
        assert!(
            k.require_passkey(b"bo").await.is_err(),
            "a different username matched"
        );
        assert!(f.st.lock().unwrap().problems.is_empty());
        let _ = fs::remove_dir_all(&dir);
    });
}

/// TestKeycloakBadSecret.
#[test]
fn keycloak_bad_secret() {
    rt().block_on(async {
        let f = fake_keycloak(&[]).await;
        let dir = tmpdir("bad");
        let secret = secret_file(&dir, "w".repeat(40).as_bytes());
        let k = Keycloak::with_system_clock(
            f.url.as_bytes(),
            b"portcullis",
            b"portcullis-enroll",
            secret.clone(),
        );
        let err = k.require_passkey(b"bob").await.expect_err("must fail");
        let text = String::from_utf8_lossy(&err.text()).into_owned();
        assert!(!text.contains("wwww"), "err = {text} (without the secret)");
        let mut missing = secret.into_os_string();
        missing.push(".missing");
        let k = Keycloak::with_system_clock(
            f.url.as_bytes(),
            b"portcullis",
            b"portcullis-enroll",
            PathBuf::from(missing),
        );
        assert!(
            k.require_passkey(b"bob").await.is_err(),
            "missing secret file accepted"
        );
        let _ = fs::remove_dir_all(&dir);
    });
}

/// TestKeycloakRequireTotp.
#[test]
fn keycloak_require_totp() {
    rt().block_on(async {
        let pa = String::from_utf8_lossy(PASSKEY_ACTION).into_owned();
        let f = fake_keycloak(&[pa.as_str()]).await;
        let dir = tmpdir("totp");
        let secret = secret_file(&dir, format!("{TEST_KC_SECRET}\n").as_bytes());
        let k = Keycloak::with_system_clock(
            f.url.as_bytes(),
            b"portcullis",
            b"portcullis-enroll",
            secret,
        );
        for _ in 0..2 {
            k.require_totp(b"bob").await.unwrap();
        }
        let s = f.st.lock().unwrap();
        assert!(
            s.actions.join(",") == format!("{pa},CONFIGURE_TOTP") && s.puts.len() == 1,
            "actions {:?}, {} PUTs",
            s.actions,
            s.puts.len()
        );
        let _ = fs::remove_dir_all(&dir);
    });
}

// ---- keycloak_transcript_vectors

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/keycloak_transcript.json");
    serde_json::from_slice(&fs::read(&path).expect("read keycloak_transcript.json")).expect("parse")
}

fn accepted() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors/accepted/keycloak_transcript.json");
    let v: Value = serde_json::from_slice(&fs::read(&path).expect("read accepted")).expect("parse");
    v["cases"].as_array().unwrap().clone()
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).expect("hex")
}

fn replace(b: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() {
        return b.to_vec();
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn dead_port() -> String {
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    ln.local_addr().unwrap().to_string()
}

/// One case as kcRun runs it: (results, requests, connections, problems).
async fn run_case(
    c: Value,
    clock0: SystemTime,
    root: PathBuf,
) -> (Value, Value, usize, Vec<String>) {
    let answers: Vec<Answer> = c["answers"]
        .as_array()
        .map(|a| a.iter().map(Answer::from_json).collect())
        .unwrap_or_default();
    let settle: u64 = answers
        .iter()
        .flat_map(|a| a.segs.iter().map(|s| s.0))
        .sum();
    let srv = FakeVault::start(answers).await;
    let mut base = c["base"]
        .as_str()
        .unwrap()
        .replace("$HOSTPORT", &srv.hostport)
        .replace("$PORT", &srv.port);
    let mut dead = String::new();
    if base.contains("$DEADPORT") {
        dead = dead_port();
        base = base.replace("$DEADPORT", &dead);
    }
    let dir = root.join(c["name"].as_str().unwrap());
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("keycloak-client-secret");
    match c["file"].as_str().unwrap() {
        "file" => fs::write(&path, unhex(&c["secret"])).unwrap(),
        "dir" => fs::create_dir(&path).unwrap(),
        "missing" => {}
        f => panic!("file {f:?}"),
    }
    let now = Arc::new(Mutex::new(clock0));
    let n2 = now.clone();
    let clock: Clock = Arc::new(move || *n2.lock().unwrap());
    let k = Keycloak::new(
        base.as_bytes(),
        b"portcullis",
        b"portcullis-enroll",
        path.clone(),
        clock,
    );
    let path_s = path.to_string_lossy().into_owned();
    let scrub = |b: &[u8]| {
        let b = srv.scrub(b);
        let b = replace(&b, path_s.as_bytes(), b"$SECRET");
        if dead.is_empty() {
            b
        } else {
            replace(&b, dead.as_bytes(), b"$DEADPORT")
        }
    };
    let mut results = Vec::new();
    for op in c["ops"].as_array().unwrap() {
        {
            let mut t = now.lock().unwrap();
            // kcRun: now.Add(time.Duration(op.AdvanceS) * time.Second), the
            // Duration product wrapping in int64 as Go's does.
            let d = op["advance_s"]
                .as_i64()
                .unwrap()
                .wrapping_mul(1_000_000_000);
            let mag = Duration::from_nanos(d.unsigned_abs());
            *t = if d >= 0 { *t + mag } else { *t - mag };
        }
        if op["set_secret"].as_bool().unwrap_or(false) {
            fs::write(&path, unhex(&op["secret"])).unwrap();
        }
        let user = unhex(&op["user"]);
        let r = match op["op"].as_str().unwrap() {
            "passkey" => k.require_passkey(&user).await,
            "totp" => k.require_totp(&user).await,
            o => panic!("op {o:?}"),
        };
        results.push(match r {
            Ok(()) => json!({"err": "", "is_err": false, "panic": ""}),
            Err(KeycloakError::NilUser) => json!({
                "err": "", "is_err": false,
                "panic": hex::encode(KeycloakError::NilUser.text()),
            }),
            Err(e) => json!({"err": hex::encode(scrub(&e.text())), "is_err": true, "panic": ""}),
        });
    }
    drop(k);
    let (reqs, conns, problems, _) = srv.finish(Duration::from_millis(settle + 20)).await;
    let reqs: Vec<Value> = reqs
        .iter()
        .map(|r| json!({"head": hex::encode(&r.head), "body": hex::encode(&r.body)}))
        .collect();
    (Value::Array(results), Value::Array(reqs), conns, problems)
}

#[test]
fn keycloak_transcript_vectors() {
    let v = vectors();
    let ns = v["clock_unix_ns"].as_u64().unwrap();
    let clock0 = UNIX_EPOCH + Duration::from_nanos(ns);
    let cases = v["cases"].as_array().unwrap().clone();
    assert!(cases.len() >= 200, "only {} cases", cases.len());
    let root = tmpdir("vectors");
    let rt = rt();
    let outs = rt.block_on(async {
        let sem = Arc::new(tokio::sync::Semaphore::new(32));
        let mut hs = Vec::new();
        for c in &cases {
            let c = c.clone();
            let root = root.clone();
            let sem = sem.clone();
            hs.push(tokio::spawn(async move {
                let _p = sem.acquire_owned().await.unwrap();
                run_case(c, clock0, root).await
            }));
        }
        let mut out = Vec::new();
        for h in hs {
            out.push(h.await.unwrap());
        }
        out
    });
    let _ = fs::remove_dir_all(&root);
    let accepted = accepted();
    let mut used = 0;
    let mut bad = Vec::new();
    let txt = |v: &Value| String::from_utf8_lossy(&unhex(v)).into_owned();
    for (c, (results, reqs, conns, problems)) in cases.iter().zip(outs) {
        let name = c["name"].as_str().unwrap();
        if let Some(a) = accepted.iter().find(|a| a["name"] == name) {
            used += 1;
            // Pinned: Go's results and Rust's, both exactly as recorded.
            let go: Vec<String> = c["results"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| format!("{}{}", txt(&r["err"]), txt(&r["panic"])))
                .collect();
            let rust: Vec<String> = results
                .as_array()
                .unwrap()
                .iter()
                .map(|r| format!("{}{}", txt(&r["err"]), txt(&r["panic"])))
                .collect();
            let want_go: Vec<String> = a["go"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().to_string())
                .collect();
            let want_rust: Vec<String> = a["rust"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().to_string())
                .collect();
            if go != want_go {
                bad.push(format!("{name}: accepted, Go's results changed: {go:?}"));
            }
            if rust != want_rust {
                bad.push(format!(
                    "{name}: accepted, Rust's results changed: {rust:?}"
                ));
            }
            let go_ok = c["results"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["is_err"] == false && r["panic"] == "");
            let rust_err = results
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["is_err"] == true);
            if a["go_allows"] == true {
                // Go goes on; Rust must fail closed.
                if !go_ok || !rust_err {
                    bad.push(format!(
                        "{name}: accepted go_allows, but Go ok={go_ok}, Rust err={rust_err}"
                    ));
                }
            } else {
                // A deny-side class: every op fails on both sides.
                let all_err = |v: &Value| v.as_array().unwrap().iter().all(|r| r["is_err"] == true);
                if !all_err(&c["results"]) || !all_err(&results) {
                    bad.push(format!(
                        "{name}: accepted deny-side, but not every op fails on both sides"
                    ));
                }
            }
            // Rust never sends more than Go did.
            let go_reqs = c["requests"].as_array().unwrap();
            let rs = reqs.as_array().unwrap();
            if rs.len() > go_reqs.len() || rs.iter().zip(go_reqs).any(|(a, b)| a != b) {
                bad.push(format!(
                    "{name}: accepted, Rust's requests aren't a prefix of Go's"
                ));
            }
            continue;
        }
        if !problems.is_empty() {
            bad.push(format!("{name}: server problems {problems:?}"));
        }
        if results != c["results"] {
            let show = |v: &Value| {
                v.as_array()
                    .unwrap()
                    .iter()
                    .map(|r| format!("[{}|{}]", txt(&r["err"]), txt(&r["panic"])))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            bad.push(format!(
                "{name}: results\n  got  {}\n  want {}",
                show(&results),
                show(&c["results"])
            ));
        }
        if reqs != c["requests"] {
            let show = |v: &Value| {
                v.as_array()
                    .unwrap()
                    .iter()
                    .map(|r| format!("{:?} + {:?}", txt(&r["head"]), txt(&r["body"])))
                    .collect::<Vec<_>>()
                    .join("\n      ")
            };
            bad.push(format!(
                "{name}: requests\n  got  {}\n  want {}",
                show(&reqs),
                show(&c["requests"])
            ));
        }
        if json!(conns) != c["connections"] {
            bad.push(format!(
                "{name}: connections {conns}, want {}",
                c["connections"]
            ));
        }
    }
    assert_eq!(
        used,
        accepted.len(),
        "an accepted case is not in the vectors"
    );
    if !bad.is_empty() {
        let n = bad.len();
        bad.truncate(60);
        panic!("{n} differences:\n{}", bad.join("\n"));
    }
}

/// An expires_in where Go's `time.Duration(ExpiresIn-15) * time.Second`
/// overflows (the subtraction or the multiplication) caches the token for
/// no time: the next use fetches a new one, nothing panics; a token that
/// would count for more than 24 h counts for 24 h; every other value is
/// Go's (PORTING "Task 17", cache timing).
#[test]
fn keycloak_overflowing_expires_in_refetches_next_use() {
    rt().block_on(async {
        // (expires_in, seconds the clock moves after the first call,
        // tokens after the second). The token counts until expires_in −
        // 15 s, at most 24 h (TOKEN_CACHE_MAX, not Go).
        let day: i64 = 86_400;
        let secs = |s: i64| Duration::from_secs(u64::try_from(s).unwrap());
        for (exp, after, want) in [
            (300, 284, 1), // Go below the cap
            (300, 285, 2),
            (day + 15, day - 1, 1), // exactly 24 h: Go's
            (day + 15, day, 2),
            (day + 16, day - 1, 1), // 24 h + 1 s: capped at 24 h
            (day + 16, day, 2),
            (9_223_372_036, day - 1, 1), // ~292 years in Go: 24 h
            (9_223_372_036, day, 2),
            (9_223_372_051, day - 1, 1), // the last that fits (× 1e9): 24 h
            (9_223_372_051, day, 2),
            (9_223_372_052, 0, 2), // the first that overflows
            (i64::MAX, 0, 2),
            (15, 0, 2),             // 0 s: already expired, as Go
            (-9_223_372_021, 0, 2), // the last negative that fits: expired
            (-9_223_372_022, 0, 2), // the first negative that overflows
            (i64::MIN, 0, 2),       // the subtraction overflows
        ] {
            let f = fake_keycloak(&[]).await;
            f.st.lock().unwrap().expires_in = Some(exp);
            let dir = tmpdir(&format!("exp{exp}-{after}"));
            let secret = secret_file(&dir, format!("{TEST_KC_SECRET}\n").as_bytes());
            let now = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_700_000_000)));
            let n = now.clone();
            let clock: Clock = Arc::new(move || *n.lock().unwrap());
            let k = Keycloak::new(
                format!("{}/", f.url).as_bytes(),
                b"portcullis",
                b"portcullis-enroll",
                secret,
                clock,
            );
            k.require_passkey(b"bob")
                .await
                .unwrap_or_else(|e| panic!("expires_in {exp}, first call: {e:?}"));
            let t = *now.lock().unwrap();
            *now.lock().unwrap() = t + secs(after);
            k.require_passkey(b"bob")
                .await
                .unwrap_or_else(|e| panic!("expires_in {exp}, second call: {e:?}"));
            assert_eq!(
                f.st.lock().unwrap().tokens,
                want,
                "expires_in {exp}, +{after} s: tokens"
            );
            let _ = fs::remove_dir_all(&dir);
        }
    });
}
