//! vault_transcript_vectors: enroll's Vault client and AppRole login
//! replayed on Go's own transcripts (tests/vectors/vault_transcript.json,
//! oracle_vault_test.go `generateVaultTranscript`). "calls": one client
//! per case against the recording server, its ops in order; every request
//! must reach the socket byte for byte as vault/api v1.23.0's did (head
//! and body), with the same number of connections, and every result must
//! be the same secret (each api.Secret field), error text and
//! ResponseError status. "auth": VaultAuth over the AppRole files, a
//! clock and the same server, its log lines included.
//!
//! Plus the Go tests of vault_auth_test.go: the token is cached and
//! renewed inside the 5-minute margin, a 403 logs in once more, a missing
//! secret-id file has no fallback, and VAULT_TOKEN is never read.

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
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enroll::gocompat::json::{self, DecodeOpts, Decoder, Value as GoValue};
use enroll::vault::{Secret, Token, Vault, VaultError};
use enroll::vault_auth::{Clock, VaultAuth};
use serde_json::{json, Value};
use support::fake_vault::{Answer, FakeVault};

/// The log output is process-wide: tests that log take this lock.
static LOG: Mutex<()> = Mutex::new(());

#[derive(Clone, Default)]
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

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/vault_transcript.json");
    serde_json::from_slice(&fs::read(&path).expect("read vault_transcript.json")).expect("parse")
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap_or("")).expect("hex")
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// vtNorm: every field of the secret, maps / slices / auth as
/// json.Marshal's bytes.
fn norm(s: &Option<Secret>) -> Value {
    match s {
        Some(s) => norm_ref(s),
        None => Value::Null,
    }
}

fn norm_ref(s: &Secret) -> Value {
    let wrap = s.wrap_info.as_ref().map(|w| {
        json!({
            "token": h(w.token.as_bytes()), "accessor": h(w.accessor.as_bytes()), "ttl": w.ttl,
            "creation_unix": w.creation_time.0.unix, "creation_nsec": w.creation_time.0.nsec,
            "creation_offset": w.creation_time.0.offset, "creation_path": h(w.creation_path.as_bytes()),
            "wrapped_accessor": h(w.wrapped_accessor.as_bytes()),
        })
    });
    json!({
        "request_id": h(s.request_id.as_bytes()),
        "lease_id": h(s.lease_id.as_bytes()),
        "lease_duration": s.lease_duration,
        "renewable": s.renewable,
        "data": h(&json::marshal(&s.data)),
        "warnings": h(&json::marshal(&s.warnings)),
        "auth": h(&json::marshal(&s.auth)),
        "mount_type": h(s.mount_type.as_bytes()),
        "wrap_info": wrap.unwrap_or(Value::Null),
    })
}

fn result_json(r: &Result<Option<Secret>, VaultError>, scrub: &dyn Fn(&[u8]) -> Vec<u8>) -> Value {
    match r {
        Ok(s) => json!({"secret": norm(s), "err": "", "is_err": false, "status": 0}),
        Err(e) => json!({
            // A 404 write / delete with data: Go returns the secret too.
            "secret": e.secret().map(norm_ref).unwrap_or(Value::Null),
            "err": h(&scrub(e.text_bytes())),
            "is_err": true,
            "status": e.status(),
        }),
    }
}

fn want_result(r: &Value) -> Value {
    json!({"secret": r["secret"], "err": r["err"], "is_err": r["is_err"], "status": r["status"]})
}

fn answers(c: &Value) -> Vec<Answer> {
    c["answers"]
        .as_array()
        .map(|a| a.iter().map(Answer::from_json).collect())
        .unwrap_or_default()
}

fn settle(c: &Value) -> Duration {
    let total: u64 = answers(c)
        .iter()
        .flat_map(|a| a.segs.iter().map(|s| s.0))
        .sum();
    Duration::from_millis(total + 20)
}

fn requests_json(reqs: &[support::fake_vault::Recorded]) -> Vec<Value> {
    reqs.iter()
        .map(|r| json!({"head": h(&r.head), "body": h(&r.body)}))
        .collect()
}

async fn run_call(c: &Value, bad: &mut Vec<String>) {
    let name = c["name"].as_str().unwrap();
    let srv = FakeVault::start(answers(c)).await;
    let addr = c["addr"]
        .as_str()
        .unwrap()
        .replace("$HOSTPORT", &srv.hostport)
        .replace("$PORT", &srv.port);
    let scrub = |b: &[u8]| srv.scrub(b);
    let mut results = Vec::new();
    let mut nce = String::new();
    match Vault::new(&addr) {
        Err(e) => nce = h(&scrub(e.text_bytes())),
        Ok(v) => {
            let tok = Token::new(unhex(&c["token"]));
            for op in c["ops"].as_array().unwrap() {
                let deadline = match op["deadline_ms"].as_u64().unwrap_or(0) {
                    0 => None,
                    ms => Some(tokio::time::Instant::now() + Duration::from_millis(ms)),
                };
                let p = unhex(&op["path"]);
                let r = match op["op"].as_str().unwrap() {
                    "read" => v.read(&tok, &p, deadline).await,
                    "list" => v.list(&tok, &p, deadline).await,
                    "delete" => v.delete(&tok, &p, deadline).await,
                    "write" => {
                        let text = op["data"].as_str().unwrap();
                        let data: GoValue = Decoder::new(text.as_bytes(), DecodeOpts::default())
                            .decode_into()
                            .unwrap();
                        v.write(&tok, &p, &data, deadline).await
                    }
                    o => panic!("{name}: op {o}"),
                };
                results.push(result_json(&r, &scrub));
            }
        }
    }
    // No error text, Go's or Rust's, ever carries the marker (the
    // accepted redirect-userinfo case below is the one place it is sent).
    for r in results
        .iter()
        .chain(c["results"].as_array().unwrap().iter())
    {
        if hex::decode(r["err"].as_str().unwrap_or(""))
            .unwrap()
            .windows(MARKER.len())
            .any(|w| w == MARKER)
        {
            bad.push(format!("{name}: an error text carries the marker"));
        }
    }
    let want_nce = c["new_client_err"].as_str().unwrap();
    if nce != want_nce {
        bad.push(format!(
            "{name}: new_client_err {:?}, want {:?}",
            String::from_utf8_lossy(&hex::decode(&nce).unwrap()),
            String::from_utf8_lossy(&hex::decode(want_nce).unwrap())
        ));
    }
    let want: Vec<Value> = c["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(want_result)
        .collect();
    if results != want {
        bad.push(format!(
            "{name}: results\n  got  {results:?}\n  want {want:?}"
        ));
    }
    let (reqs, conns, problems, _) = srv.finish(settle(c)).await;
    for p in problems {
        bad.push(format!("{name}: server: {p}"));
    }
    let got_reqs = requests_json(&reqs);
    if Value::Array(got_reqs.clone()) != c["requests"] {
        bad.push(format!(
            "{name}: requests\n  got  {:?}\n  want {:?}",
            reqs.iter()
                .map(|r| String::from_utf8_lossy(&r.head).into_owned())
                .collect::<Vec<_>>(),
            c["requests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| String::from_utf8_lossy(&unhex(&r["head"])).into_owned())
                .collect::<Vec<_>>()
        ));
    }
    if conns as u64 != c["connections"].as_u64().unwrap() {
        bad.push(format!(
            "{name}: connections {conns}, want {}",
            c["connections"]
        ));
    }
}

/// A clock the steps advance (Go's a.now).
fn test_clock(start: SystemTime) -> (Clock, Arc<Mutex<SystemTime>>) {
    let now = Arc::new(Mutex::new(start));
    let n = now.clone();
    let clock: Clock = Arc::new(move || *n.lock().unwrap());
    (clock, now)
}

/// The log lines written since the sink was emptied, without Go's
/// date / time prefix.
fn take_logs(sink: &Sink) -> Vec<Vec<u8>> {
    let mut b = sink.0.lock().unwrap();
    let out = b
        .split(|&c| c == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| l.get(20..).unwrap_or_default().to_vec())
        .collect();
    b.clear();
    out
}

fn sign_data() -> std::collections::BTreeMap<String, String> {
    [("csr".to_string(), "csr".to_string())]
        .into_iter()
        .collect()
}

/// rawSign: one signing call through VaultAuth::do_op.
async fn raw_sign(a: &VaultAuth) -> Result<(), VaultError> {
    let data = sign_data();
    a.do_op(async |v: &Vault, t: &Token| {
        v.write(t, b"pki_int/sign/client-cert", &data, None)
            .await
            .map(|_| ())
    })
    .await
}

async fn run_auth(c: &Value, root: &Path, i: usize, sink: &Sink, bad: &mut Vec<String>) {
    let name = c["name"].as_str().unwrap();
    let srv = FakeVault::start(answers(c)).await;
    let dir = root.join(format!("auth-{i}"));
    fs::create_dir_all(&dir).unwrap();
    let role = dir.join("role-id");
    let secret = dir.join("secret-id");
    for (p, k) in [(&role, "role_id"), (&secret, "secret_id")] {
        if let Some(v) = c[k].as_str() {
            fs::write(p, hex::decode(v).unwrap()).unwrap();
        }
    }
    let d = dir.to_str().unwrap().to_string();
    let (clock, now) = test_clock(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    let a = VaultAuth::new(
        &format!("http://{}", srv.hostport),
        c["mount"].as_str().unwrap(),
        role.to_str().unwrap(),
        secret.to_str().unwrap(),
        clock,
    );
    let sub = |b: &[u8]| -> Vec<u8> {
        let s = srv.scrub(b);
        // $DIR after $HOSTPORT, as the oracle.
        let mut out = Vec::new();
        let mut j = 0;
        while j < s.len() {
            if s[j..].starts_with(d.as_bytes()) {
                out.extend_from_slice(b"$DIR");
                j += d.len();
            } else {
                out.push(s[j]);
                j += 1;
            }
        }
        out
    };
    let mut results = Vec::new();
    take_logs(sink);
    for st in c["steps"].as_array().unwrap() {
        let (err, token) = match st["op"].as_str().unwrap() {
            "advance" => {
                let mut n = now.lock().unwrap();
                *n += Duration::from_secs(st["seconds"].as_u64().unwrap());
                (None, String::new())
            }
            "client" | "client_force" => match a.client(st["op"] == "client_force").await {
                Ok((_, t)) => (None, h(t.expose())),
                Err(e) => (Some(e), String::new()),
            },
            "do" => (raw_sign(&a).await.err(), String::new()),
            o => panic!("{name}: step {o}"),
        };
        let logs: Vec<String> = take_logs(sink).iter().map(|l| h(&sub(l))).collect();
        results.push(json!({
            "err": err.as_ref().map(|e| h(&sub(e.text_bytes()))).unwrap_or_default(),
            "is_err": err.is_some(),
            "token": token,
            "logs": logs,
        }));
    }
    let want: Vec<Value> = c["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| json!({"err": r["err"], "is_err": r["is_err"], "token": r["token"], "logs": r["logs"]}))
        .collect();
    if results != want {
        bad.push(format!(
            "{name}: results\n  got  {results:?}\n  want {want:?}"
        ));
    }
    let (reqs, conns, problems, used) = srv.finish(Duration::from_millis(20)).await;
    for p in problems {
        bad.push(format!("{name}: server: {p}"));
    }
    let n_answers = c["answers"].as_array().map(Vec::len).unwrap_or(0);
    if used != n_answers {
        bad.push(format!("{name}: {used} of {n_answers} answers used"));
    }
    if Value::Array(requests_json(&reqs)) != c["requests"] {
        bad.push(format!(
            "{name}: requests\n  got  {:?}\n  want {:?}",
            reqs.iter()
                .map(|r| String::from_utf8_lossy(&r.head).into_owned())
                .collect::<Vec<_>>(),
            c["requests"]
        ));
    }
    if conns as u64 != c["connections"].as_u64().unwrap() {
        bad.push(format!(
            "{name}: connections {conns}, want {}",
            c["connections"]
        ));
    }
}

#[test]
fn vault_transcript_vectors() {
    let _g = LOG.lock().unwrap_or_else(|p| p.into_inner());
    let v = vectors();
    assert_eq!(v["token_refresh_margin_s"], "300");
    let calls = v["calls"].as_array().unwrap();
    let auth = v["auth"].as_array().unwrap();
    assert!(calls.len() >= 300, "only {} call vectors", calls.len());
    assert!(auth.len() >= 25, "only {} auth vectors", auth.len());
    let root = std::env::temp_dir().join(format!("enroll-vault-{}", std::process::id()));
    let sink = Sink::default();
    enroll::gocompat::log::set_output(Some(Box::new(sink.clone())));
    let mut bad = Vec::new();
    let rt = rt();
    rt.block_on(async {
        for c in calls {
            run_call(c, &mut bad).await;
        }
        for (i, c) in auth.iter().enumerate() {
            run_auth(c, &root, i, &sink, &mut bad).await;
        }
    });
    enroll::gocompat::log::set_output(None);
    let _ = fs::remove_dir_all(&root);
    if !bad.is_empty() {
        let n = bad.len();
        bad.truncate(40);
        panic!("{n} vault_transcript mismatches:\n{}", bad.join("\n"));
    }
}

/// Response header lines with a CR left at a line edge
/// (tests/vectors/vault_header_trim.json, go1.27.5 + vault/api v1.23.0):
/// textproto's `trim` strips SP and HT only, so Go refuses each with
/// `malformed MIME header line` and vault/api reports the transport
/// error; the well-formed controls are read by both, a CR inside a key
/// or value is refused by both. Fixed vectors, never regenerated.
#[test]
fn vault_header_trim_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/vault_header_trim.json");
    let v: Value =
        serde_json::from_slice(&fs::read(&path).expect("read vault_header_trim.json")).unwrap();
    let calls = v["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 28, "vault_header_trim cases");
    let mut bad = Vec::new();
    // The vault error is the transport's wrapping of ReadResponse's.
    for c in calls {
        let name = c["name"].as_str().unwrap();
        let rr = unhex(&c["read_response"]["err"]);
        let r = &c["results"][0];
        let err = unhex(&r["err"]);
        let consistent = if rr.is_empty() {
            c["read_response"]["status"] == 200 && r["is_err"] == false
        } else {
            r["is_err"] == true && err.ends_with(&rr)
        };
        if !consistent {
            bad.push(format!("{name}: the vector's two Go outcomes disagree"));
        }
    }
    let rt = rt();
    rt.block_on(async {
        for c in calls {
            run_call(c, &mut bad).await;
        }
    });
    if !bad.is_empty() {
        panic!(
            "{} vault_header_trim mismatches:\n{}",
            bad.len(),
            bad.join("\n")
        );
    }
}

/// The marker a refused or accepted case's secret carries.
const MARKER: &[u8] = b"RDSECRET";

/// The recorded deny-side differences (tests/vectors/accepted/).
#[test]
fn vault_accepted_differences() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/accepted/vault_transcript.json");
    let v: Value = serde_json::from_slice(&fs::read(&path).expect("read accepted")).expect("parse");
    let cases = v["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    let mut bad = Vec::new();
    rt().block_on(async {
        for c in cases {
            let name = c["name"].as_str().unwrap();
            assert_eq!(c["go_allows"], false, "{name}: only deny-side classes");
            let srv = FakeVault::start(answers(c)).await;
            let addr = c["addr"]
                .as_str()
                .unwrap()
                .replace("$HOSTPORT", &srv.hostport);
            let v = Vault::new(&addr).unwrap();
            let tok = Token::new(c["token"].as_str().unwrap().as_bytes().to_vec());
            let r = v
                .read(&tok, c["path"].as_str().unwrap().as_bytes(), None)
                .await;
            let rust: Vec<String> = match &r {
                Ok(_) => vec![String::new()],
                Err(e) => {
                    if u64::from(e.status()) != c["status"].as_u64().unwrap() {
                        bad.push(format!("{name}: status {}", e.status()));
                    }
                    vec![String::from_utf8_lossy(&srv.scrub(e.text_bytes())).into_owned()]
                }
            };
            let want: Vec<String> = c["rust"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap().to_owned())
                .collect();
            if rust != want {
                bad.push(format!("{name}: rust {rust:?}, want {want:?}"));
            }
            if rust.iter().any(|t| t.contains("RDSECRET")) {
                bad.push(format!("{name}: a Rust text carries the marker"));
            }
            let go: Vec<&str> = c["go"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap())
                .collect();
            if go == want.iter().map(String::as_str).collect::<Vec<_>>() {
                bad.push(format!(
                    "{name}: recorded as a difference but Go's text is the same"
                ));
            }
            let (reqs, conns, problems, _) = srv.finish(settle(c)).await;
            for p in problems {
                bad.push(format!("{name}: server: {p}"));
            }
            let got: Vec<String> = reqs
                .iter()
                .map(|r| {
                    String::from_utf8_lossy(&r.head).into_owned()
                        + &String::from_utf8_lossy(&r.body)
                })
                .collect();
            let want_reqs: Vec<String> = c["requests"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap().to_owned())
                .collect();
            if got != want_reqs {
                bad.push(format!(
                    "{name}: requests\n  got  {got:?}\n  want {want_reqs:?}"
                ));
            }
            if conns as u64 != c["connections"].as_u64().unwrap() {
                bad.push(format!("{name}: connections {conns}"));
            }
        }
    });
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A response whose gzip body fails to decompress gives its connection up
/// (Go's gzipReader error closes the body's connection); a good one is
/// pooled and the next request reuses it.
#[test]
fn vault_failed_gunzip_is_not_pooled() {
    use flate2::{write::GzEncoder, Compression};
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(br#"{"data":{"k":"v"}}"#).unwrap();
    let good = enc.finish().unwrap();
    let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        .to_vec();
    let gz = |body: &[u8]| {
        let mut a = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        a.extend_from_slice(body);
        Answer {
            segs: vec![(0, a)],
            close: false,
        }
    };
    let next = Answer {
        segs: vec![(0, ok)],
        close: false,
    };
    let mut corrupt = good.clone();
    let mid = corrupt.len() / 2;
    corrupt[mid] ^= 0xff;
    let trailer = corrupt.len() - 8;
    corrupt[trailer] ^= 0xff;
    rt().block_on(async {
        for (body, fails, want_conns) in [(good, false, 1), (corrupt, true, 2)] {
            let srv = FakeVault::start(vec![gz(&body), next.clone()]).await;
            let v = Vault::new(&format!("http://{}", srv.hostport)).unwrap();
            let tok = Token::new(b"s.enroll-fixture-token".to_vec());
            let first = v.read(&tok, b"a", None).await;
            assert_eq!(
                first.is_err(),
                fails,
                "first read {:?}",
                first.err().map(|e| e.text_bytes().to_vec())
            );
            assert!(v.read(&tok, b"b", None).await.is_ok());
            let (reqs, conns, problems, _) = srv.finish(Duration::from_millis(50)).await;
            assert!(problems.is_empty(), "{problems:?}");
            assert_eq!(reqs.len(), 2);
            assert_eq!(conns, want_conns, "corrupt gzip {fails}");
        }
    });
}

/// An expired deadline sends nothing (Go's Transport.roundTrip checks
/// ctx.Done() before writing), not even on a pooled connection, whose
/// write used to go out before the timer was polled (gocompat fix,
/// mcp-gate Task 11 fix round 1). The error is Go's deadline.
#[test]
fn vault_expired_deadline_sends_nothing() {
    let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        .to_vec();
    let next = Answer {
        segs: vec![(0, ok)],
        close: false,
    };
    rt().block_on(async {
        let srv = FakeVault::start(vec![next.clone(), next.clone(), next]).await;
        let v = Vault::new(&format!("http://{}", srv.hostport)).unwrap();
        let tok = Token::new(b"s.enroll-fixture-token".to_vec());
        assert!(v.read(&tok, b"a", None).await.is_ok());
        let past = tokio::time::Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let data = String::from("v");
        let w = v.write(&tok, b"b", &data, Some(past)).await;
        let e = w.expect_err("an expired write");
        assert_eq!(
            e.ctx_err(),
            Some(enroll::vault::CtxErr::Deadline),
            "{:?}",
            e.text_bytes()
        );
        let d = v.delete(&tok, b"c", Some(past)).await;
        assert!(d.is_err());
        let (reqs, conns, problems, _) = srv.finish(Duration::from_millis(50)).await;
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(reqs.len(), 1, "an expired request reached Vault");
        assert_eq!(conns, 1);
    });
}

// ---- vault_auth_test.go

/// The Go tests' fakeVault: AppRole login issues numbered tokens; the
/// signing path accepts only the current one.
struct GoFake {
    addr: String,
    logins: Arc<Mutex<u32>>,
    current: Arc<Mutex<String>>,
    task: tokio::task::JoinHandle<()>,
}

impl GoFake {
    async fn start(ttl: i64) -> GoFake {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", ln.local_addr().unwrap());
        let logins = Arc::new(Mutex::new(0u32));
        let current = Arc::new(Mutex::new(String::new()));
        let (l2, c2) = (logins.clone(), current.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ln.accept().await else {
                    return;
                };
                let (l3, c3) = (l2.clone(), c2.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let Some(he) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            let mut chunk = [0u8; 4096];
                            match s.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..he + 4]).into_owned();
                        let lower = head.to_ascii_lowercase();
                        let cl = lower
                            .split("\r\n")
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        while buf.len() < he + 4 + cl {
                            let mut chunk = [0u8; 4096];
                            match s.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let body: Vec<u8> = buf.drain(..he + 4 + cl).skip(he + 4).collect();
                        let path = head.split(' ').nth(1).unwrap_or_default().to_string();
                        let token = lower
                            .split("\r\n")
                            .find_map(|l| l.strip_prefix("x-vault-token:"))
                            .map(|v| v.trim().to_string())
                            .unwrap_or_default();
                        let (status, out) = match path.as_str() {
                            "/v1/auth/approle/login" => {
                                let b: serde_json::Value =
                                    serde_json::from_slice(&body).unwrap_or_default();
                                if b["role_id"] != "role-1" || b["secret_id"] != "secret-1" {
                                    (
                                        400,
                                        r#"{"errors":["invalid role or secret ID"]}"#.to_string(),
                                    )
                                } else {
                                    let mut n = l3.lock().unwrap();
                                    *n += 1;
                                    let tok = format!("tok-{n}");
                                    *c3.lock().unwrap() = tok.clone();
                                    (
                                        200,
                                        format!(
                                            r#"{{"auth":{{"client_token":"{tok}","lease_duration":{ttl},"renewable":true}}}}"#
                                        ),
                                    )
                                }
                            }
                            "/v1/pki_int/sign/client-cert" => {
                                if token != *c3.lock().unwrap() {
                                    (403, r#"{"errors":["permission denied"]}"#.to_string())
                                } else {
                                    (
                                        200,
                                        r#"{"data":{"certificate":"x","serial_number":"01:02"}}"#
                                            .to_string(),
                                    )
                                }
                            }
                            _ => (404, String::new()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{out}",
                            out.len()
                        );
                        if s.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        GoFake {
            addr,
            logins,
            current,
            task,
        }
    }
}

/// setup: the role-id / secret-id files, the clock at 1_700_000_000.
fn setup(fake: &GoFake, dir: &Path) -> (VaultAuth, Arc<Mutex<SystemTime>>) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("role-id"), b"role-1\n").unwrap();
    fs::write(dir.join("secret-id"), b"secret-1").unwrap();
    let (clock, now) = test_clock(UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    let a = VaultAuth::new(
        &fake.addr,
        "approle",
        dir.join("role-id").to_str().unwrap(),
        dir.join("secret-id").to_str().unwrap(),
        clock,
    );
    (a, now)
}

fn tmp(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("enroll-vault-{name}-{}", std::process::id()))
}

#[test]
fn vault_auth_caches_token_and_relogs_before_expiry() {
    let _g = LOG.lock().unwrap_or_else(|p| p.into_inner());
    rt().block_on(async {
        let fake = GoFake::start(3600).await;
        let dir = tmp("cache");
        let (a, now) = setup(&fake, &dir);
        for i in 0..3 {
            raw_sign(&a)
                .await
                .unwrap_or_else(|e| panic!("sign {i}: {e}"));
        }
        assert_eq!(*fake.logins.lock().unwrap(), 1, "token should be cached");
        *now.lock().unwrap() += Duration::from_secs(56 * 60); // inside the margin
        raw_sign(&a).await.unwrap();
        assert_eq!(*fake.logins.lock().unwrap(), 2, "re-login before expiry");
        fake.task.abort();
        let _ = fs::remove_dir_all(&dir);
    });
}

#[test]
fn vault_auth_retries_on_forbidden() {
    let _g = LOG.lock().unwrap_or_else(|p| p.into_inner());
    rt().block_on(async {
        let fake = GoFake::start(3600).await;
        let dir = tmp("forbidden");
        let (a, _) = setup(&fake, &dir);
        raw_sign(&a).await.unwrap();
        *fake.current.lock().unwrap() = "revoked-elsewhere".to_string();
        raw_sign(&a)
            .await
            .unwrap_or_else(|e| panic!("sign after revocation: {e}"));
        assert_eq!(*fake.logins.lock().unwrap(), 2);
        fake.task.abort();
        let _ = fs::remove_dir_all(&dir);
    });
}

#[test]
fn vault_auth_no_credentials_no_fallback() {
    let _g = LOG.lock().unwrap_or_else(|p| p.into_inner());
    rt().block_on(async {
        let fake = GoFake::start(3600).await;
        let dir = tmp("nocreds");
        let (a, _) = setup(&fake, &dir);
        fs::remove_file(dir.join("secret-id")).unwrap();
        let err = raw_sign(&a).await.expect_err("want secret-id error");
        assert!(err.text().contains("secret-id"), "got {err}");
        assert_eq!(*fake.logins.lock().unwrap(), 0);
        fake.task.abort();
        let _ = fs::remove_dir_all(&dir);
    });
}

/// TestVaultClientIgnoresEnvToken: VAULT_TOKEN in the environment is
/// never used. The port reads no environment at all (D13): a client
/// starts without a token, and the request it sends carries none. The
/// check runs in a child process of this test binary that starts with
/// VAULT_TOKEN set (no `set_var` in a threaded test process).
#[test]
fn vault_client_ignores_env_token() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "vault_client_ignores_env_token_child",
            "--ignored",
            "--nocapture",
        ])
        .env("VAULT_TOKEN", "myroot")
        .env("ENROLL_ENV_TOKEN_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child: {stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The child of `vault_client_ignores_env_token` (runs only there).
#[test]
#[ignore = "run by vault_client_ignores_env_token in a child process"]
fn vault_client_ignores_env_token_child() {
    if std::env::var("ENROLL_ENV_TOKEN_CHILD").as_deref() != Ok("1") {
        return; // only meaningful as the parent's child
    }
    assert_eq!(std::env::var("VAULT_TOKEN").as_deref(), Ok("myroot"));
    rt().block_on(async {
        let srv = FakeVault::start(vec![Answer {
            segs: vec![(0, b"HTTP/1.1 204 No Content\r\n\r\n".to_vec())],
            close: false,
        }])
        .await;
        let v = Vault::new(&format!("http://{}", srv.hostport)).unwrap();
        let r = v.read(&Token::empty(), b"a", None).await;
        assert!(matches!(r, Ok(None)), "{r:?}");
        let (reqs, _, _, _) = srv.finish(Duration::from_millis(20)).await;
        let head = String::from_utf8_lossy(&reqs[0].head).to_ascii_lowercase();
        assert!(!head.contains("x-vault-token"), "{head}");
        assert!(!head.contains("myroot"), "{head}");
    });
}

/// The token cache follows Go up to 24 h (lease ≤ 0 is Go's one hour) and
/// holds a longer lease for 24 h; a lease whose nanoseconds overflow int64
/// (Go's `time.Duration(lease) * time.Second` wraps there) caches the
/// token for no time: the next use logs in again, nothing panics (PORTING
/// "Task 17", cache timing).
#[test]
fn vault_auth_overflowing_lease_refetches_next_use() {
    let _g = LOG.lock().unwrap_or_else(|p| p.into_inner());
    rt().block_on(async {
        // (lease_duration, seconds the clock moves after the first sign,
        // logins after the second). A token is renewed 5 min before it
        // ends; the cache holds at most 24 h (TOKEN_CACHE_MAX, not Go).
        let day: i64 = 86_400;
        let secs = |s: i64| Duration::from_secs(u64::try_from(s).unwrap());
        for (lease, after, want) in [
            (3600, 3299, 1), // Go below the cap
            (3600, 3300, 2),
            (0, 3299, 1), // Go's one hour
            (0, 3300, 2),
            (-1, 3300, 2),
            (day, day - 301, 1), // exactly 24 h: Go's
            (day, day - 300, 2),
            (day + 1, day - 301, 1), // 24 h + 1 s: capped at 24 h
            (day + 1, day - 300, 2),
            (9_223_372_036, day - 301, 1), // the last lease that fits
            (9_223_372_036, day - 300, 2), // (~292 years in Go): 24 h
            (9_223_372_037, 0, 2),         // the first that overflows
            (i64::MAX, 0, 2),
        ] {
            let fake = GoFake::start(lease).await;
            let dir = tmp(&format!("lease{lease}-{after}"));
            let (a, now) = setup(&fake, &dir);
            raw_sign(&a)
                .await
                .unwrap_or_else(|e| panic!("lease {lease}, first sign: {e}"));
            let t = *now.lock().unwrap();
            *now.lock().unwrap() = t + secs(after);
            raw_sign(&a)
                .await
                .unwrap_or_else(|e| panic!("lease {lease}, second sign: {e}"));
            assert_eq!(
                *fake.logins.lock().unwrap(),
                want,
                "lease {lease}, +{after} s: logins"
            );
            fake.task.abort();
            let _ = fs::remove_dir_all(&dir);
        }
    });
}
