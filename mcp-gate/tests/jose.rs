#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! JOSE and the JWKS keyset (Task 7): the oracle's `jwks`, `jws`, `claims`
//! and `keyset` vectors (internal/authz/oracle_jose_test.go), the RSA
//! exponent bound, the single flight under a race, the real fetcher over a
//! local listener, and the RS256 timing loop (ignored; run by hand).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcp_gate::authz::keyset::{self, Answer, Fetch, KeySet};
use mcp_gate::jose::{self, Key};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio::time::Instant;

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/oracle")
}

fn load(name: &str) -> Value {
    let path = vectors().join(name);
    let raw = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_slice(&raw).expect("json")
}

/// The generator's segments: text or hex, repeated count times.
fn input(segs: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    for s in segs.as_array().expect("segments") {
        let one = match (s.get("text"), s.get("hex")) {
            (Some(t), None) => t.as_str().expect("text").as_bytes().to_vec(),
            (None, Some(h)) => hex::decode(h.as_str().expect("hex")).expect("hex"),
            _ => panic!("bad segment {s}"),
        };
        let n = s.get("count").and_then(Value::as_u64).unwrap_or(1).max(1);
        for _ in 0..n {
            out.extend_from_slice(&one);
        }
    }
    out
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_default()
}

/// big.Int.Text(16) of a big-endian magnitude.
fn big_hex(b: &[u8]) -> String {
    let h = hex::encode(b);
    let t = h.trim_start_matches('0');
    if t.is_empty() {
        "0".to_string()
    } else {
        t.to_string()
    }
}

/// joseDescribe: one kept key as the generator prints it.
fn describe(k: &jose::Jwk) -> Value {
    let mut o = serde_json::Map::new();
    o.insert("kid".into(), k.kid.clone().into());
    o.insert("use".into(), k.use_.clone().into());
    o.insert("alg".into(), k.alg.clone().into());
    o.insert("certs".into(), k.certs.into());
    match &k.key {
        Key::Rsa(r) => {
            o.insert("type".into(), "*rsa.PublicKey".into());
            o.insert("n".into(), big_hex(&r.n).into());
            if r.e != 0 {
                o.insert("e".into(), r.e.into());
            }
        }
        Key::Ec(e) => {
            o.insert("type".into(), "*ecdsa.PublicKey".into());
            o.insert("crv".into(), e.curve.name().into());
            o.insert("x".into(), hex::encode(&e.x).into());
            o.insert("y".into(), hex::encode(&e.y).into());
        }
        Key::Ed25519(x) => {
            o.insert("type".into(), "ed25519.PublicKey".into());
            o.insert("x".into(), hex::encode(x).into());
        }
        Key::MlDsa { params, bytes } => {
            o.insert("type".into(), "*mldsa.PublicKey".into());
            o.insert("crv".into(), params.name().into());
            o.insert("x".into(), hex::encode(Sha256::digest(bytes)).into());
        }
    }
    Value::Object(o)
}

/// joseFinds: for each first key of a kid, find(kid, RS256 / ES256).
fn finds(set: &jose::KeySet) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for k in set.keys() {
        if !seen.insert(k.kid.clone()) {
            continue;
        }
        for alg in ["RS256", "ES256"] {
            let idx = match set.find_index(&k.kid, alg) {
                Some(i) => i as i64,
                None => -1,
            };
            out.push(serde_json::json!({"kid": k.kid, "alg": alg, "index": idx}));
        }
    }
    out
}

#[test]
fn jwks_vectors() {
    let v = load("jwks.json");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() > 200);
    let pinned = jose_pins();
    let mut failed = Vec::new();
    for c in cases {
        let name = s(c, "name");
        let status = c["status"].as_u64().expect("status") as u16;
        let body = input(&c["body"]);
        let got = keyset::answer_to_keys(status, &body);
        if pinned.contains_key(name) {
            // R7: checked by jose_accepted_pins.
            continue;
        }
        let want_err = c.get("err").and_then(Value::as_str);
        match (&got, want_err) {
            (Err(e), Some(w)) if e == w => continue,
            (Err(e), _) => {
                failed.push(format!("{name}: got err {e:?}, want {want_err:?}"));
                continue;
            }
            (Ok(_), Some(w)) => {
                failed.push(format!("{name}: accepted, Go refused: {w}"));
                continue;
            }
            (Ok(_), None) => {}
        }
        let set = got.expect("ok");
        let keys: Vec<Value> = set.keys().iter().map(describe).collect();
        let want_keys = c.get("keys").cloned().unwrap_or(Value::Array(vec![]));
        if Value::Array(keys.clone()) != want_keys {
            failed.push(format!("{name}: keys {keys:?}\n want {want_keys}"));
        }
        let want_find = c.get("find").cloned().unwrap_or(Value::Array(vec![]));
        let got_find = Value::Array(finds(&set));
        if got_find != want_find {
            failed.push(format!("{name}: find {got_find}\n want {want_find}"));
        }
    }
    assert!(
        failed.is_empty(),
        "{} failures:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// The `tests/vectors/accepted/jose_*.json` pins by their jwks.json case.
fn jose_pins() -> BTreeMap<String, Value> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/accepted");
    let mut out = BTreeMap::new();
    for e in fs::read_dir(&dir).expect("accepted/") {
        let name = e.unwrap().file_name().into_string().unwrap();
        if !(name.starts_with("jose_") && name.ends_with(".json")) {
            continue;
        }
        let p: Value = serde_json::from_slice(&fs::read(dir.join(&name)).unwrap()).unwrap();
        let v = s(&p, "vector");
        let case = v
            .strip_prefix("mcp-gate/tests/vectors/oracle/jwks.json cases[name=")
            .and_then(|r| r.strip_suffix(']'))
            .unwrap_or_else(|| panic!("{name}: vector {v}"));
        assert_eq!(name, format!("jose_{case}.json"));
        out.insert(case.to_string(), p);
    }
    out
}

/// R7 (PORTING "Reviewed exceptions"): each pinned JWKS is Go's outcome
/// in the oracle and the empty set in Rust, never more keys than Go's.
#[test]
fn jose_accepted_pins() {
    let pins = jose_pins();
    assert_eq!(pins.len(), 3, "{:?}", pins.keys());
    let v = load("jwks.json");
    for (name, p) in &pins {
        let c = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| s(c, "name") == name)
            .unwrap_or_else(|| panic!("{name}: no case"));
        assert_eq!(p["class"], "R7");
        match s(&p["go"], "outcome") {
            "refused" => assert_eq!(c["err"], p["go"]["text"], "{name}"),
            "accepted" => {
                assert!(c.get("err").is_none_or(Value::is_null), "{name}");
                let kids: Vec<Value> = c["keys"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|k| k["kid"].clone())
                    .collect();
                assert_eq!(Value::Array(kids), p["go"]["keys"], "{name}");
            }
            o => panic!("{name}: outcome {o}"),
        }
        let status = c["status"].as_u64().unwrap() as u16;
        let set = keyset::answer_to_keys(status, &input(&c["body"])).expect("the empty set");
        assert_eq!(p["rust"]["kind"], "empty_set");
        assert!(set.keys().is_empty(), "{name}");
    }
}

/// A verify verdict as the generator writes it.
fn verdict(r: &Result<Vec<u8>, keyset::VerifyError>) -> Value {
    match r {
        Ok(p) => serde_json::json!({"payload": hex::encode(p)}),
        Err(e) => serde_json::json!({"err": e.text()}),
    }
}

/// joseCheckToken past VerifySignature: go-oidc's claims decode and the
/// issuer, then the gate's claims decode.
fn check_ok(issuer: &str, payload: &[u8]) -> bool {
    let Ok(id) = jose::id_token(payload) else {
        return false;
    };
    jose::check_issuer(issuer, &id.iss).is_ok() && jose::gate_claims(payload).is_ok()
}

// ---- the scripted fetcher (joseRT) ----

#[derive(Clone)]
struct Scripted {
    answers: Arc<Vec<Value>>,
    next: Arc<AtomicUsize>,
    fetches: Arc<Mutex<Vec<Value>>>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl Scripted {
    fn new(answers: Vec<Value>) -> Scripted {
        Scripted {
            answers: Arc::new(answers),
            next: Arc::new(AtomicUsize::new(0)),
            fetches: Arc::new(Mutex::new(Vec::new())),
            entered: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        }
    }

    fn take(&self) -> Vec<Value> {
        std::mem::take(&mut *self.fetches.lock().unwrap())
    }
}

impl Fetch for Scripted {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, String>> + Send + 'a>> {
        Box::pin(async move {
            let i = self.next.fetch_add(1, Ordering::SeqCst);
            let a = self
                .answers
                .get(i)
                .cloned()
                .unwrap_or_else(|| panic!("unscripted fetch of {url}"));
            self.fetches
                .lock()
                .unwrap()
                .push(serde_json::json!({"method": "GET", "url": url, "accept": accept}));
            if a.get("block").and_then(Value::as_bool) == Some(true) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            if a.get("panic").and_then(Value::as_bool) == Some(true) {
                panic!("scripted fetcher panic");
            }
            if let Some(e) = a.get("err").and_then(Value::as_str) {
                // Client.Do's url.Error around the RoundTripper's error.
                return Err(format!("Get \"{url}\": {e}"));
            }
            let status = a.get("status").and_then(Value::as_u64).unwrap_or(0) as u16;
            // Client.Do: a redirect it would follow has its Location parsed
            // first (CheckRedirect = ErrUseLastResponse comes after).
            let loc = s(&a, "location");
            if matches!(status, 301..=303 | 307 | 308) && !loc.is_empty() {
                let base = mcp_gate::gocompat::url::parse(url.as_bytes()).expect("url");
                if let Err(e) = base.parse_ref(loc.as_bytes()) {
                    let msg = format!(
                        "failed to parse Location header {}: {e}",
                        mcp_gate::gocompat::strconv::quote(loc)
                    );
                    let t =
                        mcp_gate::gocompat::http::client::url_error("GET", &base, msg.as_bytes());
                    return Err(String::from_utf8(t).expect("utf-8"));
                }
            }
            let mut body = a.get("body").map(input).unwrap_or_default();
            body.truncate(limit);
            Ok(Answer {
                status,
                body: Ok(body),
            })
        })
    }
}

type Logs = Arc<Mutex<Vec<String>>>;

/// The fetch task wakes its waiters before it logs a failure (as Go's
/// keyset.go:176-180 does), so on a multi-thread runtime a verify can
/// return before the line is written: wait up to 5 s for `want` lines,
/// then a fixed 100 ms settle (so a late extra line, also when none is
/// expected, is caught), then take them all.
async fn take_logs(logs: &Logs, want: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while logs.lock().unwrap().len() < want && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    std::mem::take(&mut *logs.lock().unwrap())
}

fn keyset_for(url: &str, f: &Scripted, now: &Arc<Mutex<Instant>>) -> (KeySet, Logs) {
    let clock = {
        let now = now.clone();
        Arc::new(move || *now.lock().unwrap())
    };
    let logs: Logs = Arc::new(Mutex::new(Vec::new()));
    let sink = {
        let logs = logs.clone();
        Arc::new(move |line: &str| logs.lock().unwrap().push(line.to_string()))
    };
    let ks = KeySet::new(url, Arc::new(f.clone()), clock, sink);
    (ks, logs)
}

/// A fetch task that panics is a failed fetch (IMPORTANT 3 of the Task 7
/// review): its waiters are woken, the failure is logged, the flight is
/// cleared, so the next attempt after the throttle fetches again — never
/// a frozen set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyset_fetch_panic_is_a_failed_fetch() {
    let v = load("keyset.json");
    let body = v["scenarios"].as_array().unwrap()[0]["answers"][0]["body"].clone();
    let tok = v["tokens"]["r1"].as_str().unwrap().to_string();
    let f = Scripted::new(vec![
        serde_json::json!({"status": 200, "body": body}),
        serde_json::json!({"panic": true}),
        serde_json::json!({"status": 200, "body": body}),
    ]);
    let now = Arc::new(Mutex::new(Instant::now()));
    let (ks, logs) = keyset_for(s(&v, "url"), &f, &now);
    assert!(ks.verify(&tok).await.is_ok());
    assert_eq!(f.take().len(), 1);
    // Stale after 10 min: the re-fetch panics; the old set still verifies
    // (a failed fetch keeps it) and the failure is logged.
    *now.lock().unwrap() += keyset::KEY_MAX_AGE;
    let r = tokio::time::timeout(Duration::from_secs(5), ks.verify(&tok)).await;
    assert!(r.expect("the waiter was woken").is_ok());
    assert_eq!(f.take().len(), 1);
    let lines = take_logs(&logs, 1).await;
    assert_eq!(
        lines,
        vec!["mcp-gate: JWKS fetch failed: the JWKS fetch did not finish (panicked or cancelled)"]
    );
    // Within the throttle: no fetch. After it: a new fetch runs.
    assert!(ks.verify(&tok).await.is_ok());
    assert!(f.take().is_empty());
    *now.lock().unwrap() += keyset::REFRESH_EVERY;
    assert!(ks.verify(&tok).await.is_ok());
    assert_eq!(f.take().len(), 1, "the flight was cleared");
    assert!(take_logs(&logs, 0).await.is_empty());
}

#[tokio::test]
async fn jws_vectors() {
    let v = load("jws.json");
    let issuer = s(&v, "issuer");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() > 150);
    let f = Scripted::new(vec![serde_json::json!({"status": 200, "body": v["jwks"]})]);
    let now = Arc::new(Mutex::new(Instant::now()));
    let (ks, _logs) = keyset_for("http://jwks.test/certs", &f, &now);
    // The generator loads the set first; the first verify here does it.
    let first = ks.verify(s(&cases[0], "token")).await;
    assert_eq!(f.take().len(), 1, "one load");
    assert_eq!(
        verdict(&first),
        cases[0]["verify"],
        "{}",
        s(&cases[0], "name")
    );
    let mut failed = Vec::new();
    for c in cases {
        let name = s(c, "name");
        let tok = s(c, "token");
        let got = ks.verify(tok).await;
        if !f.take().is_empty() {
            failed.push(format!("{name}: fetched"));
        }
        if verdict(&got) != c["verify"] {
            failed.push(format!(
                "{name}: got {} want {}",
                verdict(&got),
                c["verify"]
            ));
        }
        let ok = match &got {
            Ok(p) => check_ok(issuer, p),
            Err(_) => false,
        };
        if Some(ok) != c["oidc_ok"].as_bool() {
            failed.push(format!("{name}: oidc_ok {ok}"));
        }
    }
    assert!(
        failed.is_empty(),
        "{} failures:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

fn opt_i64(v: &Option<i64>) -> Value {
    match v {
        Some(x) => (*x).into(),
        None => Value::Null,
    }
}

fn opt_list(v: &Option<Vec<String>>) -> Value {
    match v {
        Some(x) => x.clone().into(),
        None => Value::Null,
    }
}

fn opt_raw(v: &Option<Vec<u8>>) -> Value {
    match v {
        Some(x) => String::from_utf8_lossy(x).into_owned().into(),
        None => Value::Null,
    }
}

/// A jsonTime string that isn't a number: Go's text carries the raw
/// bytes, written as encoding/json does (each byte of an invalid
/// sequence one U+FFFD; the truncated f3 9d bb is three, not
/// from_utf8_lossy's one). Fuzz differential, CI 52260487127
/// (fuzz/regressions/jwt_claims/b1ce2428…, ddc55a91…).
#[test]
fn claims_number_text_replaces_each_invalid_byte() {
    let payload = b"{\"iat\":\"\xfe\xff\xff\xf3\x9d\xbbD\"}";
    let e = jose::id_token(payload).expect_err("refused");
    let f = "\u{FFFD}";
    assert_eq!(
        e,
        format!(
            "oidc: failed to unmarshal claims: json: cannot unmarshal string \"{}D\" into Go value of type json.Number: invalid syntax",
            f.repeat(6)
        )
    );
}

#[test]
fn claims_vectors() {
    let v = load("claims.json");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() > 200);
    let mut failed = Vec::new();
    for c in cases {
        let name = s(c, "name");
        let issuer = s(c, "issuer");
        let payload = input(&c["payload"]);
        let oidc = jose::id_token(&payload)
            .and_then(|id| jose::check_issuer(issuer, &id.iss).map(|()| id));
        let want = s(c, "oidc");
        let id = match oidc {
            Err(e) => {
                if e != want {
                    failed.push(format!("{name}: oidc {e:?} want {want:?}"));
                }
                continue;
            }
            Ok(id) => id,
        };
        if want != "ok" {
            failed.push(format!("{name}: oidc ok, want {want:?}"));
            continue;
        }
        if Some(id.iss.as_str()) != c.get("iss").and_then(Value::as_str) {
            failed.push(format!("{name}: iss {:?}", id.iss));
        }
        match (
            jose::gate_claims(&payload),
            c.get("claims_err").and_then(Value::as_str),
        ) {
            (Err(e), Some(w)) if e == w => {}
            (Err(e), w) => failed.push(format!("{name}: claims err {e:?} want {w:?}")),
            (Ok(_), Some(w)) => failed.push(format!("{name}: claims ok, want {w:?}")),
            (Ok(cl), None) => {
                let got = serde_json::json!({
                    "typ": cl.typ, "azp": cl.azp, "aud": opt_list(&cl.aud), "scope": cl.scope,
                    "amr": opt_list(&cl.amr), "preferred_username": cl.preferred_username,
                    "exp": opt_i64(&cl.exp), "nbf": opt_i64(&cl.nbf), "iat": opt_i64(&cl.iat),
                    "act": opt_raw(&cl.act), "pc_imp": opt_raw(&cl.pc_imp),
                });
                if got != c["claims"] {
                    failed.push(format!("{name}: claims {got}\n want {}", c["claims"]));
                }
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} failures:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// Go's crypto/rsa refuses E > 2^31 − 1 at verify; rsa 0.10 accepts up to
/// 2^33 − 1, so the gate checks the bound before the crate ever sees it.
#[tokio::test]
async fn rsa_exponent_bound_before_crate() {
    let keys = load("jose_keys.json");
    let k = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| s(k, "name") == "e2p33m1")
        .unwrap();
    let n = hex::decode(s(k, "n")).unwrap();
    let e: u64 = s(k, "e").parse().unwrap();
    assert_eq!(e, (1 << 33) - 1);
    // The crate alone would take the key.
    let crate_key = rsa::PublicKey::new(
        rsa::BoxedUint::from_be_slice_vartime(&n),
        rsa::BoxedUint::from(e),
    );
    assert!(crate_key.is_ok(), "rsa 0.10 accepts e = 2^33 - 1");
    // Through the gate: Go's "error in cryptographic primitive".
    let v = load("jws.json");
    let f = Scripted::new(vec![serde_json::json!({"status": 200, "body": v["jwks"]})]);
    let now = Arc::new(Mutex::new(Instant::now()));
    let (ks, _) = keyset_for("http://jwks.test/certs", &f, &now);
    for name in [
        "rs256_exponent_e2p31p1",
        "rs256_exponent_e2p32p1",
        "rs256_exponent_e2p33m1",
    ] {
        let c = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| s(c, "name") == name)
            .unwrap();
        let got = ks.verify(s(c, "token")).await;
        assert_eq!(
            got.err().map(|e| e.text().to_string()).as_deref(),
            Some("go-jose/go-jose: error in cryptographic primitive"),
            "{name}"
        );
        assert_eq!(
            c["verify"]["err"],
            "go-jose/go-jose: error in cryptographic primitive"
        );
    }
    // The bound's edge: 2^31 - 1 verifies.
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| s(c, "name") == "rs256_exponent_e2p31m1")
        .unwrap();
    assert!(ks.verify(s(c, "token")).await.is_ok());
}

/// Every keyset transcript: fetches, results and log lines per step equal
/// Go's (Review Focus 8: a removed key stops verifying at the next
/// refresh, a failed fetch keeps the old set, unknown kids within 60 s
/// never refetch).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keyset_transcripts_match_go() {
    let v = load("keyset.json");
    let url = s(&v, "url");
    let tokens: BTreeMap<String, String> = v["tokens"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, t)| (k.clone(), t.as_str().unwrap().to_string()))
        .collect();
    let limits = &v["limits"];
    assert_eq!(
        limits["refresh_every_ms"],
        keyset::REFRESH_EVERY.as_millis() as u64
    );
    assert_eq!(
        limits["refresh_empty_ms"],
        keyset::REFRESH_EMPTY.as_millis() as u64
    );
    assert_eq!(
        limits["key_max_age_ms"],
        keyset::KEY_MAX_AGE.as_millis() as u64
    );
    assert_eq!(limits["max_bytes"], keyset::JWKS_MAX_BYTES as u64);
    assert_eq!(
        limits["timeout_ms"],
        keyset::JWKS_TIMEOUT.as_millis() as u64
    );
    let scenarios = v["scenarios"].as_array().unwrap();
    assert_eq!(scenarios.len(), 16);
    let names: Vec<&str> = scenarios.iter().map(|sc| s(sc, "name")).collect();
    for must in [
        "rotation_key_removed_at_refresh",
        "stale_failed_fetch_keeps_set",
        "unknown_kid_throttled_60s",
    ] {
        assert!(names.contains(&must), "{must}");
    }
    let mut failed = Vec::new();
    for sc in scenarios {
        let name = s(sc, "name");
        let f = Scripted::new(sc["answers"].as_array().unwrap().clone());
        let epoch = Instant::now() + Duration::from_secs(3600);
        let now = Arc::new(Mutex::new(epoch));
        let (ks, logs) = keyset_for(url, &f, &now);
        let ks = Arc::new(ks);
        for (i, (st, want)) in sc["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(sc["out"].as_array().unwrap())
            .enumerate()
        {
            *now.lock().unwrap() = epoch + Duration::from_millis(st["at_ms"].as_u64().unwrap());
            let tok = tokens[s(st, "token")].clone();
            let waiters = st.get("waiters").and_then(Value::as_u64).unwrap_or(0) as usize;
            let results: Vec<Value> = if waiters == 0 {
                vec![verdict(&ks.verify(&tok).await)]
            } else {
                let first = {
                    let ks = ks.clone();
                    let tok = tok.clone();
                    tokio::spawn(async move { ks.verify(&tok).await })
                };
                f.entered.notified().await;
                let mut rest = Vec::new();
                for _ in 0..waiters {
                    let ks = ks.clone();
                    let tok = tok.clone();
                    rest.push(tokio::spawn(async move { ks.verify(&tok).await }));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                f.release.notify_one();
                let mut out = vec![verdict(&first.await.unwrap())];
                for r in rest {
                    out.push(verdict(&r.await.unwrap()));
                }
                out
            };
            let want_logs = want["logs"].as_array().map_or(0, Vec::len);
            let got = serde_json::json!({
                "fetches": f.take(),
                "results": results,
                "logs": take_logs(&logs, want_logs).await,
            });
            if &got != want {
                failed.push(format!("{name} step {i}: got {got}\n want {want}"));
            }
        }
        if f.next.load(Ordering::SeqCst) != sc["answers"].as_array().unwrap().len() {
            failed.push(format!("{name}: not every answer used"));
        }
    }
    assert!(
        failed.is_empty(),
        "{} failures:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// 64 verifies at once of a kid the empty set lacks and the fetched one
/// holds: one fetch, and every one of the 64 verifies — so each waited
/// for that fetch (one refused by the throttle instead would be "unknown
/// kid").
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn jwks_refresh_race_one_fetch() {
    let v = load("keyset.json");
    let body = v["scenarios"].as_array().unwrap()[0]["answers"][0]["body"].clone();
    let tok = v["tokens"]["r1"].as_str().unwrap().to_string();
    let f = Scripted::new(vec![
        serde_json::json!({"status": 200, "body": body, "block": true}),
    ]);
    let now = Arc::new(Mutex::new(Instant::now()));
    let (ks, _) = keyset_for(s(&v, "url"), &f, &now);
    let ks = Arc::new(ks);
    let gate = Arc::new(tokio::sync::Barrier::new(64));
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let (ks, tok, gate) = (ks.clone(), tok.clone(), gate.clone());
        tasks.push(tokio::spawn(async move {
            gate.wait().await;
            ks.verify(&tok).await
        }));
    }
    f.entered.notified().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    f.release.notify_one();
    for t in tasks {
        let r = t.await.unwrap();
        assert!(r.is_ok(), "{:?}", r.err());
    }
    assert_eq!(f.take().len(), 1, "one fetch for 64 verifies");
}

// ---- the real fetcher over a local listener ----

async fn serve_once(answers: Vec<Vec<u8>>) -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        for a in answers {
            let (mut c, _) = l.accept().await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = c.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            seen2.lock().unwrap().push(req);
            c.write_all(&a).await.unwrap();
            c.shutdown().await.ok();
        }
    });
    (format!("http://{addr}/certs"), seen)
}

/// The JWKS answer heads Go's textproto refuses or accepts (a CR at a
/// line edge, obs-fold, LF-only heads): the gate's own fetcher over a
/// local listener gives Go's verdict and log lines, the listener's
/// address written HOST (keyset.json `heads`, joseKeysetHeads).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyset_heads_match_go() {
    let v = load("keyset.json");
    let tok = s(&v["tokens"], "r1").to_string();
    let heads = v["heads"].as_array().unwrap();
    assert_eq!(heads.len(), 14);
    let mut failed = Vec::new();
    for h in heads {
        let name = s(h, "name");
        let (url, _seen) = serve_once(vec![hex::decode(s(h, "answer")).unwrap()]).await;
        let host = url
            .trim_start_matches("http://")
            .trim_end_matches("/certs")
            .to_string();
        let logs: Logs = Arc::new(Mutex::new(Vec::new()));
        let sink = {
            let logs = logs.clone();
            Arc::new(move |line: &str| logs.lock().unwrap().push(line.to_string()))
        };
        let ks = KeySet::new(&url, keyset::http_fetch(), Arc::new(Instant::now), sink);
        let out = verdict(&ks.verify(&tok).await);
        let want_logs = h["logs"].as_array().map_or(0, Vec::len);
        let got_logs: Vec<String> = take_logs(&logs, want_logs)
            .await
            .into_iter()
            .map(|l| l.replace(&host, "HOST"))
            .collect();
        let got = serde_json::json!({"out": out, "logs": got_logs});
        let want = serde_json::json!({"out": h["out"], "logs": h["logs"]});
        if got != want {
            failed.push(format!("{name}: got {got}\n want {want}"));
        }
    }
    assert!(
        failed.is_empty(),
        "{} failures:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

fn http_answer(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut a = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
        body.len()
    )
    .into_bytes();
    a.extend_from_slice(body);
    a
}

#[tokio::test]
async fn jwks_http_fetcher() {
    let v = load("keyset.json");
    let set = input(&v["scenarios"].as_array().unwrap()[0]["answers"][0]["body"]);
    let mut big = set.clone();
    big.pop();
    big.resize(keyset::JWKS_MAX_BYTES - 1, b' ');
    big.push(b'}');
    assert_eq!(big.len(), keyset::JWKS_MAX_BYTES);
    let mut too_big = big.clone();
    too_big.insert(1, b' ');
    let (url, seen) = serve_once(vec![
        http_answer("302 Found", "Location: http://evil.test/certs\r\n", &set),
        http_answer("301 Moved", "Location: %zz\r\n", b""),
        http_answer("200 OK", "", &too_big),
        http_answer("200 OK", "", &big),
    ])
    .await;
    let fetch = keyset::http_fetch();
    let limit = keyset::JWKS_MAX_BYTES + 1;
    let a = fetch.get(&url, "application/json", limit).await.unwrap();
    assert_eq!(a.status, 302);
    assert_eq!(
        keyset::answer_to_keys(a.status, &a.body.unwrap())
            .err()
            .unwrap(),
        "HTTP 302"
    );
    let e = fetch
        .get(&url, "application/json", limit)
        .await
        .err()
        .unwrap();
    assert_eq!(
        e,
        format!("Get \"{url}\": failed to parse Location header \"%zz\": parse \"%zz\": invalid URL escape \"%zz\"")
    );
    let a = fetch.get(&url, "application/json", limit).await.unwrap();
    let body = a.body.unwrap();
    assert_eq!(body.len(), limit);
    assert_eq!(
        keyset::answer_to_keys(200, &body).err().unwrap(),
        "key set too large"
    );
    let a = fetch.get(&url, "application/json", limit).await.unwrap();
    let keys = keyset::answer_to_keys(200, &a.body.unwrap()).unwrap();
    assert_eq!(keys.keys().len(), 1);
    for req in seen.lock().unwrap().iter() {
        let text = String::from_utf8_lossy(req);
        assert!(text.starts_with("GET /certs HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("\r\nAccept: application/json\r\n"), "{text}");
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// A gzip JWKS (the fetcher asks for gzip, as Go's transport does) is
/// decompressed; a gzip bomb (~1 MiB of members decompressing to 1 GiB of
/// zeros) is read only up to 1 MiB + 1 decompressed bytes — "key set too
/// large", in well under the 10 s budget — never whole (IMPORTANT 1 of
/// the Task 7 review).
#[tokio::test]
async fn jwks_gzip_body_bounded() {
    let v = load("keyset.json");
    let set = input(&v["scenarios"].as_array().unwrap()[0]["answers"][0]["body"]);
    let member = gzip(&vec![0u8; 1 << 20]);
    let bomb: Vec<u8> = std::iter::repeat_n(member.as_slice(), 1024)
        .flatten()
        .copied()
        .collect();
    let (url, seen) = serve_once(vec![
        http_answer("200 OK", "Content-Encoding: gzip\r\n", &gzip(&set)),
        http_answer("200 OK", "Content-Encoding: gzip\r\n", &bomb),
    ])
    .await;
    let fetch = keyset::http_fetch();
    let limit = keyset::JWKS_MAX_BYTES + 1;
    let a = fetch.get(&url, "application/json", limit).await.unwrap();
    let keys = keyset::answer_to_keys(a.status, &a.body.unwrap()).unwrap();
    assert_eq!(keys.keys().len(), 1);
    let start = std::time::Instant::now();
    let a = fetch.get(&url, "application/json", limit).await.unwrap();
    let body = a.body.unwrap();
    assert_eq!(body.len(), limit);
    assert_eq!(
        keyset::answer_to_keys(200, &body).err().unwrap(),
        "key set too large"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    for req in seen.lock().unwrap().iter() {
        let text = String::from_utf8_lossy(req);
        assert!(text.contains("\r\nAccept-Encoding: gzip\r\n"), "{text}");
    }
}

/// The RS256-2048 verify timing (Task 7's performance check): the same
/// token and key as Go's BenchmarkOracleJOSEVerifyRS256
/// (oracle_jose_test.go), parse + verify, run with
/// `cargo test --release --test jose -- --ignored --nocapture rs256_timing`.
#[test]
#[ignore]
fn rs256_timing() {
    let v = load("jws.json");
    let set = keyset::answer_to_keys(200, &input(&v["jwks"])).unwrap();
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| s(c, "name") == "rs256_r1")
        .unwrap();
    let tok = s(c, "token").as_bytes().to_vec();
    let n = 20_000u32;
    for _ in 0..1000 {
        let jws = jose::parse_compact(&tok).unwrap();
        jose::verify(&jws, &set).unwrap();
    }
    let t = std::time::Instant::now();
    for _ in 0..n {
        let jws = jose::parse_compact(&tok).unwrap();
        std::hint::black_box(jose::verify(&jws, &set).unwrap());
    }
    let per = t.elapsed() / n;
    println!(
        "rust RS256-2048 parse+verify: {} ns/op ({n} ops)",
        per.as_nanos()
    );
}
