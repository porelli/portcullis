//! The differential harness's export replayed in process (design "After
//! Go is deleted: fixed-vector replay"; Task 19 part 4).
//!
//! The harness's `run.py --export` (tests/enroll_diff/, deleted with the
//! Go code in Task 23; this file needs none of it) wrote, per scenario, its set-up
//! (env, files, the fakes, the AppRole ids, the clock, the Rust side's RNG
//! seed and binding table as sha256s) and per step the request template,
//! the clock, the step's own fake set-up and everything the Rust enroll
//! did: the answer (status, every head, framing with chunk sizes, the
//! connection end, the bytes after it), the Vault / LDAP / Keycloak
//! transcripts, the log lines, the new PEM shapes, and the raw answers the
//! harness's Vault front sent (`vault_raw`).
//!
//! This test rebuilds each scenario: the fixture files and the clock file
//! (`vault_auth::test_hooks::set_clock_file`, rewritten at every recorded
//! step clock), the seeded RNG (`rng::test_hooks::seed` = the recorded
//! ENROLL_DIFF_RNG_SEED), `config::load` over the recorded env, then
//! main's start-up order (`check_templates`, the config lines,
//! `server::start_state`, the four listeners bound on their real ports,
//! the Vault start-up line, the ready lines) and `server::serve_with`. The
//! replay fakes (tests/support/replay/) listen on the harness's fixed
//! ports: the Vault one answers each request with the next recorded raw
//! answer (opaque values as same-length stand-ins), LDAP and Keycloak are
//! ports of fake_ldap.py / fake_keycloak.py over the recorded set-ups. Each
//! request goes over a socket as run.py sent it, and everything is bound
//! again with a port of run.py's `Binder` (the same placeholders in the
//! same order), then must equal the export exactly: status, every head's
//! status line and headers (Date by presence), the final body and framing
//! (chunk sizes included), the connection end and the bytes after it, the
//! three transcripts (requests and answers, connection numbers), the log
//! lines (stamp normalised), the new PEM placeholders, the start state;
//! and at the end every bound value's sha256 (so every certificate, CSR,
//! token and serial is byte-equal; a PEM's shape is a function of its
//! bytes and the recorded clock). Secret scan: no RDSECRET marker (raw,
//! hex, base64 / base64url) in any log line or answer.
//!
//! Also exactly: each id_token's sha256 per occurrence (the export's
//! `id_tokens`), each verifying ES256 against the replayed JWKS; in proxy
//! scenarios the framing digits and every Content-Length as sent (the
//! export's `exact`; the bound transcript has `N` / `${LEN}`). The recorded
//! `rust` keys must be exactly the known set (an unknown one fails).
//!
//! HTML answers (the user's rulings 4/5 of 2026-12-22, Plan 10c Task 3a):
//! a recorded answer with `Content-Type: text/html; charset=utf-8` exactly
//! (`html_view::is_html`) is compared by what it shows: its body by
//! `html_view`'s projection, its headers (the final head's in `heads` too)
//! by `compare_html_headers` — byte for byte, in order, but the live
//! body's Content-Length and, once `expected_csp` says so, the invite CSP
//! gained by a non-3xx page — and its framing / `exact` digits by the same
//! Content-Length (`compare_framing`: `length:N` stays `length:`, a cut
//! stays cut). Status, cookies, Location, the connection end, transcripts,
//! logs, counts and every other answer stay exact.
//!
//! `tests/fixed/diff_fixed.json.gz` is the (merged) export of the last
//! green CI run of the harness against Go (run 51540905573), fixed and
//! never regenerated; `PINNED` pins its run id, counts and the sha256 of
//! the .gz and of its JSON. It must be there: a missing or changed file
//! fails — in the default suite too: this file needs only `test-hooks`,
//! which the tests always get. The replay reads only that file: with the
//! harness gone there is no other export to replay (the local-export
//! override `ENROLL_DIFF_FIXED` went with it).

#![cfg(feature = "test-hooks")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines,
    clippy::as_conversions,
    clippy::string_slice
)]

#[path = "support/html_view.rs"]
mod html_view;
#[path = "support/replay/mod.rs"]
mod replay;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use enroll::config;
use enroll::server::{self, Listener, Listeners};

use replay::binder::{placeholder_name, Binder};
use replay::http::py_space;
use replay::keycloak::{self as kc, ReplayKeycloak};
use replay::ldap::{directory_of, ReplayLdap};
use replay::vault::{fill, stand_in, Planned, ReplayVault};
use replay::{latin1, latin1_bytes, py_json_compact, py_json_sorted};

/// The committed export (gzip -9 of the merged JSON).
const EXPORT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixed/diff_fixed.json.gz"
);

/// What `PINNED` pins of the committed export.
struct Pinned {
    run_id: &'static str,
    scenarios: usize,
    steps: usize,
    /// sha256 of the committed .gz file's bytes.
    gz_sha256: &'static str,
    /// sha256 of its decompressed JSON.
    json_sha256: &'static str,
}

/// The committed export's pin (Task 22): CI run 51540905573's merged
/// differential-harness export, recompressed with `gzip -9 -n` (the JSON byte for
/// byte the artifact's).
const PINNED: Pinned = Pinned {
    run_id: "51540905573",
    scenarios: 1230,
    steps: 18808,
    gz_sha256: "58a5674a6d5391f1ed013cb22c94f1a2f46c2b91b80588cb148d74f58a1578b0",
    json_sha256: "93bc132610d8ad4e7c6b766c783bc1d452d898baeddcf37431440adb3bcaa841",
};

/// The decompressed export's cap (main's ruling for Task 22): past it the
/// replay fails, naming the cap (the harness's merge, deleted in Task 23,
/// refused a bigger export with the same cap).
const EXPORT_CAP: u64 = 512 * 1024 * 1024;

/// The recorded `rust` keys of a step (run.py `export_step`): exactly
/// these, an unknown or missing one is a difference.
const RUST_KEYS: [&str; 18] = [
    "status",
    "heads",
    "headers",
    "body",
    "framing",
    "end",
    "extra",
    "shapes",
    "transcript",
    "logs",
    "exit",
    "state",
    "vtimes",
    "cli",
    "captured",
    "id_tokens",
    "checks",
    "exact",
];

const EXPORT_VERSION: u64 = 1;

// fixtures.py: the secrets (every one embeds RDSECRET<n>), names, ports.
const MARK: &str = "RDSECRET";
/// run.py's FIX table, in its order (a secret less its last byte: the
/// vectors' "prefix" bearers).
const FIX: [(&str, &str); 10] = [
    (
        "CLIENT_SECRET",
        "0123456789abcdef0123456789abcdef-client-RDSECRET1",
    ),
    (
        "API_SECRET",
        "0123456789abcdef0123456789abcdef-api-RDSECRET2",
    ),
    (
        "NODEADM_SECRET",
        "fedcba9876543210fedcba9876543210-nodeadm-RDSECRET3",
    ),
    ("KC_SECRET", "0123456789abcdef0123456789abcdef-kc-RDSECRET4"),
    ("LDAP_PW", "ldap-bind-RDSECRET5"),
    ("KC_TOKEN", "kc-access-RDSECRET6"),
    (
        "WRONG_BEARER",
        "0123456789abcdef0123456789abcdef-wrong-RDSECRET7",
    ),
    (
        "API_SECRET_CUT",
        "0123456789abcdef0123456789abcdef-api-RDSECRET",
    ),
    (
        "NODEADM_SECRET_CUT",
        "fedcba9876543210fedcba9876543210-nodeadm-RDSECRET",
    ),
    (
        "CLIENT_SECRET_CUT",
        "0123456789abcdef0123456789abcdef-client-RDSECRET",
    ),
];
const KC_TOKEN: &str = "kc-access-RDSECRET6";
const KC_SECRET: &str = "0123456789abcdef0123456789abcdef-kc-RDSECRET4";
const DOMAIN: &str = "example.org";
const BASE_DN: &str = "dc=portcullis,dc=local";
const BIND_DN: &str = "uid=admin,ou=people,dc=portcullis,dc=local";
const VAULT_PORT: u16 = 18200;
const LDAP_PORT: u16 = 13890;
const KC_PORT: u16 = 18080;
const FIXED_PORTS: [u16; 8] = [18200, 13890, 18080, 18999, 8443, 8444, 8445, 8446];
/// run.py's ConnIds kinds; the opaque Vault kinds (OPAQUE_KINDS).
const TRANSCRIPTS: [&str; 3] = ["vault", "ldap", "keycloak"];
const OPAQUE_KINDS: [&str; 5] = ["VTOKEN", "ACCESSOR", "ENTITY", "REQID", "LEASE"];
/// How long a step may take to reach its recorded counts, and the quiet
/// time after (run.py `settle`'s min_s): anything more is a difference.
const STEP_WAIT: Duration = Duration::from_secs(40);
const QUIET: Duration = Duration::from_millis(150);

/// The CSP every recorded non-3xx HTML answer must gain (ruling R6): the
/// invite CSP for the export's domain (its start lines: "Domain:
/// example.org").
fn expected_csp() -> Option<String> {
    Some(enroll::pages::invite_csp(b"example.org"))
}

fn fix(name: &str) -> &'static str {
    FIX.iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| *v)
        .unwrap()
}

/// run.py `fix_refs` undone: a set-up's `${FIX:NAME}` (a secret file's
/// content, an env value) as the fixture secret.
fn fill_fix(s: &str) -> String {
    let mut out = s.to_string();
    for (name, value) in FIX {
        out = out.replace(&format!("${{FIX:{name}}}"), value);
    }
    out
}

fn sha_hex(s: &str) -> String {
    sha_bytes(s.as_bytes())
}

fn sha_bytes(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// An ES256 compact JWS verified against a JWKS document (run.py
/// `jwks_verify`: the one key of the token's kid, EC / P-256 / ES256).
fn es256_verify(jwks: &Value, token: &str) -> Result<(), String> {
    use p256::ecdsa::signature::Verifier;
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("{} segments", parts.len()));
    }
    let d = |s: &str| {
        enroll::gocompat::base64::raw_url_decode(s.as_bytes())
            .map_err(|_| "not base64url".to_string())
    };
    let hdr: Value = serde_json::from_slice(&d(parts[0])?).map_err(|e| e.to_string())?;
    let kid = hdr["kid"].as_str().ok_or("no kid")?;
    let keys: Vec<&Value> = jwks["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|k| k["kid"].as_str() == Some(kid))
        .collect();
    let [k] = keys[..] else {
        return Err(format!("{} keys with the token's kid", keys.len()));
    };
    if (k["kty"].as_str(), k["crv"].as_str(), k["alg"].as_str())
        != (Some("EC"), Some("P-256"), Some("ES256"))
    {
        return Err("not an ES256 key".into());
    }
    let (x, y) = (
        d(k["x"].as_str().unwrap_or(""))?,
        d(k["y"].as_str().unwrap_or(""))?,
    );
    if x.len() != 32 || y.len() != 32 {
        return Err("key coordinates".into());
    }
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&[&[4u8][..], &x, &y].concat())
        .map_err(|e| e.to_string())?;
    let sig = p256::ecdsa::Signature::from_slice(&d(parts[2])?).map_err(|e| e.to_string())?;
    vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .map_err(|_| "the signature doesn't verify".to_string())
}

// ── fixtures.py's HTTP client ──────────────────────────────────────────

struct Head {
    status: String,
    headers: Vec<(String, String)>,
    framing: String,
    body: Vec<u8>,
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// `_parse_answers`.
fn parse_answers(b: &[u8], head_request: bool) -> (Vec<Head>, Vec<u8>) {
    let mut out = Vec::new();
    let mut at = 0;
    while at < b.len() {
        let Some(end) = find(b, b"\r\n\r\n", at) else {
            break;
        };
        let head = latin1(&b[at..end]);
        let lines: Vec<&str> = head.split("\r\n").collect();
        let status = lines[0].to_string();
        let mut hdrs = Vec::new();
        for l in &lines[1..] {
            let (k, v) = l.split_once(':').unwrap_or((l, ""));
            hdrs.push((k.to_string(), v.trim_matches([' ', '\t']).to_string()));
        }
        at = end + 4;
        let code = status.split(' ').nth(1).unwrap_or("").to_string();
        let low = |n: &str| {
            hdrs.iter()
                .rev()
                .find(|(k, _)| k.to_lowercase() == n)
                .map(|(_, v)| v.clone())
        };
        if code.starts_with('1') || code == "204" || code == "304" || head_request {
            out.push(Head {
                status,
                headers: hdrs,
                framing: "none".into(),
                body: Vec::new(),
            });
            continue;
        }
        if low("transfer-encoding").is_some_and(|v| v.to_lowercase() == "chunked") {
            let mut sizes = Vec::new();
            let mut body = Vec::new();
            let mut ok = false;
            while let Some(e) = find(b, b"\r\n", at) {
                let field = latin1(b[at..e].split(|c| *c == b';').next().unwrap());
                let Ok(n) = usize::from_str_radix(field.trim_matches(py_space), 16) else {
                    break;
                };
                at = e + 2;
                sizes.push(n.to_string());
                if n == 0 {
                    while let Some(e) = find(b, b"\r\n", at) {
                        let empty = e == at;
                        at = e + 2;
                        if empty {
                            ok = true;
                            break;
                        }
                    }
                    break;
                }
                body.extend_from_slice(&b[at.min(b.len())..(at + n).min(b.len())]);
                at += n + 2;
            }
            let framing = format!(
                "chunked:{}{}",
                sizes.join(","),
                if ok { "" } else { ":cut" }
            );
            out.push(Head {
                status,
                headers: hdrs,
                framing,
                body,
            });
            continue;
        }
        if let Some(cl) = low("content-length") {
            let n: usize = cl.trim_matches(py_space).parse().unwrap_or(0);
            let cut = if b.len().saturating_sub(at) >= n {
                ""
            } else {
                ":cut"
            };
            let body = b[at.min(b.len())..(at + n).min(b.len())].to_vec();
            out.push(Head {
                status,
                headers: hdrs,
                framing: format!("length:{n}{cut}"),
                body,
            });
            at += n;
            continue;
        }
        out.push(Head {
            status,
            headers: hdrs,
            framing: "close".into(),
            body: b[at..].to_vec(),
        });
        at = b.len();
    }
    let rest = b[at.min(b.len())..].to_vec();
    (out, rest)
}

fn is_final(h: &Head) -> bool {
    h.status
        .split(' ')
        .nth(1)
        .is_none_or(|c| !c.starts_with('1'))
}

/// `_whole`.
fn whole(b: &[u8], head_request: bool) -> bool {
    if b.is_empty() {
        return false;
    }
    let (heads, rest) = parse_answers(b, head_request);
    let Some(last) = heads.last() else {
        return false;
    };
    if !rest.is_empty() || last.framing.ends_with(":cut") || last.framing == "close" {
        return false;
    }
    is_final(last)
}

/// `exchange`: (raw, end).
fn exchange(port: u16, req: &[u8], timeout: f64, head_request: bool) -> (Vec<u8>, &'static str) {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut c) = TcpStream::connect_timeout(&addr, Duration::from_secs(5)) else {
        return (Vec::new(), "refused");
    };
    let t = Duration::from_secs_f64(timeout);
    let _ = c.set_read_timeout(Some(t));
    let _ = c.write_all(req);
    let deadline = Instant::now() + t;
    let mut buf = Vec::new();
    let mut b = vec![0u8; 65536];
    let end = loop {
        match c.read(&mut b) {
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                break if whole(&buf, head_request) {
                    "open"
                } else {
                    "timeout"
                };
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break "rst",
            Ok(0) => break "fin",
            Ok(n) => {
                buf.extend_from_slice(&b[..n]);
                if whole(&buf, head_request) {
                    let _ = c.set_read_timeout(Some(Duration::from_millis(300)));
                } else if Instant::now() > deadline {
                    break "timeout";
                }
            }
        }
    };
    (buf, end)
}

/// A request value as latin-1 text (a str, or {"hex"} for bytes).
fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Object(m) => latin1(&hex::decode(m["hex"].as_str().unwrap()).unwrap()),
        Value::Null => String::new(),
        o => panic!("not a text: {o}"),
    }
}

/// run.py `build_request` + fixtures.py `request`.
/// The lines of `head` (Python's MULTILINE `^` .. `$`: split at `\n`).
fn lines_at(head: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    for (i, c) in head.char_indices() {
        if c == '\n' {
            out.push((at, i));
            at = i + 1;
        }
    }
    out.push((at, head.len()));
    out
}

/// CL_RE (`(?im)^content-length:[ \t]*([0-9]+)[ \t]*$`): the matched
/// lines' spans and digits. `$` is before a `\n` or at the end, so a line
/// ending in `\r` never matches (run.py's own rule, kept).
fn cl_matches(head: &str) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    for (a, b) in lines_at(head) {
        let line = &head[a..b];
        let pre = "content-length:";
        if line.len() < pre.len()
            || !line.is_char_boundary(pre.len())
            || !line[..pre.len()].eq_ignore_ascii_case(pre)
        {
            continue;
        }
        let rest = line[pre.len()..].trim_start_matches([' ', '\t']);
        let d = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if d > 0 && rest[d..].trim_start_matches([' ', '\t']).is_empty() {
            out.push((a, b, rest[..d].to_string()));
        }
    }
    out
}

/// CHUNKED_RE (`(?im)^transfer-encoding:[^\r\n]*chunked`).
fn chunked_head(head: &str) -> bool {
    head.split('\n').any(|line| {
        let low = line.to_ascii_lowercase();
        low.strip_prefix("transfer-encoding:")
            .is_some_and(|r| r.split('\r').next().unwrap_or("").contains("chunked"))
    })
}

/// Python truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

/// run.py `build_raw`: the Content-Length set to the filled-in body's
/// length (unless "cl_verbatim", a chunked head, or not exactly one
/// Content-Length line).
fn build_raw(req: &Value, binder: &Binder) -> Vec<u8> {
    let raw = text_of(&req["raw"]);
    if req.get("cl_verbatim").is_some_and(truthy) {
        return latin1_bytes(&binder.sub(&raw));
    }
    let Some(cut) = raw.find("\r\n\r\n") else {
        return latin1_bytes(&binder.sub(&raw));
    };
    let (head, rest) = (&raw[..cut], &raw[cut + 4..]);
    if chunked_head(head) {
        // PLACEHOLDER_RE.search: any "${" starting a valid placeholder.
        let ph = rest.match_indices("${").any(|(i, _)| {
            rest[i + 2..]
                .find('}')
                .is_some_and(|b| placeholder_name(&rest[i + 2..i + 2 + b]))
        });
        assert!(
            !(ph || rest.contains("${FIX:") || rest.contains("${CAP:")),
            "a chunked raw template with a placeholder in its body (run.py refuses it)"
        );
        return latin1_bytes(&binder.sub(&raw));
    }
    let cls = cl_matches(head);
    if cls.len() != 1 {
        return latin1_bytes(&binder.sub(&raw));
    }
    let n: usize = cls[0].2.parse().unwrap();
    let split = rest.char_indices().nth(n).map_or(rest.len(), |(i, _)| i);
    let body = binder.sub(&rest[..split]);
    let head = binder.sub(head);
    let hm = cl_matches(&head);
    let (a, b, _) = hm
        .first()
        .expect("the filled-in head keeps its Content-Length");
    let head = format!(
        "{}Content-Length: {}{}",
        &head[..*a],
        latin1_bytes(&body).len(),
        &head[*b..]
    );
    latin1_bytes(&format!(
        "{head}\r\n\r\n{body}{}",
        binder.sub(&rest[split..])
    ))
}

fn build_request(req: &Value, binder: &Binder) -> Vec<u8> {
    if req.get("raw").is_some() {
        return build_raw(req, binder);
    }
    let body = latin1_bytes(&binder.sub(&text_of(req.get("body").unwrap_or(&Value::Null))));
    let method = req["method"].as_str().unwrap();
    let host = req
        .get("host")
        .and_then(Value::as_str)
        .map_or(format!("enroll.{DOMAIN}"), str::to_string);
    let mut r = format!(
        "{method} {} HTTP/1.1\r\nHost: {host}\r\n",
        binder.sub(req["target"].as_str().unwrap())
    );
    if req.get("close").and_then(Value::as_bool).unwrap_or(true) {
        r.push_str("Connection: close\r\n");
    }
    for h in req
        .get("headers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        r.push_str(&format!(
            "{}: {}\r\n",
            h[0].as_str().unwrap(),
            binder.sub(h[1].as_str().unwrap())
        ));
    }
    match req.get("cl") {
        Some(Value::Number(n)) => r.push_str(&format!("Content-Length: {n}\r\n")),
        Some(Value::String(s)) => r.push_str(&format!("Content-Length: {s}\r\n")),
        _ if !body.is_empty() || method == "POST" || method == "PUT" => {
            r.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        _ => {}
    }
    let mut out = r.into_bytes();
    out.extend_from_slice(b"\r\n");
    out.extend(body);
    out
}

// ── logs, the secret scan ──────────────────────────────────────────────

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

/// Python `str.splitlines()`'s line breaks.
fn py_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r'
            | '\u{b}'
            | '\u{c}'
            | '\u{1c}'
            | '\u{1d}'
            | '\u{1e}'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

fn splitlines(s: &str) -> Vec<String> {
    let cs: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    while i < cs.len() {
        if py_break(cs[i]) {
            out.push(std::mem::take(&mut cur));
            if cs[i] == '\r' && cs.get(i + 1) == Some(&'\n') {
                i += 1;
            }
        } else {
            cur.push(cs[i]);
        }
        i += 1;
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// run.py `norm_logs`.
fn norm_logs(raw: &[u8], binder: &mut Binder) -> Vec<Value> {
    splitlines(&latin1(raw))
        .into_iter()
        .map(|line| {
            let b = line.as_bytes();
            let stamped = b.len() >= 20
                && b[..20].iter().enumerate().all(|(i, c)| match i {
                    4 | 7 => *c == b'/',
                    10 | 19 => *c == b' ',
                    13 | 16 => *c == b':',
                    _ => c.is_ascii_digit(),
                });
            let mut line = if stamped {
                format!("${{STAMP}} {}", &line[20..])
            } else {
                line
            };
            // LOOPBACK_PORT_RE: 127.0.0.1:<port> unless a fixed port.
            let pre = "127.0.0.1:";
            let mut out = String::new();
            let mut rest = line.as_str();
            while let Some(a) = rest.find(pre) {
                out.push_str(&rest[..a + pre.len()]);
                let after = &rest[a + pre.len()..];
                let d = after
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(after.len());
                if d == 0 {
                    rest = after;
                    continue;
                }
                let fixed = after[..d]
                    .parse::<u16>()
                    .is_ok_and(|p| FIXED_PORTS.contains(&p));
                out.push_str(if fixed { &after[..d] } else { "${PORT}" });
                rest = &after[d..];
            }
            out.push_str(rest);
            line = out;
            json!(binder.text(&line))
        })
        .collect()
}

fn b64(b: &[u8]) -> Vec<u8> {
    enroll::gocompat::base64::std_encode(b).into_bytes()
}

/// fixtures.py `marker_forms`.
fn marker_forms() -> Vec<Vec<u8>> {
    let mut forms = BTreeSet::new();
    for s in std::iter::once(MARK).chain(FIX[..7].iter().map(|(_, v)| *v)) {
        let b = s.as_bytes();
        forms.insert(b.to_vec());
        forms.insert(hex::encode(b).into_bytes());
        forms.insert(hex::encode_upper(b).into_bytes());
        for pad in [&b""[..], b"x", b"xx"] {
            let e = b64(&[pad, b].concat());
            let cut = pad.len() * 4 / 3 + if pad.is_empty() { 0 } else { 2 };
            if e.len() >= 4 && cut <= e.len() - 4 {
                let core = e[cut..e.len() - 4].to_vec();
                if core.len() >= 8 {
                    let url: Vec<u8> = core
                        .iter()
                        .map(|c| match c {
                            b'+' => b'-',
                            b'/' => b'_',
                            c => *c,
                        })
                        .collect();
                    forms.insert(core);
                    forms.insert(url);
                }
            }
        }
    }
    forms.into_iter().collect()
}

fn leaks(blob: &[u8], forms: &[Vec<u8>]) -> bool {
    forms
        .iter()
        .any(|f| blob.windows(f.len()).any(|w| w == f.as_slice()))
}

// ── one scenario ───────────────────────────────────────────────────────

struct Fakes {
    vault: ReplayVault,
    ldap: ReplayLdap,
    kc: ReplayKeycloak,
}

/// run.py `World.configure` of a scenario (`step` false) or a step set-up.
fn configure(f: &Fakes, src: &Value, step: bool) {
    let has = |k: &str| src.get(k).is_some();
    if has("ldap") || !step {
        let lc = src.get("ldap").cloned().unwrap_or(Value::Null);
        let down = lc.get("down").is_some_and(truthy);
        f.ldap
            .set_directory(directory_of(lc.get("directory")), down);
    }
    if has("keycloak") || !step {
        let kc = src
            .get("keycloak")
            .filter(|v| truthy(v))
            .cloned()
            .unwrap_or(json!({}));
        // A step's reconfiguration without "users" keeps the realm's users.
        let keep = step && kc.get("users").is_none();
        f.kc.configure(&kc, keep);
    }
    // The Vault answers are the recorded ones (vault_raw): a set-up's
    // script, proxy, fault or down mode is in them.
}

/// fixtures.py `env_for`.
fn env_for(work: &Path, extra: &Value) -> HashMap<String, Vec<u8>> {
    let w = |p: &str| work.join(p).to_string_lossy().into_owned();
    let mut env: HashMap<String, Vec<u8>> = [
        ("VAULT_ADDR", format!("http://127.0.0.1:{VAULT_PORT}")),
        ("VAULT_ROLE_ID_FILE", w("vault/role-id")),
        ("VAULT_SECRET_ID_FILE", w("vault/secret-id")),
        ("LLDAP_URL", format!("ldap://127.0.0.1:{LDAP_PORT}")),
        ("LLDAP_BIND_PASSWORD", fix("LDAP_PW").to_string()),
        ("PORTCULLIS_DOMAIN", DOMAIN.to_string()),
        ("ENROLL_SECRETS_DIR", w("secrets")),
        ("KEYCLOAK_URL", format!("http://127.0.0.1:{KC_PORT}")),
        ("GATE_MAP_FILE", w("group-gate-map.conf")),
        ("ENROLL_DIFF_CLOCK_FILE", w("clock")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.into_bytes()))
    .collect();
    if let Some(m) = extra.as_object() {
        for (k, v) in m {
            match v {
                Value::Null => {
                    env.remove(k);
                }
                v => {
                    env.insert(k.clone(), fill_fix(&text_of(v)).into_bytes());
                }
            }
        }
    }
    env
}

/// fixtures.py `write_fixture_files`.
fn write_files(work: &Path, role_id: &str, secret_id: &str, files: &Value) {
    let mut base: BTreeMap<String, Vec<u8>> = [
        (
            "secrets/invite-client-secret",
            format!("{}\n", fix("CLIENT_SECRET")),
        ),
        (
            "secrets/invite-api-secret",
            format!("{}\n", fix("API_SECRET")),
        ),
        (
            "secrets/nodeadm-api-secret",
            format!("{}\n", fix("NODEADM_SECRET")),
        ),
        (
            "secrets/keycloak-client-secret",
            format!("{}\n", fix("KC_SECRET")),
        ),
        ("vault/role-id", role_id.to_string()),
        ("vault/secret-id", secret_id.to_string()),
        (
            "group-gate-map.conf",
            "hub=lldap_admin\ndirectory = console_admins\nphotos=users_photos\n".into(),
        ),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.into_bytes()))
    .collect();
    if let Some(m) = files.as_object() {
        for (k, v) in m {
            match v {
                Value::Null => {
                    base.remove(k);
                }
                Value::String(s) => {
                    base.insert(k.clone(), fill_fix(s).into_bytes());
                }
                o => {
                    base.insert(k.clone(), hex::decode(o["hex"].as_str().unwrap()).unwrap());
                }
            }
        }
    }
    use std::os::unix::fs::OpenOptionsExt;
    for (rel, content) in base {
        let p = work.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&p)
            .unwrap();
        f.write_all(&content).unwrap();
    }
}

fn write_clock(work: &Path, value: &str) {
    let p = work.join("clock");
    let tmp = work.join("clock.tmp");
    std::fs::write(&tmp, format!("{value}\n")).unwrap();
    std::fs::rename(&tmp, &p).unwrap();
}

struct ConnIds(HashMap<usize, usize>);

impl ConnIds {
    fn id(&mut self, n: usize) -> usize {
        let next = self.0.len() + 1;
        *self.0.entry(n).or_insert(next)
    }
}

struct Run<'a> {
    name: String,
    fakes: &'a Fakes,
    binder: Binder,
    conns: [ConnIds; 3],
    logs: Sink,
    mark: usize,
    forms: &'a [Vec<u8>],
    problems: Vec<String>,
    raw_answers: Vec<Vec<u8>>,
    /// The Vault requests' Content-Length values as sent, since the last
    /// `take_vcl` (run.py `transcripts`' exact).
    vcl: Vec<Value>,
    /// This server's JWKS (GET /oidc/jwks out of band, once).
    jwks: Option<Value>,
}

impl Run<'_> {
    fn fail(&mut self, step: &str, what: &str, want: &Value, got: &Value) {
        let msg = format!(
            "{}/{step}: {what} differs\n  recorded: {}\n  replayed: {}",
            self.name,
            py_json_sorted(want),
            py_json_sorted(got)
        );
        // run.py `say`: a line with a secret form is never printed.
        if leaks(msg.as_bytes(), self.forms) {
            self.problems.push(format!(
                "{}/{step}: {what} differs (withheld: it carries a secret marker)",
                self.name
            ));
        } else {
            self.problems.push(msg);
        }
    }

    /// Waits for the step's recorded counts (Vault exchanges, LDAP records
    /// and connections, Keycloak exchanges, log lines), then `quiet` more
    /// (run.py `settle`'s min_s: the scenario's own for a step).
    fn settle(&self, rec: &Value, quiet: Duration) {
        let n = |k: &str| rec["transcript"][k].as_array().map_or(0, Vec::len);
        let ldap_conns = rec["transcript"]["ldap"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r["conn"].as_u64())
            .max()
            .unwrap_or(0) as usize;
        let logs = rec["logs"].as_array().map_or(0, Vec::len);
        let deadline = Instant::now() + STEP_WAIT;
        let f = self.fakes;
        let _ = f.vault.http.wait(n("vault"), deadline)
            && f.ldap.wait(ldap_conns, n("ldap"), deadline)
            && f.kc.http.wait(n("keycloak"), deadline)
            && {
                while self.lines() < logs && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
                true
            };
        std::thread::sleep(quiet);
    }

    fn lines(&self) -> usize {
        let b = self.logs.0.lock().unwrap();
        b[self.mark.min(b.len())..]
            .iter()
            .filter(|c| **c == b'\n')
            .count()
    }

    /// The log bytes since the last call (whole lines only).
    fn new_logs(&mut self) -> Vec<u8> {
        let b = self.logs.0.lock().unwrap();
        let end = b[..].iter().rposition(|c| *c == b'\n').map_or(0, |p| p + 1);
        if end <= self.mark {
            return Vec::new();
        }
        let out = b[self.mark..end].to_vec();
        self.mark = end;
        out
    }

    /// run.py `transcripts`.
    fn transcripts(&mut self) -> Value {
        let mut vault = Vec::new();
        for e in self.fakes.vault.http.take() {
            self.vcl.push(json!(e
                .req
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()));
            let (heads, _) = if e.resp.is_empty() {
                (Vec::new(), Vec::new())
            } else {
                parse_answers(&e.resp, false)
            };
            let st = heads
                .last()
                .map(|h| json!(h.status.split(' ').nth(1).unwrap().parse::<i64>().unwrap()));
            let conn = self.conns[0].id(e.conn);
            let proxy = self.binder.vault_times;
            let headers: Vec<Value> = e
                .req
                .headers
                .iter()
                .map(|(k, v)| {
                    let b = self.binder.header(k, v);
                    // Proxy scenarios: a request carrying bound values has
                    // that side's length.
                    if proxy && k.eq_ignore_ascii_case("content-length") {
                        json!([k, "${LEN}"])
                    } else {
                        json!([k, b])
                    }
                })
                .collect();
            // run.py binds the headers before the target: placeholder
            // numbering follows that order.
            let target = self.binder.text(&e.req.target);
            let body = self.binder.text(&latin1(&e.req.body));
            let mut ans = heads.last().map_or(String::new(), |h| latin1(&h.body));
            if proxy {
                // A real Vault's JSON has its own key order: sorted.
                if let Ok(v) = serde_json::from_str::<Value>(&ans) {
                    ans = py_json_compact(&v);
                }
            }
            let answer = self.binder.text(&ans);
            vault.push(json!({
                "conn": conn, "method": e.req.method, "target": target, "headers": headers, "body": body,
                "status": st, "answer": answer, "close": e.close, "fault": e.fault,
            }));
        }
        let mut ldap = Vec::new();
        for mut r in self.fakes.ldap.take() {
            let c = r["conn"].as_u64().unwrap() as usize;
            r.insert("conn".into(), json!(self.conns[1].id(c)));
            let text = self.binder.text(&py_json_sorted(&json!(r)));
            ldap.push(serde_json::from_str::<Value>(&text).unwrap());
        }
        let mut kcs = Vec::new();
        for e in self.fakes.kc.http.take() {
            let mut r = kc::record(&e, KC_TOKEN, KC_SECRET);
            r.insert("conn", json!(self.conns[2].id(e.conn)));
            let t = self.binder.text(r["target"].as_str().unwrap());
            r.insert("target", json!(t));
            let b = self.binder.text(r["body"].as_str().unwrap());
            r.insert("body", json!(b));
            kcs.push(json!(r));
        }
        json!({"vault": vault, "ldap": ldap, "keycloak": kcs})
    }

    /// Queues a step's recorded Vault answers, opaque placeholders filled.
    fn plan(&mut self, step: &Value, lens: &Value) {
        let mut out = Vec::new();
        for (i, a) in step["vault_raw"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let text = a["answer"].as_str().unwrap();
            for ph in placeholders(text) {
                let kind = ph[2..ph.len() - 1].trim_end_matches(|c: char| c.is_ascii_digit());
                if OPAQUE_KINDS.contains(&kind) && !self.binder.opaque.contains_key(&ph) {
                    let len = lens[&ph]
                        .as_u64()
                        .unwrap_or_else(|| panic!("no recorded length of {ph}"))
                        as usize;
                    self.binder.opaque.insert(ph.clone(), stand_in(&ph, len));
                }
            }
            let fault = step["rust"]["transcript"]["vault"][i]["fault"]
                .as_str()
                .map(str::to_string);
            out.push(Planned {
                raw: latin1_bytes(&fill(text, &self.binder.opaque)),
                close: a["close"].as_bool().unwrap(),
                delay: a["delay"].as_f64().unwrap_or(0.0),
                fault,
            });
        }
        self.fakes.vault.push(out);
    }

    /// Recorded Vault answers nobody asked for: a difference.
    fn vault_left(&mut self, step: &str, rec: &Value) {
        let left = self.fakes.vault.left();
        if left != 0 {
            let w = json!(rec["vault_raw"].as_array().map_or(0, Vec::len));
            self.fail(
                step,
                "the number of Vault requests",
                &w,
                &json!(format!("{left} answers left")),
            );
        }
    }

    /// run.py's `exact` of a step: a proxy scenario's framing digits and
    /// Content-Lengths as sent (`framing` / `content_length` per head of
    /// the answer, None for the start, the stop and a CLI step), every
    /// Vault request's; None in a script scenario.
    fn exact(&mut self, answer: Option<&[u8]>, head: bool) -> Value {
        let vcl = std::mem::take(&mut self.vcl);
        if !self.binder.vault_times {
            return Value::Null;
        }
        let (framing, cl) = match answer {
            None => (Value::Null, Value::Null),
            Some(raw) => {
                let parsed = if raw.is_empty() {
                    Vec::new()
                } else {
                    parse_answers(raw, head).0
                };
                (
                    json!(parsed.iter().map(|h| h.framing.clone()).collect::<Vec<_>>()),
                    json!(parsed
                        .iter()
                        .map(|h| h
                            .headers
                            .iter()
                            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .map(|(_, v)| v.clone())
                            .collect::<Vec<_>>())
                        .collect::<Vec<_>>()),
                )
            }
        };
        json!({"framing": framing, "content_length": cl, "vault_content_length": vcl})
    }

    /// This server's JWKS, fetched once per scenario (run.py: no side
    /// effect, no log line).
    fn jwks(&mut self) -> Value {
        if self.jwks.is_none() {
            let (raw, _) = exchange(
                8445,
                b"GET /oidc/jwks HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n",
                10.0,
                false,
            );
            let body = parse_answers(&raw, false)
                .0
                .last()
                .map(|h| h.body.clone())
                .unwrap_or_default();
            self.jwks = Some(serde_json::from_slice(&body).unwrap_or(Value::Null));
        }
        self.jwks.clone().unwrap()
    }

    /// The answer's raw id_tokens (run.py: JSON_FIELD_RE over the latin-1
    /// answer, in order): each must verify ES256 against this replay's own
    /// JWKS; their sha256s in order (compared with the export's).
    fn id_tokens(&mut self, step: &str, raw: &[u8]) -> Value {
        let toks: Vec<String> =
            replay::binder::json_fields(&latin1(raw).chars().collect::<Vec<_>>())
                .into_iter()
                .filter(|(n, v)| n == "id_token" && !v.is_empty())
                .map(|(_, v)| v)
                .collect();
        if !toks.is_empty() {
            let jwks = self.jwks();
            for (i, t) in toks.iter().enumerate() {
                if let Err(e) = es256_verify(&jwks, t) {
                    self.problems.push(format!(
                        "{}/{step}: id_token {} doesn't verify with the replayed JWKS: {e}",
                        self.name,
                        i + 1
                    ));
                }
            }
        }
        json!(toks.iter().map(|t| sha_hex(t)).collect::<Vec<_>>())
    }

    /// One recorded step's comparison.
    fn compare(&mut self, step: &str, want: &Value, got: &Value) {
        if let Err((known, keys)) = rust_keys(want) {
            self.fail(
                step,
                "the recorded keys (an unknown or missing one)",
                &known,
                &keys,
            );
        }
        // The checks: a recorded id_token check must have verified (the
        // replay verifies its own tokens itself: id_tokens); a .p12's bytes
        // are its ${P12<n>} binding's sha256.
        if let Some(t) = want["checks"].get("id_token") {
            if t.get("verifies") != Some(&Value::Bool(true)) {
                self.fail(
                    step,
                    "the recorded id_token check",
                    &json!({"verifies": true}),
                    t,
                );
            }
            if want["id_tokens"].as_array().is_none_or(Vec::is_empty) {
                self.fail(
                    step,
                    "id_tokens (a checked id_token)",
                    &json!(["…"]),
                    &want["id_tokens"],
                );
            }
        }
        // A recorded HTML answer: its heads, headers, body, framing and
        // exact by the HTML view (the module doc); the rest below.
        let html = header_pairs(&want["headers"]).is_some_and(|h| html_view::is_html(&h));
        let by_view: &[&str] = if html {
            self.compare_html(step, want, got);
            &["heads", "headers", "body", "framing", "exact"]
        } else {
            &[]
        };
        for k in [
            "status",
            "heads",
            "headers",
            "body",
            "framing",
            "end",
            "extra",
            "transcript",
            "logs",
            "exit",
            "state",
            "cli",
            "captured",
            "vtimes",
            "id_tokens",
            "exact",
        ] {
            if by_view.contains(&k) {
                continue;
            }
            let (w, g) = (
                want.get(k).unwrap_or(&Value::Null),
                got.get(k).unwrap_or(&Value::Null),
            );
            if k == "vtimes" {
                if !vtimes_eq(w, g) {
                    self.fail(step, "Vault's own times (vtimes)", w, g);
                }
            } else if k == "transcript" {
                for t in TRANSCRIPTS {
                    let differs = if t == "ldap" {
                        ldap_by_conn(&w[t]) != ldap_by_conn(&g[t])
                    } else {
                        w[t] != g[t]
                    };
                    if differs {
                        self.fail(step, &format!("the {t} transcript"), &w[t], &g[t]);
                    }
                }
            } else if w != g {
                self.fail(step, k, w, g);
            }
        }
        // A shape is a function of the PEM's bytes (checked by sha256 at
        // the end) and the recorded clock: the new placeholders must match.
        let ws: BTreeSet<String> = want["shapes"]
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let gs: BTreeSet<String> = got["shapes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        if ws != gs {
            self.fail(step, "the new PEM placeholders", &json!(ws), &json!(gs));
        }
    }

    /// A recorded HTML answer's heads, headers, body, framing and exact
    /// (rulings 4/5, R3–R6): `got["html_live"]` carries the live final
    /// body's length (raw, before binding) and whether the request was a
    /// HEAD.
    fn compare_html(&mut self, step: &str, want: &Value, got: &Value) {
        let csp = expected_csp();
        for d in html_step_diffs(want, got, csp.as_deref()) {
            // Each difference is "<key> (<why>)": the key's two values go
            // with it (the whole step without a live answer).
            let key = d.split(' ').next().unwrap_or("").to_string();
            let (w, g) = if HTML_KEYS.contains(&key.as_str()) {
                (&want[key.as_str()], &got[key.as_str()])
            } else {
                (want, got)
            };
            self.fail(step, &d, w, g);
        }
    }
}

/// The recorded keys `html_step_diffs` compares for an HTML answer.
const HTML_KEYS: [&str; 5] = ["heads", "headers", "body", "framing", "exact"];

/// A recorded HTML answer's heads, headers, body, framing and exact against
/// the live step (rulings 4/5, R3–R6), every difference worded as
/// "<key> (<why>)"; empty = equal. `got["html_live"]` carries the live
/// final body's length (raw, before binding) and whether the request was a
/// HEAD; without it the step differs.
fn html_step_diffs(want: &Value, got: &Value, csp: Option<&str>) -> Vec<String> {
    let live = &got["html_live"];
    let (Some(len), Some(head)) = (live["len"].as_u64(), live["head"].as_bool()) else {
        return vec!["the live HTML answer (none)".to_string()];
    };
    let len = len as usize;
    let mut diffs = Vec::new();
    let status = want["status"].as_u64().unwrap_or(0) as u16;
    let rec_h = header_pairs(&want["headers"]).unwrap_or_default();
    let headers_rule = |g: &Value| -> Result<(), String> {
        let got_h = header_pairs(g).ok_or("no live headers")?;
        html_view::compare_html_headers(&rec_h, &got_h, len, head, status, csp)
    };
    if let Err(e) = headers_rule(&got["headers"]) {
        diffs.push(format!("headers ({e})"));
    }
    // heads: every earlier head (a 1xx) exact, the final one's status line
    // exact and its headers by the rule.
    let heads_ok = match (want["heads"].as_array(), got["heads"].as_array()) {
        (Some(w), Some(g)) if w.len() == g.len() && !w.is_empty() => {
            let n = w.len() - 1;
            if w[..n] != g[..n] || w[n][0] != g[n][0] {
                Err("an earlier head or the status line differs".to_string())
            } else {
                headers_rule(&g[n][1])
            }
        }
        _ => Err("a different number of heads".to_string()),
    };
    if let Err(e) = heads_ok {
        diffs.push(format!("heads ({e})"));
    }
    let body = |v: &Value| v.as_str().map(bound_bytes).unwrap_or_default();
    if let Err(e) = html_view::compare_bodies(&rec_h, &body(&want["body"]), &body(&got["body"])) {
        diffs.push(format!("body ({e})"));
    }
    let live_cl = header_pairs(&got["headers"]).and_then(|h| {
        match html_view::header_values(&h, "Content-Length").as_slice() {
            [v] => Some(v.to_string()),
            _ => None,
        }
    });
    let framing = match (want["framing"].as_str(), got["framing"].as_str()) {
        (Some(w), Some(g)) => html_view::compare_framing(w, g, live_cl.as_deref()),
        _ if want["framing"] == got["framing"] => Ok(()),
        _ => Err("framing differs".to_string()),
    };
    if let Err(e) = framing {
        diffs.push(format!("framing ({e})"));
    }
    if let Err(e) = exact_html(&want["exact"], &got["exact"], len, head) {
        diffs.push(format!("exact ({e})"));
    }
    diffs
}

/// A recorded `[[name, value], …]` header list (None: not one).
fn header_pairs(v: &Value) -> Option<Vec<(String, String)>> {
    v.as_array()?
        .iter()
        .map(|p| Some((p[0].as_str()?.to_string(), p[1].as_str()?.to_string())))
        .collect()
}

/// A bound body (latin-1 text with ASCII placeholders) as bytes again.
fn bound_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        match u8::try_from(u32::from(c)) {
            Ok(b) => out.push(b),
            Err(_) => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

/// A proxy scenario's `exact` of an HTML answer: exception 1 on the final
/// head's framing digits and Content-Length as sent (the live body's
/// length; any decimal on a HEAD), everything else equal. A script
/// scenario's (null) equal.
fn exact_html(want: &Value, got: &Value, len: usize, head: bool) -> Result<(), String> {
    if want.is_null() || want == got {
        return if want == got {
            Ok(())
        } else {
            Err("exact differs".into())
        };
    }
    let mut w = want.clone();
    let last = |v: &Value, k: &str| v[k].as_array().and_then(|a| a.last().cloned());
    // The final head's Content-Length as sent.
    let (wc, gc) = (last(want, "content_length"), last(got, "content_length"));
    let decimal = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    let live_cl = match (&wc, &gc) {
        (Some(Value::Array(wv)), Some(Value::Array(gv))) => match (wv.as_slice(), gv.as_slice()) {
            ([Value::String(wd)], [Value::String(gd)]) if decimal(wd) => {
                let ok = if head {
                    decimal(gd)
                } else {
                    *gd == len.to_string()
                };
                if !ok {
                    return Err(format!("Content-Length {gd:?} with a {len}-byte body"));
                }
                Some(gd.clone())
            }
            _ => None,
        },
        _ => None,
    };
    if let (Some(gc), Some(a)) = (&gc, w["content_length"].as_array_mut()) {
        if live_cl.is_some() {
            if let Some(x) = a.last_mut() {
                *x = gc.clone();
            }
        }
    }
    if let (Some(Value::String(wf)), Some(Value::String(gf))) =
        (last(want, "framing"), last(got, "framing"))
    {
        html_view::compare_framing(&wf, &gf, live_cl.as_deref())?;
        if let Some(x) = w["framing"].as_array_mut().and_then(|a| a.last_mut()) {
            *x = json!(gf);
        }
    }
    if &w == got {
        Ok(())
    } else {
        Err("exact differs beyond the final head's length".into())
    }
}

/// The recorded `rust` object's keys are exactly RUST_KEYS: Err((known,
/// recorded)) otherwise.
fn rust_keys(want: &Value) -> Result<(), (Value, Value)> {
    let keys: BTreeSet<&str> = want
        .as_object()
        .map(|m| m.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let known: BTreeSet<&str> = RUST_KEYS.into_iter().collect();
    if keys == known {
        Ok(())
    } else {
        Err((json!(known), json!(keys)))
    }
}

/// A scenario's work dir: its name hashed (a name with "/" would nest).
fn work_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "enroll-replay-{}-{}",
        std::process::id(),
        &sha_hex(name)[..16]
    ))
}

/// run.py's `ldap_by_conn`: an LDAP transcript as [[conn, [its records]]]
/// in the order the connections first appear. Each connection's records
/// are compared exactly, with the connection count and opening order, but
/// not how records of different connections interleave (one connection's
/// eof races the next one's bind). The report keeps the observed order.
fn ldap_by_conn(recs: &Value) -> Value {
    let Some(recs) = recs.as_array() else {
        return recs.clone();
    };
    let mut groups: Vec<(Value, Vec<Value>)> = Vec::new();
    for rec in recs {
        let k = rec.get("conn").cloned().unwrap_or(Value::Null);
        match groups.iter_mut().find(|(c, _)| *c == k) {
            Some((_, g)) => g.push(rec.clone()),
            None => groups.push((k, vec![rec.clone()])),
        }
    }
    groups.into_iter().map(|(c, g)| json!([c, g])).collect()
}

/// Two steps' `vtimes` ([placeholder, offset from the scenario clock]):
/// the same placeholders and the same offsets. An offset is run.py's
/// `round(x, 3)`, so it is compared as those three decimals (an f64 the
/// export's JSON parser read may be an ulp off; never a millisecond).
fn vtimes_eq(w: &Value, g: &Value) -> bool {
    let (Some(w), Some(g)) = (w.as_array(), g.as_array()) else {
        return w == g;
    };
    w.len() == g.len()
        && w.iter().zip(g).all(|(a, b)| {
            a[0] == b[0]
                && match (a[1].as_f64(), b[1].as_f64()) {
                    (Some(x), Some(y)) => format!("{x:.3}") == format!("{y:.3}"),
                    _ => a[1] == b[1],
                }
        })
}

/// The `${...}` placeholders in a text, in order.
fn placeholders(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(a) = rest.find("${") {
        let after = &rest[a + 2..];
        let Some(b) = after.find('}') else { break };
        out.push(format!("${{{}}}", &after[..b]));
        rest = &after[b + 1..];
    }
    out
}

/// `re.sub(r"[0-9]+", "N", framing)`.
fn digits_as_n(f: &str) -> String {
    let mut out = String::new();
    let mut in_digits = false;
    for c in f.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push('N');
            }
            in_digits = true;
        } else {
            out.push(c);
            in_digits = false;
        }
    }
    out
}

fn answer_summary(raw: &[u8], end: &str, binder: &mut Binder, head: bool) -> Value {
    let (parsed, rest) = if raw.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        parse_answers(raw, head)
    };
    let mut heads = Vec::new();
    for h in &parsed {
        let proxy = binder.vault_times;
        let hdrs: Vec<Value> = h
            .headers
            .iter()
            .map(|(k, v)| {
                let b = binder.header(k, v);
                // Proxy scenarios: a bound value's length is that Vault's.
                if proxy && k.eq_ignore_ascii_case("content-length") {
                    json!([k, "${LEN}"])
                } else {
                    json!([k, b])
                }
            })
            .collect();
        let framing = if proxy {
            digits_as_n(&h.framing)
        } else {
            h.framing.clone()
        };
        let body = binder.text(&latin1(&h.body));
        heads.push((h.status.clone(), hdrs, framing, body));
    }
    let extra = binder.text(&latin1(&rest));
    // Answer.status: the last non-1xx head's code (0 without one).
    let status = parsed
        .iter()
        .rev()
        .find(|h| is_final(h))
        .or(parsed.last())
        .and_then(|h| {
            h.status
                .split(' ')
                .nth(1)
                .and_then(|c| c.parse::<i64>().ok())
        })
        .unwrap_or(0);
    let last = heads.last();
    json!({
        "status": status,
        "heads": heads.iter().map(|(s, h, _, _)| json!([s, h])).collect::<Vec<_>>(),
        "headers": last.map(|l| json!(l.1)),
        "body": last.map(|l| json!(l.3)),
        "framing": last.map(|l| json!(l.2)),
        "end": end,
        "extra": extra,
    })
}

/// run.py `parse_ns`: an RFC 3339 (nano) time as Unix nanoseconds.
fn parse_ns(s: &str) -> i128 {
    let c: Vec<char> = s.chars().collect();
    let n = |a: usize, b: usize| -> i64 { c[a..b].iter().collect::<String>().parse().unwrap() };
    assert!(c.len() >= 20 && c[10] == 'T', "bad clock {s:?}");
    let sec = replay::binder::timegm(n(0, 4), n(5, 7), n(8, 10), n(11, 13), n(14, 16), n(17, 19));
    let mut j = 19;
    let mut frac = 0i128;
    if c[j] == '.' {
        let mut k = j + 1;
        while c[k].is_ascii_digit() {
            k += 1;
        }
        let f: String = c[j + 1..k].iter().collect();
        assert!(f.len() <= 9, "bad clock {s:?}");
        frac = format!("{f:0<9}").parse().unwrap();
        j = k;
    }
    let off = match c[j] {
        'Z' => 0,
        '+' | '-' => {
            let o = n(j + 1, j + 3) * 3600 + n(j + 4, j + 6) * 60;
            if c[j] == '+' {
                o
            } else {
                -o
            }
        }
        _ => panic!("bad clock {s:?}"),
    };
    i128::from(sec - off) * 1_000_000_000 + frac
}

/// run.py `run_cli` in process: (exit, stdout, stderr); exit "timeout"
/// past the step's timeout.
fn run_cli(args: Vec<Vec<u8>>, timeout: f64) -> (Value, Vec<u8>, Vec<u8>) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = enroll::cli::run_invite_io(&args, &enroll::cli::post_local, &mut out, &mut err);
        let _ = tx.send((code, out, err));
    });
    match rx.recv_timeout(Duration::from_secs_f64(timeout)) {
        Ok((code, out, err)) => (json!(code), out, err),
        Err(_) => (json!("timeout"), Vec::new(), Vec::new()),
    }
}

/// Replays one scenario; its problems (empty = every recorded item back).
fn replay_scenario(scen: &Value, steps: &[&Value], forms: &[Vec<u8>]) -> Vec<String> {
    let name = scen["name"].as_str().unwrap().to_string();
    let setup = &scen["setup"];
    // The name hashed: a name with "/" (cert_api_sweep:/internal/...) would
    // make nested dirs remove_dir_all leaves behind.
    let work = work_dir(&name);
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    // A proxy run's AppRole ids were its dev Vault's (never exported):
    // stand-ins of their lengths, bound as ${ROLE_ID} / ${SECRET_ID}.
    let (role_id, secret_id) = match setup.get("approle_lens") {
        Some(l) => (
            stand_in("${ROLE_ID}", l[0].as_u64().unwrap() as usize),
            stand_in("${SECRET_ID}", l[1].as_u64().unwrap() as usize),
        ),
        None => (
            setup["role_id"].as_str().unwrap().to_string(),
            setup["secret_id"].as_str().unwrap().to_string(),
        ),
    };
    let clock = scen["clock"].as_str().unwrap();
    // run.py: `base = parse_ns(clock) / 1e9` (Python's int / float).
    let base = parse_ns(clock) as f64 / 1e9;
    let vault_times = setup["vault"]["mode"].as_str() == Some("proxy");
    // run.py `settle`'s min_s for a step: the scenario's own.
    let quiet = Duration::from_secs_f64(scen["settle"].as_f64().expect("the scenario's settle"));
    write_files(&work, &role_id, &secret_id, &setup["files"]);
    write_clock(&work, clock);
    let mut fixed: Vec<(String, String)> = FIX
        .iter()
        .map(|(k, v)| (format!("FIX:{k}"), v.to_string()))
        .collect();
    fixed.push(("ROLE_ID".into(), role_id.clone()));
    fixed.push(("SECRET_ID".into(), secret_id.clone()));
    // run.py `prebound`: a proxy scenario's own UUIDs and SSH keys, bound
    // by value up front.
    for (k, v) in scen["prebound"].as_object().into_iter().flatten() {
        fixed.push((k.clone(), v.as_str().unwrap().to_string()));
    }
    let fakes = Fakes {
        vault: ReplayVault::start(VAULT_PORT),
        ldap: ReplayLdap::start(
            LDAP_PORT,
            BIND_DN.as_bytes(),
            fix("LDAP_PW").as_bytes(),
            BASE_DN.as_bytes(),
        ),
        kc: ReplayKeycloak::start(KC_PORT, KC_TOKEN, KC_SECRET),
    };
    configure(&fakes, setup, false);
    let logs = Sink(Arc::new(Mutex::new(Vec::new())));
    enroll::gocompat::log::set_output(Some(Box::new(logs.clone())));
    enroll::vault_auth::test_hooks::set_clock_file(Some(work.join("clock")));
    enroll::rng::test_hooks::seed(Some(scen["rust_seed"].as_str().unwrap().as_bytes()));
    let mut run = Run {
        name: name.clone(),
        fakes: &fakes,
        binder: Binder::new(&fixed, base, vault_times, &FIX),
        conns: [
            ConnIds(HashMap::new()),
            ConnIds(HashMap::new()),
            ConnIds(HashMap::new()),
        ],
        logs: logs.clone(),
        mark: 0,
        forms,
        problems: Vec::new(),
        raw_answers: Vec::new(),
        vcl: Vec::new(),
        jwks: None,
    };
    let lens = scen["lens"].clone();
    let env = env_for(&work, &setup["env"]);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    // main.rs `serve` + server::run, in their order.
    let start = steps[0];
    assert_eq!(
        start["kind"], "start",
        "{name}: the export's first step isn't its start"
    );
    run.plan(start, &lens);
    let get = |k: &str| env.get(k).cloned();
    let printf = enroll::gocompat::log::printf;
    let started: Result<(), ()> = (|| {
        let (cfg, lines) =
            config::load(&get, &config::read_file).map_err(|e| printf(&e.log_line()))?;
        server::check_templates().map_err(|e| printf(&e.log_line()))?;
        for l in &lines {
            printf(l);
        }
        let ready = cfg.ready_lines();
        let state = server::start_state(cfg).map_err(|e| printf(&e.log_line()))?;
        rt.block_on(async {
            let b = |l: Listener| server::bind(state.addr(l)).map_err(|t| printf(&t));
            let (oidc, api, local) = (b(Listener::Oidc)?, b(Listener::Api)?, b(Listener::Local)?);
            enroll::gocompat::log::printf_bytes(&state.vault().startup_line().await);
            for l in &ready {
                printf(l);
            }
            let public = b(Listener::Public)?;
            server::serve_with(
                state.clone(),
                Listeners {
                    public,
                    oidc,
                    api,
                    local,
                },
            );
            Ok(())
        })
    })();
    let state = if started.is_ok() { "ready" } else { "exited" };
    if started.is_ok() {
        // run.py `wait_ready`: every listener accepts.
        for p in [8443, 8444, 8445, 8446] {
            let _ = TcpStream::connect(("127.0.0.1", p));
        }
    }
    run.settle(&start["rust"], QUIET);
    let t = run.transcripts();
    let raw = run.new_logs();
    let l = norm_logs(&raw, &mut run.binder);
    let exact = run.exact(None, false);
    let got = json!({"status": 0, "heads": [], "headers": null, "body": null, "framing": null, "end": null,
        "extra": null, "transcript": t, "logs": l, "exit": null, "state": state, "shapes": run.binder.take_shapes(),
        "vtimes": run.binder.take_vtimes(), "cli": null, "captured": null, "id_tokens": null, "exact": exact});
    run.compare("start", &start["rust"], &got);

    for rec in &steps[1..steps.len() - 1] {
        let sname = rec["step"].as_str().unwrap();
        assert_eq!(rec["kind"], "step");
        if state != "ready" {
            // run.py: not run ({"not_run": state}: no answer, nothing recorded).
            let got = json!({"status": 0, "heads": [], "headers": null, "body": null, "framing": null,
                "end": null, "extra": null, "transcript": {"vault": [], "ldap": [], "keycloak": []},
                "logs": [], "exit": null, "state": null, "shapes": [], "vtimes": null, "cli": null,
                "captured": null, "id_tokens": null, "exact": null});
            run.compare(sname, &rec["rust"], &got);
            continue;
        }
        write_clock(&work, rec["clock"].as_str().unwrap());
        if let Some(s) = rec.get("setup").filter(|s| !s.is_null()) {
            configure(&fakes, s, true);
        }
        let since = run.binder.since();
        run.plan(rec, &lens);
        if let Some(args) = rec["request"].get("cli") {
            // run.py `run_cli`: `enroll invite <args>` against this
            // server's loopback listener, here in process (cli.rs
            // `run_invite_io`, what main's Invite arm runs).
            let args: Vec<Vec<u8>> = args
                .as_array()
                .unwrap()
                .iter()
                .map(|a| latin1_bytes(&run.binder.sub(&text_of(a))))
                .collect();
            let (code, out, err) = run_cli(args, rec["timeout"].as_f64().unwrap_or(30.0));
            run.raw_answers.push([out.clone(), err.clone()].concat());
            run.settle(&rec["rust"], quiet);
            let t = run.transcripts();
            let stdout = run.binder.text(&latin1(&out));
            let stderr = norm_logs(&err, &mut run.binder);
            let lraw = run.new_logs();
            let logs = norm_logs(&lraw, &mut run.binder);
            let shapes = run.binder.take_shapes();
            let vtimes = run.binder.take_vtimes();
            let captured = run.binder.capture(since, &rec["capture"]);
            let exact = run.exact(None, false);
            let got = json!({"status": null, "heads": [], "headers": null, "body": null, "framing": null,
                "end": null, "extra": null, "transcript": t, "logs": logs, "exit": null, "state": null,
                "shapes": shapes, "vtimes": vtimes, "captured": captured,
                "cli": {"exit": code, "stdout": stdout, "stderr": stderr}, "id_tokens": null, "exact": exact});
            run.compare(sname, &rec["rust"], &got);
            run.vault_left(sname, rec);
            continue;
        }
        let req = build_request(&rec["request"], &run.binder);
        let head = rec["request"]["method"] == "HEAD";
        let port = match rec["listener"].as_str().unwrap() {
            "public" => 8443,
            "api" => 8444,
            "oidc" => 8445,
            "local" => 8446,
            o => panic!("listener {o}"),
        };
        let (raw, end) = exchange(port, &req, rec["timeout"].as_f64().unwrap_or(30.0), head);
        run.raw_answers.push(raw.clone());
        run.settle(&rec["rust"], quiet);
        let t = run.transcripts();
        let mut got = answer_summary(&raw, end, &mut run.binder, head);
        let lraw = run.new_logs();
        got["transcript"] = t;
        got["logs"] = json!(norm_logs(&lraw, &mut run.binder));
        got["exit"] = Value::Null;
        got["state"] = Value::Null;
        got["shapes"] = json!(run.binder.take_shapes());
        got["vtimes"] = json!(run.binder.take_vtimes());
        got["cli"] = Value::Null;
        got["captured"] = json!(run.binder.capture(since, &rec["capture"]));
        got["exact"] = run.exact(Some(&raw), head);
        got["id_tokens"] = run.id_tokens(sname, &raw);
        // For an HTML answer's view (compare_html): the final body's raw
        // length, and whether the request was a HEAD (a raw HEAD request
        // is read as a GET: its answer is `length:N:cut`).
        let raw_head = head
            || rec["request"]
                .get("raw")
                .is_some_and(|r| text_of(r).starts_with("HEAD "));
        let live_len = if raw.is_empty() {
            None
        } else {
            parse_answers(&raw, head).0.last().map(|h| h.body.len())
        };
        got["html_live"] = json!({"len": live_len, "head": raw_head});
        run.compare(sname, &rec["rust"], &got);
        run.vault_left(sname, rec);
    }

    // The stop: the server's tasks and sockets go with the runtime.
    let stop = steps[steps.len() - 1];
    assert_eq!(stop["kind"], "stop");
    rt.shutdown_timeout(Duration::from_secs(5));
    std::thread::sleep(QUIET);
    let t = run.transcripts();
    let tail = {
        let b = run.logs.0.lock().unwrap();
        b[run.mark.min(b.len())..].to_vec()
    };
    let l = norm_logs(&tail, &mut run.binder);
    let exact = run.exact(None, false);
    // The exit status is the process's (SIGTERM's default action: -15; a
    // refused start: 1). In process there is no exit to observe: the
    // recorded one must be the one this start implies.
    let exit = if state == "ready" { -15 } else { 1 };
    let got = json!({"status": 0, "heads": [], "headers": null, "body": null, "framing": null, "end": null,
        "extra": null, "transcript": t, "logs": l, "exit": exit, "state": null, "shapes": run.binder.take_shapes(),
        "vtimes": run.binder.take_vtimes(), "cli": null, "captured": null, "id_tokens": null, "exact": exact});
    run.compare("stop", &stop["rust"], &got);

    // Every bound value: sha256 equal; the opaque ones are this replay's
    // own stand-ins, bound under the recorded placeholder.
    let want = scen["bindings"].as_object().unwrap();
    let mut got_b = BTreeMap::new();
    for (v, ph) in &run.binder.order {
        if ph.starts_with("${FIX:") || ph == "${ROLE_ID}" || ph == "${SECRET_ID}" {
            continue;
        }
        got_b.insert(ph.clone(), sha_hex(v));
    }
    let want_keys: BTreeSet<&String> = want.keys().collect();
    let got_keys: BTreeSet<&String> = got_b.keys().collect();
    if want_keys != got_keys {
        run.fail(
            "*",
            "the bound placeholders",
            &json!(want_keys),
            &json!(got_keys),
        );
    }
    for (ph, sha) in &got_b {
        if let Some(stand) = run.binder.opaque.get(ph) {
            if run.binder.rev.get(ph) != Some(stand) {
                run.fail(
                    "*",
                    &format!("{ph} (a stand-in bound elsewhere)"),
                    &json!(stand),
                    &json!(run.binder.rev.get(ph)),
                );
            }
        } else if want.get(ph).and_then(Value::as_str) != Some(sha.as_str()) {
            run.fail(
                "*",
                &format!("the value of {ph} (sha256)"),
                &want[ph],
                &json!(sha),
            );
        }
    }

    // The secret scan: every log line and answer.
    let all_logs = run.logs.0.lock().unwrap().clone();
    if leaks(&all_logs, run.forms) {
        run.problems
            .push(format!("{name}: secret scan: a marker in the log"));
    }
    for (i, a) in run.raw_answers.iter().enumerate() {
        if leaks(a, run.forms) {
            run.problems.push(format!(
                "{name}: secret scan: a marker in the answer of step {}",
                i + 1
            ));
        }
    }
    enroll::gocompat::log::set_output(None);
    enroll::vault_auth::test_hooks::set_clock_file(None);
    enroll::rng::test_hooks::seed(None);
    let problems = std::mem::take(&mut run.problems);
    drop(run);
    drop(fakes);
    let _ = std::fs::remove_dir_all(&work);
    problems
}

/// An export file's (bytes, JSON text): a gzipped one (the committed
/// diff_fixed.json.gz, a CI leg's) decompressed through `take(cap + 1)`,
/// refused past `cap` bytes; a plain one as is (a local run's).
fn load_export(path: &Path, cap: u64) -> Result<(Vec<u8>, String), String> {
    let file = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !file.starts_with(&[0x1f, 0x8b]) {
        let text =
            String::from_utf8(file.clone()).map_err(|e| format!("{}: {e}", path.display()))?;
        return Ok((file, text));
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(&file[..])
        .take(cap + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{}: gzip: {e}", path.display()))?;
    if out.len() as u64 > cap {
        return Err(format!(
            "{}: decompresses past the {cap}-byte cap",
            path.display()
        ));
    }
    let text = String::from_utf8(out).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((file, text))
}

/// Replays a whole export: (scenarios, steps) replayed.
fn replay_text(text: &str) -> (usize, usize) {
    let forms = marker_forms();
    assert!(
        !leaks(text.as_bytes(), &forms),
        "the export carries a secret marker"
    );
    let doc: Value = serde_json::from_str(text).unwrap();
    assert_eq!(
        doc["version"].as_u64(),
        Some(EXPORT_VERSION),
        "export version"
    );
    let steps = doc["steps"].as_array().unwrap();
    let mut by: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for s in steps {
        by.entry(s["scenario"].as_str().unwrap())
            .or_default()
            .push(s);
    }
    let scens = doc["scenarios"].as_array().unwrap();
    let mut problems = Vec::new();
    let mut n_steps = 0;
    for scen in scens {
        let name = scen["name"].as_str().unwrap();
        let st = by
            .remove(name)
            .unwrap_or_else(|| panic!("{name}: no steps in the export"));
        n_steps += st.len();
        let p = replay_scenario(scen, &st, &forms);
        println!(
            "{} {name} ({} steps)",
            if p.is_empty() { "ok  " } else { "FAIL" },
            st.len()
        );
        problems.extend(p);
    }
    assert!(
        by.is_empty(),
        "steps of scenarios the export doesn't list: {:?}",
        by.keys()
    );
    assert_eq!(
        doc["counts"]["scenarios"].as_u64(),
        Some(scens.len() as u64),
        "counts.scenarios"
    );
    assert_eq!(
        doc["counts"]["steps"].as_u64(),
        Some(n_steps as u64),
        "counts.steps"
    );
    assert!(
        problems.is_empty(),
        "{} difference(s):\n{}",
        problems.len(),
        problems.join("\n")
    );
    (scens.len(), n_steps)
}

/// The log, the clock file and the RNG are process-wide: one replay at a time.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static M: Mutex<()> = Mutex::new(());
    M.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn ldap_transcripts_compare_per_connection() {
    let r = |c: u64, op: &str| json!({"conn": c, "op": op});
    let go = json!([
        r(1, "bind"),
        r(1, "search"),
        r(1, "eof"),
        r(2, "bind"),
        r(2, "eof")
    ]);
    // One connection's eof racing the next one's bind: the same.
    let raced = json!([
        r(1, "bind"),
        r(1, "search"),
        r(2, "bind"),
        r(1, "eof"),
        r(2, "eof")
    ]);
    assert_eq!(ldap_by_conn(&go), ldap_by_conn(&raced));
    // A changed or reordered record inside one connection: a difference.
    let changed = json!([
        r(1, "bind"),
        r(1, "search2"),
        r(1, "eof"),
        r(2, "bind"),
        r(2, "eof")
    ]);
    assert_ne!(ldap_by_conn(&go), ldap_by_conn(&changed));
    let moved = json!([
        r(1, "bind"),
        r(1, "eof"),
        r(1, "search"),
        r(2, "bind"),
        r(2, "eof")
    ]);
    assert_ne!(ldap_by_conn(&go), ldap_by_conn(&moved));
    // Fewer connections, or the second one opened first: a difference.
    let fewer = json!([r(1, "bind"), r(1, "search"), r(1, "eof")]);
    assert_ne!(ldap_by_conn(&go), ldap_by_conn(&fewer));
    let swapped = json!([
        r(2, "bind"),
        r(1, "bind"),
        r(1, "search"),
        r(1, "eof"),
        r(2, "eof")
    ]);
    assert_ne!(ldap_by_conn(&go), ldap_by_conn(&swapped));
}

#[test]
fn id_tokens_bind_per_occurrence() {
    // run.py's Binder._id_tokens: two identical tokens on one side and two
    // different ones on the other bind alike, and never enter the map.
    let body = |i: u32, t: &str| {
        format!("{{\"access_token\":\"access-token-{i}\",\"expires_in\":60,\"id_token\":\"{t}\",\"token_type\":\"Bearer\"}}\n")
    };
    let (same, other) = (
        "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhIn0.c2ln",
        "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJiIn0.c2ln",
    );
    let mut a = Binder::new(&[], 0.0, false, &FIX);
    let mut b = Binder::new(&[], 0.0, false, &FIX);
    let got_a = [a.text(&body(1, same)), a.text(&body(2, same))];
    let got_b = [b.text(&body(1, same)), b.text(&body(2, other))];
    assert_eq!(got_a, got_b);
    assert!(
        got_a[0].contains("\"id_token\":\"${IDTOKEN1}\""),
        "{}",
        got_a[0]
    );
    assert!(
        got_a[1].contains("\"id_token\":\"${IDTOKEN2}\""),
        "{}",
        got_a[1]
    );
    assert!(!got_a
        .iter()
        .chain(&got_b)
        .any(|t| t.contains(same) || t.contains(other)));
    assert_eq!(a.rev.get("${IDTOKEN1}").map(String::as_str), Some(same));
    assert!(
        !a.order.iter().any(|(v, _)| v == same),
        "kept out of the value map"
    );
}

#[test]
fn recorded_keys_are_exactly_the_known_set() {
    let mut want: serde_json::Map<String, Value> = RUST_KEYS
        .iter()
        .map(|k| (k.to_string(), Value::Null))
        .collect();
    assert!(rust_keys(&Value::Object(want.clone())).is_ok());
    want.insert("future_field".into(), json!(1));
    assert!(
        rust_keys(&Value::Object(want.clone())).is_err(),
        "an unknown key"
    );
    want.remove("future_field");
    want.remove("exact");
    assert!(rust_keys(&Value::Object(want)).is_err(), "a missing key");
}

/// The export's recorded header lists are what `compare` takes for an HTML
/// answer (`header_pairs` + `is_html`); the 429's plain text isn't one.
#[test]
fn recorded_html_headers_take_the_view() {
    let page = json!([
        ["Cache-Control", "no-store"],
        ["Content-Type", "text/html; charset=utf-8"],
        ["Referrer-Policy", "no-referrer"],
        ["X-Robots-Tag", "noindex"],
        ["Date", "<date>"],
        ["Content-Length", "1332"],
        ["Connection", "close"]
    ]);
    let h = header_pairs(&page).unwrap();
    assert!(html_view::is_html(&h));
    let mut live = h.clone();
    live[5].1 = "2900".into();
    assert_eq!(
        html_view::compare_html_headers(&h, &live, 2900, false, 404, None),
        Ok(())
    );
    let too_many = json!([
        ["Content-Type", "text/plain; charset=utf-8"],
        ["X-Content-Type-Options", "nosniff"],
        ["Date", "<date>"],
        ["Content-Length", "41"],
        ["Connection", "close"]
    ]);
    assert!(!html_view::is_html(&header_pairs(&too_many).unwrap()));
    assert!(header_pairs(&Value::Null).is_none());
}

/// `html_step_diffs` on a hand-built recorded step and its live twin:
/// equal only as the rules allow, each part checked on its own.
#[test]
fn html_step_diffs_catch_every_change() {
    const CSP: &str = "default-src 'none'";
    let body = "<!DOCTYPE html><html><body><main><h1>Setup link not usable</h1>\
        <p class=\"error\" role=\"alert\">Try again in a minute.</p></main></body></html>";
    let n = body.len().to_string();
    let headers = json!([
        ["Cache-Control", "no-store"],
        ["Content-Type", "text/html; charset=utf-8"],
        ["Referrer-Policy", "no-referrer"],
        ["X-Robots-Tag", "noindex"],
        ["Date", "<date>"],
        ["Content-Length", n],
        ["Connection", "close"]
    ]);
    let want = json!({"status": 503, "heads": [["HTTP/1.1 503 Service Unavailable", headers]],
        "headers": headers, "body": body, "framing": format!("length:{n}"), "end": "fin",
        "extra": "", "exact": null});
    let mut twin = want.clone();
    twin["html_live"] = json!({"len": body.len(), "head": false});
    let keys = |d: Vec<String>| -> Vec<String> {
        d.iter()
            .map(|x| x.split(' ').next().unwrap().to_string())
            .collect()
    };
    // The identical twin: equal with None, and must gain the CSP with Some.
    assert_eq!(html_step_diffs(&want, &twin, None), Vec::<String>::new());
    assert_eq!(
        keys(html_step_diffs(&want, &twin, Some(CSP))),
        ["headers", "heads"]
    );
    // What the rules allow: other markup, another length (header, final
    // head and framing together).
    let mut restyled = twin.clone();
    let page = "<!DOCTYPE html><html><body><header class=\"pc-top\"><span class=\"pc-brand\">\
        Portcullis</span></header><div><h1>Setup link not usable</h1><div role=\"alert\">\
        Try again in a minute.</div><p><a id=\"invite-retry\" href=\"/invite/x\">Try again</a>\
        </p></div></body></html>";
    let m = page.len().to_string();
    restyled["body"] = json!(page);
    restyled["headers"][5][1] = json!(m);
    restyled["heads"][0][1][5][1] = json!(m);
    restyled["framing"] = json!(format!("length:{m}"));
    restyled["html_live"]["len"] = json!(page.len());
    assert_eq!(
        html_step_diffs(&want, &restyled, None),
        Vec::<String>::new()
    );
    // Each of these fails, on the part it touches.
    let check = |f: &dyn Fn(&mut Value), want_keys: &[&str]| {
        let mut g = twin.clone();
        f(&mut g);
        assert_eq!(keys(html_step_diffs(&want, &g, None)), want_keys);
    };
    check(
        &|g| g["body"] = json!(body.replace("in a minute", "in an hour")),
        &["body"],
    );
    let extra = |h: &mut Value| {
        h.as_array_mut()
            .unwrap()
            .insert(3, json!(["X-Frame-Options", "DENY"]))
    };
    check(&|g| extra(&mut g["headers"]), &["headers"]);
    check(&|g| extra(&mut g["heads"][0][1]), &["heads"]);
    let reorder = |h: &mut Value| h.as_array_mut().unwrap().swap(2, 3);
    check(&|g| reorder(&mut g["headers"]), &["headers"]);
    check(&|g| reorder(&mut g["heads"][0][1]), &["heads"]);
    let csp = |h: &mut Value| {
        h.as_array_mut()
            .unwrap()
            .insert(1, json!(["Content-Security-Policy", CSP]))
    };
    check(&|g| csp(&mut g["headers"]), &["headers"]);
    check(&|g| csp(&mut g["heads"][0][1]), &["heads"]);
    check(
        &|g| g["heads"][0][0] = json!("HTTP/1.1 503 Busy"),
        &["heads"],
    );
    check(
        &|g| g["framing"] = json!(format!("chunked:{n},0")),
        &["framing"],
    );
    check(
        &|g| {
            g.as_object_mut().unwrap().remove("html_live");
        },
        &["the"],
    );
    check(
        &|g| g["html_live"]["len"] = json!(body.len() + 1),
        &["headers", "heads"],
    );
    // A changed earlier head (a 100 Continue before the answer).
    let mut want2 = want.clone();
    let cont = json!(["HTTP/1.1 100 Continue", []]);
    want2["heads"].as_array_mut().unwrap().insert(0, cont);
    let mut twin2 = want2.clone();
    twin2["html_live"] = twin["html_live"].clone();
    assert_eq!(html_step_diffs(&want2, &twin2, None), Vec::<String>::new());
    twin2["heads"][0][0] = json!("HTTP/1.1 102 Processing");
    assert_eq!(keys(html_step_diffs(&want2, &twin2, None)), ["heads"]);
    // A proxy scenario's exact digits must follow the live length only.
    let mut want3 = want.clone();
    want3["exact"] = json!({"framing": [format!("length:{n}")], "content_length": [[n]], "vault_content_length": []});
    let mut twin3 = want3.clone();
    twin3["html_live"] = twin["html_live"].clone();
    assert_eq!(html_step_diffs(&want3, &twin3, None), Vec::<String>::new());
    twin3["exact"]["vault_content_length"] = json!([["5"]]);
    assert_eq!(keys(html_step_diffs(&want3, &twin3, None)), ["exact"]);
}

/// A proxy scenario's `exact` of an HTML answer: only the final head's
/// length digits follow the live body; the rest stays equal.
#[test]
fn exact_html_follows_the_live_length_only() {
    let ex = |f: &str, cl: &str, v: &str| json!({"framing": ["length:5", f], "content_length": [["5"], [cl]], "vault_content_length": [[v]]});
    let want = ex("length:1332", "1332", "12");
    assert_eq!(
        exact_html(&want, &ex("length:2900", "2900", "12"), 2900, false),
        Ok(())
    );
    // The digits must be the live body's length.
    assert!(exact_html(&want, &ex("length:2900", "2900", "12"), 2901, false).is_err());
    assert!(exact_html(&want, &ex("length:2900", "2901", "12"), 2900, false).is_err());
    // A chunked live answer, an earlier head or a Vault request changed.
    assert!(exact_html(&want, &ex("chunked:2900,0", "2900", "12"), 2900, false).is_err());
    let mut early = ex("length:2900", "2900", "12");
    early["framing"][0] = json!("length:6");
    assert!(exact_html(&want, &early, 2900, false).is_err());
    assert!(exact_html(&want, &ex("length:2900", "2900", "13"), 2900, false).is_err());
    // HEAD: any decimal, the cut kept.
    let head = ex("length:1696:cut", "1696", "12");
    assert_eq!(
        exact_html(&head, &ex("length:20:cut", "20", "12"), 0, true),
        Ok(())
    );
    assert!(exact_html(&head, &ex("length:20", "20", "12"), 0, true).is_err());
    // A script scenario's null stays null.
    assert_eq!(exact_html(&Value::Null, &Value::Null, 1, false), Ok(()));
    assert!(exact_html(&Value::Null, &want, 1, false).is_err());
}

#[test]
fn work_dirs_are_flat_whatever_the_name() {
    let w = work_dir("cert_api_sweep:/internal/certificates/../x");
    assert_eq!(w.parent(), Some(std::env::temp_dir().as_path()));
    assert_ne!(w, work_dir("cert_api_sweep:/internal/certificates/../y"));
}

#[test]
fn setup_fixture_references_are_filled() {
    assert_eq!(
        fill_fix("${FIX:API_SECRET}\n"),
        format!("{}\n", fix("API_SECRET"))
    );
    assert_eq!(fill_fix("${FIX:API_SECRET_CUT}"), fix("API_SECRET_CUT"));
    assert_eq!(fill_fix("plain"), "plain");
}

#[test]
fn export_loader_decodes_gzip_within_the_cap_only() {
    use std::io::Write as _;
    let dir = std::env::temp_dir().join(format!("enroll-replay-loader-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let json = "{\"version\":1}".repeat(100);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(json.as_bytes()).unwrap();
    let gz = gz.finish().unwrap();
    let (pg, pj) = (dir.join("e.json.gz"), dir.join("e.json"));
    std::fs::write(&pg, &gz).unwrap();
    std::fs::write(&pj, &json).unwrap();
    let (bytes, text) = load_export(&pg, json.len() as u64).unwrap();
    assert_eq!((bytes, text.as_str()), (gz.clone(), json.as_str()));
    assert_eq!(load_export(&pj, 1).unwrap().1, json, "a plain file: as is");
    let err = load_export(&pg, json.len() as u64 - 1).unwrap_err();
    assert!(err.contains("past the") && err.contains("cap"), "{err}");
    std::fs::write(&pg, &gz[..gz.len() / 2]).unwrap();
    assert!(load_export(&pg, EXPORT_CAP).unwrap_err().contains("gzip"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn id_tokens_verify_against_the_jwks() {
    use p256::ecdsa::signature::Signer;
    let b64 = |b: &[u8]| enroll::gocompat::base64::url_nopad_encode(b);
    let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let pt = sk.verifying_key().to_sec1_point(false);
    let jwks = json!({"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "k1", "use": "sig",
        "x": b64(pt.x().unwrap()), "y": b64(pt.y().unwrap())}]});
    let si = format!(
        "{}.{}",
        b64(br#"{"alg":"ES256","kid":"k1"}"#),
        b64(br#"{"sub":"alice"}"#)
    );
    let sig: p256::ecdsa::Signature = sk.sign(si.as_bytes());
    let tok = format!("{si}.{}", b64(&sig.to_bytes()));
    assert_eq!(es256_verify(&jwks, &tok), Ok(()));
    let other = format!(
        "{}.{}.{}",
        b64(br#"{"alg":"ES256","kid":"k1"}"#),
        b64(br#"{"sub":"bob"}"#),
        b64(&sig.to_bytes())
    );
    assert!(es256_verify(&jwks, &other).is_err(), "other claims");
    let wrong_kid = format!(
        "{}.{}.{}",
        b64(br#"{"alg":"ES256","kid":"k2"}"#),
        b64(br#"{"sub":"alice"}"#),
        b64(&sig.to_bytes())
    );
    assert!(es256_verify(&jwks, &wrong_kid).is_err(), "another kid");
    assert!(es256_verify(&json!({"keys": []}), &tok).is_err());
}

#[test]
fn replay_keycloak_checks_the_client_credentials() {
    use replay::http::RawReq;
    let basic = |c: &str, s: &str| {
        format!(
            "Basic {}",
            enroll::gocompat::base64::std_encode(format!("{c}:{s}").as_bytes())
        )
    };
    let req = |auth: Option<String>, body: &str| RawReq {
        method: "POST".into(),
        target: kc::TOKEN.into(),
        headers: auth
            .map(|a| ("Authorization".to_string(), a))
            .into_iter()
            .chain([(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            )])
            .collect(),
        body: body.as_bytes().to_vec(),
    };
    assert_eq!(
        kc::credentials(
            &req(Some(basic("portcullis-enroll", KC_SECRET)), ""),
            KC_SECRET
        ),
        (Some(true), None)
    );
    assert_eq!(
        kc::credentials(&req(Some(basic("portcullis-enroll", "x")), ""), KC_SECRET),
        (Some(false), None)
    );
    assert_eq!(
        kc::credentials(&req(Some(basic("other", KC_SECRET)), ""), KC_SECRET),
        (Some(false), None)
    );
    assert_eq!(
        kc::credentials(&req(None, &format!("client_secret={KC_SECRET}")), KC_SECRET),
        (None, Some(true))
    );
    assert_eq!(
        kc::credentials(&req(None, "client_secret=no"), KC_SECRET),
        (None, Some(false))
    );
    assert_eq!(
        kc::credentials(&req(None, "grant_type=x"), KC_SECRET),
        (None, None)
    );
}

#[test]
fn replay_diff_fixed() {
    let _g = serial();
    let pin = &PINNED;
    let (gz, text) = load_export(Path::new(EXPORT), EXPORT_CAP).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(sha_bytes(&gz), pin.gz_sha256, "the committed .gz's sha256");
    assert_eq!(
        sha_bytes(text.as_bytes()),
        pin.json_sha256,
        "its JSON's sha256"
    );
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        doc["run_id"].as_str(),
        Some(pin.run_id),
        "the export's run id"
    );
    let (s, n) = replay_text(&text);
    assert_eq!((s, n), (pin.scenarios, pin.steps), "the pinned counts");
    println!(
        "diff_fixed: PASS, CI run {}: {s} scenarios, {n} steps",
        pin.run_id
    );
}

/// PINNED and the file go together: the committed export must be there
/// (fails closed when it is missing) and be the pinned bytes.
#[test]
fn pinned_names_the_committed_export() {
    let gz = std::fs::read(EXPORT)
        .unwrap_or_else(|e| panic!("{EXPORT}: {e} (the committed export is required)"));
    assert_eq!(
        sha_bytes(&gz),
        PINNED.gz_sha256,
        "{EXPORT} isn't the pinned export"
    );
}
