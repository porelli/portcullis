//! The differential harness's export replayed in process (design "After
//! Go is deleted: fixed-vector replay"; Task 19 part 4).
//!
//! `tests/enroll_diff/run.py --export` writes, per scenario, its set-up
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
//! `tests/vectors/diff_fixed.json` is the export of the last green CI run
//! of the harness against Go; Task 22 commits it and pins its run id and
//! counts in `PINNED`. Until then the replay SKIPS (printing why). A local
//! or fresh export: `ENROLL_DIFF_FIXED=<file> cargo test --features
//! diffharness --test diff_fixed` (PINNED not checked; CI's enroll-diff
//! job replays its own run's export that way).

#![cfg(feature = "diffharness")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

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

use replay::http::py_space;
use replay::keycloak::{self as kc, ReplayKeycloak};
use replay::ldap::{directory_of, ReplayLdap};
use replay::vault::{fill, stand_in, Planned, ReplayVault};
use replay::{latin1, latin1_bytes, py_json_sorted};

/// The committed export.
const EXPORT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/diff_fixed.json");

/// TODO(Task 22): the committed export's (CI run id, scenario count, step
/// count), set with the file. `None` = no export committed yet.
const PINNED: Option<(&str, usize, usize)> = None;

const EXPORT_VERSION: u64 = 1;

// fixtures.py: the secrets (every one embeds RDSECRET<n>), names, ports.
const MARK: &str = "RDSECRET";
const FIX: [(&str, &str); 7] = [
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
];
const KC_TOKEN: &str = "kc-access-RDSECRET6";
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

fn fix(name: &str) -> &'static str {
    FIX.iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| *v)
        .unwrap()
}

fn sha_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn clen(s: &str) -> usize {
    s.chars().count()
}

// ── run.py Binder ─────────────────────────────────────────────────────

/// run.py `JSON_RANDOM` (Some(None) = known, never bound).
fn json_random(name: &str) -> Option<Option<&'static str>> {
    Some(Some(match name {
        "client_token" => "VTOKEN",
        "accessor" | "secret_id_accessor" => "ACCESSOR",
        "entity_id" => "ENTITY",
        "request_id" => "REQID",
        "lease_id" => "LEASE",
        "token" => "TOKEN",
        "code" => "CODE",
        "password" => "PASSWORD",
        "access_token" => "ATOKEN",
        "id_token" => "IDTOKEN",
        "refresh_token" => "RTOKEN",
        "p12" | "pkcs12" => "P12",
        "nonce" => "NONCE",
        "state" => "STATE",
        "private_key" => "KEY",
        "serial_number" | "serial" => "SERIAL",
        "url" => return Some(None),
        _ => return None,
    }))
}

#[derive(Default)]
struct Binder {
    /// value -> placeholder, in insertion order.
    order: Vec<(String, String)>,
    map: HashMap<String, String>,
    rev: HashMap<String, String>,
    n: HashMap<String, usize>,
    /// The PEM placeholders made since the last `take_shapes`.
    new_shapes: BTreeSet<String>,
    /// The opaque placeholders' stand-ins (fed by the replay Vault).
    opaque: BTreeMap<String, String>,
}

impl Binder {
    fn new(fixed: &[(String, String)]) -> Binder {
        let mut b = Binder::default();
        for (name, value) in fixed {
            if clen(value) >= 8 {
                b.insert(value.clone(), format!("${{{name}}}"));
            }
        }
        b
    }

    fn insert(&mut self, value: String, ph: String) {
        self.order.push((value.clone(), ph.clone()));
        self.map.insert(value.clone(), ph.clone());
        self.rev.insert(ph, value);
    }

    fn bind(&mut self, kind: &str, value: &str) -> String {
        if value.is_empty() {
            return value.to_string();
        }
        if let Some(ph) = self.map.get(value) {
            return ph.clone();
        }
        let n = self.n.entry(kind.to_string()).or_insert(0);
        *n += 1;
        let ph = format!("${{{kind}{n}}}");
        self.insert(value.to_string(), ph.clone());
        ph
    }

    /// PEM_RE's matches: (start, end, label) in s (chars).
    fn pem_matches(s: &[char]) -> Vec<(usize, usize, String)> {
        let begin: Vec<char> = "-----BEGIN ".chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i + begin.len() <= s.len() {
            if s[i..i + begin.len()] != begin[..] {
                i += 1;
                continue;
            }
            let mut j = i + begin.len();
            let ls = j;
            while j < s.len() && (s[j].is_ascii_uppercase() || s[j].is_ascii_digit() || s[j] == ' ')
            {
                j += 1;
            }
            let label: String = s[ls..j].iter().collect();
            let dashes = |at: usize| at + 5 <= s.len() && s[at..at + 5].iter().all(|c| *c == '-');
            if label.is_empty() || !dashes(j) {
                i += 1;
                continue;
            }
            j += 5;
            let mut tokens = 0;
            loop {
                if j + 1 < s.len() && s[j] == '\\' && (s[j + 1] == 'n' || s[j + 1] == 'r') {
                    j += 2;
                } else if j < s.len()
                    && (s[j] == '\r'
                        || s[j] == '\n'
                        || s[j].is_ascii_alphanumeric()
                        || s[j] == '+'
                        || s[j] == '/'
                        || s[j] == '=')
                {
                    j += 1;
                } else {
                    break;
                }
                tokens += 1;
            }
            let end: Vec<char> = format!("-----END {label}-----").chars().collect();
            if tokens > 0 && j + end.len() <= s.len() && s[j..j + end.len()] == end[..] {
                out.push((i, j + end.len(), label));
                i = j + end.len();
            } else {
                i += 1;
            }
        }
        out
    }

    fn pem_sub(&mut self, s: &str) -> String {
        let cs: Vec<char> = s.chars().collect();
        let mut out = String::new();
        let mut at = 0;
        for (a, b, label) in Self::pem_matches(&cs) {
            out.extend(&cs[at..a]);
            let whole: String = cs[a..b].iter().collect();
            let norm = whole.replace("\\n", "\n").replace("\\r", "\r");
            if let Some(known) = self.map.get(&norm) {
                out.push_str(&known.clone());
            } else {
                let kind = match label.as_str() {
                    "CERTIFICATE" => "CERT",
                    "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => "CSR",
                    l if l.contains("PRIVATE KEY") => "KEY",
                    _ => "PEM",
                };
                let ph = self.bind(kind, &norm);
                self.new_shapes.insert(ph.clone());
                out.push_str(&ph);
            }
            at = b;
        }
        out.extend(&cs[at..]);
        out
    }

    /// JSON_FIELD_RE's finditer: (name, value) pairs.
    fn json_fields(s: &[char]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut i = 0;
        'outer: while i < s.len() {
            if s[i] != '"' {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < s.len() && (s[j].is_ascii_alphabetic() || s[j] == '_') {
                j += 1;
            }
            if j == i + 1 || j >= s.len() || s[j] != '"' {
                i += 1;
                continue;
            }
            let name: String = s[i + 1..j].iter().collect();
            j += 1;
            while j < s.len() && py_space(s[j]) {
                j += 1;
            }
            if j >= s.len() || s[j] != ':' {
                i += 1;
                continue;
            }
            j += 1;
            while j < s.len() && py_space(s[j]) {
                j += 1;
            }
            if j >= s.len() || s[j] != '"' {
                i += 1;
                continue;
            }
            j += 1;
            let vs = j;
            loop {
                if j >= s.len() {
                    i += 1;
                    continue 'outer;
                }
                match s[j] {
                    '"' => break,
                    '\\' => {
                        if j + 1 < s.len() && s[j + 1] != '\n' {
                            j += 2;
                        } else {
                            i += 1;
                            continue 'outer;
                        }
                    }
                    _ => j += 1,
                }
            }
            out.push((name, s[vs..j].iter().collect()));
            i = j + 1;
        }
        out
    }

    /// INVITE_RE's finditer: the tokens.
    fn invites(s: &[char]) -> Vec<String> {
        let pre: Vec<char> = "/invite/".chars().collect();
        let auth: Vec<char> = "authorize".chars().collect();
        let word = |c: char| c.is_alphanumeric() || c == '_';
        let tok = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
        let mut out = Vec::new();
        let mut i = 0;
        while i + pre.len() <= s.len() {
            if s[i..i + pre.len()] != pre[..] {
                i += 1;
                continue;
            }
            let k = i + pre.len();
            let is_auth = k + auth.len() <= s.len()
                && s[k..k + auth.len()] == auth[..]
                && s.get(k + auth.len()).is_none_or(|c| !word(*c));
            let mut j = k;
            while j < s.len() && tok(s[j]) {
                j += 1;
            }
            if !is_auth && j - k >= 20 {
                out.push(s[k..j].iter().collect());
                i = j;
            } else {
                i += 1;
            }
        }
        out
    }

    /// QUERY_RE's finditer: (name, value).
    fn queries(s: &[char]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < s.len() {
            if s[i] != '?' && s[i] != '&' {
                i += 1;
                continue;
            }
            let mut hit = None;
            for name in ["code", "state", "token", "session_state"] {
                let n: Vec<char> = format!("{name}=").chars().collect();
                if i + 1 + n.len() <= s.len() && s[i + 1..i + 1 + n.len()] == n[..] {
                    let vs = i + 1 + n.len();
                    let mut j = vs;
                    while j < s.len()
                        && !matches!(s[j], '&' | '"' | '\'' | '<' | '>')
                        && !py_space(s[j])
                    {
                        j += 1;
                    }
                    if j > vs {
                        hit = Some((name.to_string(), s[vs..j].iter().collect::<String>(), j));
                    }
                    break;
                }
            }
            match hit {
                Some((n, v, j)) => {
                    out.push((n, v));
                    i = j;
                }
                None => i += 1,
            }
        }
        out
    }

    /// `Binder.text`.
    fn text(&mut self, s: &str) -> String {
        if s.is_empty() {
            return String::new();
        }
        let mut s = self.pem_sub(s);
        let cs: Vec<char> = s.chars().collect();
        for (name, value) in Self::json_fields(&cs) {
            if let Some(Some(kind)) = json_random(&name) {
                if !value.is_empty() && !value.starts_with("${") {
                    self.bind(kind, &value);
                }
            }
        }
        for t in Self::invites(&cs) {
            self.bind("INVITE", &t);
        }
        for (n, v) in Self::queries(&cs) {
            if !v.starts_with("${") {
                self.bind(&n.to_uppercase(), &v);
            }
        }
        let mut vals: Vec<(String, String)> = self.order.clone();
        vals.sort_by_key(|(v, _)| std::cmp::Reverse(clen(v)));
        for (value, ph) in vals {
            if clen(&value) >= 8 {
                s = s.replace(&value, &ph);
            } else {
                s = s.replace(&format!("\"{value}\""), &format!("\"{ph}\""));
            }
        }
        s
    }

    /// `Binder.header`.
    fn header(&mut self, k: &str, v: &str) -> String {
        if k.to_lowercase() == "date" {
            return "<date>".into();
        }
        if let Some(ph) = self.map.get(v) {
            return ph.clone();
        }
        if k.to_lowercase() == "set-cookie" {
            let (name, rest) = v.split_once('=').unwrap_or((v, ""));
            let (val, sep, attrs) = match rest.split_once(';') {
                Some((a, b)) => (a.to_string(), ";", b),
                None => (rest.to_string(), "", ""),
            };
            let val = if !val.is_empty() && !val.starts_with("${") {
                self.bind("COOKIE", &val)
            } else {
                val
            };
            return self.text(&format!("{name}={val}{sep}{attrs}"));
        }
        self.text(v)
    }

    /// `Binder.sub`: ${FIX:NAME}, then this side's placeholders.
    fn sub(&self, template: &str) -> String {
        let fixed = replace_ph(template, |ph| {
            ph.strip_prefix("FIX:").map(|n| {
                FIX.iter()
                    .find(|(k, _)| *k == n)
                    .map(|(_, v)| v.to_string())
                    .unwrap_or_else(|| panic!("unknown fixture {n}"))
            })
        });
        replace_ph(&fixed, |ph| {
            let name = ph.trim_end_matches(|c: char| c.is_ascii_digit());
            let ok = !name.is_empty() && name.chars().all(|c| c.is_ascii_uppercase() || c == '_');
            ok.then(|| {
                self.rev
                    .get(&format!("${{{ph}}}"))
                    .cloned()
                    .unwrap_or_else(|| panic!("unbound placeholder ${{{ph}}}"))
            })
        })
    }

    fn take_shapes(&mut self) -> BTreeSet<String> {
        std::mem::take(&mut self.new_shapes)
    }
}

/// `${...}` occurrences replaced where `f` gives a value.
fn replace_ph(s: &str, f: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find("${") {
        out.push_str(&rest[..a]);
        let after = &rest[a + 2..];
        match after.find('}') {
            Some(b) => match f(&after[..b]) {
                Some(v) => {
                    out.push_str(&v);
                    rest = &after[b + 1..];
                }
                None => {
                    out.push_str("${");
                    rest = after;
                }
            },
            None => {
                out.push_str(&rest[a..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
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
fn build_request(req: &Value, binder: &Binder) -> Vec<u8> {
    if let Some(raw) = req.get("raw") {
        return latin1_bytes(&binder.sub(&text_of(raw)));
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
    for s in std::iter::once(MARK).chain(FIX.iter().map(|(_, v)| *v)) {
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
        let down = lc.get("down").and_then(Value::as_bool).unwrap_or(false);
        f.ldap
            .set_directory(directory_of(lc.get("directory")), down);
    }
    if has("keycloak") || !step {
        f.kc.configure(
            src.get("keycloak")
                .filter(|v| !v.is_null())
                .unwrap_or(&json!({})),
        );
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
                    env.insert(
                        k.clone(),
                        text_of(v).chars().collect::<String>().into_bytes(),
                    );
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
                    base.insert(k.clone(), s.clone().into_bytes());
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
    /// and connections, Keycloak exchanges, log lines), then QUIET more.
    fn settle(&self, rec: &Value) {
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
        std::thread::sleep(QUIET);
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
            let (heads, _) = if e.resp.is_empty() {
                (Vec::new(), Vec::new())
            } else {
                parse_answers(&e.resp, false)
            };
            let st = heads
                .last()
                .map(|h| json!(h.status.split(' ').nth(1).unwrap().parse::<i64>().unwrap()));
            let conn = self.conns[0].id(e.conn);
            let target = self.binder.text(&e.req.target);
            let headers: Vec<Value> = e
                .req
                .headers
                .iter()
                .map(|(k, v)| json!([k, self.binder.header(k, v)]))
                .collect();
            let body = self.binder.text(&latin1(&e.req.body));
            let answer = heads
                .last()
                .map_or(String::new(), |h| self.binder.text(&latin1(&h.body)));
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
            let mut r = kc::record(&e, KC_TOKEN);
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

    /// One recorded step's comparison.
    fn compare(&mut self, step: &str, want: &Value, got: &Value) {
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
        ] {
            let (w, g) = (
                want.get(k).unwrap_or(&Value::Null),
                got.get(k).unwrap_or(&Value::Null),
            );
            if k == "transcript" {
                for t in TRANSCRIPTS {
                    if w[t] != g[t] {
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

fn answer_summary(raw: &[u8], end: &str, binder: &mut Binder, head: bool) -> Value {
    let (parsed, rest) = if raw.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        parse_answers(raw, head)
    };
    let mut heads = Vec::new();
    for h in &parsed {
        let hdrs: Vec<Value> = h
            .headers
            .iter()
            .map(|(k, v)| json!([k, binder.header(k, v)]))
            .collect();
        let body = binder.text(&latin1(&h.body));
        heads.push((h.status.clone(), hdrs, h.framing.clone(), body));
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

/// Replays one scenario; its problems (empty = every recorded item back).
fn replay_scenario(scen: &Value, steps: &[&Value], forms: &[Vec<u8>]) -> Vec<String> {
    let name = scen["name"].as_str().unwrap().to_string();
    let setup = &scen["setup"];
    let work = std::env::temp_dir().join(format!("enroll-replay-{}-{name}", std::process::id()));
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
    write_files(&work, &role_id, &secret_id, &setup["files"]);
    write_clock(&work, clock);
    let mut fixed: Vec<(String, String)> = FIX
        .iter()
        .map(|(k, v)| (format!("FIX:{k}"), v.to_string()))
        .collect();
    fixed.push(("ROLE_ID".into(), role_id.clone()));
    fixed.push(("SECRET_ID".into(), secret_id.clone()));
    let fakes = Fakes {
        vault: ReplayVault::start(VAULT_PORT),
        ldap: ReplayLdap::start(
            LDAP_PORT,
            BIND_DN.as_bytes(),
            fix("LDAP_PW").as_bytes(),
            BASE_DN.as_bytes(),
        ),
        kc: ReplayKeycloak::start(KC_PORT, KC_TOKEN),
    };
    configure(&fakes, setup, false);
    let logs = Sink(Arc::new(Mutex::new(Vec::new())));
    enroll::gocompat::log::set_output(Some(Box::new(logs.clone())));
    enroll::vault_auth::test_hooks::set_clock_file(Some(work.join("clock")));
    enroll::rng::test_hooks::seed(Some(scen["rust_seed"].as_str().unwrap().as_bytes()));
    let mut run = Run {
        name: name.clone(),
        fakes: &fakes,
        binder: Binder::new(&fixed),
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
    run.settle(&start["rust"]);
    let t = run.transcripts();
    let raw = run.new_logs();
    let l = norm_logs(&raw, &mut run.binder);
    let got = json!({"status": 0, "heads": [], "headers": null, "body": null, "framing": null, "end": null,
        "extra": null, "transcript": t, "logs": l, "exit": null, "state": state, "shapes": run.binder.take_shapes()});
    run.compare("start", &start["rust"], &got);

    for rec in &steps[1..steps.len() - 1] {
        let sname = rec["step"].as_str().unwrap();
        assert_eq!(rec["kind"], "step");
        if state != "ready" {
            // run.py: not run ({"not_run": state}: no answer, nothing recorded).
            let got = json!({"status": 0, "heads": [], "headers": null, "body": null, "framing": null,
                "end": null, "extra": null, "transcript": {"vault": [], "ldap": [], "keycloak": []},
                "logs": [], "exit": null, "state": null, "shapes": []});
            run.compare(sname, &rec["rust"], &got);
            continue;
        }
        write_clock(&work, rec["clock"].as_str().unwrap());
        if let Some(s) = rec.get("setup").filter(|s| !s.is_null()) {
            configure(&fakes, s, true);
        }
        run.plan(rec, &lens);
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
        run.settle(&rec["rust"]);
        let t = run.transcripts();
        let mut got = answer_summary(&raw, end, &mut run.binder, head);
        let lraw = run.new_logs();
        got["transcript"] = t;
        got["logs"] = json!(norm_logs(&lraw, &mut run.binder));
        got["exit"] = Value::Null;
        got["state"] = Value::Null;
        got["shapes"] = json!(run.binder.take_shapes());
        run.compare(sname, &rec["rust"], &got);
        if fakes.vault.left() != 0 {
            let w = json!(rec["vault_raw"].as_array().map_or(0, Vec::len));
            run.fail(
                sname,
                "the number of Vault requests",
                &w,
                &json!(format!("{} answers left", fakes.vault.left())),
            );
        }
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
    // The exit status is the process's (SIGTERM's default action: -15; a
    // refused start: 1). In process there is no exit to observe: the
    // recorded one must be the one this start implies.
    let exit = if state == "ready" { -15 } else { 1 };
    let got = json!({"status": 0, "heads": [], "headers": null, "body": null, "framing": null, "end": null,
        "extra": null, "transcript": t, "logs": l, "exit": exit, "state": null, "shapes": run.binder.take_shapes()});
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

/// Replays a whole export: (scenarios, steps) replayed.
fn replay(path: &Path) -> (usize, usize) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let forms = marker_forms();
    assert!(
        !leaks(text.as_bytes(), &forms),
        "the export carries a secret marker"
    );
    let doc: Value = serde_json::from_str(&text).unwrap();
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
fn replay_diff_fixed() {
    let _g = serial();
    if let Some(p) = std::env::var_os("ENROLL_DIFF_FIXED").filter(|p| !p.is_empty()) {
        let (s, n) = replay(&PathBuf::from(&p));
        println!("diff_fixed: PASS, {s} scenarios, {n} steps replayed from ENROLL_DIFF_FIXED (not the pinned export)");
        return;
    }
    if !Path::new(EXPORT).exists() {
        println!("diff_fixed: SKIP: {EXPORT} is absent until Task 22 commits the harness's last green CI export (a local one: ENROLL_DIFF_FIXED=<file>)");
        return;
    }
    let (run_id, scens, steps) = PINNED.expect(
        "tests/vectors/diff_fixed.json exists: set PINNED to its run id and counts (Task 22)",
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(EXPORT).unwrap()).unwrap();
    assert_eq!(doc["run_id"].as_str(), Some(run_id), "the export's run id");
    let (s, n) = replay(Path::new(EXPORT));
    assert_eq!((s, n), (scens, steps), "the pinned counts");
    println!("diff_fixed: PASS, CI run {run_id}: {s} scenarios, {n} steps");
}

/// PINNED and the file go together.
#[test]
fn pinned_names_the_committed_export() {
    if !Path::new(EXPORT).exists() {
        assert!(PINNED.is_none(), "PINNED is set but {EXPORT} is absent");
    } else {
        assert!(
            PINNED.is_some(),
            "{EXPORT} exists: set PINNED to its run id and counts"
        );
    }
}
