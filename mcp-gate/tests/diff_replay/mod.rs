//! The serve replay of the differential harness's export (spec "4. After
//! Go is deleted": Rust test fakes answer from the recorded fake answers,
//! matched to the recorded requests; the answers compared byte for byte).
//!
//! One scenario at a time: its tree rebuilt (the placeholders put back),
//! the gate started in this process (`server::start` + `serve`: the
//! companions' round trip to the fakes, `Hooks::base`, as the container's
//! `--add-host` sent every companion name to the harness's fake; the JWKS
//! and Hub URLs on loopback fakes; the access log's group this process's
//! own, as the container's group 10001), every step's recorded request
//! sent as it was (the placeholders put back, the run's random values —
//! session ids, cursor envelopes, gate states — mapped to this run's), and
//! compared with what the recorded run got:
//! - the answer's status line, headers (Date aside), body bytes and end;
//! - the step's access-log lines (`time` masked, `duration_ms` as its
//!   class, run.py's `access_line`), stderr lines (`<ts> `);
//! - every request the gate sent a fake (method, path, headers, body).
//!
//! The random values are paired by position, value class by value class
//! (26-character base32 ids, 32 hex digits, `portcullis-gate:` states,
//! `nextCursor` / `cursor` string values: only what the gate generates;
//! an `elicitationId` passes through, never paired), recorded
//! against live, before anything is compared: what this run made is
//! written back as the recorded run's value, so a value the gate makes up
//! differently (a format change) still differs.
//!
//! Not replayable, counted and named (`SKIP_GROUPS`): g28 (a tmpfs the
//! harness mounted with sudo, the disk filling up) and the perf group
//! (no export); and every scenario with a step marked
//! `"replay": false` (`replayable`: an mcpclient flow, a parallel step);
//! and the scenarios named in `SKIP_SCENARIOS`, whose fakes' timing or
//! peer the recording doesn't hold, each with its reason.

#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::type_complexity
)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use gocompat::http::client::{self as goclient, Client as HttpClient, ClientConfig};
use mcp_gate::mcpsdk::streamable_client::{BoxFuture, RoundTrip, RtError, RtResponse};
use mcp_gate::server::{self, Config, Hooks};

/// Groups whose scenarios can't be replayed (see the module doc).
pub const SKIP_GROUPS: [&str; 1] = ["g28"];

/// Serve scenarios skipped by name (counted): (name, why the recording
/// can't drive them). Every name must be a serve scenario of the export
/// (`skip_scenarios_exist`).
pub const SKIP_SCENARIOS: [(&str, &str); 8] = [
    (
        "companion_server_requests_declared",
        "the fake's elicit chunks wait for the gate's answer (fake_companion.py), not in the recording",
    ),
    (
        "companion_server_requests_none",
        "the fake's elicit chunks wait for the gate's answer (fake_companion.py), not in the recording",
    ),
    (
        "companion_streaming",
        "the fake's gated chunks wait for the downstream release (fake_companion.py), not in the recording",
    ),
    (
        "companion_tool_unknown_id",
        "the call's timeout ends after the recording's end: its deny:timeout line isn't in it",
    ),
    ("mint_ok", "the mint's timing isn't in the recording"),
    ("mint_slow_write", "the mint's timing isn't in the recording"),
    (
        "logport_paging",
        "recorded cursors aren't paired with live ones, nor the lines' times",
    ),
    (
        "pipeline_refusals",
        "container-mode client is never loopback; /healthz answers a loopback peer",
    ),
];

pub fn skip_scenario(name: &str) -> Option<&'static str> {
    SKIP_SCENARIOS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, why)| *why)
}

/// A step the harness marked `"meta": {"replay": false}`: an mcpclient
/// flow or a parallel step, not one raw request. Its scenario is skipped
/// (counted).
pub fn replayable(st: &Map<String, Value>) -> bool {
    st.get("meta").and_then(|m| m.get("replay")) != Some(&Value::Bool(false))
}

/// The secrets the scenarios hold besides the committed fixture files
/// (fixtures.py `CREDENTIALS`, `CALLER_SECRET`, `FOREIGN`, `FORGED`,
/// `SETUP_SECRETS`): fixture markers, never real secrets.
pub const LITERALS: [(&str, &str); 10] = [
    ("<credential:gitea/gitea/alice>", "RDSECRET1-gitea-alice"),
    ("<credential:gitea/gitea/bob>", "RDSECRET4-gitea-bob"),
    ("<credential:gitea/gitea/carol>", "RDSECRET6-gitea-carol"),
    (
        "<caller-secret:grafana/grafana>",
        "RDSECRET2-grafana-caller-secret-0123456789",
    ),
    ("<credential:foreign>", "RDSECRET5-gitea-alice-foreign"),
    ("<forged:companion>", "RDSECRET10-forged"),
    ("<forged:portcullis>", "RDSECRET11-forged"),
    ("<setup-secret:short>", "RDSECRET7-short-0123456789"),
    ("<setup-secret:s31>", "RDSECRET8-aaaaaaaaaaaaaaaaaaaaa"),
    ("<hub-secret-placeholder-unused>", ""),
];

/// Header names and tokens compared as Go folds them (design M26).
pub fn fold_eq(a: &str, b: &str) -> bool {
    gocompat::strings::equal_fold(a.as_bytes(), b.as_bytes())
}

// --- bytes -----------------------------------------------------------------------------------

pub fn replace_all(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() || hay.len() < from.len() {
        return hay.to_vec();
    }
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if hay[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

/// Pairs applied longest `from` first.
pub fn apply(b: &[u8], pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut ps: Vec<&(Vec<u8>, Vec<u8>)> = pairs.iter().filter(|(f, _)| !f.is_empty()).collect();
    ps.sort_by_key(|(f, _)| std::cmp::Reverse(f.len()));
    let mut out = b.to_vec();
    for (f, t) in ps {
        if out.windows(f.len()).any(|w| w == f.as_slice()) {
            out = replace_all(&out, f, t);
        }
    }
    out
}

/// A fake's answer the export holds only as {"sha256", "len"} (run.py's
/// one-run generator doesn't fit it), rebuilt from the harness's own
/// generator: a companion's (or the Hub people route's) tools/list answer
/// of scenarios/aggregate.py `_big_tools(n, prefix)` — n tools named
/// `<prefix><k>`, each with a 512 KiB "x" description and
/// `{"type":"object"}` as its input schema —, as fake_companion.py
/// `dispatch` → `page` (one page: page_size 0) → `rpc_result` → `enc`
/// sends it (`json.dumps(separators=(",", ":"), sort_keys=True)`,
/// `Content-Type: application/json`, no SSE) to the request with JSON-RPC
/// id `id`. Accepted only when the rebuilt bytes' sha256 and length are
/// the export's.
pub struct Rebuilt {
    pub sha256: &'static str,
    pub len: usize,
    /// Which scenario, fake and tool set it rebuilds.
    pub what: &'static str,
    pub prefix: &'static str,
    pub n: usize,
    pub id: u64,
    /// The fake's `list_delay` before it answered (ms): the export keeps
    /// no timing, and the total cap drops whichever upstream answers last.
    pub delay_ms: u64,
}

/// Every rebuilt value, keyed by its sha256 (CI run 53096209121's export).
pub const REBUILT: [Rebuilt; 4] = [
    Rebuilt {
        sha256: "3b4aef72ab855e7bd00c9d78244e4ceceeab8cbec4b281bf0d187e4ab8a8800f",
        len: 4_719_222,
        what: "aggregate_cap_upstream_bytes: gitea/gitea's tools/list, _big_tools(9)",
        prefix: "big",
        n: 9,
        id: 2,
        delay_ms: 0,
    },
    Rebuilt {
        sha256: "7e8956a596480884a4b600ed071e7345aec219ba70f47b65cda5b1eafcfe315b",
        len: 3_146_169,
        what: "aggregate_cap_total_bytes: gitea/gitea's tools/list, _big_tools(6, \"gbig\")",
        prefix: "gbig",
        n: 6,
        id: 2,
        delay_ms: 0,
    },
    Rebuilt {
        sha256: "cebe9a36caec3ed7e2af2d0606213187485beb7f41b02d7363a323fc2c4a0c59",
        len: 3_146_169,
        what: "aggregate_cap_total_bytes: grafana/grafana's tools/list, _big_tools(6, \"fbig\")",
        prefix: "fbig",
        n: 6,
        id: 2,
        delay_ms: 0,
    },
    Rebuilt {
        sha256: "db028fa9b96c62671502199c490d39e06a56ef3493e0462d419f0294a842b013",
        len: 3_146_169,
        what:
            "aggregate_cap_total_bytes: the Hub's /mcp/people tools/list, _big_tools(6, \"pbig\")",
        prefix: "pbig",
        n: 6,
        id: 2,
        // scenarios/aggregate.py `people_big`: list_delay=1.5.
        delay_ms: 1500,
    },
];

/// placeholder → literal pairs of the committed fixtures (diff_fixed's
/// `fixtures_dir`), made once.
fn fixture_unredaction() -> &'static [(Vec<u8>, Vec<u8>)] {
    static PAIRS: std::sync::OnceLock<Vec<(Vec<u8>, Vec<u8>)>> = std::sync::OnceLock::new();
    PAIRS.get_or_init(|| {
        let fix = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/diff_harness_fixtures");
        unredaction(&placeholders(&fix))
    })
}

/// [`Rebuilt`]'s bytes: `enc(rpc_result(id, {"tools": _big_tools(n,
/// prefix)}))`, the keys in sort order.
pub fn rebuild(r: &Rebuilt) -> Vec<u8> {
    let desc = "x".repeat(512 << 10);
    let tools: Vec<String> = (0..r.n)
        .map(|k| {
            format!(
                r#"{{"description":"{desc}","inputSchema":{{"type":"object"}},"name":"{}{k}"}}"#,
                r.prefix
            )
        })
        .collect();
    format!(
        r#"{{"id":{},"jsonrpc":"2.0","result":{{"tools":[{}]}}}}"#,
        r.id,
        tools.join(",")
    )
    .into_bytes()
}

/// The [`REBUILT`] entry of a {"sha256", "len"} value without a generator.
fn rebuilt_entry(o: &Map<String, Value>) -> Option<&'static Rebuilt> {
    let sha = o.get("sha256").and_then(Value::as_str)?;
    REBUILT.iter().find(|r| r.sha256 == sha)
}

/// A recorded output the export holds only as its sha256 and length
/// (neither a generator nor a [`REBUILT`] entry): compared by the live
/// bytes' sha256 and length. None for every other value.
pub fn hashed(v: &Value) -> Option<(String, usize)> {
    let o = v.as_object()?;
    if o.contains_key("gen") || rebuilt_entry(o).is_some() {
        return None;
    }
    let sha = o.get("sha256").and_then(Value::as_str)?.to_owned();
    let len = usize::try_from(o.get("len").and_then(Value::as_u64)?).ok()?;
    Some((sha, len))
}

/// An export value (run.py `blob`): text, {"hex"}, or {"sha256", "len"}
/// with its generator {"prefix", "fill", "count", "suffix"} or a
/// [`REBUILT`] entry (rebuilt and checked against the sha256 and length).
pub fn blob(v: &Value) -> Vec<u8> {
    match v {
        Value::Null => Vec::new(),
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Object(o) if o.contains_key("hex") => {
            hex::decode(o["hex"].as_str().expect("hex")).expect("hex blob")
        }
        Value::Object(o) if o.contains_key("sha256") && !o.contains_key("gen") => {
            let r = rebuilt_entry(o).unwrap_or_else(|| {
                panic!("a large value without its generator or a REBUILT entry: not replayable")
            });
            let b = rebuild(r);
            assert_eq!(
                (hex::encode(Sha256::digest(&b)), b.len()),
                (
                    o["sha256"].as_str().expect("sha256").to_owned(),
                    usize::try_from(o["len"].as_u64().expect("len")).expect("len")
                ),
                "the rebuilt {}",
                r.what
            );
            b
        }
        Value::Object(o) if o.contains_key("sha256") => {
            let g = &o["gen"];
            let mut b = blob(&g["prefix"]);
            let fill = hex::decode(g["fill"].as_str().expect("fill")).expect("fill hex");
            let n = usize::try_from(g["count"].as_u64().expect("count")).expect("count");
            for _ in 0..n {
                b.extend_from_slice(&fill);
            }
            b.extend_from_slice(&blob(&g["suffix"]));
            // run.py hashes the value as the run sent it, before the
            // export's redaction, while the generator's prefix and suffix
            // are redacted: the sha256 and length are checked with the
            // placeholders put back (the value itself stays redacted, as
            // every other export value: the callers put them back).
            let sent = apply(&b, fixture_unredaction());
            assert_eq!(
                (hex::encode(Sha256::digest(&sent)), sent.len()),
                (
                    o["sha256"].as_str().expect("sha256").to_owned(),
                    usize::try_from(o["len"].as_u64().expect("len")).expect("len")
                ),
                "a rebuilt large value's sha256 and length"
            );
            b
        }
        other => panic!("not an export value: {other}"),
    }
}

pub fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// --- placeholders ----------------------------------------------------------------------------

/// placeholder → literal: the committed fixture files' secrets and
/// [`LITERALS`] (fixtures.py `redactions`, inverted).
pub fn placeholders(fix: &Path) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let ak = fs::read_to_string(fix.join("age.key")).expect("fixtures age.key");
    let ident = ak.lines().last().expect("age.key line").trim().to_owned();
    m.insert("<age-identity>".to_owned(), ident);
    let hs = fs::read_to_string(fix.join("hub-secret")).expect("fixtures hub-secret");
    m.insert("<hub-secret>".to_owned(), hs.trim().to_owned());
    for (ph, lit) in LITERALS {
        if !lit.is_empty() {
            m.insert(ph.to_owned(), lit.to_owned());
        }
    }
    let toks: Value =
        serde_json::from_str(&fs::read_to_string(fix.join("tokens.json")).expect("tokens.json"))
            .expect("tokens.json parses");
    for (name, t) in toks["tokens"].as_object().expect("tokens") {
        let tok = t["token"].as_str().expect("token").to_owned();
        let sig = tok.rsplit('.').next().unwrap_or_default().to_owned();
        m.insert(format!("<token:{name}>"), tok);
        m.insert(format!("<token-signature:{name}>"), sig);
    }
    m
}

/// literal → placeholder pairs (redaction).
pub fn redaction(ph: &BTreeMap<String, String>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (p, lit) in ph {
        // A signature stands alone only where its token doesn't (the
        // longest-first order replaces the whole token first).
        if out.iter().any(|(l, _)| l == lit.as_bytes()) {
            continue;
        }
        out.push((lit.as_bytes().to_vec(), p.as_bytes().to_vec()));
    }
    out
}

pub fn unredaction(ph: &BTreeMap<String, String>) -> Vec<(Vec<u8>, Vec<u8>)> {
    ph.iter()
        .map(|(p, l)| (p.as_bytes().to_vec(), l.as_bytes().to_vec()))
        .collect()
}

// --- the run's random values -----------------------------------------------------------------

fn is_b32(c: u8) -> bool {
    c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c)
}

fn is_hex(c: u8) -> bool {
    c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
}

/// Runs of exactly `n` bytes of `class`, bounded by other bytes.
fn runs(b: &[u8], n: usize, class: fn(u8) -> bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if class(b[i]) {
            let s = i;
            while i < b.len() && class(b[i]) {
                i += 1;
            }
            if i - s == n {
                out.push(b[s..i].to_vec());
            }
        } else {
            i += 1;
        }
    }
    out
}

fn states(b: &[u8]) -> Vec<Vec<u8>> {
    let pre = b"portcullis-gate:";
    let mut out = Vec::new();
    let mut i = 0;
    while i + pre.len() <= b.len() {
        if b[i..].starts_with(pre) {
            let mut j = i + pre.len();
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'-') {
                j += 1;
            }
            out.push(b[i..j].to_vec());
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// The string values of `"key"` (whitespace allowed around the colon).
fn string_values(b: &[u8], key: &str) -> Vec<Vec<u8>> {
    let k = format!("\"{key}\"");
    let k = k.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + k.len() <= b.len() {
        if !b[i..].starts_with(k) {
            i += 1;
            continue;
        }
        let mut j = i + k.len();
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= b.len() || b[j] != b':' {
            i += 1;
            continue;
        }
        j += 1;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= b.len() || b[j] != b'"' {
            i += 1;
            continue;
        }
        let s = j + 1;
        let mut e = s;
        while e < b.len() && b[e] != b'"' {
            if b[e] == b'\\' {
                e += 1;
            }
            e += 1;
        }
        if e <= b.len() {
            out.push(b[s..e.min(b.len())].to_vec());
        }
        i = e;
    }
    out
}

/// Every random-value class of a text, in order: only values the gate
/// generates (R8 envelopes, sent back as `cursor`; its `portcullis-gate:`
/// states; session ids and generation tokens by shape). An
/// `elicitationId` is never paired: the gate's own is the Hub's fixed
/// confirmation id and a companion's passes through, so a changed one is
/// a difference (round 2, I1).
pub fn random_values(b: &[u8]) -> Vec<Vec<Vec<u8>>> {
    vec![
        string_values(b, "nextCursor"),
        string_values(b, "cursor"),
        states(b),
        runs(b, 26, is_b32),
        runs(b, 32, is_hex),
    ]
}

/// The run's map: live value ↔ recorded value.
#[derive(Default, Clone)]
pub struct Subs {
    /// live → recorded
    pub back: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Subs {
    /// Pairs recorded and live values class by class, by position, where
    /// a class has as many values on both sides.
    pub fn learn(&mut self, recorded: &[u8], live: &[u8]) {
        let (r, l) = (random_values(recorded), random_values(live));
        for (rc, lc) in r.iter().zip(l.iter()) {
            if rc.len() != lc.len() {
                continue;
            }
            for (rv, lv) in rc.iter().zip(lc.iter()) {
                if rv == lv || rv.is_empty() || lv.is_empty() || rv.first() == Some(&b'<') {
                    continue;
                }
                if self.back.iter().any(|(a, _)| a == lv) {
                    continue;
                }
                self.back.push((lv.clone(), rv.clone()));
            }
        }
    }

    /// recorded → live (a recorded request sent to this run).
    pub fn forward(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.back
            .iter()
            .map(|(l, r)| (r.clone(), l.clone()))
            .collect()
    }
}

// --- the fakes -------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Jwks,
    Hub,
    Companion,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rec {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Rec {
    fn host(&self) -> String {
        self.headers
            .iter()
            .find(|(k, _)| fold_eq(k, "host"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn rpc_method(&self) -> String {
        let v: Value = serde_json::from_slice(&self.body).unwrap_or(Value::Null);
        let m = if let Value::Array(a) = &v {
            a.first().cloned().unwrap_or(Value::Null)
        } else {
            v
        };
        m.get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }

    /// A JSON-RPC request's `id`, as JSON text (an object body only).
    fn rpc_id(&self) -> Option<String> {
        let v: Value = serde_json::from_slice(&self.body).ok()?;
        v.as_object()?.get("id").map(Value::to_string)
    }

    fn wire(&self) -> Vec<u8> {
        let mut out = format!("{} {}\n", self.method, self.path).into_bytes();
        for (k, v) in &self.headers {
            out.extend_from_slice(format!("{k}: {v}\n").as_bytes());
        }
        out.push(b'\n');
        out.extend_from_slice(&self.body);
        out
    }
}

#[derive(Clone, Debug)]
pub enum FakeAns {
    Reset,
    Http {
        status: u16,
        reason: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        chunks: Vec<Vec<u8>>,
        end: String,
    },
}

impl FakeAns {
    pub fn json(status: u16, body: &[u8]) -> FakeAns {
        FakeAns::Http {
            status,
            reason: if status == 200 { "OK" } else { "Status" }.to_owned(),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: Some(body.to_vec()),
            chunks: Vec::new(),
            end: "done".to_owned(),
        }
    }

    fn from_export(v: &Value) -> FakeAns {
        if v.is_null() || v.get("reset").and_then(Value::as_bool) == Some(true) {
            return FakeAns::Reset;
        }
        FakeAns::Http {
            status: u16::try_from(v["status"].as_u64().expect("status")).expect("status"),
            reason: v["reason"].as_str().unwrap_or_default().to_owned(),
            headers: pairs(&v["headers"]),
            body: v.get("body").map(blob),
            chunks: v
                .get("chunks")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(blob).collect())
                .unwrap_or_default(),
            end: v["end"].as_str().unwrap_or("done").to_owned(),
        }
    }

    /// The answer to a request paired under another JSON-RPC id
    /// ([`as_recorded_id`]): its `"id":<from>` as `"id":<to>`.
    fn with_rpc_id(self, from: &str, to: &str) -> FakeAns {
        match self {
            FakeAns::Http {
                status,
                reason,
                headers,
                body,
                mut chunks,
                end,
            } => {
                let body = body.map(|b| swap_rpc_id(&b, from, to).unwrap_or(b));
                if let Some((i, c)) = chunks
                    .iter()
                    .enumerate()
                    .find_map(|(i, c)| swap_rpc_id(c, from, to).map(|c| (i, c)))
                {
                    chunks[i] = c;
                }
                FakeAns::Http {
                    status,
                    reason,
                    headers,
                    body,
                    chunks,
                    end,
                }
            }
            other => other,
        }
    }

    pub fn to_export(&self) -> Value {
        match self {
            FakeAns::Reset => serde_json::json!({"reset": true}),
            FakeAns::Http {
                status,
                reason,
                headers,
                body,
                chunks,
                end,
            } => {
                let mut m = serde_json::json!({
                    "status": status, "reason": reason, "end": end,
                    "headers": headers.iter().map(|(k, v)| serde_json::json!([k, v])).collect::<Vec<_>>(),
                });
                match body {
                    Some(b) => m["body"] = Value::from(text(b)),
                    None => {
                        m["chunks"] =
                            Value::from(chunks.iter().map(|c| text(c)).collect::<Vec<_>>())
                    }
                }
                m
            }
        }
    }
}

fn pairs(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|p| {
                    (
                        p[0].as_str().unwrap_or_default().to_owned(),
                        text(&blob(&p[1])),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

pub type Script = Arc<dyn Fn(Role, &Rec) -> FakeAns + Send + Sync>;

struct Recorded {
    role: Role,
    phase: usize,
    rec: Rec,
    ans: FakeAns,
    used: bool,
}

/// What a fake saw: the live request (as sent) and the recorded item it
/// was answered from (None: nothing matched; a 404 went back).
pub struct Seen {
    pub role: Role,
    pub phase: usize,
    pub rec: Rec,
    pub answered_from: Option<usize>,
    pub ans: FakeAns,
}

#[derive(Default)]
struct FState {
    phase: usize,
    recorded: Vec<Recorded>,
    script: Option<Script>,
    seen: Vec<Seen>,
    /// live → recorded: the run's map, the fakes' URLs, the redaction.
    norm: Vec<(Vec<u8>, Vec<u8>)>,
    subs: Subs,
    /// Bumped by every reset: the idle streams a scenario left open end
    /// (fake_companion.py `reset`'s `closing.set()`).
    generation: u64,
}

/// The three fakes (JWKS, Hub, every companion), for the whole replay.
pub struct Fakes {
    st: Arc<Mutex<FState>>,
    pub jwks: u16,
    pub hub: u16,
    pub companion: u16,
}

impl Fakes {
    pub fn start() -> Fakes {
        let st = Arc::new(Mutex::new(FState::default()));
        let port = |role: Role| {
            let ln = TcpListener::bind("127.0.0.1:0").expect("bind a fake");
            let p = ln.local_addr().expect("fake addr").port();
            let st = st.clone();
            thread::spawn(move || {
                for c in ln.incoming() {
                    let Ok(c) = c else { continue };
                    let st = st.clone();
                    thread::spawn(move || serve_conn(c, role, &st));
                }
            });
            p
        };
        let (jwks, hub, companion) = (port(Role::Jwks), port(Role::Hub), port(Role::Companion));
        Fakes {
            st,
            jwks,
            hub,
            companion,
        }
    }

    /// A new scenario: its recorded fake answers by phase (0 = start-up,
    /// i + 1 = step i, last = the end), or a script that answers live.
    pub fn reset(&self, recorded: Vec<(Role, usize, Rec, FakeAns)>, script: Option<Script>) {
        let mut st = self.st.lock().unwrap();
        let generation = st.generation + 1;
        *st = FState {
            generation,
            recorded: recorded
                .into_iter()
                .map(|(role, phase, rec, ans)| Recorded {
                    role,
                    phase,
                    rec,
                    ans,
                    used: false,
                })
                .collect(),
            script,
            ..FState::default()
        };
    }

    pub fn set_phase(&self, p: usize) {
        self.st.lock().unwrap().phase = p;
    }

    pub fn set_norm(&self, norm: Vec<(Vec<u8>, Vec<u8>)>, subs: &Subs) {
        let mut st = self.st.lock().unwrap();
        st.norm = norm;
        st.subs = subs.clone();
    }

    /// The pairs the fakes learned from the requests they matched.
    pub fn learned(&self) -> Subs {
        self.st.lock().unwrap().subs.clone()
    }

    pub fn seen_count(&self) -> usize {
        self.st.lock().unwrap().seen.len()
    }

    /// (live requests of `phase` normalised, the recorded items of the
    /// phase, how many live requests matched nothing).
    pub fn phase_view(
        &self,
        phase: usize,
    ) -> (Vec<(Role, Vec<u8>)>, Vec<(Role, Vec<u8>)>, Vec<String>) {
        let st = self.st.lock().unwrap();
        let norm = |r: &Rec| apply(&r.wire(), &all_norm(&st));
        let live = st
            .seen
            .iter()
            .filter(|s| s.phase == phase)
            .map(|s| {
                let rec = match s.answered_from {
                    Some(i) => as_recorded_id(&s.rec, &st.recorded[i].rec),
                    None => s.rec.clone(),
                };
                (s.role, norm(&rec))
            })
            .collect();
        let rec = st
            .recorded
            .iter()
            .filter(|r| r.phase == phase)
            .map(|r| (r.role, r.rec.wire()))
            .collect();
        let unmatched = st
            .seen
            .iter()
            .filter(|s| s.phase == phase && s.answered_from.is_none() && st.script.is_none())
            .map(|s| format!("{:?} {} {}", s.role, s.rec.method, s.rec.path))
            .collect();
        (live, rec, unmatched)
    }

    /// The live requests and answers of `phase` (the record mode).
    pub fn phase_records(&self, phase: usize) -> Vec<(Role, Rec, FakeAns)> {
        let st = self.st.lock().unwrap();
        st.seen
            .iter()
            .filter(|s| s.phase == phase)
            .map(|s| (s.role, s.rec.clone(), s.ans.clone()))
            .collect()
    }
}

fn all_norm(st: &FState) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut v = st.norm.clone();
    v.extend(st.subs.back.iter().cloned());
    v
}

/// `"id":<from>` (followed by `,` or `}`) → `"id":<to>`, the first one.
fn swap_rpc_id(b: &[u8], from: &str, to: &str) -> Option<Vec<u8>> {
    let pat = format!("\"id\":{from}").into_bytes();
    let at = (0..b.len().saturating_sub(pat.len() - 1))
        .find(|&i| b[i..].starts_with(&pat) && matches!(b.get(i + pat.len()), Some(b',' | b'}')))?;
    let mut out = b[..at].to_vec();
    out.extend_from_slice(format!("\"id\":{to}").as_bytes());
    out.extend_from_slice(&b[at + pat.len()..]);
    Some(out)
}

/// A live request paired with a recorded one whose JSON-RPC id differs —
/// two calls started together on one session take their ids in either
/// order, in the Go run as here (the listen and the first tools/list:
/// 48 to 1 in CI run 53096209121) — with the recorded id, so the
/// comparison sees the same request; the answer takes the live id.
fn as_recorded_id(live: &Rec, recorded: &Rec) -> Rec {
    let mut out = live.clone();
    if let (Some(l), Some(r)) = (live.rpc_id(), recorded.rpc_id()) {
        if l != r {
            if let Some(b) = swap_rpc_id(&live.body, &l, &r) {
                out.body = b;
            }
        }
    }
    out
}

fn choose(st: &mut FState, role: Role, rec: &Rec) -> (Option<usize>, FakeAns) {
    if let Some(s) = st.script.clone() {
        return (None, s(role, rec));
    }
    let norm = all_norm(st);
    let host = text(&apply(rec.host().as_bytes(), &norm));
    let path = text(&apply(rec.path.as_bytes(), &norm));
    let rpc = rec.rpc_method();
    let phase = st.phase;
    let fits = |r: &Recorded| {
        !r.used
            && r.role == role
            && r.rec.method == rec.method
            && r.rec.path == path
            && r.rec.rpc_method() == rpc
            && (role != Role::Companion || r.rec.host() == host)
    };
    let pick = st
        .recorded
        .iter()
        .position(|r| r.phase == phase && fits(r))
        .or_else(|| st.recorded.iter().position(|r| r.phase > phase && fits(r)))
        .or_else(|| st.recorded.iter().position(fits));
    match pick {
        Some(i) => {
            st.recorded[i].used = true;
            let recorded = st.recorded[i].rec.wire();
            let live = as_recorded_id(rec, &st.recorded[i].rec);
            let mut subs = st.subs.clone();
            subs.learn(&recorded, &apply(&live.wire(), &st.norm));
            st.subs = subs;
            let mut ans = st.recorded[i].ans.clone();
            if let (Some(l), Some(r)) = (rec.rpc_id(), st.recorded[i].rec.rpc_id()) {
                if l != r {
                    ans = ans.with_rpc_id(&r, &l);
                }
            }
            (Some(i), ans)
        }
        None => (
            None,
            FakeAns::Http {
                status: 404,
                reason: "Not Found".to_owned(),
                headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
                body: Some(b"not recorded".to_vec()),
                chunks: Vec::new(),
                end: "done".to_owned(),
            },
        ),
    }
}

fn read_request(r: &mut BufReader<TcpStream>) -> Option<Rec> {
    let mut line = String::new();
    if r.read_line(&mut line).ok()? == 0 {
        return None;
    }
    let mut it = line.trim_end().splitn(3, ' ');
    let method = it.next()?.to_owned();
    let path = it.next()?.to_owned();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).ok()? == 0 {
            return None;
        }
        let h = h.trim_end_matches(['\r', '\n']);
        if h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':')?;
        headers.push((k.to_owned(), v.trim().to_owned()));
    }
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| fold_eq(k, n))
            .map(|(_, v)| v.clone())
    };
    let mut body = Vec::new();
    if get("transfer-encoding").is_some_and(|v| fold_eq(&v, "chunked")) {
        loop {
            let mut sz = String::new();
            r.read_line(&mut sz).ok()?;
            let n = usize::from_str_radix(sz.trim().split(';').next()?, 16).ok()?;
            if n == 0 {
                let mut end = String::new();
                r.read_line(&mut end).ok()?;
                break;
            }
            let mut c = vec![0u8; n + 2];
            r.read_exact(&mut c).ok()?;
            body.extend_from_slice(&c[..n]);
        }
    } else if let Some(n) = get("content-length").and_then(|v| v.parse::<usize>().ok()) {
        body = vec![0u8; n];
        r.read_exact(&mut body).ok()?;
    }
    Some(Rec {
        method,
        path,
        headers,
        body,
    })
}

const KEEP_ALIVE: &[u8] = b": keep-alive\n\n";

/// fake_companion.py's `_idle_stream` (a GET /mcp stream, a
/// subscriptions/listen): an open stream, a keep-alive comment every
/// 10 s, until the next scenario's reset. The recording holds only what
/// went out before the export (no chunks, or keep-alives) and `done`
/// (or `write_error`: the gate hung up): served as it closed at once,
/// the gate would see its stream end, which it never did in the run.
fn idle_stream(rec: &Rec, ans: &FakeAns) -> bool {
    let FakeAns::Http {
        status: 200,
        headers,
        body: None,
        chunks,
        end,
        ..
    } = ans
    else {
        return false;
    };
    let sse = headers
        .iter()
        .any(|(k, v)| fold_eq(k, "content-type") && fold_eq(v.trim(), "text/event-stream"));
    let opener = (rec.method == "GET" && rec.body.is_empty())
        || (rec.method == "POST" && rec.rpc_method() == "subscriptions/listen");
    sse && opener
        && (end == "done" || end == "write_error")
        && chunks.iter().all(|c| c == KEEP_ALIVE)
}

fn hold_idle(w: &mut TcpStream, ans: &FakeAns, st: &Arc<Mutex<FState>>, generation: u64) {
    let FakeAns::Http {
        status,
        reason,
        headers,
        ..
    } = ans
    else {
        return;
    };
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n").into_bytes();
    for (k, v) in headers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !headers.iter().any(|(k, _)| fold_eq(k, "transfer-encoding")) {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if w.write_all(&out).is_err() {
        return;
    }
    // fake_companion.py: 600 waits of 0.5 s, a keep-alive after every 20th.
    for i in 0..600 {
        thread::sleep(Duration::from_millis(500));
        if st.lock().unwrap().generation != generation {
            break;
        }
        if i % 20 == 19 {
            let mut c = format!("{:x}\r\n", KEEP_ALIVE.len()).into_bytes();
            c.extend_from_slice(KEEP_ALIVE);
            c.extend_from_slice(b"\r\n");
            if w.write_all(&c).is_err() {
                return;
            }
        }
    }
    let _ = w.write_all(b"0\r\n\r\n");
    let _ = w.shutdown(Shutdown::Both);
}

fn serve_conn(c: TcpStream, role: Role, st: &Arc<Mutex<FState>>) {
    let mut w = c.try_clone().expect("clone the fake's stream");
    let mut r = BufReader::new(c);
    while let Some(rec) = read_request(&mut r) {
        let (from, ans, idle, generation) = {
            let mut s = st.lock().unwrap();
            let (from, ans) = choose(&mut s, role, &rec);
            let idle = from.is_some() && idle_stream(&rec, &ans);
            let phase = s.phase;
            s.seen.push(Seen {
                role,
                phase,
                rec,
                answered_from: from,
                ans: ans.clone(),
            });
            (from, ans, idle, s.generation)
        };
        let _ = from;
        if idle {
            hold_idle(&mut w, &ans, st, generation);
            return;
        }
        if let FakeAns::Http { body: Some(b), .. } = &ans {
            if let Some(r) = REBUILT.iter().find(|r| {
                r.delay_ms > 0 && r.len == b.len() && hex::encode(Sha256::digest(b)) == r.sha256
            }) {
                thread::sleep(Duration::from_millis(r.delay_ms));
            }
        }
        match ans {
            FakeAns::Reset => {
                let _ = w.shutdown(Shutdown::Both);
                return;
            }
            FakeAns::Http {
                status,
                reason,
                headers,
                body,
                chunks,
                end,
            } => {
                let mut out = format!("HTTP/1.1 {status} {reason}\r\n").into_bytes();
                let names: Vec<String> = headers
                    .iter()
                    .map(|(k, _)| k.to_ascii_lowercase())
                    .collect();
                for (k, v) in &headers {
                    out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
                }
                match &body {
                    Some(b) if !names.iter().any(|n| n == "content-length") => {
                        out.extend_from_slice(
                            format!("Content-Length: {}\r\n", b.len()).as_bytes(),
                        );
                    }
                    None if !names.iter().any(|n| n == "transfer-encoding") => {
                        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
                    }
                    _ => {}
                }
                out.extend_from_slice(b"\r\n");
                match body {
                    Some(b) => out.extend_from_slice(&b),
                    None => {
                        for c in &chunks {
                            out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
                            out.extend_from_slice(c);
                            out.extend_from_slice(b"\r\n");
                        }
                        if end == "done" {
                            out.extend_from_slice(b"0\r\n\r\n");
                        }
                    }
                }
                if w.write_all(&out).is_err() || end != "done" {
                    let _ = w.shutdown(Shutdown::Both);
                    return;
                }
            }
        }
    }
}

/// Every companion name to the companion fake (the container's
/// `--add-host`): the bytes on the wire are those of a dial to the name.
struct AllTo {
    http: HttpClient,
    port: u16,
}

impl RoundTrip for AllTo {
    fn round_trip(
        &self,
        method: &'static str,
        mut req: goclient::Request,
        deadline: Option<tokio::time::Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        if req.host.is_empty() {
            req.host = req.url.host.clone();
        }
        req.url.host = format!("127.0.0.1:{}", self.port).into_bytes();
        RoundTrip::round_trip(&self.http, method, req, deadline)
    }
}

// --- the gate --------------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Capture {
    pub fn lines(&self) -> Vec<String> {
        let b = self.0.lock().unwrap().clone();
        let mut v: Vec<String> = text(&b).split('\n').map(str::to_owned).collect();
        if v.last().is_some_and(String::is_empty) {
            v.pop();
        }
        v
    }
}

pub struct Live {
    rt: tokio::runtime::Runtime,
    gate: Arc<server::Gate>,
    server: Option<tokio::task::JoinHandle<()>>,
    pub addr: String,
    pub log_addr: Option<String>,
}

/// `serve_on_worker` with the replay's hooks: Err = the start-up refusal.
pub fn start_gate(vars: &BTreeMap<String, String>, companion: u16) -> Result<Live, String> {
    let v = vars.clone();
    let cfg = Config::from_env(&move |k| v.get(k).map(OsString::from)).map_err(|e| e.0)?;
    let addr = cfg.listen.clone();
    let log_addr = (!cfg.log_listen.is_empty()).then(|| cfg.log_listen.clone());
    let gid = i64::from(fs::metadata(&cfg.data).map(|m| m.gid()).unwrap_or(0));
    let hooks = Hooks {
        base: Some(Arc::new(AllTo {
            http: HttpClient::new(ClientConfig {
                name: "mcp-gate",
                service: "MCP",
                dial_timeout: Duration::from_secs(2),
                disable_compression: true,
                ..ClientConfig::default()
            }),
            port: companion,
        })),
        log_group: Some(gid),
        ..Hooks::default()
    };
    let rt = mcp_gate::cli::runtime().expect("the gate's runtime");
    let state = rt
        .block_on(async { tokio::spawn(server::start(cfg, hooks)).await })
        .expect("the start task")
        .map_err(|e| e.0)?;
    let (gate, handle) = rt
        .block_on(async { server::serve(state) })
        .map_err(|e| e.0)?;
    Ok(Live {
        rt,
        gate,
        server: Some(handle),
        addr,
        log_addr,
    })
}

impl Live {
    /// SIGTERM: the graceful shutdown (exit 0).
    pub fn stop(mut self) {
        if let Some(h) = self.server.take() {
            let g = self.gate.clone();
            self.rt
                .block_on(async move { server::shutdown(&g, h).await });
        }
        self.rt.shutdown_timeout(Duration::from_secs(1));
    }
}

// --- the client (run.py's clients.request) -----------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct Got {
    pub status_line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub end: String,
}

struct Reader {
    s: TcpStream,
    buf: Vec<u8>,
    deadline: Instant,
    eof: bool,
    reset: bool,
}

impl Reader {
    fn fill(&mut self, until: Option<Instant>) -> bool {
        let until = until.unwrap_or(self.deadline).min(self.deadline);
        let now = Instant::now();
        if until <= now {
            return false;
        }
        let _ = self.s.set_read_timeout(Some(until - now));
        let mut b = [0u8; 65536];
        match self.s.read(&mut b) {
            Ok(0) => {
                self.eof = true;
                false
            }
            Ok(n) => {
                self.buf.extend_from_slice(&b[..n]);
                true
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                false
            }
            Err(_) => {
                self.reset = true;
                self.eof = true;
                false
            }
        }
    }

    fn line(&mut self, until: Option<Instant>) -> Option<Vec<u8>> {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let l = self.buf[..i].to_vec();
                self.buf.drain(..i + 2);
                return Some(l);
            }
            if !self.fill(until) {
                return None;
            }
        }
    }

    fn exact(&mut self, n: usize) -> Option<Vec<u8>> {
        while self.buf.len() < n {
            if !self.fill(None) {
                return None;
            }
        }
        Some(self.buf.drain(..n).collect())
    }
}

/// The SSE events of `b` that are a JSON-RPC answer (run.py `answered`).
fn answered(b: &[u8]) -> bool {
    let t = text(b).replace("\r\n", "\n");
    t.split("\n\n").any(|ev| {
        let data: Vec<&str> = ev
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(|d| d.strip_prefix(' ').unwrap_or(d))
            .collect();
        if data.is_empty() || !t.contains(&format!("{ev}\n\n")) {
            return false;
        }
        serde_json::from_str::<Value>(&data.join("\n")).is_ok_and(|v| {
            v.is_object()
                && v.get("method").is_none()
                && (v.get("result").is_some() || v.get("error").is_some())
        })
    })
}

pub fn exchange(addr: &str, raw: &[u8], timeout: Duration, linger: Duration) -> Got {
    let mut g = Got::default();
    let Ok(s) = TcpStream::connect(addr) else {
        g.end = "refused".to_owned();
        return g;
    };
    let _ = (&s).write_all(raw);
    let mut r = Reader {
        s,
        buf: Vec::new(),
        deadline: Instant::now() + timeout,
        eof: false,
        reset: false,
    };
    let Some(sl) = r.line(None).filter(|l| !l.is_empty()) else {
        g.end = if r.reset {
            "reset"
        } else if r.eof {
            "closed"
        } else {
            "timeout"
        }
        .to_owned();
        return g;
    };
    g.status_line = String::from_utf8_lossy(&sl).into_owned();
    while let Some(l) = r.line(None) {
        if l.is_empty() {
            break;
        }
        let l = String::from_utf8_lossy(&l).into_owned();
        let (k, v) = l.split_once(':').unwrap_or((l.as_str(), ""));
        g.headers
            .push((k.to_owned(), v.trim_matches([' ', '\t']).to_owned()));
    }
    let hv = |n: &str| -> Vec<String> {
        g.headers
            .iter()
            .filter(|(k, _)| fold_eq(k, n))
            .map(|(_, v)| v.clone())
            .collect()
    };
    let status: u16 = g
        .status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let chunked = hv("transfer-encoding")
        .iter()
        .any(|v| fold_eq(v, "chunked"));
    let cl = hv("content-length");
    let sse = hv("content-type").iter().any(|v| {
        v.split(';')
            .next()
            .is_some_and(|t| fold_eq(t.trim(), "text/event-stream"))
    });
    if status == 204 || status == 304 || (100..200).contains(&status) {
        g.end = "closed".to_owned();
        return g;
    }
    if sse {
        loop {
            let until = answered(&g.body).then(|| Instant::now() + linger);
            if chunked {
                let Some(sz) = r.line(until) else {
                    g.end = if r.eof {
                        if r.reset {
                            "reset"
                        } else {
                            "closed"
                        }
                    } else {
                        "open"
                    }
                    .to_owned();
                    return g;
                };
                let n = usize::from_str_radix(text(&sz).split(';').next().unwrap_or("").trim(), 16);
                let Ok(n) = n else {
                    g.end = "closed".to_owned();
                    return g;
                };
                if n == 0 {
                    g.end = "closed".to_owned();
                    return g;
                }
                let Some(c) = r.exact(n + 2) else {
                    g.end = if r.reset { "reset" } else { "closed" }.to_owned();
                    return g;
                };
                g.body.extend_from_slice(&c[..n]);
            } else {
                if !r.buf.is_empty() {
                    g.body.append(&mut r.buf);
                    continue;
                }
                if !r.fill(until) {
                    g.end = if r.reset {
                        "reset"
                    } else if r.eof {
                        "closed"
                    } else {
                        "open"
                    }
                    .to_owned();
                    return g;
                }
                g.body.append(&mut r.buf);
            }
        }
    }
    if chunked {
        loop {
            let Some(sz) = r.line(None) else {
                g.end = if r.reset { "reset" } else { "cut" }.to_owned();
                return g;
            };
            let Ok(n) = usize::from_str_radix(text(&sz).split(';').next().unwrap_or("").trim(), 16)
            else {
                g.end = "cut".to_owned();
                return g;
            };
            if n == 0 {
                let _ = r.line(None);
                break;
            }
            let Some(c) = r.exact(n + 2) else {
                g.end = if r.reset { "reset" } else { "cut" }.to_owned();
                return g;
            };
            g.body.extend_from_slice(&c[..n]);
        }
    } else if let Some(n) = cl.first() {
        let n: usize = n.parse().unwrap_or(0);
        match r.exact(n) {
            Some(b) => g.body = b,
            None => {
                g.body = std::mem::take(&mut r.buf);
                g.end = "short".to_owned();
                return g;
            }
        }
    } else {
        while r.fill(None) {}
        g.body = std::mem::take(&mut r.buf);
    }
    g.end = "closed".to_owned();
    g
}

// --- the comparison --------------------------------------------------------------------------

/// run.py `access_line`: `time` masked, `duration_ms` as its class (a
/// raw line or one run.py already masked: a class string is kept).
pub fn access_line(raw: &str) -> String {
    let mut s = raw.to_owned();
    if let Some(i) = s.find("\"time\"") {
        if let Some(q) = s[i + 6..].find('"').map(|q| i + 6 + q) {
            if let Some(e) = s[q + 1..].find('"').map(|e| q + 1 + e) {
                s = format!("{}\"<time>\"{}", &s[..q], &s[e + 1..]);
            }
        }
    }
    if let Some(i) = s.find("\"duration_ms\"") {
        let mut j = i + "\"duration_ms\"".len();
        let b = s.as_bytes();
        while j < b.len() && (b[j] == b':' || b[j].is_ascii_whitespace()) {
            j += 1;
        }
        let k = (j..b.len())
            .find(|&k| !b[k].is_ascii_digit())
            .unwrap_or(b.len());
        if k > j {
            // run.py's classes, 0 and under a second together: a sub-
            // millisecond request rounds either way on another machine.
            let ms: u64 = s[j..k].parse().unwrap_or(0);
            let class = if ms < 1000 { "<1s" } else { ">=1s" };
            s = format!("{}\"{class}\"{}", &s[..j], &s[k..]);
        }
    }
    s
}

/// One phase's upstream requests: the live ones (normalised) against the
/// recorded ones, as multisets per role. → the differences.
pub fn transcripts_differ(live: &[(Role, Vec<u8>)], rec: &[(Role, Vec<u8>)]) -> Vec<String> {
    let mut left: Vec<Option<&(Role, Vec<u8>)>> = rec.iter().map(Some).collect();
    let mut out = Vec::new();
    for l in live {
        match left.iter().position(|r| r.is_some_and(|r| r == l)) {
            Some(i) => left[i] = None,
            None => out.push(format!(
                "live {:?} request not recorded:\n{}",
                l.0,
                text(&l.1)
            )),
        }
    }
    for r in left.into_iter().flatten() {
        out.push(format!(
            "recorded {:?} request not sent:\n{}",
            r.0,
            text(&r.1)
        ));
    }
    out
}

/// The export's transcripts of a phase → (role, Rec, FakeAns).
pub fn export_transcripts(tr: &Value) -> Vec<(Role, Rec, FakeAns)> {
    let mut out = Vec::new();
    let item = |role: Role, it: &Value| {
        (
            role,
            Rec {
                method: it["method"].as_str().expect("method").to_owned(),
                path: text(&blob(&it["path"])),
                headers: pairs(&it["headers"]),
                body: blob(&it["body"]),
            },
            FakeAns::from_export(&it["answer"]),
        )
    };
    for it in tr["jwks"].as_array().into_iter().flatten() {
        out.push(item(Role::Jwks, it));
    }
    for it in tr["hub"].as_array().into_iter().flatten() {
        out.push(item(Role::Hub, it));
    }
    for (_, items) in tr["companions"].as_object().into_iter().flatten() {
        for it in items.as_array().into_iter().flatten() {
            out.push(item(Role::Companion, it));
        }
    }
    out
}

/// The record mode's transcripts (run.py `transcripts`, redacted).
pub fn to_export_transcripts(recs: &[(Role, Rec, FakeAns)], red: &[(Vec<u8>, Vec<u8>)]) -> Value {
    let mut out = serde_json::json!({"jwks": [], "hub": [], "companions": {}});
    for (role, r, a) in recs {
        let it = serde_json::json!({
            "target": format!("{role:?}"), "method": r.method, "path": r.path,
            "headers": r.headers.iter().map(|(k, v)| serde_json::json!([k, text(&apply(v.as_bytes(), red))])).collect::<Vec<_>>(),
            "body": text(&apply(&r.body, red)), "answer": a.to_export(),
        });
        match role {
            Role::Jwks => out["jwks"].as_array_mut().unwrap().push(it),
            Role::Hub => out["hub"].as_array_mut().unwrap().push(it),
            Role::Companion => {
                let m = out["companions"].as_object_mut().unwrap();
                m.entry(r.host())
                    .or_insert_with(|| Value::Array(Vec::new()))
                    .as_array_mut()
                    .unwrap()
                    .push(it);
            }
        }
    }
    out
}

/// The gate file's name in a fixture tree (fixtures.py `GATE_FILE`).
pub const GATE_FILE: &str = "mcp-gate.json";

/// A year from now, as the gate file writes its times.
pub fn year_from_now() -> String {
    let at = std::time::SystemTime::now() + Duration::from_secs(365 * 86_400);
    gocompat::gotime::format_rfc3339(gocompat::gotime::Time::from_system_time(at))
}

/// The gate files' `expiring` times are the contract vector's fixed dates
/// (bob: 2027-03-31) and the gate judges them on the real clock, so a
/// replay after that date would drop bob where the run kept him: a gate
/// file's every `expiring` time moves to a year from now (the calendar
/// fix of main's Go loaders, 52c79cbb). Only those string values change,
/// in place: every other byte of the file stays the run's (checked: the
/// file decodes to the recorded document with just those values changed).
/// Other files, a gate file that doesn't decode or has no expiring time
/// are written as recorded.
pub fn expiring_from_now(rel: &str, data: Vec<u8>) -> Vec<u8> {
    if Path::new(rel).file_name().and_then(|n| n.to_str()) != Some(GATE_FILE) {
        return data;
    }
    let Ok(mut want) = serde_json::from_slice::<Value>(&data) else {
        return data;
    };
    let at = year_from_now();
    let mut moved = 0usize;
    for r in want
        .get_mut("resources")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        for t in r
            .get_mut("expiring")
            .and_then(Value::as_object_mut)
            .into_iter()
            .flat_map(|m| m.values_mut())
        {
            if t.is_string() {
                *t = Value::from(at.clone());
                moved += 1;
            }
        }
    }
    if moved == 0 {
        return data;
    }
    let out = rewrite_expiring_text(&data, &at);
    let got: Value = serde_json::from_slice(&out).expect("the moved gate file decodes");
    assert_eq!(got, want, "{rel}: only the expiring times may change");
    out
}

/// The index after the JSON string starting at `b[start]` (a `"`).
fn json_string_end(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn skip_json_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

/// Every string value directly inside an `"expiring": {…}` object replaced
/// by `at`; every other byte copied.
fn rewrite_expiring_text(b: &[u8], at: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'"' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let Some(end) = json_string_end(b, i) else {
            out.extend_from_slice(&b[i..]);
            break;
        };
        out.extend_from_slice(&b[i..end]);
        let key = &b[i + 1..end - 1] == b"expiring";
        i = end;
        if !key {
            continue;
        }
        let colon = skip_json_ws(b, i);
        if b.get(colon) != Some(&b':') {
            continue;
        }
        let open = skip_json_ws(b, colon + 1);
        if b.get(open) != Some(&b'{') {
            continue;
        }
        out.extend_from_slice(&b[i..=open]);
        i = open + 1;
        // The object's members: a string right after a depth-1 `:` is a
        // time.
        let mut depth = 1usize;
        let mut value_next = false;
        while i < b.len() && depth > 0 {
            match b[i] {
                b'"' => {
                    let Some(e) = json_string_end(b, i) else {
                        break;
                    };
                    if depth == 1 && value_next {
                        out.push(b'"');
                        out.extend_from_slice(at.as_bytes());
                        out.push(b'"');
                    } else {
                        out.extend_from_slice(&b[i..e]);
                    }
                    value_next = false;
                    i = e;
                    continue;
                }
                b':' if depth == 1 => value_next = true,
                b'{' | b'[' => {
                    depth += 1;
                    value_next = false;
                }
                b'}' | b']' => depth -= 1,
                b' ' | b'\t' | b'\n' | b'\r' => {}
                _ => value_next = false,
            }
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

pub fn write_tree_entry(
    root: &Path,
    rel: &str,
    f: Option<&Map<String, Value>>,
    unred: &[(Vec<u8>, Vec<u8>)],
) {
    let p = root.join(rel);
    let Some(f) = f else {
        let _ = fs::remove_file(&p);
        return;
    };
    if f.contains_key("dir") {
        fs::create_dir_all(&p).expect("tree dir");
        return;
    }
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("file parent");
    }
    let data = if let Some(t) = f.get("text") {
        apply(t.as_str().expect("text").as_bytes(), unred)
    } else if let Some(h) = f.get("hex") {
        hex::decode(h.as_str().expect("hex")).expect("hex data")
    } else if let Some(b) = f.get("blob") {
        blob(b)
    } else {
        panic!("{rel}: not replayable");
    };
    let data = expiring_from_now(rel, data);
    // As the Hub writes (and fixtures.Tree.write): a rename.
    let tmp = p.with_file_name(format!(
        ".{}.replay-tmp",
        p.file_name().and_then(|n| n.to_str()).unwrap_or("f")
    ));
    fs::write(&tmp, data).expect("tree file");
    let mode = u32::from_str_radix(f["mode"].as_str().expect("mode"), 8).expect("octal mode");
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).expect("file mode");
    fs::rename(&tmp, &p).expect("rename into place");
}

pub fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr").to_string()
}

pub fn read_access(data: &Path) -> Vec<String> {
    let raw = fs::read(data.join("access.jsonl")).unwrap_or_default();
    let mut v: Vec<String> = text(&raw).split('\n').map(str::to_owned).collect();
    if v.last().is_some_and(String::is_empty) {
        v.pop();
    }
    v
}

/// Waits until the access log and the fakes stop growing (run.py
/// `settle`: 250 ms quiet, at most `cap`).
pub fn settle(data: &Path, fakes: &Fakes, cap: Duration) {
    let end = Instant::now() + cap;
    let mut last = (usize::MAX, usize::MAX);
    let mut since = Instant::now();
    while Instant::now() < end {
        let cur = (read_access(data).len(), fakes.seen_count());
        if cur != last {
            last = cur;
            since = Instant::now();
        } else if since.elapsed() >= Duration::from_millis(250) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

pub fn addr_of(s: &SocketAddr) -> String {
    s.to_string()
}

pub fn tree_root(base: &Path, name: &str) -> PathBuf {
    base.join(name)
}
