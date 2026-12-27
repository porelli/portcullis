//! The fuzz harness: one function per attacker-facing input of mcp-gate
//! (design "Fuzz targets (`mcp-gate/fuzz/`, cargo-fuzz)"). Each takes raw
//! bytes, never panics on its own, and checks the invariants the gate
//! must never break; a panic, overflow (fuzz builds have debug
//! assertions), stack overflow or timeout inside the gate is the finding.
//!
//! Every target runs on a thread of exactly `cli::THREAD_STACK_SIZE`, the
//! gate's worker stack (Task 19), so a deep input overflows here exactly
//! where it would overflow the gate. Fuzz builds are the release profile
//! with debug assertions (`cargo fuzz … -a`; a debug build overflows a
//! 2 MiB stack at about 400 nested tool_result levels).
//!
//! Shared by the cargo-fuzz targets (`fuzz/fuzz_targets/*.rs`, nightly),
//! the stable regression test `tests/fuzz_regressions.rs` (every file of
//! `fuzz/seeds/<target>/` and `fuzz/regressions/<target>/` on every
//! `cargo test`) and the Rust side of the Go differential
//! `tests/fuzz_diff.rs`, which reads its inputs with the same splitters.
//!
//! Input formats (the Go differential, `oracle_fuzzdiff_test.go`, reads
//! them the same way):
//! - `jws_compact`: the token; `jwt_claims`: the payload; `jwks_set`: the
//!   JWKS answer's body (status 200); `gate_file` / `creds_file` /
//!   `user_attributes` / `signin_rule` / `canon_arguments` /
//!   `age_identity_file` / `logport_query` / `http_request`: the bytes;
//! - `age_armor_decrypt`: a flag byte (bit 0 armored, bit 1 a 64-byte
//!   cap, else 1 MiB), then the file;
//! - `jsonrpc_decode`: [`split_head`]: header lines (`Name: value`), a
//!   blank line, the body (no blank line: the whole input is the body);
//! - `gob_cursor`: the gob bytes (the cursor is their padded URL base64);
//! - `policy_match`: pattern, tool, method separated by NUL bytes;
//! - `normalize_host_target`: the host, a `\n`, the request target;
//! - `sse_client_parse`: a byte (bits 0–5 the chunk size − 1, bit 6 a
//!   512-byte event cap), then the upstream's body;
//! - `upstream_messages`: a selector byte (mod 8), then the JSON;
//! - `hubapi_answers`: an op byte (mod 3: mint, create, consume), then
//!   the Hub's raw HTTP answer;
//! - `access_log_read`: a cursor line, then the `access.jsonl` bytes.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Once};
use std::time::Duration;

use mcp_gate::gocompat;
use mcp_gate::gocompat::json::{self, Any, Value};
use mcp_gate::mcpsdk::protocol::SdkResult as _;

/// A target: its name (= `fuzz_targets/<name>.rs`, `seeds/<name>/`) and
/// the function that takes one input.
pub type Target = (&'static str, fn(&[u8]));

pub const TARGETS: &[Target] = &[
    ("jws_compact", jws_compact),
    ("jwt_claims", jwt_claims),
    ("jwks_set", jwks_set),
    ("gate_file", gate_file),
    ("creds_file", creds_file),
    ("age_armor_decrypt", age_armor_decrypt),
    ("age_identity_file", age_identity_file),
    ("user_attributes", user_attributes),
    ("signin_rule", signin_rule),
    ("canon_arguments", canon_arguments),
    ("jsonrpc_decode", jsonrpc_decode),
    ("gob_cursor", gob_cursor),
    ("policy_match", policy_match),
    ("normalize_host_target", normalize_host_target),
    ("sse_client_parse", sse_client_parse),
    ("upstream_messages", upstream_messages),
    ("hubapi_answers", hubapi_answers),
    ("logport_query", logport_query),
    ("access_log_read", access_log_read),
    ("http_request", http_request),
];

/// The ⇄ targets: also run as a differential against the Go oracle while
/// Go exists (.github/ci/mcp-gate-fuzz-diff.sh).
pub const DIFF: &[&str] = &[
    "jws_compact",
    "jwt_claims",
    "jwks_set",
    "gate_file",
    "creds_file",
    "age_armor_decrypt",
    "age_identity_file",
    "user_attributes",
    "signin_rule",
    "canon_arguments",
    "jsonrpc_decode",
    "gob_cursor",
    "policy_match",
    "normalize_host_target",
    "hubapi_answers",
    "logport_query",
];

/// The issuer the JOSE oracle uses (oracle_jose_test.go `joseIssuer`).
pub const ISSUER: &str = "http://kc.test/realms/portcullis";
/// The Hub API oracle's secret (oracle_hubapi_test.go `haSecret`).
pub const HUB_SECRET: &str = "hubapi-oracle-RDSECRET10-0123456789abcdef";
pub const GITEA: &str = "https://gitea.example.com/mcp";

// ------------------------------------------------------------- fixtures

const JWS_VECTOR: &[u8] = include_bytes!("../../tests/vectors/oracle/jws.json");
const AGE_VECTOR: &[u8] = include_bytes!("../../tests/vectors/oracle/age_decrypt.json.gz");

fn load(data: &[u8]) -> Value {
    let mut v = Any::default();
    json::unmarshal_bytes(data, &mut v).expect("a vector file");
    v.0
}

fn gunzip(data: &[u8]) -> Vec<u8> {
    let mut out = Default::default();
    gocompat::http::client::gunzip_into(data, None, &mut out).expect("gzip");
    out.to_vec()
}

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    (0..b.len() / 2)
        .map(|i| {
            let n = |c: u8| (c as char).to_digit(16).expect("hex") as u8;
            n(b[2 * i]) << 4 | n(b[2 * i + 1])
        })
        .collect()
}

/// The generators' segments: text or hex, repeated `count` times.
fn segs(v: &Value) -> Vec<u8> {
    let Value::Array(a) = v else {
        panic!("segments")
    };
    let mut out = Vec::new();
    for s in a {
        let one = match (s.get("text"), s.get("hex")) {
            (Some(t), _) => t.as_str().expect("text").as_bytes().to_vec(),
            (None, Some(h)) => unhex(h.as_str().expect("hex")),
            _ => Vec::new(),
        };
        let n = s
            .get("count")
            .and_then(Value::as_number)
            .map_or(1, |n| n.int64().expect("count"))
            .max(1);
        for _ in 0..n {
            out.extend_from_slice(&one);
        }
    }
    out
}

/// The JWS oracle's key set (jws.json `jwks`): RS256 over every key size
/// and exponent, ES256, the odd keys.
pub fn jws_jwks() -> Vec<u8> {
    segs(load(JWS_VECTOR).get("jwks").expect("jwks"))
}

static JWS_KEYS: LazyLock<mcp_gate::jose::KeySet> =
    LazyLock::new(|| mcp_gate::jose::parse_jwks(&jws_jwks()).expect("the jws key set"));

/// The age oracle's gate identity (a test-only key, RDSECRET2).
pub fn gate_identity() -> mcp_gate::age::Identity {
    let v = load(&gunzip(AGE_VECTOR));
    let s = v
        .get("gate_identity")
        .and_then(Value::as_str)
        .expect("gate_identity");
    mcp_gate::age::parse_identities(s.as_bytes()).expect("identity")
}

static GATE_ID: LazyLock<mcp_gate::age::Identity> = LazyLock::new(gate_identity);

// ------------------------------------------------------------- splitters

/// One header line: name and value bytes.
pub type Header = (Vec<u8>, Vec<u8>);

/// `jsonrpc_decode`'s input: header lines, a blank line, the body. Each
/// line is `Name: value` (no `: `: a name with an empty value).
pub fn split_head(data: &[u8]) -> (Vec<Header>, &[u8]) {
    let Some(i) = data.windows(2).position(|w| w == b"\n\n") else {
        return (Vec::new(), data);
    };
    let mut hs = Vec::new();
    for line in data[..i].split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        match line.windows(2).position(|w| w == b": ") {
            Some(j) => hs.push((line[..j].to_vec(), line[j + 2..].to_vec())),
            None => hs.push((line.to_vec(), Vec::new())),
        }
    }
    (hs, &data[i + 2..])
}

pub fn header_of(hs: &[(Vec<u8>, Vec<u8>)]) -> gocompat::http::Header {
    let mut h = gocompat::http::Header::new();
    for (k, v) in hs {
        h.add(k, v);
    }
    h
}

/// `policy_match`'s three parts (missing ones empty).
pub fn split_nul(data: &[u8]) -> [&[u8]; 3] {
    let mut it = data.splitn(3, |&b| b == 0);
    [
        it.next().unwrap_or_default(),
        it.next().unwrap_or_default(),
        it.next().unwrap_or_default(),
    ]
}

/// The first line and the rest (`normalize_host_target`, `access_log_read`).
pub fn split_line(data: &[u8]) -> (&[u8], &[u8]) {
    match data.iter().position(|&b| b == b'\n') {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[]),
    }
}

/// `age_armor_decrypt`: (armored, max, file).
pub fn age_input(data: &[u8]) -> (bool, usize, &[u8]) {
    let f = data.first().copied().unwrap_or(0);
    let max = if f & 2 != 0 { 64 } else { 1 << 20 };
    (f & 1 != 0, max, data.get(1..).unwrap_or_default())
}

/// `hubapi_answers`: (op, raw answer).
pub fn hub_input(data: &[u8]) -> (&'static str, &[u8]) {
    let op = match data.first().copied().unwrap_or(0) % 3 {
        0 => "mint",
        1 => "create",
        _ => "consume",
    };
    (op, data.get(1..).unwrap_or_default())
}

/// A request through `target` as net/http hands it to the handler.
pub fn request_for(target: &[u8]) -> Option<gocompat::http::server::Request> {
    let url = gocompat::url::parse_request_uri(target).ok()?;
    Some(gocompat::http::server::Request {
        method: b"GET".to_vec(),
        request_uri: target.to_vec(),
        url,
        proto: b"HTTP/1.1".to_vec(),
        proto_major: 1,
        proto_minor: 1,
        header: gocompat::http::Header::new(),
        host: b"gitea.example.com".to_vec(),
        content_length: 0,
        transfer_encoding: Vec::new(),
        close: false,
        trailer: None,
        remote_addr: String::new(),
        ctx: gocompat::http::server::Ctx::new(),
    })
}

// ------------------------------------------------------------- the stack

/// `f` on a thread of the gate's worker stack size; its panic is the
/// caller's.
pub fn worker(f: impl FnOnce() + Send) {
    std::thread::scope(|s| {
        let h = std::thread::Builder::new()
            .stack_size(mcp_gate::cli::THREAD_STACK_SIZE)
            .spawn_scoped(s, f)
            .expect("a worker thread");
        if let Err(p) = h.join() {
            std::panic::resume_unwind(p);
        }
    });
}

// ------------------------------------------------------------- the runtime

type Fut<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;

/// The gate's own runtime (`cli::runtime`), for the targets that need the
/// network stack.
struct Rt {
    block_on: Box<dyn Fn(Fut<'_>) + Send + Sync>,
    spawn: Box<dyn Fn(Fut<'static>) + Send + Sync>,
}

static RT: LazyLock<Rt> = LazyLock::new(|| {
    let rt = Arc::new(mcp_gate::cli::runtime().expect("runtime"));
    let a = Arc::clone(&rt);
    Rt {
        block_on: Box::new(move |f: Fut<'_>| a.block_on(f)),
        spawn: Box::new(move |f: Fut<'static>| drop(rt.spawn(f))),
    }
});

pub fn block_on(f: Fut<'_>) {
    (RT.block_on)(f);
}

static PANICKED: AtomicBool = AtomicBool::new(false);
static HOOK: Once = Once::new();

/// A panic anywhere (a server task the runtime would swallow) is seen:
/// the previous hook (libFuzzer's abort) still runs.
fn watch_panics() {
    HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |i| {
            PANICKED.store(true, Ordering::SeqCst);
            prev(i);
        }));
    });
}

fn scratch_path() -> PathBuf {
    std::env::temp_dir().join(format!("mcp-gate-fuzz-{}", std::process::id()))
}

fn scratch() -> PathBuf {
    static DIR: LazyLock<PathBuf> = LazyLock::new(|| {
        let d = scratch_path();
        std::fs::create_dir_all(&d).expect("scratch dir");
        d
    });
    DIR.clone()
}

/// Removes this process's scratch directory (`$TMPDIR/mcp-gate-fuzz-<pid>`):
/// the replay tests call it once every target has run; a fuzz process
/// never does (its targets' State lives as long as it), and
/// rust-hardening.sh's TMPDIR goes with its run.
pub fn scratch_cleanup() {
    let _ = std::fs::remove_dir_all(scratch_path());
}

/// [`scratch_cleanup`] when dropped: at a replay test's end, also when it
/// fails.
pub struct ScratchCleanup;

impl Drop for ScratchCleanup {
    fn drop(&mut self) {
        scratch_cleanup();
    }
}

// ------------------------------------------------------------- JOSE

/// Compact parse, header decode, alg / kid selection and the signature
/// with the JWS oracle's fixed keys; a verified payload's claims.
pub fn jws_compact(data: &[u8]) {
    worker(|| {
        // The gate's own shape check first: check() never parses another
        // token.
        if !mcp_gate::authz::token_shape_ok(data) {
            return;
        }
        let Ok(jws) = mcp_gate::jose::parse_compact(data) else {
            return;
        };
        let _ = (jws.kid(), jws.alg(), jws.payload());
        if let Ok(p) = mcp_gate::jose::verify(&jws, &JWS_KEYS) {
            claims_of(&p);
        }
    });
}

fn claims_of(p: &[u8]) {
    if let Ok(id) = mcp_gate::jose::id_token(p) {
        let _ = mcp_gate::jose::check_issuer(ISSUER, &id.iss);
    }
    let _ = mcp_gate::jose::gate_claims(p);
    let _ = mcp_gate::jose::claims(p);
}

/// go-oidc's claims decode and the gate's struct (Go JSON semantics).
pub fn jwt_claims(data: &[u8]) {
    worker(|| claims_of(data));
}

/// A JWKS answer: the set decode (x5c included) and every key's choice.
pub fn jwks_set(data: &[u8]) {
    worker(|| {
        let Ok(set) = mcp_gate::authz::keyset::answer_to_keys(200, data) else {
            return;
        };
        for k in set.keys() {
            for alg in ["RS256", "ES256", "none", ""] {
                if let Some(i) = set.find_index(&k.kid, alg) {
                    assert!(i < set.keys().len());
                }
            }
        }
    });
}

// ------------------------------------------------------------- config

/// `mcp-gate.json`: checkShape, decode, validate, encode.
pub fn gate_file(data: &[u8]) {
    worker(|| {
        if let Ok(g) = mcp_gate::config::parse_gate(data) {
            let _ = g.encode();
            for r in g.resources() {
                let _ = r.path();
            }
        }
    });
}

/// `mcp-credentials.json`.
pub fn creds_file(data: &[u8]) {
    worker(|| {
        if let Ok(c) = mcp_gate::config::decode_cred_file(data) {
            let _ = c.encode();
        }
    });
}

/// `user-attributes.json` and the headers it gives.
pub fn user_attributes(data: &[u8]) {
    worker(|| {
        let log: mcp_gate::config::Log = Arc::new(|_: &str| {});
        if let Ok(a) = mcp_gate::config::parse_attributes(data, &log) {
            for h in ["gitea.example.com", "grafana.example.com", ""] {
                for u in ["alice", "bob", ""] {
                    let _ = a.headers(h, u);
                }
            }
        }
    });
}

/// A sign-in rule: decode, marshal, Validate, leaves, alternatives and
/// every method set it is met by.
pub fn signin_rule(data: &[u8]) {
    worker(|| {
        let Ok(r) = mcp_gate::signin::Rule::parse(data) else {
            return;
        };
        let _ = r.marshal();
        let _ = r.validate();
        r.leaves(&mut |_| {});
        let _ = r.alternatives();
        let _ = r.needs_certificate();
        for mask in 0u8..128 {
            let _ = r.satisfied(&mcp_gate::signin::Methods::from_mask(mask));
        }
    });
}

// ------------------------------------------------------------- age

/// The gate's decrypt: armor, header, STREAM with the fixed identity.
pub fn age_armor_decrypt(data: &[u8]) {
    worker(|| {
        let (armored, max, file) = age_input(data);
        let r = if armored {
            mcp_gate::age::decrypt_armored(&GATE_ID, file, max)
        } else {
            mcp_gate::age::decrypt(&GATE_ID, file, max)
        };
        if let Ok(pt) = r {
            assert!(pt.len() <= max, "plaintext over the cap");
        }
    });
}

/// main.go loadIdentity: the identity file and its bech32.
pub fn age_identity_file(data: &[u8]) {
    worker(|| {
        if let Ok(id) = mcp_gate::age::parse_identities(data) {
            let _ = id.recipient();
        }
    });
}

// ------------------------------------------------------------- arguments

/// JCS, and canon(canon(x)) = canon(x).
pub fn canon_arguments(data: &[u8]) {
    worker(|| {
        let Ok(a) = mcp_gate::canon::arguments(data) else {
            return;
        };
        let again = mcp_gate::canon::arguments(a.bytes()).expect("a canonical form refused");
        assert!(again == a, "canon(canon(x)) != canon(x)");
        let _ = a.sha256_hex();
    });
}

/// The segmentio-mode decode, `CheckProtocol` with the input's headers,
/// `CallParams` / `parseCall`.
pub fn jsonrpc_decode(data: &[u8]) {
    worker(|| {
        let (hs, body) = split_head(data);
        if let Ok(m) = mcp_gate::mcpsdk::jsonrpc::decode_message(body) {
            let _ = mcp_gate::mcpsdk::jsonrpc::encode(&m);
        }
        let _ = mcp_gate::mcpsdk::jsonrpc::read_batch(body);
        if let Ok(m) = mcp_gate::mcpsdk::sdk::decode(body) {
            let p = m.params.as_deref();
            let _ = mcp_gate::mcpsdk::sdk::name(&m.method, p);
            let _ = mcp_gate::mcpsdk::sdk::initialize_version(p);
            let _ = mcp_gate::mcpsdk::sdk::call_params(p);
        }
        let _ = mcp_gate::authz::check_protocol(&header_of(&hs), body);
        let _ = mcp_gate::server::parse_call(body);
    });
}

/// The list cursor a client sends (go-sdk's gob page token).
pub fn gob_cursor(data: &[u8]) {
    worker(|| {
        let cursor = gocompat::base64::URL_PADDED.encode_to_string(data);
        let _ = mcp_gate::mcpsdk::cursor::decode(&cursor);
    });
}

/// Globs and `tool:method`, with property checks.
pub fn policy_match(data: &[u8]) {
    worker(|| {
        let [p, t, m] = split_nul(data);
        let (Ok(p), Ok(t), Ok(m)) = (
            std::str::from_utf8(p),
            std::str::from_utf8(t),
            std::str::from_utf8(m),
        ) else {
            return;
        };
        use mcp_gate::bridge::policy::{matches, valid_tool_name};
        let got = matches(p, t, m);
        let _ = valid_tool_name(t);
        // "*" matches every tool and every method. A failure names the
        // tool by its FNV-1a hash only (an input's text is never printed).
        assert!(matches("*", t, m), "'*' missed tool {:016x}", fnv64a(t));
        assert!(matches("*:*", t, m), "'*:*' missed tool {:016x}", fnv64a(t));
        // A pattern without ':' never reads the method.
        if !p.contains(':') {
            assert_eq!(got, matches(p, t, ""), "a plain pattern read the method");
        }
        // A tool name without '*' or ':' matches itself.
        if !t.contains('*') && !t.contains(':') {
            assert!(
                matches(t, t, m),
                "tool {:016x} doesn't match itself",
                fnv64a(t)
            );
        }
    });
}

/// FNV-1a 64 of `s`: how a failing assertion names an input.
fn fnv64a(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// `NormalizeHost` and `Target`.
pub fn normalize_host_target(data: &[u8]) {
    worker(|| {
        let (host, target) = split_line(data);
        if let Ok(h) = std::str::from_utf8(host) {
            let n = mcp_gate::authz::normalize_host(h);
            assert!(
                mcp_gate::authz::normalize_host(&n) == n,
                "normalize_host not idempotent on host {:016x}",
                fnv64a(h)
            );
        }
        if let Some(r) = request_for(target) {
            let _ = mcp_gate::authz::target(&r);
            let _ = mcp_gate::authz::from_http(&r);
        }
    });
}

// ------------------------------------------------------------- upstream

/// (chunk size, event cap, body) of `sse_client_parse`.
pub fn sse_input(data: &[u8]) -> (usize, usize, &[u8]) {
    let f = data.first().copied().unwrap_or(0);
    let cap = if f & 0x40 != 0 { 512 } else { 1 << 20 };
    (
        usize::from(f & 0x3f) + 1,
        cap,
        data.get(1..).unwrap_or_default(),
    )
}

type SseResults = Vec<Result<mcp_gate::mcpsdk::sse::Event, mcp_gate::mcpsdk::sse::SseError>>;

fn sse_render(out: &mut Vec<u8>, evs: SseResults) {
    for e in evs {
        match e {
            Ok(e) => mcp_gate::mcpsdk::sse::write_event(out, &e),
            Err(e) => out.extend_from_slice(format!("ERR {}\n", e.text()).as_bytes()),
        }
    }
}

/// go-sdk's client SSE reader (`scanEventsLimited`) over an upstream's
/// bytes, each event's JSON-RPC decode; the events don't depend on how
/// the body is chunked.
pub fn sse_client_parse(data: &[u8]) {
    worker(|| {
        use mcp_gate::mcpsdk::sse::Parser;
        let (chunk, cap, body) = sse_input(data);
        let mut whole = Vec::new();
        let mut p = Parser::new(cap);
        let evs = p.push(body);
        for e in evs.iter().flatten() {
            let _ = mcp_gate::mcpsdk::jsonrpc::decode_message(&e.data);
            let _ = mcp_gate::mcpsdk::sse::parse_event_id(&String::from_utf8_lossy(&e.id));
        }
        sse_render(&mut whole, evs);
        sse_render(&mut whole, p.finish());
        let mut split = Vec::new();
        let mut q = Parser::new(cap);
        for c in body.chunks(chunk) {
            sse_render(&mut split, q.push(c));
        }
        sse_render(&mut split, q.finish());
        assert!(whole == split, "the events depend on the chunking");
    });
}

static POLICY_WRITES: LazyLock<Vec<String>> =
    LazyLock::new(|| vec!["*delete*".into(), "create_*".into(), "issue:close".into()]);
static POLICY_CONFIRM: LazyLock<Vec<String>> =
    LazyLock::new(|| vec!["merge_*".into(), "label_write:delete*".into()]);
static POLICY_NEVER: LazyLock<Vec<String>> = LazyLock::new(|| vec!["admin_*".into()]);

fn policy(mode: &'static str) -> mcp_gate::bridge::policy::Policy<'static> {
    mcp_gate::bridge::policy::Policy {
        mode,
        writes: POLICY_WRITES.as_slice(),
        confirm: POLICY_CONFIRM.as_slice(),
        never: POLICY_NEVER.as_slice(),
    }
}

/// A hostile companion's lists, results, `input_required` and elicitation
/// requests: the decodes, `FilterTools`, `CallDecision` with each tool's
/// annotations, the elicitation screen and the aggregate's name table.
pub fn upstream_messages(data: &[u8]) {
    worker(|| {
        use mcp_gate::mcpsdk::protocol as p;
        let sel = data.first().copied().unwrap_or(0) % 8;
        let body = data.get(1..).unwrap_or_default();
        match sel {
            0 => {
                let Ok(l) = p::ListToolsResult::decode(body) else {
                    return;
                };
                let tools = l.tools.as_slice();
                let args = mcp_gate::canon::arguments(br#"{"method":"close"}"#).expect("args");
                for mode in ["read_only", "read_write"] {
                    let pol = policy(mode);
                    let shown = mcp_gate::bridge::policy::filter_tools(&pol, tools);
                    for t in &shown {
                        assert!(mcp_gate::bridge::policy::valid_tool_name(&t.name));
                        let _ = mcp_gate::bridge::policy::call_decision(
                            &pol,
                            &t.name,
                            &args,
                            t.annotations.as_ref(),
                        );
                    }
                }
                let items: Vec<mcp_gate::aggregate::names::Item> = tools
                    .iter()
                    .flatten()
                    .map(|t| mcp_gate::aggregate::names::Item {
                        prefix: "gitea".into(),
                        url: GITEA.into(),
                        name: t.name.clone(),
                    })
                    .collect();
                // Each item lands in the table or is dropped by name.
                let (table, dropped) = mcp_gate::aggregate::names::build_table(&items);
                assert!(table.len() <= items.len(), "more names than items");
                let _ = mcp_gate::aggregate::names::warn_dropped("tools", &dropped);
            }
            1 => {
                if let Ok(r) = p::CallToolResult::decode(body) {
                    let _ = (r.needs_input(), r.mislabelled_input());
                    for (_, ir) in r.input_requests.requests() {
                        if let p::InputRequest::Elicit(e) = ir {
                            elicit(e);
                        }
                    }
                }
            }
            2 => {
                if let Ok(r) = p::GetPromptResult::decode(body) {
                    let _ = r.needs_input();
                }
            }
            3 => {
                if let Ok(r) = p::ReadResourceResult::decode(body) {
                    let _ = r.needs_input();
                }
            }
            4 => {
                let _ = p::ListPromptsResult::decode(body);
            }
            5 => {
                let _ = p::ListResourcesResult::decode(body);
                let _ = p::ListResourceTemplatesResult::decode(body);
            }
            6 => {
                let mut e = p::ElicitParams::default();
                if p::sdk_unmarshal(body, &mut e).is_ok() {
                    elicit(&e);
                }
            }
            _ => {
                let _ = mcp_gate::mcpsdk::jsonrpc::read_batch(body);
            }
        }
    });
}

fn elicit(e: &mcp_gate::mcpsdk::protocol::ElicitParams) {
    let _ = e.inferred_mode();
    let _ = mcp_gate::mcpsdk::elicit_schema::precheck(&e.requested_schema.0);
    let mut content = std::collections::BTreeMap::new();
    let _ = mcp_gate::mcpsdk::elicit_schema::check(&e.requested_schema.0, &mut content);
    let hosts = vec!["gitea.example.com".to_string()];
    let _ = mcp_gate::bridge::policy::url_elicitation_allowed(&hosts, "example.com", &e.url);
}

// ------------------------------------------------------------- the Hub

/// A raw Hub on loopback: reads one request (head and Content-Length
/// body), writes the current answer, closes.
struct Hub {
    addr: SocketAddr,
    answer: Arc<Mutex<Vec<u8>>>,
    /// The last request's bytes.
    request: Arc<Mutex<Vec<u8>>>,
}

static HUB: LazyLock<Hub> = LazyLock::new(|| {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("hub listener");
    let addr = l.local_addr().expect("hub addr");
    let answer: Arc<Mutex<Vec<u8>>> = Arc::default();
    let request: Arc<Mutex<Vec<u8>>> = Arc::default();
    let (a, r) = (Arc::clone(&answer), Arc::clone(&request));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
            let req = read_request(&mut s);
            *r.lock().unwrap() = req;
            let ans = a.lock().unwrap().clone();
            let _ = s.write_all(&ans);
            let _ = s.flush();
            drop(s);
        }
    });
    Hub {
        addr,
        answer,
        request,
    }
});

static HUB_LOCK: Mutex<()> = Mutex::new(());

fn read_request(s: &mut std::net::TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let cl = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| {
                    gocompat::strings::equal_fold(k.trim().as_bytes(), b"content-length")
                })
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buf.len() >= end + 4 + cl {
                return buf;
            }
        }
        match s.read(&mut tmp) {
            Ok(0) | Err(_) => return buf,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

/// What a Hub call returned: the error's kind and text, or the answer's
/// fields (oracle_hubapi_test.go `haOut`), and the request the Hub got.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HubOut {
    pub err: String,
    pub kind: &'static str,
    pub sent: bool,
    pub request: Vec<u8>,
    pub id: String,
    pub app_url: String,
    pub url: String,
    pub state: String,
    /// (unix, nsec, offset) of `expires_at`.
    pub exp: Option<(i64, i64, i64)>,
}

fn hub_kind(e: &mcp_gate::hubapi::HubError) -> &'static str {
    use mcp_gate::hubapi::HubError as E;
    match e {
        E::Unavailable(_) => "unavailable",
        E::NoAccount { .. } => "no_account",
        E::MintFailed => "mint_failed",
        E::NotAllowed => "not_allowed",
        E::UnknownResource => "unknown_resource",
        E::NotConfirmable => "not_confirmable",
        E::TooMany => "too_many",
        E::BadRequest => "bad_request",
    }
}

/// One Hub call (`op`) answered with `answer`, as oracle_hubapi_test.go's
/// `run` drives it (a fresh client, 2 s timeout, `then: close`).
pub fn hub_call(op: &str, answer: &[u8]) -> HubOut {
    use mcp_gate::hubapi::{Client, ConfirmRequest, ConsumeOutcome, ConsumeRequest, MintRequest};
    let _g = HUB_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let hub = &*HUB;
    *hub.answer.lock().unwrap() = answer.to_vec();
    hub.request.lock().unwrap().clear();
    let secret = mcp_gate::secret::Secret::new(String::from(HUB_SECRET).into());
    let mut cl = Client::new(&format!("http://{}", hub.addr), &secret).expect("client");
    cl.set_timeout_for_tests(Duration::from_secs(2));
    let mut out = HubOut::default();
    let o = &mut out;
    block_on(Box::pin(async move {
        let err = match op {
            "mint" => {
                let r = MintRequest {
                    resource: GITEA.into(),
                    user: "alice".into(),
                };
                match cl.credentials(&r, None).await {
                    Ok(a) => {
                        o.id = a.id;
                        None
                    }
                    Err(e) => {
                        if let mcp_gate::hubapi::HubError::NoAccount { app_url } = &e {
                            o.app_url.clone_from(app_url);
                        }
                        Some(e)
                    }
                }
            }
            "create" => {
                let r = ConfirmRequest {
                    user: "alice".into(),
                    client: "portcullis-ai-claude".into(),
                    resource: GITEA.into(),
                    tool: "delete_repo".into(),
                    args_sha256: "a1".repeat(32),
                    args_preview: r#"{"repo":"x"}"#.into(),
                    reason: "confirm".into(),
                };
                match cl.create_confirmation(&r, None).await {
                    Ok(a) => {
                        o.id.clone_from(&a.id);
                        o.url.clone_from(&a.url);
                        o.exp = Some((
                            a.expires_at.unix,
                            i64::from(a.expires_at.nsec),
                            i64::from(a.expires_at.offset),
                        ));
                        None
                    }
                    Err(e) => Some(e),
                }
            }
            _ => {
                let r = ConsumeRequest {
                    user: "alice".into(),
                    resource: GITEA.into(),
                    tool: "delete_repo".into(),
                    args_sha256: "0f".repeat(32),
                };
                match cl.consume(&r, None).await {
                    Ok(c) => {
                        if let ConsumeOutcome::Consumed { id } = &c {
                            o.id.clone_from(id);
                        }
                        o.state = c.state().to_string();
                        None
                    }
                    Err(e) => Some(e),
                }
            }
        };
        if let Some(e) = err {
            o.kind = hub_kind(&e);
            o.err = e.to_string();
        }
    }));
    let req = hub.request.lock().unwrap().clone();
    out.sent = !req.is_empty();
    let host = hub.addr.to_string();
    out.request = replace(&req, host.as_bytes(), b"HOST");
    out
}

fn replace(b: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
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

/// Each Hub answer decoder (credentials, confirmations) on a hostile
/// answer from a loopback Hub.
pub fn hubapi_answers(data: &[u8]) {
    worker(|| {
        let (op, answer) = hub_input(data);
        let out = hub_call(op, answer);
        if out.err.is_empty() {
            assert!(out.sent, "an answer without a request");
        }
    });
}

// ------------------------------------------------------------- the log port

/// The log port's query.
pub fn logport_query(data: &[u8]) {
    worker(|| {
        let _ = mcp_gate::logport::log_query(data);
    });
}

static LOG_LOCK: Mutex<()> = Mutex::new(());

/// A torn or hostile `access.jsonl`: `ParseLine`, the line reader, the
/// binary-search window, `Read` with the input's cursor.
pub fn access_log_read(data: &[u8]) {
    worker(|| {
        use mcp_gate::accesslog::read::{seek_time, LineReader};
        use mcp_gate::gocompat::gotime::Time;
        let (head, file) = split_line(data);
        let cur = mcp_gate::accesslog::parse_cursor(head).ok();
        let size = i64::try_from(file.len()).unwrap_or(i64::MAX);
        for l in file.split(|&b| b == b'\n') {
            let _ = mcp_gate::accesslog::parse_line(l);
        }
        let mut r = LineReader::new(file, 0, size);
        for _ in 0..=file.len() + 1 {
            match r.read_line() {
                Ok((_, used)) if used > 0 => {}
                _ => break,
            }
        }
        for t in [0, 1_790_000_000, i64::MAX / 2] {
            let _ = seek_time(file, size, Time::from_unix(t, 0));
        }
        let _g = LOG_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        mcp_gate::accesslog::read::set_gen_wait_for_tests(Duration::from_millis(10));
        let path = scratch().join("access.jsonl");
        std::fs::write(&path, file).expect("write the log");
        let _ = mcp_gate::accesslog::write_gen(&path, -1);
        for from in [Time::ZERO, Time::from_unix(1_790_000_000, 0)] {
            if let Ok(pg) = mcp_gate::accesslog::read(&path, cur.as_ref(), from, 50, 64 << 10) {
                let _ = mcp_gate::accesslog::read(&path, Some(&pg.next), Time::ZERO, 50, 64 << 10);
            }
        }
    });
}

static LOGPORT: LazyLock<SocketAddr> = LazyLock::new(|| {
    let path = scratch().join("logport-access.jsonl");
    let (tx, rx) = std::sync::mpsc::channel();
    block_on(Box::pin(async move {
        let l = mcp_gate::server::bind("127.0.0.1:0").expect("bind");
        tx.send(l.local_addr().expect("addr")).expect("send");
        (RT.spawn)(Box::pin(async move {
            let _ = mcp_gate::logport::serve_listener(l, path).await;
        }));
    }));
    rx.recv().expect("the log port's address")
});

/// gocompat's server request parser (shared with enroll), through the
/// gate's log port on loopback: the raw request, then its answer.
pub fn http_request(data: &[u8]) {
    worker(|| {
        watch_panics();
        let addr = *LOGPORT;
        PANICKED.store(false, Ordering::SeqCst);
        let Ok(mut s) = std::net::TcpStream::connect(addr) else {
            return;
        };
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
        let _ = s.write_all(data);
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut buf = Vec::new();
        let _ = (&mut s).take(1 << 20).read_to_end(&mut buf);
        drop(s);
        assert!(!PANICKED.load(Ordering::SeqCst), "a server task panicked");
    });
}
