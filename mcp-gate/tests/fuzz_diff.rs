//! The Rust side of the fuzz differential (design "Fuzz targets", the ⇄
//! targets; plan Task 20), run by `.github/ci/mcp-gate-fuzz-diff.sh` while
//! Go exists: every corpus input of each ⇄ target (the seeds and CI's
//! fuzz corpus, `MCP_GATE_FUZZDIFF_IN`: roots separated by `:`, each
//! holding `<target>/<file>`) through the Rust gate, one outcome per input
//! in the Go side's shape (the `oracle_fuzzdiff_test.go` files), written
//! to `MCP_GATE_FUZZDIFF_OUT/<target>[.<part>].rust.jsonl` as
//! `{"input", "outcome", "info"}`. `outcome` alone is compared with Go's;
//! `info` decides whether a difference is a pinned class, so it must be
//! evidence the script checks, not a verdict: R5 / R10's refusal kind,
//! R6's budget text (equal to a pin's `rust.text`), R7's parsed AKP
//! private member and the set without it. The script runs
//! Go first: user_attributes asks Go's queries (attrCaseQueries walks
//! Go's map semantics).
//!
//! Without the variables this test does nothing. Input formats and the
//! splitters: fuzz/src/harness.rs (included here). Run in the release
//! profile with debug assertions (carry 1: deep inputs), each target on a
//! `cli::THREAD_STACK_SIZE` thread (`harness::worker`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

#[path = "../fuzz/src/harness.rs"]
mod harness;

use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use mcp_gate::age::ErrorKind;
use mcp_gate::authz::keyset::{self, Answer, Fetch, KeySet};
use mcp_gate::jose::{self, Key};
use mcp_gate::mcpsdk::jsonrpc::{self, Message};
use mcp_gate::mcpsdk::sdk;
use mcp_gate::signin::{Methods, Rule};
use mcp_gate::{age, authz, bridge, canon, config, logport, server};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

type Inputs = Vec<(String, Vec<u8>)>;
type Lines = Vec<(String, Value, Value)>;

struct Env {
    roots: Vec<PathBuf>,
    out: PathBuf,
}

impl Env {
    /// Every file of `<root>/<target>/`, the first of a name kept (the Go
    /// side's fdInputs).
    fn inputs(&self, target: &str) -> Inputs {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for root in &self.roots {
            let Ok(rd) = std::fs::read_dir(root.join(target)) else {
                continue;
            };
            for e in rd {
                let e = e.unwrap();
                let name = e.file_name().into_string().unwrap();
                if !e.file_type().unwrap().is_file() || !seen.insert(name.clone()) {
                    continue;
                }
                out.push((name, std::fs::read(e.path()).unwrap()));
            }
        }
        out.sort();
        assert!(!out.is_empty(), "fuzz_diff: no input for {target}");
        out
    }

    fn write(&self, file: &str, lines: Lines) {
        let mut b = Vec::new();
        for (input, outcome, info) in lines {
            let l = json!({"input": input, "outcome": outcome, "info": info});
            b.extend_from_slice(serde_json::to_string(&l).unwrap().as_bytes());
            b.push(b'\n');
        }
        std::fs::write(self.out.join(file), b).unwrap();
    }

    /// `f` on every input of `target`, on a worker-sized stack.
    fn each(&self, target: &str, file: &str, f: impl Fn(&[u8]) -> (Value, Value) + Sync) {
        let ins = self.inputs(target);
        let mut lines = Vec::new();
        harness::worker(|| {
            for (name, data) in &ins {
                let (o, i) = f(data);
                lines.push((name.clone(), o, i));
            }
        });
        self.write(file, lines);
    }
}

fn none() -> Value {
    Value::Null
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// ------------------------------------------------------------- JOSE

/// Answers every JWKS fetch with one body.
struct Static(Vec<u8>);

impl Fetch for Static {
    fn get<'a>(
        &'a self,
        _url: &'a str,
        _accept: &'a str,
        _limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, String>> + Send + 'a>> {
        let body = self.0.clone();
        Box::pin(async move {
            Ok(Answer {
                status: 200,
                body: Ok(body),
            })
        })
    }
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

/// joseDescribe (tests/jose.rs `describe`).
fn describe(k: &jose::Jwk) -> Value {
    let mut o = Map::new();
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

/// joseFinds (tests/jose.rs `finds`).
fn finds(set: &jose::KeySet) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for k in set.keys() {
        if !seen.insert(k.kid.clone()) {
            continue;
        }
        for alg in ["RS256", "ES256"] {
            let idx = match set.find_index(&k.kid, alg) {
                Some(i) => i as i64,
                None => -1,
            };
            out.push(json!({"kid": k.kid, "alg": alg, "index": idx}));
        }
    }
    out
}

fn check_ok(payload: &[u8]) -> bool {
    let Ok(id) = jose::id_token(payload) else {
        return false;
    };
    jose::check_issuer(harness::ISSUER, &id.iss).is_ok() && jose::gate_claims(payload).is_ok()
}

fn opt_i64(v: &Option<i64>) -> Value {
    v.map_or(Value::Null, Value::from)
}

fn opt_list(v: &Option<Vec<String>>) -> Value {
    v.clone().map_or(Value::Null, Value::from)
}

fn opt_raw(v: &Option<Vec<u8>>) -> Value {
    v.as_ref().map_or(Value::Null, |x| lossy(x).into())
}

fn claims_outcome(payload: &[u8]) -> Value {
    let id = match jose::id_token(payload)
        .and_then(|id| jose::check_issuer(harness::ISSUER, &id.iss).map(|()| id))
    {
        Err(e) => return json!({ "oidc": e }),
        Ok(id) => id,
    };
    let mut o = json!({"oidc": "ok", "iss": id.iss});
    match jose::gate_claims(payload) {
        Err(e) => o["claims_err"] = e.into(),
        Ok(cl) => {
            o["claims"] = json!({
                "typ": cl.typ, "azp": cl.azp, "aud": opt_list(&cl.aud), "scope": cl.scope,
                "amr": opt_list(&cl.amr), "preferred_username": cl.preferred_username,
                "exp": opt_i64(&cl.exp), "nbf": opt_i64(&cl.nbf), "iat": opt_i64(&cl.iat),
                "act": opt_raw(&cl.act), "pc_imp": opt_raw(&cl.pc_imp),
            });
        }
    }
    o
}

fn jose_targets(env: &Env) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let now = Arc::new(Mutex::new(tokio::time::Instant::now()));
    let clock = {
        let now = Arc::clone(&now);
        Arc::new(move || *now.lock().unwrap())
    };
    let ks = KeySet::new(
        "http://jwks.test/certs",
        Arc::new(Static(harness::jws_jwks())),
        clock,
        Arc::new(|_: &str| {}),
    );
    env.each("jws_compact", "jws_compact.rust.jsonl", |tok| {
        // check()'s own shape check (authz.go's maxTokenBytes + compactJWS).
        if !authz::token_shape_ok(tok) {
            return (json!({"shape": false}), none());
        }
        let tok = std::str::from_utf8(tok).unwrap();
        let got = rt.block_on(ks.verify(tok));
        let verify = match &got {
            Ok(p) => json!({"payload": hex::encode(p)}),
            Err(e) => json!({"err": e.text()}),
        };
        let ok = got.as_deref().is_ok_and(check_ok);
        (json!({"verify": verify, "oidc_ok": ok}), none())
    });
    env.each("jwt_claims", "jwt_claims.rust.jsonl", |p| {
        (claims_outcome(p), none())
    });
    env.each("jwks_set", "jwks_set.rust.jsonl", |body| {
        let o = set_outcome(body);
        // R7's evidence: a parsed keys[] member with kty "AKP" and a
        // "priv" member, and what the set is without those members
        // (Go keeps the rest, or refuses the whole set).
        let info = match akp_private_removed(body) {
            None => json!({"akp": false}),
            Some(rest) => json!({"akp": true, "without_akp": set_outcome(&rest)}),
        };
        (o, info)
    });
}

/// answer_to_keys(200, body) in the Go side's shape.
fn set_outcome(body: &[u8]) -> Value {
    match keyset::answer_to_keys(200, body) {
        Err(e) => json!({ "err": e }),
        Ok(set) => {
            let keys: Vec<Value> = set.keys().iter().map(describe).collect();
            json!({"keys": keys, "find": finds(&set)})
        }
    }
}

/// The body with every `keys[]` member that is an object with `kty`
/// "AKP" and a `priv` member removed; None when it parses as no such set
/// or has no such member.
fn akp_private_removed(body: &[u8]) -> Option<Vec<u8>> {
    let mut v: Value = serde_json::from_slice(body).ok()?;
    let keys = v.get_mut("keys")?.as_array_mut()?;
    let before = keys.len();
    keys.retain(|k| !(k.get("kty") == Some(&json!("AKP")) && k.get("priv").is_some()));
    (keys.len() != before).then(|| serde_json::to_vec(&v).unwrap())
}

// ------------------------------------------------------------- config

fn age_class(k: ErrorKind) -> &'static str {
    match k {
        ErrorKind::Armor => "armor",
        ErrorKind::Header => "header",
        ErrorKind::NoMatch => "no_match",
        ErrorKind::HeaderMac => "hmac",
        ErrorKind::Payload => "payload",
        ErrorKind::TooLarge => "too_large",
        ErrorKind::NotExactlyOne => "not_exactly_one",
        ErrorKind::NotX25519 => "not_x25519",
    }
}

/// Go's queries per user_attributes input (its outcome list's first item).
fn go_queries(env: &Env) -> std::collections::BTreeMap<String, Vec<(String, String)>> {
    let text = std::fs::read_to_string(env.out.join("user_attributes.go.jsonl"))
        .expect("the Go side runs first (user_attributes.go.jsonl)");
    let mut out = std::collections::BTreeMap::new();
    for line in text.lines() {
        let v: Value = serde_json::from_str(line).unwrap();
        let qs = v["outcomes"][0]["queries"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|q| {
                        (
                            q[0].as_str().unwrap().to_string(),
                            q[1].as_str().unwrap().to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.insert(v["input"].as_str().unwrap().to_string(), qs);
    }
    out
}

fn config_targets(env: &Env) {
    env.each("gate_file", "gate_file.rust.jsonl", |b| {
        let o = match config::parse_gate(b) {
            Err(e) => json!({ "err": e }),
            Ok(g) => {
                let paths: Vec<&str> = g.resources().map(|r| r.path()).collect();
                json!({ "encoded": lossy(&g.encode()), "paths": paths })
            }
        };
        (o, none())
    });
    env.each("creds_file", "creds_file.rust.jsonl", |b| {
        let o = match config::decode_cred_file(b) {
            Err(e) => json!({ "err": e }),
            Ok(c) => json!({ "encoded": lossy(&c.encode()) }),
        };
        (o, none())
    });

    let queries = go_queries(env);
    let ins = env.inputs("user_attributes");
    let mut lines = Vec::new();
    harness::worker(|| {
        for (name, doc) in &ins {
            let qs = queries
                .get(name)
                .unwrap_or_else(|| panic!("no Go queries for user_attributes/{name}"));
            let logged = Arc::new(Mutex::new(Vec::<String>::new()));
            let l2 = Arc::clone(&logged);
            let log: config::Log = Arc::new(move |s: &str| l2.lock().unwrap().push(s.to_string()));
            let res = config::parse_attributes(doc, &log);
            let mut lines_logged = logged.lock().unwrap().clone();
            lines_logged.sort();
            let o = match res {
                Err(e) => json!({ "log": lines_logged, "err": e }),
                Ok(a) => {
                    let hs: Vec<Value> = qs
                        .iter()
                        .map(|(h, u)| {
                            Value::Array(
                                a.headers(h, u)
                                    .into_iter()
                                    .map(|x| json!([x.name, x.value]))
                                    .collect(),
                            )
                        })
                        .collect();
                    json!({ "log": lines_logged, "headers": hs })
                }
            };
            lines.push((name.clone(), o, none()));
        }
    });
    env.write("user_attributes.rust.jsonl", lines);

    let gate = harness::gate_identity();
    let decrypt = |data: &[u8]| {
        let (armored, max, file) = harness::age_input(data);
        let got = if armored {
            age::decrypt_armored(&gate, file, max)
        } else {
            age::decrypt(&gate, file, max)
        };
        let o = match got {
            Ok(pt) => json!({
                "class": "accept",
                "sha256": hex::encode(Sha256::digest(&pt[..])),
                "len": pt.len(),
            }),
            Err(_) if armored => json!({"class": "refused"}),
            Err(e) => json!({"class": age_class(e.kind())}),
        };
        (o, none())
    };
    env.each("age_armor_decrypt", "age_armor_decrypt.rust.jsonl", decrypt);
    env.each("age_identity_file", "age_identity_file.rust.jsonl", |b| {
        let o = match age::parse_identities(b) {
            Ok(id) => json!({"class": "ok", "recipient": id.recipient()}),
            Err(e) => json!({"class": age_class(e.kind())}),
        };
        (o, none())
    });
    env.each(
        "normalize_host_target",
        "normalize_host_target.host.rust.jsonl",
        |b| {
            let (host, _) = harness::split_line(b);
            let n = config::normalize_host(host);
            (json!({"normalize_hex": hex::encode(n.as_bytes())}), none())
        },
    );
}

// ------------------------------------------------------------- the rest

/// tests/signin.rs `outcome`.
fn rule_outcome(b: &[u8]) -> Value {
    let r = match Rule::parse(b) {
        Ok(r) => r,
        Err(e) => return json!({ "err": e }),
    };
    let mut o = Map::new();
    o.insert("marshal".into(), lossy(&r.marshal()).into());
    o.insert(
        "validate".into(),
        r.validate().err().unwrap_or_default().into(),
    );
    let mut leaves = Vec::new();
    r.leaves(&mut |l| leaves.push(Value::String(l.to_string())));
    o.insert("leaves".into(), Value::Array(leaves));
    match r.alternatives() {
        Ok(a) => {
            o.insert("alternatives".into(), json!(a));
        }
        Err(e) => {
            o.insert("alternatives_err".into(), Value::String(e));
        }
    }
    o.insert("needs_certificate".into(), r.needs_certificate().into());
    let sat: String = (0u8..128)
        .map(|m| {
            if r.satisfied(&Methods::from_mask(m)) {
                '1'
            } else {
                '0'
            }
        })
        .collect();
    o.insert("satisfied".into(), sat.into());
    Value::Object(o)
}

fn hex_opt(b: Option<&[u8]>) -> String {
    hex::encode(b.unwrap_or_default())
}

fn sdk_outcome(body: &[u8]) -> Value {
    let Ok(msg) = sdk::decode(body) else {
        return json!({"err": true});
    };
    let mut o = json!({"request": msg.is_request});
    if !msg.is_request {
        return o;
    }
    let p = msg.params.as_deref();
    o["method_hex"] = hex::encode(msg.method.as_bytes()).into();
    o["params_hex"] = hex_opt(p).into();
    o["name"] = match sdk::name(&msg.method, p) {
        Err(_) => json!({"err": true}),
        Ok(None) => json!({"named": false, "name_hex": ""}),
        Ok(Some(n)) => json!({"named": true, "name_hex": hex::encode(n.as_bytes())}),
    };
    o["initialize_version"] = match sdk::initialize_version(p) {
        Err(_) => json!({"err": true}),
        Ok(v) => json!({"version_hex": hex::encode(v.as_bytes())}),
    };
    o["call_params"] = match sdk::call_params(p) {
        Err(_) => json!({"err": true}),
        Ok((n, args)) => json!({
            "name_hex": hex::encode(n.as_bytes()),
            "args_hex": hex_opt(args.as_deref()),
        }),
    };
    o
}

fn jsonrpc_targets(env: &Env) {
    env.each(
        "jsonrpc_decode",
        "jsonrpc_decode.decode.rust.jsonl",
        |data| {
            let (_, body) = harness::split_head(data);
            let o = match jsonrpc::decode_message(body) {
                Err(e) => json!({"err_hex": hex::encode(e.text().as_bytes())}),
                Ok(m) => {
                    let kind = match &m {
                        Message::Request { .. } => "request",
                        Message::Response { .. } => "response",
                    };
                    json!({"kind": kind, "encoded_hex": hex::encode(jsonrpc::encode(&m))})
                }
            };
            (o, none())
        },
    );
    env.each("jsonrpc_decode", "jsonrpc_decode.sdk.rust.jsonl", |data| {
        let (_, body) = harness::split_head(data);
        (sdk_outcome(body), none())
    });
    env.each(
        "jsonrpc_decode",
        "jsonrpc_decode.protocol.rust.jsonl",
        |data| {
            let (hs, body) = harness::split_head(data);
            match authz::check_protocol(&harness::header_of(&hs), body) {
                Ok(info) => (json!({"version": info.version}), none()),
                Err(r) => (
                    json!({"status": r.status(), "code": r.code(), "msg": r.message()}),
                    json!({"kind": format!("{r:?}")}),
                ),
            }
        },
    );
    env.each("jsonrpc_decode", "jsonrpc_decode.call.rust.jsonl", |data| {
        let (_, body) = harness::split_head(data);
        let o = match server::parse_call(body) {
            None => json!({"ok": false}),
            Some((m, t, a)) => json!({
                "ok": true,
                "method_hex": hex::encode(m.as_bytes()),
                "tool_hex": hex::encode(t.as_bytes()),
                "args_hex": hex_opt(a.as_deref()),
            }),
        };
        (o, none())
    });
}

fn gob_outcome(data: &[u8]) -> (Value, Value) {
    use mcp_gate::mcpsdk::cursor::{self, CursorErrorKind};
    let cur = mcp_gate::gocompat::base64::URL_PADDED.encode_to_string(data);
    match cursor::decode(&cur) {
        Ok(uid) => (
            json!({"ok": true, "last_uid_hex": hex::encode(uid)}),
            none(),
        ),
        Err(e) => match e.kind() {
            CursorErrorKind::GoPanic => (json!({"panic": true}), json!({"kind": "go_panic"})),
            CursorErrorKind::Budget => (
                json!({"budget": true}),
                // R6's evidence: which budget (each fires only past its
                // bound: gocompat's gob_value_nesting_edge /
                // gob_map_pairs_edge), matched against the pins' texts.
                json!({"kind": "budget", "text": lossy(&inner_text(&e, &cur))}),
            ),
            _ => {
                let inner = inner_text(&e, &cur);
                let mut o = json!({"error": lossy(&inner)});
                if std::str::from_utf8(&inner).is_err() {
                    o["error_hex"] = hex::encode(&inner).into();
                }
                (o, none())
            }
        },
    }
}

/// decodeCursor's gob error inside its `failed to decode page token: <err>,
/// cursor: <cursor>` text.
fn inner_text(e: &mcp_gate::mcpsdk::cursor::CursorError, cur: &str) -> Vec<u8> {
    let text = e.go_text();
    let suffix = format!(", cursor: {cur}");
    text.strip_prefix(b"failed to decode page token: ".as_slice())
        .and_then(|r| r.strip_suffix(suffix.as_bytes()))
        .unwrap_or_else(|| panic!("a decodeCursor error of another shape"))
        .to_vec()
}

/// tests/logport.rs `outcome_of`.
fn log_query_outcome(raw: &[u8]) -> Value {
    match logport::log_query(raw) {
        Err(e) => json!({ "err": e }),
        Ok((c, f, l)) => json!({
            "cursor": c.as_ref().map(ToString::to_string),
            "from": if f.is_zero() { Value::Null } else {
                json!({ "unix": f.unix, "nsec": f.nsec, "offset": f.offset })
            },
            "limit": l,
        }),
    }
}

fn hub_outcome(data: &[u8]) -> Value {
    let (op, answer) = harness::hub_input(data);
    let h = harness::hub_call(op, answer);
    let mut o = json!({"err": h.err, "kind": h.kind, "sent": h.sent});
    let mut put = |k: &str, v: &str| {
        if !v.is_empty() {
            o[k] = v.into();
        }
    };
    let req = harness_replace(&h.request, harness::HUB_SECRET.as_bytes(), b"SECRET");
    put("request", &hex::encode(req));
    put("id", &h.id);
    put("app_url", &h.app_url);
    put("url", &h.url);
    put("state", &h.state);
    if let Some((unix, nsec, offset)) = h.exp {
        o["exp"] = json!({"unix": unix, "nsec": nsec, "offset": offset});
    }
    o
}

fn harness_replace(b: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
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

fn other_targets(env: &Env) {
    env.each("signin_rule", "signin_rule.rust.jsonl", |b| {
        (rule_outcome(b), none())
    });
    env.each("canon_arguments", "canon_arguments.rust.jsonl", |b| {
        let o = match canon::arguments(b) {
            Ok(a) => json!({"canonical_hex": hex::encode(a.bytes()), "sha256": a.sha256_hex()}),
            Err(_) => json!({"canonical_hex": null, "sha256": null}),
        };
        (o, none())
    });
    env.each("gob_cursor", "gob_cursor.rust.jsonl", gob_outcome);
    env.each("policy_match", "policy_match.rust.jsonl", |data| {
        let [p, t, m] = harness::split_nul(data);
        let (Ok(p), Ok(t), Ok(m)) = (
            std::str::from_utf8(p),
            std::str::from_utf8(t),
            std::str::from_utf8(m),
        ) else {
            return (json!({"utf8": false}), none());
        };
        let o = json!({
            "match": bridge::policy::matches(p, t, m),
            "valid": bridge::policy::valid_tool_name(t),
        });
        (o, none())
    });
    env.each(
        "normalize_host_target",
        "normalize_host_target.target.rust.jsonl",
        |b| {
            let (_, target) = harness::split_line(b);
            let o = match harness::request_for(target) {
                None => json!({"ok": false, "path_hex": "", "uri": false}),
                Some(r) => match authz::target(&r) {
                    Ok(p) => json!({"ok": true, "path_hex": hex::encode(p)}),
                    Err(_) => json!({"ok": false, "path_hex": ""}),
                },
            };
            (o, none())
        },
    );
    env.each("logport_query", "logport_query.rust.jsonl", |b| {
        (log_query_outcome(b), none())
    });
    env.each("hubapi_answers", "hubapi_answers.rust.jsonl", |b| {
        (hub_outcome(b), none())
    });
}

#[test]
fn fuzz_diff() {
    let (Some(roots), Some(out)) = (
        std::env::var_os("MCP_GATE_FUZZDIFF_IN"),
        std::env::var_os("MCP_GATE_FUZZDIFF_OUT"),
    ) else {
        eprintln!("fuzz_diff: runs from .github/ci/mcp-gate-fuzz-diff.sh");
        return;
    };
    let env = Env {
        roots: std::env::split_paths(&roots).collect(),
        out: PathBuf::from(out),
    };
    assert!(Path::new(&env.out).is_dir(), "MCP_GATE_FUZZDIFF_OUT");
    // The targets' fixture files ($TMPDIR/mcp-gate-fuzz-<pid>) go at the end.
    let _cleanup = harness::ScratchCleanup;
    jose_targets(&env);
    config_targets(&env);
    jsonrpc_targets(&env);
    other_targets(&env);
}
