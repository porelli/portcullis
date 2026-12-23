//! internal/linkdoc's Go tests (linkdoc_test.go) and the oracle vectors
//! (tests/vectors/linkdoc_parse.json, linkdoc_patterns.json from
//! internal/linkdoc/oracle_test.go), plus the one deny-side class
//! (tests/vectors/accepted/linkdoc_trailing_close.json).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use wg::gocompat::json::{DecodeOpts, Decoder, Token};
use wg::gocompat::netip::{self, Addr};
use wg::gocompat::regexp::Pattern;
use wg::linkdoc::{self, parse, Doc, Watcher};

// ------------------------------------------------------------ helpers

fn vectors(name: &str) -> Value {
    let p = format!("{}/tests/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

fn b64(s: &str) -> Vec<u8> {
    wg::gocompat::base64::std_decode(s.as_bytes()).unwrap()
}

/// A case's input bytes: "in" or "in_b64", then "pad" spaces.
fn input(c: &Value) -> Vec<u8> {
    let mut b = match c.get("in").and_then(Value::as_str) {
        Some(s) => s.as_bytes().to_vec(),
        None => b64(c["in_b64"].as_str().unwrap()),
    };
    let pad = c.get("pad").and_then(Value::as_u64).unwrap_or(0) as usize;
    b.resize(b.len() + pad, b' ');
    b
}

fn addr(s: &str) -> Addr {
    netip::parse_addr(s).unwrap()
}

fn index_of<T>(all: &[T], x: Option<&T>) -> i64 {
    x.map_or(-1, |x| {
        all.iter().position(|y| std::ptr::eq(x, y)).unwrap() as i64
    })
}

/// The document as the Go oracle writes it (`docJSON`).
fn doc_json(d: &Doc) -> Value {
    let peers: Vec<Value> = d
        .peers
        .iter()
        .map(|p| {
            json!({
                "id": p.id, "public_key": p.public_key, "ip": p.ip, "state": p.state,
                "key": hex::encode(p.key()),
                "addr": p.addr().map(Addr::to_string).unwrap_or_else(|| "invalid IP".into()),
            })
        })
        .collect();
    let relays: Vec<Value> = d
        .relays
        .iter()
        .map(
            |r| json!({"token_sha256": r.token_sha256, "instance": r.instance, "server": r.server}),
        )
        .collect();
    // The indexes, read back through the lookups (every entry's own key).
    let mut by_id = serde_json::Map::new();
    let mut by_addr = serde_json::Map::new();
    for p in &d.peers {
        by_id.insert(p.id.clone(), json!(index_of(&d.peers, d.peer_by_id(&p.id))));
        let a = p.addr().unwrap();
        by_addr.insert(a.to_string(), json!(index_of(&d.peers, d.peer_by_addr(a))));
    }
    let mut by_token = serde_json::Map::new();
    for r in &d.relays {
        by_token.insert(
            r.token_sha256.clone(),
            json!(index_of(&d.relays, d.relay_by_token(&r.token_sha256))),
        );
    }
    let w = d.written_at;
    json!({
        "version": d.version,
        "written_at": format!("{}.{:09}{:+}", w.unix, w.nsec, w.offset),
        "subnet": d.subnet, "peers": peers, "relays": relays,
        "by_id": by_id, "by_addr": by_addr, "by_token": by_token,
    })
}

/// The oracle's probe lookups, replayed: the mismatches.
fn lookup_mismatches(d: &Doc, l: &Value) -> Vec<String> {
    let mut bad = Vec::new();
    for v in l["peer_by_id"].as_array().unwrap() {
        if index_of(&d.peers, d.peer_by_id(v[0].as_str().unwrap())) != v[1].as_i64().unwrap() {
            bad.push(format!("peer_by_id {v}"));
        }
    }
    for v in l["peer_by_addr"].as_array().unwrap() {
        let a = addr(v[0].as_str().unwrap());
        if index_of(&d.peers, d.peer_by_addr(&a)) != v[1].as_i64().unwrap() {
            bad.push(format!("peer_by_addr {v}"));
        }
    }
    for v in l["relay_by_token"].as_array().unwrap() {
        if index_of(&d.relays, d.relay_by_token(v[0].as_str().unwrap())) != v[1].as_i64().unwrap() {
            bad.push(format!("relay_by_token {v}"));
        }
    }
    bad
}

/// The answer of one case, Go's ("error" or "doc") or Rust's, as a text.
fn answer(r: &Result<Doc, String>) -> String {
    match r {
        Ok(_) => "accepted".into(),
        Err(e) => e.clone(),
    }
}

fn go_answer(c: &Value) -> String {
    c.get("error")
        .map_or_else(|| "accepted".into(), |e| e.as_str().unwrap().to_string())
}

/// The pinned deny-side class (tests/vectors/accepted/): name → (Go's
/// answer, Rust's answer).
fn pinned() -> BTreeMap<String, (String, String)> {
    let v = vectors("accepted/linkdoc_trailing_close");
    assert_eq!(v["class"], "linkdoc-trailing-close");
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap().to_string(),
                (
                    c["go"].as_str().unwrap().to_string(),
                    c["rust"].as_str().unwrap().to_string(),
                ),
            )
        })
        .collect()
}

/// The class itself: the input holds a whole JSON value, then (after
/// JSON whitespace) a `}` or `]`, which Go's `Decoder.More` doesn't count.
fn is_trailing_close(input: &[u8]) -> bool {
    let mut dec = Decoder::new(input, DecodeOpts::default());
    if dec.decode_raw().is_err() || dec.more() {
        return false;
    }
    !matches!(dec.token(), Err(wg::gocompat::json::DecodeError::Eof))
}

// ------------------------------------------------------------ vectors

#[test]
fn linkdoc_parse_vectors() {
    let cases = vectors("linkdoc_parse");
    let cases = cases.as_array().unwrap();
    assert!(cases.len() > 7000, "{} cases", cases.len());
    let names: BTreeSet<&str> = cases.iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), cases.len(), "case names are unique");
    let pinned = pinned();
    let mut bad = Vec::new();
    let mut differing = BTreeSet::new();
    let (mut ok, mut refused) = (0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let input = input(c);
        let got = parse(&input);
        let go = go_answer(c);
        if answer(&got) != go {
            differing.insert(name.to_string());
            // Only the pinned deny-side class may differ, and only as pinned.
            let fine = pinned.get(name).is_some_and(|(pg, pr)| {
                *pg == go && *pr == answer(&got) && got.is_err() && is_trailing_close(&input)
            });
            if !fine {
                bad.push(format!("{name}: got {:?}, want {go}", answer(&got)));
            }
            continue;
        }
        match &got {
            Err(_) => refused += 1,
            Ok(d) => {
                ok += 1;
                if doc_json(d) != c["doc"] {
                    bad.push(format!("{name}: doc {} != {}", doc_json(d), c["doc"]));
                }
                for m in lookup_mismatches(d, &c["lookups"]) {
                    bad.push(format!("{name}: {m}"));
                }
            }
        }
    }
    assert!(ok > 200 && refused > 6500, "ok {ok}, refused {refused}");
    assert!(
        bad.is_empty(),
        "{} of {} differ:\n{}",
        bad.len(),
        cases.len(),
        bad[..bad.len().min(10)].join("\n")
    );
    let pinned_names: BTreeSet<String> = pinned.keys().cloned().collect();
    assert_eq!(
        differing, pinned_names,
        "the differences are exactly the pinned ones"
    );
}

/// The id / instance / token patterns are Go's on every string of the
/// corpus (gocompat::regexp's per-pattern rule), and PeerAddr, the
/// constants and TokenSHA256 are Go's.
#[test]
fn linkdoc_patterns_vectors() {
    let v = vectors("linkdoc_patterns");
    assert_eq!(v["id_pattern"], linkdoc::ID_PATTERN);
    assert_eq!(v["instance_pattern"], linkdoc::INSTANCE_PATTERN);
    assert_eq!(v["token_pattern"], linkdoc::TOKEN_PATTERN);
    for p in [
        linkdoc::ID_PATTERN,
        linkdoc::INSTANCE_PATTERN,
        linkdoc::TOKEN_PATTERN,
    ] {
        assert!(Pattern::new(p).is_ok(), "{p} compiles");
    }
    assert_eq!(v["link_addr"], linkdoc::LINK_ADDR);
    assert_eq!(linkdoc::link_addr().to_string(), linkdoc::LINK_ADDR);
    assert_eq!(v["subnet"], linkdoc::SUBNET);
    assert_eq!(linkdoc::subnet().unwrap().to_string(), linkdoc::SUBNET);
    let strs = v["strings"].as_array().unwrap();
    assert!(strs.len() > 1500);
    let mut bad = Vec::new();
    for c in strs {
        let s = c["s"].as_str().unwrap();
        let got = json!({
            "id": linkdoc::valid_id(s),
            "instance": linkdoc::valid_instance(s),
            "token": linkdoc::valid_token_hash(s),
        });
        let want = json!({"id": c["id"], "instance": c["instance"], "token": c["token"]});
        if got != want {
            bad.push(format!("{c}: {got}"));
        }
    }
    for a in v["peer_addr"].as_array().unwrap() {
        if linkdoc::peer_addr(&addr(a[0].as_str().unwrap())) != a[1].as_bool().unwrap() {
            bad.push(format!("peer_addr {a}"));
        }
    }
    for s in v["token_sha256"].as_array().unwrap() {
        let sum: [u8; 32] = hex::decode(s[0].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        if linkdoc::token_sha256(&sum) != s[1].as_str().unwrap() {
            bad.push(format!("token_sha256 {s}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The pinned deny-side cases: each is in the oracle with exactly the Go
/// answer pinned, is of the class, and Rust refuses it as pinned.
#[test]
fn deny_side_trailing_close_pinned() {
    let cases = vectors("linkdoc_parse");
    let by_name: BTreeMap<&str, &Value> = cases
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["name"].as_str().unwrap(), c))
        .collect();
    let pinned = pinned();
    assert!(!pinned.is_empty());
    for (name, (go, rust)) in &pinned {
        let c = by_name
            .get(name.as_str())
            .unwrap_or_else(|| panic!("{name} not in the oracle"));
        assert_eq!(&go_answer(c), go, "{name}: Go's answer");
        let input = input(c);
        assert!(is_trailing_close(&input), "{name}: not of the class");
        assert_eq!(rust, "link.json: trailing data");
        assert_eq!(&answer(&parse(&input)), rust, "{name}");
    }
}

// ------------------------------------------------------------ the Go tests

/// The shared vectors' fields as raw JSON (gocompat's decoder, so `doc` is
/// the file's bytes, as Go's json.RawMessage is).
fn shared_vectors() -> Vec<BTreeMap<String, Vec<u8>>> {
    let p = format!(
        "{}/../tests/link_json_vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let b = std::fs::read(p).unwrap();
    let mut dec = Decoder::new(&b, DecodeOpts::default());
    assert_eq!(dec.token().unwrap(), Token::Delim('['));
    let mut out = Vec::new();
    while dec.more() {
        assert_eq!(dec.token().unwrap(), Token::Delim('{'));
        let mut m = BTreeMap::new();
        while dec.more() {
            let Token::String(k) = dec.token().unwrap() else {
                panic!("key")
            };
            m.insert(k, dec.decode_raw().unwrap());
        }
        dec.token().unwrap();
        out.push(m);
    }
    out
}

/// The shared vectors whose `error` text Go's error doesn't contain (both
/// refuse; the texts are the Hub reader's). PORTING.md "Cross-reader
/// differences"; no vector differs in its decision.
const TEXT_DIFFERENCES: &[&str] = &[
    "251 peers",
    "case-folded key",
    "duplicate peer id",
    "duplicate peer ip",
    "duplicate peer public key",
    "duplicate relay token",
    "empty",
    "empty file",
    "missing peer state",
    "missing peers",
    "missing relay server",
    "missing relays",
    "missing version",
    "missing written_at",
    "more than 250 peers",
    "not JSON",
    "peer id empty",
    "peer id leading digit",
    "peer id primary",
    "peer id too long",
    "peer id trailing hyphen",
    "peer id upper case",
    "peer id uppercase",
    "peer ip IPv4-mapped IPv6",
    "peer ip IPv6",
    "peer ip above .250",
    "peer ip below .10",
    "peer ip broadcast",
    "peer ip is link (.1)",
    "peer ip is link's .1",
    "peer ip leading zero",
    "peer ip outside subnet",
    "peer ip outside the subnet",
    "peer ip with prefix",
    "peer key 31 bytes",
    "peer key not base64",
    "peer key unpadded",
    "peer key zero",
    "peer public key base64url",
    "peer public key short",
    "peer state offline",
    "peer state revoked",
    "peer state uppercase",
    "relay instance bad",
    "relay instance empty",
    "relay instance invalid",
    "relay instance too long",
    "relay instance with dot",
    "relay instance with double hyphen",
    "relay on an enrolling peer",
    "relay on an unknown server",
    "relay on primary",
    "relay server enrolling",
    "relay server primary",
    "relay server unknown",
    "relay token not hex",
    "relay token short",
    "relay token upper hex",
    "relay token uppercase hex",
    "top-level null",
    "unknown peer key",
    "unknown relay key",
    "unknown top-level key",
    "version 0",
    "version 2",
    "version a string",
    "version as string",
    "written_at not RFC 3339",
];

/// Go `TestLinkDocVectors`, plus: every Hub document gets exactly Go's
/// answer from the Rust reader (the deny-side class touches none of them).
#[test]
fn test_link_doc_vectors() {
    let vs = shared_vectors();
    assert!(vs.len() >= 30, "only {} vectors", vs.len());
    let oracle = vectors("linkdoc_parse");
    let pinned = pinned();
    let mut text_diff = BTreeSet::new();
    for v in &vs {
        let field = |k: &str| -> Value { serde_json::from_slice(&v[k]).unwrap() };
        let name = field("name").as_str().unwrap().to_string();
        // Go: json.Unmarshal(doc, &asString) == nil → the string's bytes (a
        // vector whose document isn't a JSON value); a null doc unmarshals
        // too, leaving "" (vector "top-level null" parses the empty input).
        let raw = match field("doc") {
            Value::String(s) => s.into_bytes(),
            Value::Null => Vec::new(),
            _ => v["doc"].clone(),
        };
        let oc = oracle
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == format!("shared/{name}"))
            .unwrap();
        assert_eq!(input(oc), raw, "{name}: input bytes");
        assert!(
            !pinned.contains_key(&format!("shared/{name}")),
            "{name} pinned"
        );
        let got = parse(&raw);
        assert_eq!(answer(&got), go_answer(oc), "{name}: Go's answer");
        let valid = field("valid").as_bool().unwrap();
        match &got {
            Ok(d) => {
                assert!(valid, "{name}: parsed; want a refusal");
                assert_eq!(d.version, linkdoc::VERSION, "{name}: version not kept");
            }
            Err(e) => {
                assert!(!valid, "{name}: Parse: {e}");
                let want = field("error").as_str().unwrap().to_string();
                if !e.contains(&want) {
                    text_diff.insert(name);
                }
            }
        }
    }
    let want: BTreeSet<String> = TEXT_DIFFERENCES.iter().map(|s| s.to_string()).collect();
    assert_eq!(text_diff, want, "text differences (PORTING.md)");
}

const KEY1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

/// Go `goodDoc`.
fn good_doc() -> Value {
    json!({
        "version": 1, "written_at": "2026-11-15T10:00:00Z", "subnet": "10.214.0.0/24",
        "peers": [{"id": "w1", "public_key": KEY1, "ip": "10.214.0.10", "state": "ready"}],
        "relays": [],
    })
}

fn parse_value(v: &Value) -> Result<Doc, String> {
    parse(serde_json::to_string(v).unwrap().as_bytes())
}

fn relays(n: usize) -> Value {
    Value::Array(
        (0..n)
            .map(|i| json!({"token_sha256": format!("{i:064x}"), "instance": "gitea", "server": "w1"}))
            .collect(),
    )
}

/// Go `TestReasons`.
#[test]
fn test_reasons() {
    type Mod = fn(&mut Value);
    let cases: Vec<(&str, Mod, &str)> = vec![
        ("version", |d| d["version"] = json!(2), "version 2"),
        (
            "subnet",
            |d| d["subnet"] = json!("10.214.1.0/24"),
            "subnet: must be 10.214.0.0/24",
        ),
        (
            "ip",
            |d| d["peers"][0]["ip"] = json!("10.214.0.2"),
            "peers[0].ip",
        ),
        (
            "state",
            |d| d["peers"][0]["state"] = json!("offline"),
            "peers[0].state",
        ),
        (
            "id",
            |d| d["peers"][0]["id"] = json!("primary"),
            "peers[0].id",
        ),
        ("unknown", |d| d["x"] = json!(1), r#"unknown key "x""#),
        (
            "missing",
            |d| {
                d.as_object_mut().unwrap().remove("relays");
            },
            r#"missing key "relays""#,
        ),
        ("null", |d| d["peers"] = Value::Null, "$.peers: null"),
        (
            "relay server",
            |d| {
                d["relays"] =
                    json!([{"token_sha256": "a".repeat(64), "instance": "x", "server": "nope"}]);
            },
            "relays[0].server",
        ),
        (
            "relay cap",
            |d| d["relays"] = relays(linkdoc::MAX_RELAYS + 1),
            "relays: more than 4096",
        ),
    ];
    for (name, m, want) in cases {
        let mut d = good_doc();
        m(&mut d);
        let err = parse_value(&d).err();
        assert!(
            err.as_deref().is_some_and(|e| e.contains(want)),
            "{name}: err {err:?}, want {want:?}"
        );
    }
    let mut d = good_doc();
    d["relays"] = relays(linkdoc::MAX_RELAYS);
    parse_value(&d).unwrap();
    let e = parse(&vec![0; linkdoc::MAX_SIZE + 1]).unwrap_err();
    assert!(e.contains("too large"), "oversized: {e}");
}

/// Go `TestInstanceIDsHubAccepts` (M4).
#[test]
fn test_instance_ids_hub_accepts() {
    for id in [
        "a".repeat(64),
        "0gitea".to_string(),
        "1-app-2".to_string(),
        format!("{}-{}", "a".repeat(32), "b".repeat(31)),
    ] {
        let mut d = good_doc();
        d["relays"] = json!([{"token_sha256": "a".repeat(64), "instance": id, "server": "w1"}]);
        let doc = parse_value(&d).unwrap_or_else(|e| panic!("refused {id:?}: {e}"));
        assert!(
            doc.peers.len() == 1 && doc.peers[0].id == "w1",
            "peers lost"
        );
        let r = doc.relay_by_token(&"a".repeat(64));
        assert!(r.is_some_and(|r| r.instance == id), "relay lookup");
    }
    let mut d = good_doc();
    d["relays"] = json!([{"token_sha256": "a".repeat(64), "instance": "a--b", "server": "w1"}]);
    let e = parse_value(&d).unwrap_err();
    assert!(e.contains("relays[0].instance"), "a--b accepted: {e}");
}

/// Go `TestErrorsCarryNoValues`, then the RDSECRET markers at every value
/// of a full document (whole, truncated, with trailing data): no refusal
/// quotes a value.
#[test]
fn test_errors_carry_no_values() {
    let mut d = good_doc();
    d["peers"][0]["public_key"] = json!("c2VjcmV0LXZhbHVl");
    let e = parse_value(&d).unwrap_err();
    assert!(!e.contains("c2VjcmV0"), "{e}");

    let mut base = good_doc();
    base["peers"].as_array_mut().unwrap().push(
        json!({"id": "nas", "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", "ip": "10.214.0.11", "state": "enrolling"}),
    );
    base["relays"] = json!([{"token_sha256": "b".repeat(64), "instance": "gitea", "server": "w1"}]);
    let mut paths = Vec::new();
    scalar_paths(&base, &mut Vec::new(), &mut paths);
    let markers = [
        json!("RDSECRET"),
        json!("RDSECRET-10.214.0.12"),
        json!("10.214.0.12RDSECRET"),
        json!(format!("RDSECRET{}", "c".repeat(56))),
        json!("RDSECRETAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
        json!(["RDSECRET"]),
        json!({"RDSECRET": "RDSECRET"}),
        json!(7),
        json!(true),
    ];
    let mut checked = 0;
    for p in &paths {
        for m in &markers {
            let mut d = base.clone();
            *at_path(&mut d, p) = m.clone();
            let text = serde_json::to_string(&d).unwrap();
            for input in [
                text.clone(),
                text[..text.len() / 2].to_string(),
                format!("{text} RDSECRET"),
                format!("{text}]RDSECRET"),
            ] {
                if let Err(e) = parse(input.as_bytes()) {
                    checked += 1;
                    // A key is a path component, not a value: the one key
                    // marker names itself ("unknown key").
                    let named_key = e.contains("unknown key \"RDSECRET\"");
                    assert!(named_key || !e.contains("RDSECRET"), "{p:?} = {m}: {e}");
                    assert!(!e.contains("10.214.0.12"), "{p:?} = {m}: {e}");
                }
            }
        }
    }
    assert!(checked > 200, "{checked} refusals checked");
}

fn scalar_paths(v: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                path.push(k.clone());
                scalar_paths(x, path, out);
                path.pop();
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                path.push(i.to_string());
                scalar_paths(x, path, out);
                path.pop();
            }
        }
        _ => out.push(path.clone()),
    }
}

fn at_path<'a>(v: &'a mut Value, path: &[String]) -> &'a mut Value {
    path.iter().fold(v, |v, k| match v {
        Value::Array(a) => &mut a[k.parse::<usize>().unwrap()],
        v => &mut v[k.as_str()],
    })
}

/// Go `TestLookups` (Go's nil-document lookups are `Option<&Doc>`'s None:
/// there is no Rust document to call them on).
#[test]
fn test_lookups() {
    let mut d = good_doc();
    d["relays"] = json!([{"token_sha256": "a".repeat(64), "instance": "gitea", "server": "w1"}]);
    let doc = parse_value(&d).unwrap();
    let p = doc.peer_by_addr(&addr("10.214.0.10")).unwrap();
    assert_eq!(p.id, "w1");
    assert!(std::ptr::eq(doc.peer_by_id("w1").unwrap(), p));
    assert_eq!(p.addr(), Some(&addr("10.214.0.10")));
    assert_eq!(p.key(), [1u8; 32]);
    let r = doc.relay_by_token(&"a".repeat(64)).unwrap();
    assert_eq!(r.instance, "gitea");
    assert!(doc.peer_by_id("x").is_none() && doc.relay_by_token("x").is_none());
    assert!(doc.peer_by_addr(&addr("::ffff:10.214.0.10")).is_none());
    assert!(!linkdoc::peer_addr(&linkdoc::link_addr()));
    assert!(!linkdoc::peer_addr(&addr("10.214.0.9")));
    assert!(linkdoc::peer_addr(&addr("10.214.0.250")));
    assert!(!linkdoc::peer_addr(&addr("10.214.0.251")));
}

#[test]
fn token_sha256_hex() {
    let mut sum = [0u8; 32];
    sum[0] = 0xab;
    sum[31] = 0x01;
    let h = linkdoc::token_sha256(&sum);
    assert_eq!(h.len(), 64);
    assert!(h.starts_with("ab") && h.ends_with("01"));
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "wg-linkdoc-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn load_missing_unreadable_and_too_large() {
    let dir = temp_dir("load");
    assert_eq!(
        linkdoc::load(&dir.join("link.json")).unwrap_err(),
        "link.json: missing"
    );
    assert_eq!(linkdoc::load(&dir).unwrap_err(), "link.json: unreadable");
    let p = dir.join("big.json");
    std::fs::write(&p, vec![b' '; linkdoc::MAX_SIZE + 1]).unwrap();
    assert_eq!(linkdoc::load(&p).unwrap_err(), "link.json: too large");
    std::fs::write(&p, serde_json::to_string(&good_doc()).unwrap()).unwrap();
    assert_eq!(linkdoc::load(&p).unwrap().peers.len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Go `TestWatcher` (linkdoc's): missing → err "missing", written → doc,
/// `{"version":1}` → err.
#[tokio::test]
async fn test_watcher() {
    let dir = temp_dir("watch");
    let path = dir.join("link.json");
    let calls: Arc<Mutex<Vec<Result<(), String>>>> = Arc::default();
    let w = Watcher {
        path: path.clone(),
        every: Duration::from_millis(20),
    };
    let c = calls.clone();
    let task = tokio::spawn(async move {
        w.run(|r| c.lock().unwrap().push(r.map(|_| ()))).await;
    });
    let wait = |n: usize| {
        let calls = calls.clone();
        async move {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Some(r) = calls.lock().unwrap().get(n) {
                    return r.clone();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("no callback {n}");
        }
    };
    let r = wait(0).await;
    assert!(
        r.as_ref().is_err_and(|e| e.contains("missing")),
        "missing: {r:?}"
    );
    // Written whole and renamed into place, so no poll sees half a file.
    let put = |b: &str| {
        let tmp = dir.join("link.json.tmp");
        std::fs::write(&tmp, b).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
    };
    put(&serde_json::to_string(&good_doc()).unwrap());
    let r = wait(1).await;
    assert!(r.is_ok(), "valid: {r:?}");
    put(r#"{"version":1}"#);
    let r = wait(2).await;
    assert!(r.is_err(), "invalid: {r:?}");
    task.abort();
    std::fs::remove_dir_all(&dir).unwrap();
}
