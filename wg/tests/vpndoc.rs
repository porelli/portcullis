//! internal/vpndoc's Go tests (vpndoc_test.go) and the oracle vectors
//! (tests/vectors/vpndoc_parse.json, vpndoc_lookup.json from
//! internal/vpndoc/oracle_test.go). Go's `TestMain` pins Parse's clock to
//! 2026-11-13 10:00 UTC: here that is `test_now()`, passed to every parse.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use wg::gocompat::gotime::Time;
use wg::gocompat::json::{DecodeOpts, Decoder, Token};
use wg::gocompat::netip::{self, Addr, Prefix};
use wg::vpndoc::{
    self, parse_at, Doc, Provider, Reserved, BUILTIN_ID, SOURCE_BUILTIN, SOURCE_HOOK,
};

/// Go's TestMain clock: 2026-11-13 10:00:00 UTC.
const TEST_NOW_UNIX: u64 = 1_794_564_000;

fn test_now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(TEST_NOW_UNIX)
}

fn at(rfc: &str) -> SystemTime {
    let t = wg::gocompat::gotime::parse_rfc3339(rfc.as_bytes()).unwrap();
    UNIX_EPOCH + Duration::new(t.unix as u64, t.nsec)
}

/// Go `Parse` under TestMain's clock with the default reserved ranges.
fn parse(doc: &str) -> Result<Doc, String> {
    parse_at(doc.as_bytes(), test_now(), &Reserved::default())
}

/// Go `&Provider{ID: id, Source: source}`.
fn provider(id: &str, source: &str) -> Provider {
    let mut p = Provider::default();
    p.id = id.into();
    p.source = source.into();
    p
}

fn addr(s: &str) -> Addr {
    netip::parse_addr(s).unwrap()
}

// ------------------------------------------------------------ vectors

fn vectors(name: &str) -> Vec<Value> {
    let p = format!("{}/tests/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

/// "<unix>.<ns>" → SystemTime.
fn t_of(s: &str) -> SystemTime {
    let (sec, nsec) = s.split_once('.').unwrap();
    let sec: i64 = sec.parse().unwrap();
    let nsec: u32 = nsec.parse().unwrap();
    if sec >= 0 {
        UNIX_EPOCH + Duration::new(sec as u64, nsec)
    } else {
        UNIX_EPOCH - Duration::from_secs(sec.unsigned_abs()) + Duration::from_nanos(u64::from(nsec))
    }
}

fn input(c: &Value) -> Vec<u8> {
    if let Some(s) = c.get("in").and_then(Value::as_str) {
        return s.as_bytes().to_vec();
    }
    wg::gocompat::base64::std_decode(c["in_b64"].as_str().unwrap().as_bytes()).unwrap()
}

fn tstr(t: Option<Time>) -> Value {
    match t {
        None => Value::Null,
        Some(t) => json!(format!("{}.{:09}", t.unix, t.nsec)),
    }
}

/// The document as the Go oracle writes it (`docJSON`).
fn doc_json(d: &Doc) -> Value {
    let builtin = match &d.builtin {
        None => Value::Null,
        Some(b) => json!({
            "subnet": b.subnet,
            "server_public_key": b.server_public_key,
            "domains": b.domains,
            "peers": b.peers.iter().map(|p| json!({
                "ip": p.ip, "public_key": p.public_key, "device_id": p.device_id, "expires": tstr(p.expires),
            })).collect::<Vec<_>>(),
            "subnet_prefix": b.subnet_prefix().map(Prefix::to_string).unwrap_or_default(),
        }),
    };
    let providers: Vec<Value> = d
        .providers
        .iter()
        .map(|p| {
            json!({
                "id": p.id, "source": p.source, "label": p.label, "ranges": p.ranges,
                "edge_port": p.edge_port, "gateway_ip": p.gateway_ip,
                "refreshed_at": tstr(p.refreshed_at), "stale_after": tstr(p.stale_after),
                "stale": p.stale,
                "prefixes": p.prefixes().iter().map(Prefix::to_string).collect::<Vec<_>>(),
                "gateway": p.gateway().map(Addr::to_string).unwrap_or_default(),
            })
        })
        .collect();
    let mut by_addr = serde_json::Map::new();
    let devices: Vec<Value> = d
        .devices
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let a = v
                .addr()
                .map(Addr::to_string)
                .unwrap_or_else(|| "invalid IP".into());
            by_addr.insert(a.clone(), json!(i));
            json!({
                "ip": v.ip, "provider": v.provider, "user": v.user, "device_id": v.device_id,
                "name": v.name, "expires": tstr(v.expires), "addr": a,
            })
        })
        .collect();
    json!({
        "version": d.version, "valid_until": tstr(d.valid_until), "builtin": builtin,
        "providers": providers, "devices": devices, "by_addr": by_addr,
    })
}

fn reserved_of(c: &Value) -> Reserved {
    let core: Vec<Prefix> = c
        .get("reserve")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|p| netip::parse_prefix(p.as_str().unwrap()).unwrap())
                .collect()
        })
        .unwrap_or_default();
    Reserved::new(&core)
}

#[test]
fn vpndoc_parse_vectors() {
    let cases = vectors("vpndoc_parse");
    assert!(cases.len() > 6000, "{} cases", cases.len());
    let names: BTreeSet<&str> = cases.iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), cases.len(), "case names are unique");
    let pinned = pinned();
    let mut bad = Vec::new();
    let mut differing = BTreeSet::new();
    let (mut ok, mut refused) = (0, 0);
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let input = input(c);
        let got = parse_at(&input, t_of(c["now"].as_str().unwrap()), &reserved_of(c));
        let go = go_answer(c);
        if answer(&got) != go {
            differing.insert(name.to_string());
            // Only the pinned deny-side classes may differ, as pinned.
            let fine = pinned.get(name).is_some_and(|(class, pg, pr)| {
                *pg == go
                    && *pr == answer(&got)
                    && match class.as_str() {
                        "vpndoc-trailing-close" => is_trailing_close(&input),
                        "vpndoc-duplicate-key-bytes" => {
                            duplicate_key_bytes_at(&input).is_some_and(|i| {
                                *pr == format!(
                                    "vpn.json: builtin.peers[{i}].public_key: duplicate key"
                                )
                            })
                        }
                        _ => false,
                    }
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
            }
        }
    }
    assert!(ok > 300 && refused > 6000, "ok {ok}, refused {refused}");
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

/// The answer of one case as a text: "accepted" or the error.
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

/// The pinned deny-side classes (tests/vectors/accepted/vpndoc_*.json):
/// name → (class, Go's answer, Rust's answer).
fn pinned() -> std::collections::BTreeMap<String, (String, String, String)> {
    let mut out = std::collections::BTreeMap::new();
    for (file, class) in [
        ("accepted/vpndoc_trailing_close", "vpndoc-trailing-close"),
        (
            "accepted/vpndoc_duplicate_key_bytes",
            "vpndoc-duplicate-key-bytes",
        ),
    ] {
        let p = format!("{}/tests/vectors/{file}.json", env!("CARGO_MANIFEST_DIR"));
        let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(v["class"], class);
        for c in v["cases"].as_array().unwrap() {
            let prev = out.insert(
                c["name"].as_str().unwrap().to_string(),
                (
                    class.to_string(),
                    c["go"].as_str().unwrap().to_string(),
                    c["rust"].as_str().unwrap().to_string(),
                ),
            );
            assert!(prev.is_none(), "{} pinned twice", c["name"]);
        }
    }
    out
}

/// Class vpndoc-trailing-close: the input holds a whole JSON value, then
/// (after JSON whitespace) a `}` or `]`, which Go's `Decoder.More` doesn't
/// count.
fn is_trailing_close(input: &[u8]) -> bool {
    let mut dec = Decoder::new(input, DecodeOpts::default());
    if dec.decode_raw().is_err() || dec.more() {
        return false;
    }
    !matches!(dec.token(), Err(wg::gocompat::json::DecodeError::Eof))
}

/// Class vpndoc-duplicate-key-bytes: the first built-in peer index whose
/// key string decodes to the bytes of an earlier peer's different string.
fn duplicate_key_bytes_at(input: &[u8]) -> Option<usize> {
    let v: Value = serde_json::from_slice(input).ok()?;
    let peers = v.get("builtin")?.get("peers")?.as_array()?;
    let mut seen: Vec<(String, [u8; 32])> = Vec::new();
    for (i, p) in peers.iter().enumerate() {
        let s = p.get("public_key")?.as_str()?.to_string();
        let k = vpndoc::parse_key(&s).ok()?;
        if seen.iter().any(|(s0, k0)| *k0 == k && *s0 != s) {
            return Some(i);
        }
        seen.push((s, k));
    }
    None
}

/// Every pinned deny-side case is a case of the oracle, and Rust gives
/// it the pinned answer (and Go's answer there is the recorded one).
#[test]
fn deny_side_classes_pinned() {
    let cases = vectors("vpndoc_parse");
    let pinned = pinned();
    assert!(pinned.len() >= 2, "{} pinned", pinned.len());
    let mut classes = BTreeSet::new();
    for (name, (class, go, rust)) in &pinned {
        let c = cases
            .iter()
            .find(|c| c["name"] == name.as_str())
            .unwrap_or_else(|| panic!("{name}: not a case"));
        assert_eq!(&go_answer(c), go, "{name}: Go's answer");
        let got = parse_at(&input(c), t_of(c["now"].as_str().unwrap()), &reserved_of(c));
        assert_eq!(&answer(&got), rust, "{name}");
        assert!(got.is_err(), "{name}: a deny-side class only denies");
        classes.insert(class.clone());
    }
    assert_eq!(classes.len(), 2, "both classes have cases");
}

#[test]
fn vpndoc_lookup_vectors() {
    let docs = vectors("vpndoc_lookup");
    assert!(docs.len() > 200, "{} documents", docs.len());
    // The inputs of the pinned deny-side cases: a document Go accepts but
    // Rust refuses has no lookups to compare, and must be one of them.
    let parse_cases = vectors("vpndoc_parse");
    let pinned = pinned();
    let pinned_inputs: Vec<Vec<u8>> = parse_cases
        .iter()
        .filter(|c| pinned.contains_key(c["name"].as_str().unwrap()))
        .map(input)
        .collect();
    let mut bad = Vec::new();
    let mut n = 0usize;
    let mut skipped = 0usize;
    for c in &docs {
        let name = c["name"].as_str().unwrap();
        let d = match parse_at(
            &input(c),
            t_of(c["now"].as_str().unwrap()),
            &Reserved::default(),
        ) {
            Ok(d) => d,
            Err(e) => {
                assert!(
                    pinned_inputs.contains(&input(c)),
                    "{name}: refused ({e}) and not a pinned deny-side case"
                );
                skipped += 1;
                continue;
            }
        };
        for v in c["valid"].as_array().unwrap() {
            n += 1;
            if d.valid(t_of(v[0].as_str().unwrap())) != v[1].as_bool().unwrap() {
                bad.push(format!("{name}: valid {v}"));
            }
        }
        for v in c["provider_of"].as_array().unwrap() {
            n += 1;
            let got = d
                .provider_of(&addr(v[0].as_str().unwrap()))
                .map(|p| p.id.clone());
            if got.as_deref() != v[1].as_str() {
                bad.push(format!("{name}: provider_of {v}: {got:?}"));
            }
        }
        // Go's nil list (no provider) is null.
        assert!(
            !c["fresh"].is_null() || d.providers.is_empty(),
            "{name}: fresh"
        );
        for v in c["fresh"].as_array().into_iter().flatten() {
            n += 1;
            let p = d.provider_by_id(v[0].as_str().unwrap()).unwrap();
            if p.fresh(t_of(v[1].as_str().unwrap())) != v[2].as_bool().unwrap() {
                bad.push(format!("{name}: fresh {v}"));
            }
        }
        for v in c["builtin_peers"].as_array().unwrap() {
            n += 1;
            let got: Vec<Value> = d
                .builtin_peers(t_of(v[0].as_str().unwrap()))
                .iter()
                .map(|p| json!([p.ip.to_string(), hex::encode(p.public_key), p.device_id]))
                .collect();
            if Value::Array(got.clone()) != v[1] {
                bad.push(format!("{name}: builtin_peers {v}: {got:?}"));
            }
        }
        for v in c["device"].as_array().unwrap() {
            n += 1;
            let got = d.device(
                v[0].as_str().unwrap(),
                &addr(v[1].as_str().unwrap()),
                t_of(v[2].as_str().unwrap()),
            );
            let idx = got.map_or(-1, |g| {
                d.devices.iter().position(|x| std::ptr::eq(x, g)).unwrap() as i64
            });
            if idx != v[3].as_i64().unwrap() {
                bad.push(format!("{name}: device {v}: {idx}"));
            }
        }
    }
    assert!(n > 30000, "{n} lookups");
    // The lookup documents of the same-bytes peer cases and their
    // mutations (Go accepted them; deny-side class
    // vpndoc-duplicate-key-bytes refuses them).
    assert_eq!(skipped, 14, "lookup documents refused");
    assert!(
        bad.is_empty(),
        "{} of {n} differ:\n{}",
        bad.len(),
        bad[..bad.len().min(10)].join("\n")
    );
}

const DOC_OK: &str = r#"{"version":2,"valid_until":"2026-11-13T11:00:00Z",
 "builtin":{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":["example.org"],
  "peers":[{"ip":"10.213.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d1","expires":null}]},
 "providers":[{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false},
  {"id":"hs","source":"hook","label":"t","ranges":["100.64.0.0/10"],"edge_port":9001,"gateway_ip":"172.31.254.16",
   "refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:03:00Z","stale":false}],
 "devices":[{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"hs:1","name":"a","expires":null}]}"#;

/// Every string value of `v` (paths into it), for the marker test.
fn string_paths(v: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                path.push(k.clone());
                string_paths(x, path, out);
                path.pop();
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                path.push(i.to_string());
                string_paths(x, path, out);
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

#[test]
fn errors_name_paths_never_values() {
    let base: Value = serde_json::from_str(DOC_OK).unwrap();
    let mut paths = Vec::new();
    string_paths(&base, &mut Vec::new(), &mut paths);
    let markers = [
        json!("RDSECRET"),
        json!("RDSECRET-10.213.0.9"),
        json!("10.213.0.9RDSECRET"),
        json!("RDSECRET/22"),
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
            ] {
                if let Err(e) = parse(&input) {
                    checked += 1;
                    // A key is a path component, not a value: the one key
                    // marker above names itself ("unknown key").
                    let named_key = e.contains("unknown key \"RDSECRET\"");
                    assert!(named_key || !e.contains("RDSECRET"), "{p:?} = {m}: {e}");
                    assert!(!e.contains("10.213.0.9"), "{p:?} = {m}: {e}");
                }
            }
        }
    }
    assert!(checked > 100, "{checked} refusals checked");
    // Go names one value: the id of the provider whose range is overlapped
    // ("overlaps a range of <id>", vpndoc.go validate). Ported as is.
    let mut d = base.clone();
    d["providers"][1]["id"] = json!("RDSECRET");
    let mut second = d["providers"][1].clone();
    second["id"] = json!("x");
    second["edge_port"] = json!(9002);
    d["providers"].as_array_mut().unwrap().push(second);
    assert_eq!(
        parse(&d.to_string()).unwrap_err(),
        "vpn.json: providers[2].ranges[0]: overlaps a range of RDSECRET"
    );
}

#[test]
fn too_large() {
    let mut b = vec![b' '; vpndoc::MAX_SIZE + 1];
    b[0] = b'{';
    assert_eq!(
        parse_at(&b, test_now(), &Reserved::default()).unwrap_err(),
        "vpn.json: too large"
    );
    let b = vec![b' '; vpndoc::MAX_SIZE];
    assert_eq!(
        parse_at(&b, test_now(), &Reserved::default()).unwrap_err(),
        "vpn.json: $: not an object"
    );
}

#[test]
fn parse_key_strict_skips_newlines() {
    let k = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
    let want = vpndoc::parse_key(k).unwrap();
    assert_eq!(
        vpndoc::parse_key(&format!("{}\r\n{}", &k[..10], &k[10..])),
        Ok(want)
    );
    assert!(vpndoc::parse_key(&k[..43]).is_err());
    assert!(vpndoc::parse_key("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykx=").is_err()); // padding bits
    assert!(vpndoc::parse_key(&wg::gocompat::base64::std_encode(&[0; 31])).is_err());
}

// ------------------------------------------------------------ the Go tests

/// The shared vectors' fields as raw JSON (gocompat's decoder, so `doc` is
/// the file's bytes, as Go's json.RawMessage is).
fn shared_vectors() -> Vec<std::collections::BTreeMap<String, Vec<u8>>> {
    let p = format!(
        "{}/../tests/vpn_json_vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let b = std::fs::read(p).unwrap();
    let mut dec = Decoder::new(&b, DecodeOpts::default());
    assert_eq!(dec.token().unwrap(), Token::Delim('['));
    let mut out = Vec::new();
    while dec.more() {
        assert_eq!(dec.token().unwrap(), Token::Delim('{'));
        let mut m = std::collections::BTreeMap::new();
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

/// The shared vectors whose `want` text Go's error doesn't contain (both
/// refuse; the texts are the Hub reader's). Listed in PORTING.md
/// "Cross-reader differences".
const TEXT_DIFFERENCES: &[&str] = &[
    "unknown top-level key",
    "unknown device key",
    "missing builtin with a builtin provider",
    "device of an unknown provider",
    "not JSON",
    "hook provider without stale_after",
    "hook provider with a null stale_after",
    "stale_after not after refreshed_at",
    "hook stale window over 30 min",
];

/// The shared vectors where Go's decision differs from the file's
/// expectation: none (PORTING.md "Cross-reader differences").
const DECISION_DIFFERENCES: &[&str] = &[];

/// Go `TestVectors`.
#[test]
fn test_vectors() {
    let vs = shared_vectors();
    assert!(vs.len() >= 8, "only {} vectors", vs.len());
    let parse_vectors = vectors("vpndoc_parse");
    let (mut text_diff, mut decision_diff) = (BTreeSet::new(), BTreeSet::new());
    for v in &vs {
        let field = |k: &str| -> Value {
            v.get(k)
                .map(|b| serde_json::from_slice(b).unwrap())
                .unwrap_or(Value::Null)
        };
        let name = field("name").as_str().unwrap().to_string();
        let mut raw = v["doc"].clone();
        if let Value::String(s) = field("doc") {
            raw = s.into_bytes(); // a vector whose document isn't JSON
        }
        if let Some(s) = field("raw").as_str().filter(|s| !s.is_empty()) {
            raw = s.as_bytes().to_vec();
        }
        // The bytes are the ones the Go oracle parsed.
        let pv = parse_vectors
            .iter()
            .find(|c| c["name"] == format!("shared/{name}"))
            .unwrap();
        assert_eq!(input(pv), raw, "{name}: input bytes");
        let now = at(field("now").as_str().unwrap());
        let want = field("want").as_str().unwrap().to_string();
        let got = parse_at(&raw, now, &Reserved::default());
        // The Hub's documents get exactly Go's answer: no deny-side class
        // touches them.
        assert_eq!(answer(&got), go_answer(pv), "{name}: Go's answer");
        if let Ok(d) = &got {
            assert_eq!(doc_json(d), pv["doc"], "{name}: Go's document");
        }
        match &got {
            Err(e) if want != "ok" => {
                if !e.contains(&want) {
                    text_diff.insert(name.clone());
                }
                continue;
            }
            Ok(_) if want == "ok" => {}
            _ => {
                decision_diff.insert(name.clone());
                continue;
            }
        }
        let d = got.unwrap();
        for a in field("allow").as_array().into_iter().flatten() {
            let dev = d.device(
                a["provider"].as_str().unwrap(),
                &addr(a["ip"].as_str().unwrap()),
                now,
            );
            assert_eq!(
                dev.map(|x| x.user.as_str()),
                a["user"].as_str(),
                "{name}: allow {a}"
            );
        }
        for x in field("deny").as_array().into_iter().flatten() {
            let dev = d.device(
                x["provider"].as_str().unwrap(),
                &addr(x["ip"].as_str().unwrap()),
                now,
            );
            assert!(dev.is_none(), "{name}: deny {x}: {dev:?}");
        }
        if let Some(peers) = field("peers").as_array() {
            let got: Vec<String> = d
                .builtin_peers(now)
                .iter()
                .map(|p| p.ip.to_string())
                .collect();
            let want: Vec<String> = peers
                .iter()
                .map(|p| p.as_str().unwrap().to_string())
                .collect();
            assert_eq!(got, want, "{name}: peers");
        }
    }
    assert_eq!(
        decision_diff,
        DECISION_DIFFERENCES
            .iter()
            .map(|s| s.to_string())
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        text_diff,
        TEXT_DIFFERENCES
            .iter()
            .map(|s| s.to_string())
            .collect::<BTreeSet<_>>()
    );
}

/// Go `TestProviderOf`.
#[test]
fn test_provider_of() {
    let d = parse(DOC_OK).unwrap();
    assert_eq!(
        d.provider_of(&addr("100.64.3.3")).map(|p| p.id.as_str()),
        Some("hs")
    );
    assert_eq!(
        d.provider_of(&addr("10.213.1.1")).map(|p| p.id.as_str()),
        Some("builtin")
    );
    assert!(d.provider_of(&addr("203.0.113.9")).is_none());
    let p = d.provider_by_id("hs").unwrap();
    assert_eq!(p.edge_port, 9001);
    assert_eq!(p.gateway(), Some(&addr("172.31.254.16")));
    let now = at("2026-11-13T10:01:00Z");
    assert!(p.fresh(now));
    assert!(!p.fresh(now + Duration::from_secs(180)));
}

/// Go `TestParseRefusals`.
#[test]
fn test_parse_refusals() {
    let hook = r#"{"id":"a","source":"hook","ranges":["100.64.0.0/16"],"edge_port":9001,"gateway_ip":"172.31.254.16","refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:03:00Z","stale":false}"#;
    let builtin = |peers: &str| {
        format!(
            r#"{{"version":2,"valid_until":"2026-11-13T11:00:00Z","builtin":{{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":[],"peers":[{peers}]}},"providers":[],"devices":[]}}"#
        )
    };
    let vu = r#"{"version":2,"valid_until":"2026-11-13T11:00:00Z","#;
    let cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("null", "null".into()),
        ("trailing", format!(r#"{vu}"providers":[],"devices":[]}} {{}}"#)),
        ("ipv6 range", format!(r#"{vu}"providers":[{}],"devices":[]}}"#, hook.replace("100.64.0.0/16", "fd00::/64"))),
        ("unmasked range", format!(r#"{vu}"providers":[{}],"devices":[]}}"#, hook.replace("100.64.0.0/16", "100.64.0.1/10"))),
        ("dup provider", format!(r#"{vu}"providers":[{hook},{}],"devices":[]}}"#, hook.replace("100.64.", "100.65.").replace("9001", "9002").replace(".16\"", ".17\""))),
        ("dup edge port", format!(r#"{vu}"providers":[{hook},{}],"devices":[]}}"#, hook.replace("\"a\"", "\"b\"").replace("100.64.", "100.65.").replace(".16\"", ".17\""))),
        ("bad edge port", format!(r#"{vu}"providers":[{}],"devices":[]}}"#, hook.replace("9001", "80"))),
        ("no gateway", format!(r#"{vu}"providers":[{{"id":"a","source":"hook","ranges":["100.64.0.0/16"],"edge_port":9001,"gateway_ip":"","stale":false}}],"devices":[]}}"#)),
        ("unknown provider", format!(r#"{vu}"providers":[],"devices":[{{"ip":"100.64.0.7","provider":"x","user":"a","device_id":"1","name":"a","expires":null}}]}}"#)),
        ("no user", format!(r#"{vu}"providers":[{hook}],"devices":[{{"ip":"100.64.0.7","provider":"a","user":"","device_id":"1","name":"a","expires":null}}]}}"#)),
        ("bad peer key", builtin(r#"{"ip":"10.213.0.5","public_key":"short","device_id":"d","expires":null}"#)),
        ("peer outside", builtin(r#"{"ip":"10.9.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d","expires":null}"#)),
        ("peer is server", builtin(r#"{"ip":"10.213.0.1","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d","expires":null}"#)),
        ("dup peer key", builtin(r#"{"ip":"10.213.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d","expires":null},{"ip":"10.213.0.6","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"e","expires":null}"#)),
        ("case key", r#"{"Version":2,"providers":[],"devices":[]}"#.into()),
        ("builtin range", r#"{"version":2,"valid_until":"2026-11-13T11:00:00Z","builtin":{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":[],"peers":[]},"providers":[{"id":"builtin","source":"builtin","ranges":["10.99.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}],"devices":[]}"#.into()),
    ];
    for (name, doc) in cases {
        assert!(parse(&doc).is_err(), "{name}: parsed, want refusal");
    }
}

/// Go `TestStaleAfterRules`.
#[test]
fn test_stale_after_rules() {
    let prov = |extra: &str| {
        format!(
            r#"{{"version":2,"valid_until":"2026-11-13T11:00:00Z","providers":[{{"id":"hs","source":"hook","ranges":["100.64.0.0/10"],"edge_port":9001,"gateway_ip":"172.31.254.16",{extra}"stale":false}}],"devices":[{{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"1","name":"a","expires":null}}]}}"#
        )
    };
    for (name, extra) in [
        (
            "nil stale_after",
            r#""refreshed_at":"2026-11-13T10:00:00Z","#,
        ),
        (
            "null stale_after",
            r#""refreshed_at":"2026-11-13T10:00:00Z","stale_after":null,"#,
        ),
        (
            "nil refreshed_at",
            r#""stale_after":"2026-11-13T10:03:00Z","#,
        ),
        (
            "stale_after too far ahead",
            r#""refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:30:01Z","#,
        ),
        (
            "stale_after a year ahead",
            r#""refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2027-11-13T10:00:00Z","#,
        ),
        (
            "stale_after before refresh",
            r#""refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T09:59:00Z","#,
        ),
    ] {
        let e = parse(&prov(extra)).unwrap_err();
        assert!(
            e.contains("stale_after") || e.contains("refreshed_at"),
            "{name}: err {e}"
        );
    }
    let d = parse(&prov(
        r#""refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:30:00Z","#,
    ))
    .unwrap();
    let t = at("2026-11-13T10:29:59Z");
    let a = addr("100.64.0.7");
    assert!(d.device("hs", &a, t).is_some(), "fresh device denied");
    assert!(
        d.device("hs", &a, t + Duration::from_secs(1)).is_none(),
        "device allowed at stale_after"
    );
    assert!(
        !provider("hs", SOURCE_HOOK).fresh(t),
        "Fresh without stale_after"
    );
    let mut b = provider(BUILTIN_ID, SOURCE_BUILTIN);
    assert!(b.fresh(t));
    b.stale = true;
    assert!(!b.fresh(t), "builtin freshness");
}

/// Go `TestHubAlignedRules`.
#[test]
fn test_hub_aligned_rules() {
    const KEY: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
    const PEER_KEY: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    let bp = r#"{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}"#;
    let head = r#"{"version":2,"valid_until":"2026-11-13T11:00:00Z","builtin":{"subnet":"10.213.0.0/22","server_public_key":""#;
    for (name, doc) in [
        (
            "empty server key",
            format!(r#"{head}","domains":[],"peers":[]}},"providers":[{bp}],"devices":[]}}"#),
        ),
        (
            "peer device_id",
            format!(
                r#"{head}{KEY}","domains":[],"peers":[{{"ip":"10.213.0.5","public_key":"{PEER_KEY}","device_id":"","expires":null}}]}},"providers":[{bp}],"devices":[]}}"#
            ),
        ),
        (
            "device device_id",
            format!(
                r#"{head}{KEY}","domains":[],"peers":[]}},"providers":[{bp}],"devices":[{{"ip":"10.213.0.5","provider":"builtin","user":"a","device_id":"","name":"n","expires":null}}]}}"#
            ),
        ),
        (
            "builtin stale_after",
            format!(
                r#"{head}{KEY}","domains":[],"peers":[]}},"providers":[{{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale_after":"2026-11-13T12:00:00Z","stale":false}}],"devices":[]}}"#
            ),
        ),
        (
            "orphan builtin",
            format!(r#"{head}{KEY}","domains":[],"peers":[]}},"providers":[],"devices":[]}}"#),
        ),
    ] {
        assert!(parse(&doc).is_err(), "{name}: parsed");
    }
    let doc = format!(
        r#"{head}{KEY}","domains":[],
	 "peers":[{{"ip":"10.213.0.5","public_key":"{PEER_KEY}","device_id":"d1","expires":"2026-11-13T12:00:00Z"}}]}},
	 "providers":[{bp}],
	 "devices":[{{"ip":"10.213.0.5","provider":"builtin","user":"a","device_id":"d1","name":"n","expires":null}},
	            {{"ip":"10.213.0.6","provider":"builtin","user":"b","device_id":"d2","name":"n","expires":null}}]}}"#
    );
    let d = parse(&doc).unwrap();
    let t = at("2026-11-13T10:30:00Z");
    assert!(
        d.device(BUILTIN_ID, &addr("10.213.0.5"), t).is_some(),
        "device with its peer denied"
    );
    assert!(
        d.device(BUILTIN_ID, &addr("10.213.0.6"), t).is_none(),
        "device without a peer allowed"
    );
    assert!(
        d.device(
            BUILTIN_ID,
            &addr("10.213.0.5"),
            t + Duration::from_secs(3600)
        )
        .is_none(),
        "device allowed after its peer expired"
    );
}

/// Go `TestProviderFromIngress`.
#[test]
fn test_provider_from_ingress() {
    let d = parse(DOC_OK).unwrap();
    let t = at("2026-11-13T10:01:00Z");
    let tail = addr("100.64.0.7");
    assert!(d.device("hs", &tail, t).is_some(), "own device denied");
    for p in [BUILTIN_ID, "", "other"] {
        assert!(
            d.device(p, &tail, t).is_none(),
            "hs's device allowed through {p:?}"
        );
    }
}

/// Go `TestSourceRules`.
#[test]
fn test_source_rules() {
    let dev = r#""devices":[{"ip":"100.64.0.7","provider":"p","user":"alice","device_id":"1","name":"a","expires":null}]}"#;
    let prov = |fields: &str| {
        format!(
            r#"{{"version":2,"valid_until":"2026-11-13T11:00:00Z","providers":[{{"id":"p",{fields}"ranges":["100.64.0.0/10"],"edge_port":9001,"gateway_ip":"172.31.254.16","stale":false}}],{dev}"#
        )
    };
    let times = r#""refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:03:00Z","#;
    for (name, doc) in [
        ("missing source", prov(times)),
        ("unknown source", prov(&format!(r#""source":"mesh",{times}"#))),
        ("empty source", prov(&format!(r#""source":"",{times}"#))),
        ("builtin source, other id", prov(r#""source":"builtin","#)),
        ("static with stale_after", prov(&format!(r#""source":"static",{times}"#))),
        ("static with refreshed_at", prov(r#""source":"static","refreshed_at":"2026-11-13T10:00:00Z","#)),
        ("hook without times", prov(r#""source":"hook","#)),
        ("builtin id, hook source", r#"{"version":2,"valid_until":"2026-11-13T11:00:00Z","builtin":{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":[],"peers":[]},"providers":[{"id":"builtin","source":"hook","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false}],"devices":[]}"#.to_string()),
    ] {
        assert!(parse(&doc).is_err(), "{name}: parsed");
    }
    let d = parse(&prov(r#""source":"static","#)).unwrap();
    let a = addr("100.64.0.7");
    let far = at("2026-11-13T10:59:00Z");
    assert!(
        d.device("p", &a, far).is_some(),
        "a static map never goes stale by the clock"
    );
    let d =
        parse(&prov(r#""source":"static","#).replacen(r#""stale":false"#, r#""stale":true"#, 1))
            .unwrap();
    assert!(
        d.device("p", &a, far).is_none(),
        "a static provider marked stale allowed its device"
    );
    assert!(
        !provider("p", "mesh").fresh(far),
        "an unknown source counted as fresh"
    );
}

/// Go `TestReservedRanges`.
#[test]
fn test_reserved_ranges() {
    let doc = |r: &str| {
        format!(
            r#"{{"version":2,"valid_until":"2026-11-13T11:00:00Z","providers":[{{"id":"p","source":"static","ranges":["{r}"],"edge_port":9001,"gateway_ip":"172.31.254.16","stale":false}}],"devices":[]}}"#
        )
    };
    for r in [
        "172.31.250.0/24",
        "172.17.0.0/16",
        "172.0.0.0/8",
        "192.168.10.0/24",
        "192.168.0.0/16",
        "10.214.0.0/24",
        "10.214.0.128/25",
    ] {
        assert!(parse(&doc(r)).is_err(), "{r}: parsed");
    }
    parse(&doc("10.99.0.0/16")).unwrap();
    let core = Reserved::new(&[netip::parse_prefix("10.99.0.0/16").unwrap()]);
    assert!(
        parse_at(doc("10.99.0.0/16").as_bytes(), test_now(), &core).is_err(),
        "a reserved core subnet accepted"
    );
    assert_eq!(Reserved::default().prefixes().len(), 3);
}
