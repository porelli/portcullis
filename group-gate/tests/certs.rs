//! certs.rs / crl.rs / x509.rs against the oracle's vectors
//! (tests/vectors/certs.json, made by tests/gate_diff/oracle_certs.py from
//! group-gate.py and pyca/cryptography).
//!
//! Every difference must be on the deny side and listed in `DENY_SIDE`
//! (proof bar B): Python counts the certificate, this port doesn't.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

mod common;

use common::b64decode;
use group_gate::certs::{
    bound_cert_method, cert_method, cert_serials_from_info, format_serial, forwarded_leaf_raw,
    leaf_cert_cn, leaf_method, leaf_user, parse_hex_serial, CaFiles, CaPaths, Revocation,
    RevokedFile,
};
use group_gate::crl::{crl_coverage_problems, CrlCache, SourceState};
use group_gate::pyfmt::py_float_repr;
use group_gate::x509::{parse_crl, Cert};
use num_bigint::BigInt;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// (leaf, config): Python verifies the signature, ring has no such
/// algorithm (src/x509.rs "Deny-side differences").
const DENY_SIDE: &[(&str, &str)] = &[
    ("ecdsa-sha224", "main"),
    ("ecdsa-sha512", "main"),
    ("ecdsa-sha224", "yk_der"),
    ("ecdsa-sha512", "yk_der"),
    ("vault-rsa-sha224", "vault"),
    ("vault-pss-salt0", "vault"),
    ("p384-sha512", "p384"),
    ("p521-sha512", "p521"),
    ("k256-sha256", "k256"),
    ("ed25519", "ed25519"),
    ("rsa1024", "rsa1024"),
];

fn vectors() -> &'static Value {
    static V: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    V.get_or_init(|| serde_json::from_str(include_str!("vectors/certs.json")).unwrap())
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> String {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir: PathBuf = std::env::temp_dir().join(format!("gg-t9-{tag}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.to_str().unwrap().to_string()
}

/// P5: `can't be used (<Type>: <msg>)` compared as `(<error>)`.
fn normalise(line: &str) -> String {
    let re = regex::Regex::new(r"can't be used \(.*\): no certificate").unwrap();
    re.replace(line, "can't be used (<error>): no certificate")
        .into_owned()
}

fn error_type(line: &str) -> Option<String> {
    let re = regex::Regex::new(r"can't be used \((\w+):").unwrap();
    re.captures(line).map(|c| c[1].to_string())
}

/// Every CA file of the vectors written into a fresh directory.
fn ca_dir() -> String {
    let dir = temp_dir("ca");
    for c in vectors()["ca_files"].as_array().unwrap() {
        let path = format!("{dir}/{}", s(&c["name"]));
        match c.get("special").and_then(Value::as_str) {
            Some("a-directory") => std::fs::create_dir(&path).unwrap(),
            Some(_) => {}
            None => {
                let mut data = b64decode(s(&c["data"]));
                data.extend(std::iter::repeat_n(
                    b'x',
                    c["pad_after"].as_u64().unwrap() as usize,
                ));
                std::fs::write(&path, data).unwrap();
            }
        }
    }
    dir
}

fn paths(dir: &str, config: &str) -> CaPaths {
    let c = &vectors()["configs"][config];
    CaPaths {
        yubikey: format!("{dir}/{}", s(&c[0])),
        browser: format!("{dir}/{}", s(&c[1])),
    }
}

fn nolog() -> impl FnMut(String) {
    |_| {}
}

fn opt(v: &Value) -> Option<&str> {
    v.as_str()
}

fn method_str(m: Option<group_gate::rules::Method>) -> Option<&'static str> {
    m.map(|m| m.id())
}

fn time_repr(r: Result<f64, group_gate::x509::PyExc>) -> String {
    match r {
        Ok(f) => py_float_repr(f),
        Err(e) => format!("raise:{}", e.kind),
    }
}

fn leaf_of(der_b64: &str) -> Result<Option<Cert>, String> {
    forwarded_leaf_raw(der_b64).map_err(|e| format!("raise:{}", e.0.kind))
}

#[test]
fn certs_ca_files() {
    let dir = ca_dir();
    let cas = CaFiles::new();
    let mut n = 0;
    for c in vectors()["ca_files"].as_array().unwrap() {
        let name = s(&c["name"]);
        let path = format!("{dir}/{name}");
        let mut logs = Vec::new();
        let got = cas.ca_certificate(&path, &mut |l| logs.push(l));
        assert_eq!(got.is_some(), c["ok"].as_bool().unwrap(), "{name}");
        assert_eq!(
            cas.ca_subject_cn(&path, &mut nolog()).as_deref(),
            opt(&c["cn"]),
            "{name}"
        );
        let want: Vec<String> = c["log"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| normalise(s(l)))
            .collect();
        let have: Vec<String> = logs
            .iter()
            .map(|l| normalise(&l.replace(&dir, "{DIR}")))
            .collect();
        assert_eq!(have, want, "{name}");
        // The exception class matches too, but for what Python reports
        // through OSError subclasses of a read (normalised anyway).
        let wt: Vec<Option<String>> = c["log"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| error_type(s(l)))
            .collect();
        let ht: Vec<Option<String>> = logs.iter().map(|l| error_type(l)).collect();
        assert_eq!(ht, wt, "{name}: exception class");
        // Cached: a second read logs nothing.
        let mut again = Vec::new();
        cas.ca_certificate(&path, &mut |l| again.push(l));
        assert!(again.is_empty(), "{name}");
        n += 1;
    }
    assert!(n >= 80, "{n}");
}

#[test]
fn certs_vectors_leaves() {
    let v = vectors();
    let dir = ca_dir();
    let cas = CaFiles::new();
    let now: f64 = s(&v["now"]).parse().unwrap();
    let main = paths(&dir, "main");
    let crl = common::ready_cache(&[&main.yubikey, &main.browser], &[], now);
    let revoked = RevokedFile::new(&format!("{dir}/no-revoked-file"));
    let mut deny_side_seen = Vec::new();
    for l in v["leaves"].as_array().unwrap() {
        let name = s(&l["name"]);
        let got = leaf_of(s(&l["der"]));
        let leaf = match (&got, s(&l["parse"])) {
            (Ok(Some(c)), "ok") => c,
            (Ok(None), "none") => continue,
            (Err(e), want) if e == want => continue,
            (got, want) => panic!(
                "{name}: parse {:?} != {want}",
                got.as_ref().map(Option::is_some)
            ),
        };
        assert_eq!(leaf.serial_number().to_string(), s(&l["serial"]), "{name}");
        assert_eq!(
            time_repr(leaf.not_valid_before()),
            s(&l["not_valid_before_utc"]),
            "{name}"
        );
        assert_eq!(
            time_repr(leaf.not_valid_after()),
            s(&l["not_valid_after_utc"]),
            "{name}"
        );
        let user = match leaf_user(Some(leaf)) {
            Ok(u) => Value::from(u),
            Err(e) => Value::from(format!("raise:{}", e.0.kind)),
        };
        assert_eq!(user, l["leaf_user"], "{name}");
        for (config, want) in l["methods"].as_object().unwrap() {
            let have = method_str(leaf_method(
                Some(leaf),
                &cas,
                &paths(&dir, config),
                &mut nolog(),
            ));
            // cert_method = leaf_method of the header's leaf.
            let via_header = cert_method(s(&l["der"]), &cas, &paths(&dir, config), &mut nolog());
            assert_eq!(method_str(via_header.unwrap()), have, "{name} cert_method");
            if have != opt(want) {
                assert!(
                    have.is_none() && DENY_SIDE.contains(&(name, config.as_str())),
                    "{name} under {config}: {have:?} != Python {want}"
                );
                deny_side_seen.push((name.to_string(), config.clone()));
            }
        }
        let rev = Revocation {
            cas: &cas,
            paths: &paths(&dir, "main"),
            revoked_file: &revoked,
            crl: Some(&crl),
        };
        let have = match bound_cert_method(Some(leaf), "bob", now, &rev, &mut nolog()) {
            Ok(m) => Value::from(method_str(m)),
            Err(e) => Value::from(format!("raise:{}", e.0.kind)),
        };
        if have != l["bound_bob"] {
            assert!(
                have.is_null() && DENY_SIDE.contains(&(name, "main")),
                "{name}: bound_cert_method {have} != Python {}",
                l["bound_bob"]
            );
        }
    }
    // Every recorded deny-side class still differs (a stale entry fails).
    for (leaf, config) in DENY_SIDE {
        assert!(
            deny_side_seen.iter().any(|(l, c)| l == leaf && c == config),
            "DENY_SIDE entry ({leaf}, {config}) no longer differs"
        );
    }
}

#[test]
fn certs_vectors_bound() {
    let v = vectors();
    let dir = ca_dir();
    let cas = CaFiles::new();
    let b = &v["bound"];
    let now0: f64 = s(&v["now"]).parse().unwrap();
    let mut leaves = std::collections::HashMap::new();
    for l in v["leaves"].as_array().unwrap() {
        if l["parse"] == "ok" {
            leaves.insert(
                s(&l["name"]).to_string(),
                leaf_of(s(&l["der"])).unwrap().unwrap(),
            );
        }
    }
    // One revoked file and CRL cache per (state, config): the oracle's
    // `_Stub` is ready for every CA or none; here a full and a delta list
    // of each CA of the config.
    let mut states = std::collections::HashMap::new();
    for st in b["states"].as_array().unwrap() {
        let name = s(&st["name"]).to_string();
        let path = format!("{dir}/revoked-{name}");
        match st["file"].as_str() {
            Some("dir") => std::fs::create_dir(&path).unwrap(),
            Some(text) => std::fs::write(&path, text).unwrap(),
            None => {}
        }
        for config in ["main", "vault"] {
            let p = paths(&dir, config);
            let cache = match st["ready"].as_bool() {
                None => None,
                Some(ready) => {
                    let serials: Vec<u64> = st["serials"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| s(x).parse().unwrap())
                        .collect();
                    Some(if ready {
                        common::ready_cache(&[&p.yubikey, &p.browser], &serials, now0)
                    } else {
                        CrlCache::new(&["http://x/full".to_string()], 60.0, &[])
                    })
                }
            };
            states.insert((name.clone(), config), (RevokedFile::new(&path), cache));
        }
    }
    let mut n = 0;
    for case in b["cases"].as_array().unwrap() {
        let leaf = &leaves[s(&case["leaf"])];
        let config = if s(&case["config"]) == "main" {
            "main"
        } else {
            "vault"
        };
        let (file, cache) = &states[&(s(&case["state"]).to_string(), config)];
        let p = paths(&dir, s(&case["config"]));
        let rev = Revocation {
            cas: &cas,
            paths: &p,
            revoked_file: file,
            crl: cache.as_ref(),
        };
        let now: f64 = s(&case["now"]).parse().unwrap();
        let have = match bound_cert_method(Some(leaf), s(&case["user"]), now, &rev, &mut nolog()) {
            Ok(m) => Value::from(method_str(m)),
            Err(e) => Value::from(format!("raise:{}", e.0.kind)),
        };
        assert_eq!(have, case["result"], "{case}");
        n += 1;
    }
    assert!(n > 3000, "{n}");
}

#[test]
fn certs_vectors_headers() {
    for h in vectors()["headers"].as_array().unwrap() {
        let raw = s(&h["raw"]);
        let have = match forwarded_leaf_raw(raw) {
            Ok(Some(c)) => Value::from(c.serial_number().to_string()),
            Ok(None) => Value::Null,
            Err(e) => Value::from(format!("raise:{}", e.0.kind)),
        };
        assert_eq!(have, h["serial"], "{raw:?}");
    }
}

#[test]
fn certs_vectors_info() {
    for i in vectors()["info"].as_array().unwrap() {
        let raw = s(&i["raw"]);
        let have = match cert_serials_from_info(raw) {
            Ok(v) => Value::from(v.iter().map(BigInt::to_string).collect::<Vec<_>>()),
            Err(e) => Value::from(format!("raise:{}", e.0.kind)),
        };
        assert_eq!(have, i["serials"], "{raw:?}");
        assert_eq!(leaf_cert_cn(raw).as_deref(), opt(&i["cn"]), "{raw:?}");
    }
}

#[test]
fn certs_vectors_hex_serials() {
    let h = &vectors()["hex"];
    for p in h["parse"].as_array().unwrap() {
        let text = s(&p["text"]);
        assert_eq!(
            parse_hex_serial(text).map(|n| n.to_string()).as_deref(),
            opt(&p["value"]),
            "{text:?}"
        );
    }
    for f in h["format"].as_array().unwrap() {
        let n: BigInt = s(&f["value"]).parse().unwrap();
        assert_eq!(format_serial(&n), s(&f["text"]), "{n}");
    }
}

#[test]
fn certs_vectors_revoked_files() {
    let dir = temp_dir("rev");
    for (i, r) in vectors()["revoked_files"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let path = match r.get("special").and_then(Value::as_str) {
            Some(special) => {
                let path = format!("{dir}/revoked-{special}");
                if special == "directory" {
                    std::fs::create_dir(&path).unwrap();
                }
                path
            }
            None => {
                let path = format!("{dir}/revoked-{i}.txt");
                std::fs::write(&path, b64decode(s(&r["data"]))).unwrap();
                path
            }
        };
        let have = match RevokedFile::new(&path).load() {
            Ok(set) => {
                let mut v: Vec<String> = set.iter().map(BigInt::to_string).collect();
                v.sort();
                Value::from(v)
            }
            Err(e) => Value::from(format!("error: {}", e.0.replace(&dir, "{DIR}"))),
        };
        assert_eq!(have, r["result"], "{r}");
    }
}

fn crl_result(data: &[u8]) -> Value {
    match parse_crl(data) {
        Err(e) => serde_json::json!({"error": format!("raise:{}", e.kind)}),
        Ok(info) => {
            let mut serials: Vec<String> = info.serials.iter().map(BigInt::to_string).collect();
            serials.sort();
            let mut v = serde_json::json!({
                "serials": serials,
                "next_update": info.next_update.map(py_float_repr),
                "issuer_ok": info.issuer.is_ok(),
            });
            if let Err(e) = info.issuer {
                v["issuer_error"] = Value::from(format!("raise:{}", e.kind));
            }
            v
        }
    }
}

fn assert_crl(case: &Value, what: &str) {
    let data = b64decode(s(&case["data"]));
    let have = crl_result(&data);
    for key in [
        "error",
        "serials",
        "next_update",
        "issuer_ok",
        "issuer_error",
    ] {
        assert_eq!(have.get(key), case.get(key), "{what} {key}");
    }
}

#[test]
fn certs_vectors_crls() {
    for c in vectors()["crls"].as_array().unwrap() {
        assert_crl(c, s(&c["name"]));
    }
}

#[test]
fn certs_vectors_coverage() {
    let dir = ca_dir();
    let cas = CaFiles::new();
    for sc in vectors()["coverage"].as_array().unwrap() {
        let sources = sc["sources"].as_array().unwrap();
        let full: Vec<String> = (0..sources.len())
            .filter(|i| !sources[*i]["delta"].as_bool().unwrap())
            .map(|i| format!("http://x/{i}"))
            .collect();
        let delta: Vec<String> = (0..sources.len())
            .filter(|i| sources[*i]["delta"].as_bool().unwrap())
            .map(|i| format!("http://x/{i}"))
            .collect();
        // `sources` is in the cache's order (every delta first); as the
        // oracle does, only each list's issuer is set (`src.issuer = …`).
        let states = sources
            .iter()
            .map(|src| SourceState {
                issuer: src["crl"]
                    .as_str()
                    .map(|data| parse_crl(&b64decode(data)).unwrap().issuer.unwrap()),
                ..SourceState::default()
            })
            .collect();
        let cache = CrlCache::new(&full, 60.0, &delta).with_states(states);
        let p = CaPaths {
            yubikey: format!("{dir}/{}", s(&sc["yubikey"])),
            browser: format!("{dir}/{}", s(&sc["browser"])),
        };
        let have: Vec<String> = crl_coverage_problems(Some(&cache), &cas, &p, &mut nolog())
            .iter()
            .map(|l| l.replace(&dir, "{DIR}"))
            .collect();
        let want: Vec<&str> = sc["problems"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(have, want, "{}", s(&sc["name"]));
    }
    assert!(crl_coverage_problems(None, &cas, &paths(&dir, "main"), &mut nolog()).is_empty());
}

#[test]
fn certs_vectors_mutations() {
    let v = vectors();
    let dir = ca_dir();
    let cas = CaFiles::new();
    let main = paths(&dir, "main");
    let vault = CaPaths {
        yubikey: format!("{dir}/vault_yk.pem"),
        browser: format!("{dir}/vault_br.pem"),
    };
    let mut ok = 0;
    for m in v["leaf_mutations"].as_array().unwrap() {
        let der = s(&m["der"]);
        let got = leaf_of(der);
        let leaf = match (&got, s(&m["parse"])) {
            (Ok(Some(c)), "ok") => c,
            (Ok(None), "none") => continue,
            (Err(e), want) if e == want => continue,
            (got, want) => panic!(
                "{der}: parse {:?} != {want}",
                got.as_ref().map(Option::is_some)
            ),
        };
        ok += 1;
        assert_eq!(leaf.serial_number().to_string(), s(&m["serial"]), "{der}");
        assert_eq!(
            time_repr(leaf.not_valid_before()),
            s(&m["not_valid_before_utc"]),
            "{der}"
        );
        assert_eq!(
            time_repr(leaf.not_valid_after()),
            s(&m["not_valid_after_utc"]),
            "{der}"
        );
        let user = match leaf_user(Some(leaf)) {
            Ok(u) => Value::from(u),
            Err(e) => Value::from(format!("raise:{}", e.0.kind)),
        };
        assert_eq!(user, m["leaf_user"], "{der}");
        assert_eq!(
            method_str(leaf_method(Some(leaf), &cas, &main, &mut nolog())),
            opt(&m["method_main"]),
            "{der}"
        );
        assert_eq!(
            method_str(leaf_method(Some(leaf), &cas, &vault, &mut nolog())),
            opt(&m["method_vault"]),
            "{der}"
        );
    }
    assert!(ok > 300, "{ok}");
    let mut n = 0;
    for c in v["crl_mutations"].as_array().unwrap() {
        assert_crl(c, s(&c["data"]));
        n += 1;
    }
    assert!(n > 1000, "{n}");
}

#[test]
fn fixtures_load() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let read = |n: &str| std::fs::read(format!("{dir}/tests/fixtures/pki/{n}")).unwrap();
    let cas = CaFiles::new();
    let p = CaPaths {
        yubikey: format!("{dir}/tests/fixtures/pki/yubikey-ca.pem"),
        browser: format!("{dir}/tests/fixtures/pki/browser-ca.pem"),
    };
    let leaf = |n: &str| group_gate::x509::load_pem_x509_certificate(&read(n)).unwrap();
    use group_gate::rules::Method;
    let m = |n: &str| leaf_method(Some(&leaf(n)), &cas, &p, &mut nolog());
    assert_eq!(m("leaf-bob-yubikey.pem"), Some(Method::YubikeyCert));
    assert_eq!(m("leaf-bob-browser.pem"), Some(Method::BrowserCert));
    assert_eq!(m("leaf-wrong-ca.pem"), None);
    let full = parse_crl(&read("crl-full.pem")).unwrap();
    let delta = parse_crl(&read("crl-delta.pem")).unwrap();
    assert!(full.serials.contains(&BigInt::from(0x10)));
    assert!(delta.serials.contains(&BigInt::from(0x20)));
}
