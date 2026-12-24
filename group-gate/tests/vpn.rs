//! vpn.rs against the oracle's vectors (tests/vectors/vpn.json) and the
//! shared tests/vpn_json_vectors.json (the Hub's, read as it is).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use common::{b64decode, Scenario};
use group_gate::config::{VpnMode, VPN_RESERVED_DEFAULT};
use group_gate::policy::validate_policy_doc;
use group_gate::pydatetime::parse_rfc3339;
use group_gate::pyfmt::py_float_repr;
use group_gate::pyipaddress::{ipv4_to_string, parse_ipv4_address, IPv4Network};
use group_gate::pyjson::{
    py_json_loads, py_json_loads_unique_keys, JsonError, DEPTH_INVALID_UNSUPPORTED,
};
use group_gate::pynum::py_float;
use group_gate::vpn::{
    client_address, core_class, parse_vpn_doc, vpn_device, vpn_mode_from_env, VpnDevice, VpnDoc,
    VpnGate, VpnLoader,
};
use serde_json::{json, Value};

const DOMAIN: &str = "example.com";

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/vpn.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn reserved() -> Vec<IPv4Network> {
    VPN_RESERVED_DEFAULT
        .iter()
        .map(|t| IPv4Network::parse_non_strict(t).unwrap())
        .collect()
}

fn t(v: &Value) -> f64 {
    py_float(s(v)).unwrap()
}

fn r(x: Option<f64>) -> Value {
    x.map_or(Value::Null, |f| Value::String(py_float_repr(f)))
}

fn dev(d: &VpnDevice) -> Value {
    json!({"ip": d.ip, "provider": d.provider, "user": d.user, "device_id": d.device_id,
           "name": d.name, "expires": r(d.expires)})
}

fn summary(doc: &VpnDoc) -> Value {
    json!({
        "valid_until": r(Some(doc.valid_until)),
        "providers": doc.providers.iter().map(|(_, p)| json!({
            "id": p.id, "source": p.source.as_str(),
            "nets": p.nets.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            "stale": p.stale, "stale_after": r(p.stale_after), "refreshed_at": r(p.refreshed_at),
        })).collect::<Vec<_>>(),
        "nets": doc.nets.iter().map(|(n, pid)| json!([n.to_string(), pid])).collect::<Vec<_>>(),
        "devices": doc.devices.iter().map(|(_, d)| dev(d)).collect::<Vec<_>>(),
        "peers": doc.peers.iter().map(|(ip, did, e)| json!([ip, did, r(*e)])).collect::<Vec<_>>(),
    })
}

/// json.loads(text, object_pairs_hook=_vpn_pairs) + parse_vpn_doc.
fn parse(text: &str, now: f64) -> Result<VpnDoc, (bool, String)> {
    match py_json_loads_unique_keys(text) {
        Err(JsonError::Python(m)) => Err((false, m)),
        Err(JsonError::Unsupported(w)) => Err((true, w.to_string())),
        Ok(v) => parse_vpn_doc(&v, now, &reserved()).map_err(|e| (false, e)),
    }
}

#[test]
fn vpn_vectors() {
    let v = vectors();
    let (mut ok, mut refused, mut lookups) = (0, 0, 0);
    for c in v["docs"].as_array().unwrap() {
        let text = s(&c["text"]);
        let now = t(&c["now"]);
        let unsupported = c["unsupported"].as_bool().unwrap_or(false);
        match parse(text, now) {
            Ok(doc) => {
                assert!(!unsupported, "{text}");
                assert_eq!(summary(&doc), c["result"], "{text}");
                for l in c["lookups"].as_array().into_iter().flatten() {
                    let got = vpn_device(&doc, s(&l[0]), s(&l[1]), t(&l[2]));
                    assert_eq!(got.map_or(Value::Null, dev), l[3], "{text} {l}");
                    lookups += 1;
                }
                ok += 1;
            }
            Err((rust_only, msg)) => {
                refused += 1;
                // json.loads refuses it after nesting past 127: refused as
                // too deep (fix round 2, N1); `null` = the oracle can't
                // place the error (no position): either.
                let deep = rust_only && msg == DEPTH_INVALID_UNSUPPORTED;
                if c.get("too_deep") == Some(&json!(true)) {
                    assert!(deep, "{text}: want too deep, got {msg}");
                    continue;
                }
                if c.get("too_deep") == Some(&Value::Null) && deep {
                    continue;
                }
                if unsupported || c.get("error_kind").is_some() {
                    // Python refuses too (or serves a document Rust can't
                    // hold): any refusal.
                    assert!(c.get("result").is_none() || unsupported, "{text}");
                    continue;
                }
                assert!(!rust_only, "{text}: {msg}");
                assert_eq!(c["error"], Value::String(msg), "{text}");
            }
        }
    }
    assert!(
        ok > 300 && refused > 2000 && lookups > 20000,
        "{ok} {refused} {lookups}"
    );
}

#[test]
fn vpn_json_vectors_shared() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../tests/vpn_json_vectors.json")).unwrap();
    let vectors = vectors.as_array().unwrap();
    assert!(vectors.len() >= 8);
    for v in vectors {
        let name = s(&v["name"]);
        let mut raw = match &v["doc"] {
            Value::String(text) => text.clone(),
            doc => serde_json::to_string(doc).unwrap(),
        };
        if let Some(text) = v.get("raw") {
            raw = s(text).to_string();
        }
        let now = parse_rfc3339(s(&v["now"])).unwrap();
        let doc = parse(&raw, now).ok();
        if s(&v["want"]) != "ok" {
            assert!(doc.is_none(), "{name}: parsed; want a refusal");
            continue;
        }
        let doc = doc.unwrap_or_else(|| panic!("{name}: refused"));
        for d in v["deny"].as_array().into_iter().flatten() {
            assert!(
                vpn_device(&doc, s(&d["provider"]), s(&d["ip"]), now).is_none(),
                "{name}: {d}"
            );
        }
        for a in v["allow"].as_array().into_iter().flatten() {
            let dev = vpn_device(&doc, s(&a["provider"]), s(&a["ip"]), now)
                .unwrap_or_else(|| panic!("{name}: {a}"));
            assert_eq!(dev.user, s(&a["user"]), "{name}");
        }
    }
}

#[test]
fn vpn_file_vectors() {
    let v = vectors();
    let mut loads = 0;
    for steps in v["scenarios"].as_array().unwrap() {
        let mut sc = Scenario::new("vpn.json");
        let mut loader = VpnLoader::new(&sc.path);
        let mut unsupported = false;
        let mut first = false;
        for step in steps.as_array().unwrap() {
            match s(&step["step"]) {
                "write" | "write_bytes" => {
                    sc.write(&b64decode(s(&step["b64"])));
                    unsupported = step["unsupported"].as_bool().unwrap();
                    first = unsupported;
                }
                "remove" => {
                    sc.remove();
                    unsupported = false;
                }
                "mkdir" => {
                    sc.mkdir();
                    unsupported = false;
                }
                "under_file" => {
                    sc.under_file();
                    unsupported = false;
                    loader = VpnLoader::new(&sc.path);
                }
                "load" => {
                    loads += 1;
                    let mut logs = Vec::new();
                    let got = loader.load_vpn_file(t(&step["now"]), &reserved(), &mut |l| {
                        logs.push(sc.placeholder(&l))
                    });
                    if unsupported {
                        assert!(got.is_none(), "{step}");
                        if first {
                            assert_eq!(logs.len(), 1, "{logs:?}");
                            assert!(logs[0].contains(" is invalid ("), "{logs:?}");
                            assert!(logs[0].ends_with(": every VPN-only request is denied"));
                        } else {
                            assert!(logs.is_empty(), "{logs:?}");
                        }
                        first = false;
                        continue;
                    }
                    assert_eq!(
                        got.map_or(Value::Null, |d| summary(&d)),
                        step["result"],
                        "{step}"
                    );
                    // Past production Python's nesting limit json.load raises
                    // RecursionError (logged by its class name); Rust refused
                    // the file already past 127 levels and says so instead.
                    let want: Vec<String> = step["logs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|l| {
                            s(l).replace(
                                "(RecursionError)",
                                "(nesting deeper than 127 levels: json.loads accepts it, this gate does not)",
                            )
                        })
                        .collect();
                    assert_eq!(logs, want);
                }
                other => panic!("{other}"),
            }
        }
    }
    assert!(loads > 30);
}

fn mode(m: &str) -> VpnMode {
    match m {
        "apps" => VpnMode::Apps,
        "admin" => VpnMode::Admin,
        "server" => VpnMode::Server,
        _ => panic!("{m}"),
    }
}

#[test]
fn vpn_binding_vectors() {
    let v = vectors();
    let b = &v["binding"];
    let policies: Vec<_> = b["policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| validate_policy_doc(&py_json_loads(s(p)).unwrap(), DOMAIN).unwrap())
        .collect();
    let doc_now = t(&b["doc_now"]);
    let mut docs: Vec<Option<VpnDoc>> = b["docs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| Some(parse(s(d), doc_now).unwrap()))
        .collect();
    docs.push(None);
    let mut calls = 0;
    for g in b["groups"].as_array().unwrap() {
        let policy = &policies[g["policy"].as_u64().unwrap() as usize];
        let vdoc = docs[g["doc"].as_u64().unwrap() as usize].as_ref();
        let gate = VpnGate::new(
            DOMAIN,
            mode(s(&g["mode"])),
            g["public_enrol"].as_bool().unwrap(),
        );
        for c in g["calls"].as_array().unwrap() {
            calls += 1;
            let host = s(&c["host"]);
            let kind = policy.host_kind(host);
            assert_eq!(
                kind.map_or(Value::Null, |k| Value::String(k.as_str().into())),
                c["kind"],
                "{c}"
            );
            let addr = c["addr"].as_str().map(|a| parse_ipv4_address(a).unwrap());
            let user = c["user"].as_str();
            let now = t(&c["now"]);
            let vpn_path = c["vpn_path"].as_bool().unwrap();
            let mut logs = Vec::new();
            let got = gate.vpn_binding(
                policy,
                vdoc,
                host,
                kind,
                s(&c["path"]),
                addr,
                user,
                now,
                vpn_path,
                &mut |l| logs.push(l),
            );
            assert_eq!(
                got.reason.map_or(Value::Null, |r| Value::String(r.into())),
                c["reason"],
                "{g} {c}"
            );
            assert_eq!(got.text, s(&c["text"]), "{c}");
            assert_eq!(
                got.device
                    .as_ref()
                    .map_or(Value::Null, |d| Value::String(d.ip.clone())),
                c["device"],
                "{c}"
            );
            let want: Vec<&str> = c["logs"].as_array().unwrap().iter().map(s).collect();
            assert_eq!(logs, want, "{c}");
            let check = gate.vpn_check(
                policy,
                vdoc,
                host,
                kind,
                s(&c["path"]),
                addr,
                user,
                now,
                vpn_path,
                &mut |_| {},
            );
            assert_eq!(check, got.reason.map(|r| (r, got.text)), "{c}");
        }
    }
    assert!(calls > 2500);
}

#[test]
fn core_class_vectors() {
    let v = vectors();
    for c in v["core_class"].as_array().unwrap() {
        let got = core_class(DOMAIN, s(&c[0]), c[1].as_str());
        assert_eq!(
            got.map_or(Value::Null, |k| Value::String(k.as_str().into())),
            c[2],
            "{c}"
        );
    }
}

#[test]
fn client_address_vectors() {
    let v = vectors();
    for c in v["client_address"].as_array().unwrap() {
        let headers: Vec<(String, String)> = c[0]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (s(&h[0]).to_string(), s(&h[1]).to_string()))
            .collect();
        assert_eq!(
            client_address(&headers).map_or(Value::Null, |a| Value::String(ipv4_to_string(a))),
            c[1],
            "{c}"
        );
    }
}

#[test]
fn vpn_mode_vectors() {
    let v = vectors();
    for c in v["modes"].as_array().unwrap() {
        let env = &c[0];
        let got = vpn_mode_from_env(
            env.get("GATE_VPN_MODE").and_then(Value::as_str),
            env.get("GATE_VPN_PUBLIC_ENROL").and_then(Value::as_str),
        );
        let got = match got {
            Ok((m, pe)) => json!([m.as_str(), pe]),
            Err(e) => Value::String(e),
        };
        assert_eq!(got, c[1], "{c}");
    }
}
