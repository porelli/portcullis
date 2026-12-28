#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/config's decoders (config.go, strict.go, attrs.go): the ports
//! of config_test.go's decode tests, the Hub's shared vectors
//! (`tests/vectors/contract/`) and the oracle
//! (`tests/vectors/oracle/{config_file,creds_file,user_attributes}.json.gz`).
//! The store's tests are in tests/store.rs.

mod common;

use std::sync::{Arc, Mutex};

use mcp_gate::config::{self, Attributes, Snapshot};
use serde_json::{json, Value};

fn contract(name: &str) -> Vec<u8> {
    std::fs::read(common::vectors().join("contract").join(name)).expect("vector")
}

fn gate_text() -> String {
    String::from_utf8(contract("mcp-gate.json")).unwrap()
}

fn replace1(s: &str, from: &str, to: &str) -> String {
    assert!(
        s.contains(from),
        "mutation anchor {from:?} not in the vector"
    );
    s.replacen(from, to, 1)
}

fn gate_outcome(b: &[u8]) -> Value {
    match config::parse_gate(b) {
        Err(e) => json!({ "err": e }),
        Ok(g) => {
            let paths: Vec<&str> = g.resources().map(|r| r.path()).collect();
            json!({ "encoded": String::from_utf8(g.encode()).unwrap(), "paths": paths })
        }
    }
}

fn cred_outcome(b: &[u8]) -> Value {
    match config::decode_cred_file(b) {
        Err(e) => json!({ "err": e }),
        Ok(c) => json!({ "encoded": String::from_utf8(c.encode()).unwrap() }),
    }
}

/// Rust's outcome must be one of Go's (D3: several only where Go walks a
/// map).
fn check_cases(v: &serde_json::Map<String, Value>, what: &str, f: impl Fn(&[u8]) -> Value) {
    let mut m = common::Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        m.checked();
        let input = common::input(&c["in"]);
        let got = f(&input);
        let outs = c["outcomes"].as_array().expect("outcomes");
        assert!(!outs.is_empty());
        if !outs.contains(&got) {
            let got_s = got.to_string();
            let want_s = Value::Array(outs.clone()).to_string();
            m.add(format!(
                "{}: got {}, want one of {}",
                c["name"].as_str().unwrap(),
                &got_s[..got_s.len().min(400)],
                &want_s[..want_s.len().min(400)]
            ));
        }
    }
    m.finish(what);
}

#[test]
fn config_file_vectors() {
    let v = common::load_obj_gz("oracle/config_file.json.gz");
    assert_eq!(v["seed"], 1);
    check_cases(&v, "config_file_vectors", gate_outcome);
    let mut m = common::Mismatches::default();
    for h in v["hosts"].as_array().expect("hosts") {
        m.checked();
        let input = common::input(&h["in"]);
        let s = std::str::from_utf8(&input);
        let got = json!({
            "in": h["in"],
            "normalize": config::normalize_host(&input),
            "hostname": s.is_ok_and(config::valid_hostname),
            "username": s.is_ok_and(config::valid_username),
        });
        if &got != h {
            m.add(format!("host {h}: got {got}"));
        }
    }
    m.finish("config_file_vectors hosts");
}

#[test]
fn creds_file_vectors() {
    let v = common::load_obj_gz("oracle/creds_file.json.gz");
    assert_eq!(v["seed"], 1);
    check_cases(&v, "creds_file_vectors", cred_outcome);
}

fn attr_queries(a: &Attributes, qs: &[(String, String)]) -> Value {
    Value::Array(
        qs.iter()
            .map(|(h, u)| {
                Value::Array(
                    a.headers(h, u)
                        .into_iter()
                        .map(|x| json!([x.name, x.value]))
                        .collect(),
                )
            })
            .collect(),
    )
}

#[test]
fn user_attributes_vectors() {
    let v = common::load_obj_gz("oracle/user_attributes.json.gz");
    assert_eq!(v["seed"], 1);
    let mut m = common::Mismatches::default();
    for c in v["cases"].as_array().expect("cases") {
        m.checked();
        let doc = common::input(&c["in"]);
        let qs: Vec<(String, String)> = c["queries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| {
                (
                    q[0].as_str().unwrap().to_string(),
                    q[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let l2 = Arc::clone(&lines);
        let log: config::Log = Arc::new(move |s: &str| l2.lock().unwrap().push(s.to_string()));
        let res = config::parse_attributes(&doc, &log);
        let mut logged = lines.lock().unwrap().clone();
        logged.sort();
        let got = match res {
            Err(e) => json!({ "log": logged, "err": e }),
            Ok(a) => json!({ "log": logged, "headers": attr_queries(&a, &qs) }),
        };
        if !c["outcomes"].as_array().unwrap().contains(&got) {
            m.add(format!(
                "{}: got {got}, want one of {}",
                c["name"], c["outcomes"]
            ));
        }
    }
    m.finish("user_attributes_vectors");
}

/// Fuzz regression user_attributes/be72c79e… (CI run 52211744960): two
/// invalid field names and two fields on one header, in two `fields`
/// objects that Go merges. Go's map walk logs 1 or 2 skips before the
/// collision, never 0 (a small map iterates as a rotation of its slots);
/// Rust skips every invalid field first, Go's 2-skip outcome.
#[test]
fn user_attributes_skips_logged_before_the_header_check() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/regressions/user_attributes/be72c79ee7036700e2e93bab9178db6d5c1e337c");
    let doc = std::fs::read(&path).expect("regression input");
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let l2 = Arc::clone(&lines);
    let log: config::Log = Arc::new(move |s: &str| l2.lock().unwrap().push(s.to_string()));
    let res = config::parse_attributes(&doc, &log);
    assert_eq!(res.err().as_deref(), Some("two fields on one header"));
    assert_eq!(
        *lines.lock().unwrap(),
        vec!["user-attributes.json: skipping an invalid field"; 2]
    );
}

/// TestVectorRoundTrip (G47, §15.4): the shared vectors decode strictly
/// and re-encode byte for byte.
#[test]
fn vector_round_trip() {
    let gate = contract("mcp-gate.json");
    let f = config::parse_gate(&gate).expect("mcp-gate.json");
    assert!(f.encode() == gate, "mcp-gate.json re-encoded differs");
    let creds = contract("mcp-credentials.json");
    let c = config::decode_cred_file(&creds).expect("mcp-credentials.json");
    assert!(
        c.encode() == creds,
        "mcp-credentials.json re-encoded differs"
    );
}

/// TestStrictDecodeRefuses (§4.2): every way a file can be outside its
/// rule refuses the whole file.
#[test]
fn strict_decode_refuses() {
    let gate = gate_text();
    let cases: &[(&str, &str, &str)] = &[
        ("unknown field", r#""version": 2,"#, r#""version": 2, "extra": true,"#),
        ("case-variant key", r#""version": 2,"#, r#""Version": 2,"#),
        ("duplicate key", r#""version": 2,"#, r#""version": 2, "version": 2,"#),
        ("missing field", r#""main_domain": "example.com","#, ""),
        ("missing resource field", r#""label": "Gitea","#, ""),
        ("null list", r#""allowed_origins": [],"#, r#""allowed_origins": null,"#),
        ("other version", r#""version": 2,"#, r#""version": 3,"#),
        (
            "issuer not auth.<d>",
            r#""issuer": "https://auth.example.com/realms/portcullis""#,
            r#""issuer": "https://evil.example/realms/portcullis""#,
        ),
        (
            "forward-auth client",
            "\"portcullis-ai-generic\"\n  ],",
            "\"portcullis-ai-generic\", \"portcullis-forward-auth\"\n  ],",
        ),
        (
            "client not top-level",
            "\"clients\": [\n        \"portcullis-ai-claude\",",
            "\"clients\": [\n        \"gitea\", \"portcullis-ai-claude\",",
        ),
        (
            "companion on a core host",
            "    \"example.com\",\n",
            "    \"example.com\",\n    \"gitea.example.com\",\n",
        ),
        (
            "core_hosts without hub",
            "    \"hub.example.com\",\n    \"mcp.example.com\",\n",
            "    \"mcp.example.com\",\n",
        ),
        (
            "core_hosts without apex",
            "    \"example.com\",\n    \"hub.example.com\",\n",
            "    \"hub.example.com\",\n",
        ),
        (
            "companion hosts core",
            "\"hosts\": [\n        \"gitea.example.com\"\n      ]",
            "\"hosts\": [\n        \"gitea.example.com\", \"hub.example.com\"\n      ]",
        ),
        (
            "bad upstream",
            r#""upstream": "http://portcullis-mcp-gitea--gitea:8080/mcp""#,
            r#""upstream": "http://169.254.169.254/latest""#,
        ),
        ("fanout 5", r#""fanout": 4,"#, r#""fanout": 5,"#),
        ("bad scope", r#""scope": "mcp:gitea.gitea","#, r#""scope": "mcp:all","#),
        (
            "unsupported protocol",
            "\"2026-07-28\",\n        \"2025-11-25\"",
            "\"2026-07-28\",\n        \"2025-03-26\"",
        ),
        (
            "unsorted population",
            "\"population\": [\n        \"alice\",\n        \"bob\"\n      ],",
            "\"population\": [\n        \"bob\",\n        \"alice\"\n      ],",
        ),
        (
            "uppercase user",
            "\"population\": [\n        \"alice\",\n        \"bob\"\n      ],",
            "\"population\": [\n        \"Alice\",\n        \"bob\"\n      ],",
        ),
        (
            "Kelvin sign user",
            POP_ALICE,
            "\"population\": [\n        \"alice\",\n        \"\u{212a}im\"\n      ],\n      \"expiring\": {},\n      \"people\"",
        ),
        (
            "non-ASCII user",
            POP_ALICE,
            "\"population\": [\n        \"alice\",\n        \"b\u{00f6}b\"\n      ],\n      \"expiring\": {},\n      \"people\"",
        ),
        (
            "user with @",
            POP_ALICE,
            "\"population\": [\n        \"alice\",\n        \"b@b\"\n      ],\n      \"expiring\": {},\n      \"people\"",
        ),
        (
            "user with +",
            POP_ALICE,
            "\"population\": [\n        \"alice\",\n        \"b+b\"\n      ],\n      \"expiring\": {},\n      \"people\"",
        ),
        (
            "user leading .",
            POP_ALICE,
            "\"population\": [\n        \"alice\",\n        \".bob\"\n      ],\n      \"expiring\": {},\n      \"people\"",
        ),
        (
            "user leading -",
            POP_ALICE,
            "\"population\": [\n        \"alice\",\n        \"-bob\"\n      ],\n      \"expiring\": {},\n      \"people\"",
        ),
        (
            "user 65 chars",
            POP_ALICE,
            "\"population\": [\n        \"alice\",\n        \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n      ],\n      \"expiring\": {},\n      \"people\"",
        ),
        (
            "expiring not UTC",
            r#""bob": "2027-03-31T23:59:59Z""#,
            r#""bob": "2027-03-31T23:59:59+02:00""#,
        ),
        (
            "expiring outside pop",
            r#""bob": "2027-03-31T23:59:59Z""#,
            r#""zed": "2027-03-31T23:59:59Z""#,
        ),
        (
            "people on app_token",
            "\"expiring\": {\n        \"bob\"",
            "\"people\": {}, \"expiring\": {\n        \"bob\"",
        ),
        (
            "identity header cookie",
            "\"header\": \"Authorization\",\n        \"format\": \"token {credential}\"",
            "\"header\": \"Cookie\",\n        \"format\": \"token {credential}\"",
        ),
        (
            "secret_ref other",
            r#""secret_ref": "grafana/grafana""#,
            r#""secret_ref": "gitea/gitea""#,
        ),
        ("fixed limit changed", r#""upstream_timeout_s": 120"#, r#""upstream_timeout_s": 600"#),
        ("zero limit", r#""resource_rpm": 120,"#, r#""resource_rpm": 0,"#),
        ("origin not https", r#""allowed_origins": [],"#, r#""allowed_origins": ["http://claude.ai"],"#),
        ("trailing data", "\n}\n", "\n}\n{}\n"),
    ];
    for (name, from, to) in cases {
        let b = replace1(&gate, from, to);
        let err = config::parse_gate(b.as_bytes()).err();
        assert!(err.is_some(), "{name}: accepted");
        println!("{name}: {}", err.unwrap());
    }
    let creds = String::from_utf8(contract("mcp-credentials.json")).unwrap();
    let ct = "\"age\": \"-----BEGIN AGE ENCRYPTED FILE-----\\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBleGFtcGxl\\n-----END AGE ENCRYPTED FILE-----\\n\"";
    let cases: Vec<(&str, String, String)> = vec![
        (
            "unknown field",
            r#""state": "active","#.into(),
            r#""state": "active", "secret": "x","#.into(),
        ),
        (
            "revoking with age",
            "\"state\": \"revoking\",\n      \"age\": \"\"".into(),
            "\"state\": \"revoking\",\n      \"age\": \"x\"".into(),
        ),
        (
            "active without age",
            format!("\"state\": \"active\",\n      {ct}"),
            "\"state\": \"active\",\n      \"age\": \"\"".into(),
        ),
        (
            "bad state",
            r#""state": "active","#.into(),
            r#""state": "paused","#.into(),
        ),
        ("bad id", r#""id": "7","#.into(), r#""id": "7 8","#.into()),
        (
            "unsorted",
            r#""user": "carol","#.into(),
            r#""user": "aaron","#.into(),
        ),
        (
            "missing field",
            r#""minted_at": "2026-11-05T09:30:00Z","#.into(),
            String::new(),
        ),
    ];
    for (name, from, to) in &cases {
        let b = replace1(&creds, from, to);
        let err = config::decode_cred_file(b.as_bytes()).err();
        assert!(err.is_some(), "creds/{name}: accepted");
        println!("creds/{name}: {}", err.unwrap());
    }
}

const POP_ALICE: &str =
    "\"population\": [\n        \"alice\"\n      ],\n      \"expiring\": {},\n      \"people\"";

/// TestCompanionNeverOnFixedCoreHost (final review M5).
#[test]
fn companion_never_on_fixed_core_host() {
    let mut gate = gate_text();
    gate = replace1(&gate, "    \"metrics.example.com\",\n", "");
    gate = replace1(
        &gate,
        "\"hosts\": [\n        \"gitea.example.com\"\n      ]",
        "\"hosts\": [\n        \"gitea.example.com\", \"metrics.example.com\"\n      ]",
    );
    let err = config::parse_gate(gate.as_bytes())
        .err()
        .unwrap_or_default();
    assert!(
        err.contains("core host"),
        "companion on metrics.<d>: {err:?}"
    );
}

fn snapshot() -> Snapshot {
    Snapshot {
        file: Some(config::parse_gate(&contract("mcp-gate.json")).expect("vector")),
        ..Snapshot::default()
    }
}

/// TestResourceLookupNormalised (§15.2).
#[test]
fn resource_lookup_normalised() {
    let sn = snapshot();
    for (host, path, want) in [
        (
            "Gitea.Example.COM.:443",
            "/mcp",
            "https://gitea.example.com/mcp",
        ),
        ("gitea.example.com", "/mcp", "https://gitea.example.com/mcp"),
        (
            "gitea.example.com:8443",
            "/mcp",
            "https://gitea.example.com/mcp",
        ),
        ("mcp.example.com", "/mcp", "https://mcp.example.com/mcp"),
        ("gitea.example.com", "/mcp/", ""),
        ("gitea.example.com", "/MCP", ""),
        ("gitea.example.com", "/mcp/x", ""),
        ("gitea.example.com:x", "/mcp", ""),
        ("gitea.example.com:", "/mcp", ""),
        ("evil.example", "/mcp", ""),
        ("", "/mcp", ""),
    ] {
        let got = sn
            .resource(host, path)
            .map(|r| r.url.clone())
            .unwrap_or_default();
        assert_eq!(got, want, "{host:?} {path:?}");
    }
    assert!(Snapshot::default()
        .resource("gitea.example.com", "/mcp")
        .is_none());
    let refused = Snapshot {
        err: Some("x".into()),
        ..snapshot()
    };
    assert!(refused.resource("gitea.example.com", "/mcp").is_none());
}

fn at(s: &str) -> gocompat::gotime::Time {
    gocompat::gotime::parse_rfc3339(s.as_bytes()).unwrap()
}

/// TestResourceMembership.
#[test]
fn resource_membership() {
    let sn = snapshot();
    let r = sn.resource("gitea.example.com", "/mcp").unwrap();
    let before = at("2027-03-31T23:59:58Z");
    let now = at("2027-03-31T23:59:59Z");
    assert!(
        r.member("alice", now) && r.member("bob", before),
        "member refused"
    );
    assert!(
        !r.member("bob", now) && !r.member("carol", before) && !r.member("Alice", before),
        "non-member allowed"
    );
    assert!(r.allows_client("portcullis-ai-claude") && r.allows_client("ai-chat-mcp"));
    assert!(
        !r.allows_client("portcullis-forward-auth")
            && !r.allows_client("gitea")
            && !r.allows_client("AI-CHAT-MCP")
    );
    for host in [
        "grafana.example.com",
        "mcp.example.com",
        "people.example.com",
    ] {
        let r = sn
            .resource(host, "/mcp")
            .unwrap_or_else(|| panic!("{host}"));
        assert!(
            r.allows_client("ai-chat-mcp"),
            "{host}: ai-chat-mcp refused"
        );
    }
    let a = sn.resource("hub.example.com", "/mcp").unwrap();
    assert!(!a.allows_client("ai-chat-mcp") && a.allows_client("portcullis-ai-claude"));
    assert_eq!(
        r.metadata_url(),
        "https://gitea.example.com/.well-known/oauth-protected-resource/mcp"
    );
}

fn no_log() -> config::Log {
    Arc::new(|_: &str| {})
}

/// TestAttributes (the parse; the store part is in tests/store.rs).
#[test]
fn attributes() {
    let doc = json!({
        "version": 2,
        "fields": {"team": "Team", "cost_center": "Cost-Center", "Bad": "Bad"},
        "users": {"alice": {"team": ["A, B", "100%"], "cost_center": ["CC-1"], "Bad": ["x"]}},
        "hosts": {"grafana.example.com": {"Grafana-Role": {"Alice": "Admin"}, "Team": {}}},
    });
    let b = serde_json::to_vec(&doc).unwrap();
    let a = config::parse_attributes(&b, &no_log()).expect("parse");
    let pairs =
        |h: Vec<config::Header>| h.into_iter().map(|x| (x.name, x.value)).collect::<Vec<_>>();
    let s = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(
        pairs(a.headers("grafana.example.com", "alice")),
        vec![
            s("X-Forwarded-Attr-Cost-Center", "CC-1"),
            s("X-Forwarded-Attr-Grafana-Role", "Admin")
        ]
    );
    assert_eq!(
        pairs(a.headers("gitea.example.com", "alice")),
        vec![
            s("X-Forwarded-Attr-Cost-Center", "CC-1"),
            s("X-Forwarded-Attr-Team", "A%2C B, 100%25")
        ]
    );
    assert!(a.headers("gitea.example.com", "bob").is_empty());
    assert!(config::parse_attributes(br#"{"version": 1}"#, &no_log()).is_err());
    assert!(config::parse_attrs(b"{", &no_log()).is_none());
}

/// TestValidUsernameMatchesHub.
#[test]
fn valid_username_matches_hub() {
    let a64 = "a".repeat(64);
    let a65 = "a".repeat(65);
    for (u, want) in [
        ("alice", true),
        ("a.b-c_d", true),
        ("0x", true),
        (a64.as_str(), true),
        (a65.as_str(), false),
        ("a@b", false),
        ("a+b", false),
        (".a", false),
        ("-a", false),
        ("_a", false),
        ("Alice", false),
        ("", false),
    ] {
        assert_eq!(config::valid_username(u), want, "{u:?}");
    }
}

const STD: &str = "\"rule\": {\n        \"op\": \"any\",\n        \"items\": [\n          {\n            \"op\": \"any\",\n            \"items\": [\n              \"passkey_synced\",\n              \"passkey_device\",\n              \"security_key\"\n            ]\n          },\n          {\n            \"op\": \"any\",\n            \"items\": [\n              \"yubikey_cert\"\n            ]\n          }\n        ]\n      },";
const STRONG: &str = "\"rule\": {\n        \"op\": \"any\",\n        \"items\": [\n          \"security_key\",\n          \"yubikey_cert\"\n        ]\n      },";

/// TestConfigV2Strict (gate file v2, §15.4).
#[test]
fn config_v2_strict() {
    let gate = gate_text();
    let rule = |js: &str| (STD.to_string(), format!("\"rule\": {js},"));
    let s = |a: &str, b: &str| (a.to_string(), b.to_string());
    let nine = r#"{"op":"any","items":["passkey_synced","passkey_device","security_key","yubikey_cert","passkey_synced","passkey_device","security_key","yubikey_cert","security_key"]}"#;
    let g7 = r#"{"op":"any","items":["security_key","security_key","security_key","security_key","security_key","security_key","security_key"]}"#;
    let many = format!(
        r#"{{"op":"any","items":[{}{{"op":"all","items":["security_key"]}}]}}"#,
        format!("{g7},").repeat(7)
    );
    let bad: Vec<(&str, (String, String))> = vec![
        ("version 1", s(r#""version": 2,"#, r#""version": 1,"#)),
        ("acr_loa key", s(r#""methods": ["#, r#""acr_loa": {"hwk": 2}, "methods": ["#)),
        ("min_loa key", (STD.to_string(), format!("{STD} \"min_loa\": 2,"))),
        ("min_loa instead of rule", s(STD, r#""min_loa": 2,"#)),
        (
            "missing methods",
            s(
                "\"methods\": [\n    \"passkey_device\",\n    \"passkey_synced\",\n    \"security_key\",\n    \"yubikey_cert\"\n  ],",
                "",
            ),
        ),
        (
            "methods unsorted",
            s("\"passkey_device\",\n    \"passkey_synced\",", "\"passkey_synced\",\n    \"passkey_device\","),
        ),
        ("methods unknown", s("\"methods\": [\n", "\"methods\": [\n    \"otp\",\n")),
        ("methods amr value", s("\"methods\": [\n", "\"methods\": [\n    \"hwk\",\n")),
        ("methods family", s("\"methods\": [\n", "\"methods\": [\n    \"family:passkey\",\n")),
        ("leaf not in methods", rule(r#"{"op":"any","items":["password","security_key"]}"#)),
        ("browser_cert not in methods", rule(r#"{"op":"any","items":["browser_cert","security_key"]}"#)),
        ("family leaf", rule(r#"{"op":"any","items":["family:passkey"]}"#)),
        ("amr leaf", rule(r#"{"op":"any","items":["hwk"]}"#)),
        ("inv leaf", rule(r#"{"op":"any","items":["inv"]}"#)),
        ("leaf at the top", rule(r#""security_key""#)),
        ("empty group", rule(r#"{"op":"any","items":["security_key",{"op":"all","items":[]}]}"#)),
        ("group of 9", rule(nine)),
        (
            "depth 5",
            rule(r#"{"op":"any","items":[{"op":"all","items":[{"op":"any","items":[{"op":"all","items":[{"op":"any","items":["security_key"]}]}]}]}]}"#),
        ),
        ("more than 48 leaves", rule(&many)),
        ("unknown op", rule(r#"{"op":"none","items":["security_key"]}"#)),
        ("unknown rule key", rule(r#"{"op":"any","items":["security_key"],"min_loa":2}"#)),
        ("duplicate op", rule(r#"{"op":"any","op":"all","items":["security_key"]}"#)),
        ("missing items", rule(r#"{"op":"any"}"#)),
        ("null rule", rule("null")),
        ("empty leaf", rule(r#"{"op":"any","items":[""]}"#)),
        ("number leaf", rule(r#"{"op":"any","items":[2]}"#)),
        ("companion needs a certificate", rule(r#"{"op":"all","items":["security_key","yubikey_cert"]}"#)),
        ("companion certificate only", rule(r#"{"op":"any","items":["yubikey_cert"]}"#)),
    ];
    for (name, (from, to)) in &bad {
        let b = replace1(&gate, from, to);
        let err = config::parse_gate(b.as_bytes()).err();
        assert!(err.is_some(), "{name}: accepted");
        println!("{name}: {}", err.unwrap());
    }
    let good: Vec<(&str, (String, String))> = vec![
        (
            "group of 8",
            rule(
                r#"{"op":"any","items":["passkey_synced","passkey_device","security_key","yubikey_cert","passkey_synced","passkey_device","security_key","yubikey_cert"]}"#,
            ),
        ),
        (
            "depth 4",
            rule(
                r#"{"op":"any","items":[{"op":"all","items":[{"op":"any","items":[{"op":"all","items":["security_key"]}]}]}]}"#,
            ),
        ),
        (
            "certificate or touch",
            rule(r#"{"op":"any","items":["yubikey_cert","security_key"]}"#),
        ),
        (
            "admin needs a cert",
            s(
                STRONG,
                r#""rule": {"op":"all","items":["security_key","yubikey_cert"]},"#,
            ),
        ),
        (
            "passkey and touch all",
            rule(r#"{"op":"all","items":["passkey_device","security_key"]}"#),
        ),
    ];
    for (name, (from, to)) in &good {
        let b = replace1(&gate, from, to);
        if let Err(e) = config::parse_gate(b.as_bytes()) {
            panic!("ok/{name}: {e}");
        }
    }
}

/// TestConfigRefusesCodeOnlyRule (§8.1 "Rules").
#[test]
fn config_refuses_code_only_rule() {
    let gate = gate_text();
    let methods = "\"security_key\",\n    \"yubikey_cert\"\n  ],";
    let with_totp = "\"security_key\",\n    \"totp\",\n    \"yubikey_cert\"\n  ],";
    assert_eq!(gate.matches(methods).count(), 1);
    let on = replace1(&gate, methods, with_totp);
    let load = |rule: &str| {
        config::parse_gate(replace1(&on, STD, &format!("\"rule\": {rule},")).as_bytes()).err()
    };
    for bad in [
        r#"{"op":"any","items":["totp","security_key"]}"#,
        r#"{"op":"all","items":[{"op":"any","items":["totp"]}]}"#,
        r#"{"op":"any","items":["security_key",{"op":"all","items":[{"op":"any","items":["totp","passkey_device"]},{"op":"any","items":["totp"]}]}]}"#,
    ] {
        assert!(load(bad).is_some(), "{bad}: loaded");
    }
    assert_eq!(
        load(r#"{"op":"all","items":["security_key","totp"]}"#),
        None
    );
}

/// TestRuleDecodeErrorNamesPath (fix round 1): the path, never the value.
#[test]
fn rule_decode_error_names_path() {
    let gate = gate_text();
    assert_eq!(gate.matches(STRONG).count(), 3);
    for js in [
        r#"{"op":"zz-value-x","items":["security_key"]}"#,
        r#"{"op":"any","items":["security_key"],"zz-value-x":1}"#,
        r#"{"op":"any","items":[{"zz-value-x":true}]}"#,
        r#"{"op":"any","items":[17]}"#,
        r#"["zz-value-x"]"#,
    ] {
        let err =
            config::parse_gate(replace1(&gate, STRONG, &format!("\"rule\": {js},")).as_bytes())
                .err()
                .unwrap_or_else(|| panic!("{js} accepted"));
        assert!(
            err.starts_with("$.resources[2].rule: ") && !err.contains("zz-value-x"),
            "{js}: {err}"
        );
    }
}
