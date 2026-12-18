//! hosts.rs against the oracle's vectors (tests/vectors/hosts.json) and
//! PolicyHostsTest's host-only cases (tests/test_group_gate.py).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use group_gate::hosts::{
    build_group_map, core_hosts, gated_core_hosts, is_deny_user, load_static_map, normalize_host,
    valid_hostname, valid_label, StaticMap, ANY_SIGNED_IN, CORE_SUBDOMAINS, DENY_GROUP,
    RESERVED_GROUP,
};
use group_gate::policy_error::PolicyError;
use group_gate::pyjson::{py_json_loads, PyMap, PyValue};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

const SHIPPED_MAP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/group-gate-map.conf");

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/hosts.json")).unwrap()
}

/// A fresh empty directory for one case.
fn scratch() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "gg-hosts-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Sets up the case's map.conf (latin-1 string = bytes, null = none,
/// "dir" = a directory) and returns its path.
fn place_file(dir: &std::path::Path, file: &Value) -> String {
    let path = dir.join("map.conf");
    match file {
        Value::Null => {}
        Value::String(s) if s == "dir" => std::fs::create_dir(&path).unwrap(),
        Value::String(s) => {
            let bytes: Vec<u8> = s
                .chars()
                .map(|c| u8::try_from(u32::from(c)).unwrap())
                .collect();
            std::fs::write(&path, bytes).unwrap();
        }
        _ => panic!("bad file"),
    }
    path.to_str().unwrap().to_string()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}

fn pairs(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p[0].as_str().unwrap().to_string(),
                p[1].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn hosts_vectors() {
    let doc = vectors();
    let hostnames = doc["hostnames"].as_array().unwrap();
    assert!(hostnames.len() >= 300, "{}", hostnames.len());
    for case in hostnames {
        let input = case["input"].as_str().unwrap();
        assert_eq!(
            Value::Bool(valid_hostname(input)),
            case["valid"],
            "valid_hostname({input:?})"
        );
        let norm = normalize_host(input);
        assert_eq!(
            norm,
            case["normalized"].as_str().unwrap(),
            "normalize_host({input:?})"
        );
        assert_eq!(
            Value::Bool(valid_hostname(&norm)),
            case["normalized_valid"],
            "valid_hostname(normalize_host({input:?}))"
        );
    }
    for case in doc["core_hosts"].as_array().unwrap() {
        let domain = case["domain"].as_str().unwrap();
        assert_eq!(
            core_hosts(domain).into_iter().collect::<Vec<_>>(),
            strings(&case["core"]),
            "core_hosts({domain:?})"
        );
        assert_eq!(
            gated_core_hosts(domain).into_iter().collect::<Vec<_>>(),
            strings(&case["gated"]),
            "gated_core_hosts({domain:?})"
        );
    }
}

#[test]
fn static_map_vectors() {
    let doc = vectors();
    for case in doc["static_maps"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let dir = scratch();
        let path = place_file(&dir, &case["file"]);
        let mut logs = Vec::new();
        let got = load_static_map(&path, case["env"].as_str(), &mut |l| logs.push(l));
        match case["outcome"].as_str().unwrap() {
            "ok" => {
                let map = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(
                    map.entries(),
                    pairs(&case["pairs"]).as_slice(),
                    "{name}: pairs"
                );
                assert_eq!(
                    map.py_repr(),
                    case["repr"].as_str().unwrap(),
                    "{name}: repr"
                );
            }
            "error" => match got {
                Err(PolicyError::MapUnreadable { .. }) => {}
                other => panic!("{name}: expected MapUnreadable, got {other:?}"),
            },
            o => panic!("{name}: outcome {o}"),
        }
        assert_eq!(logs, strings(&case["logs"]), "{name}: logs");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn group_map_vectors() {
    let doc = vectors();
    for case in doc["group_maps"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let dir = scratch();
        let path = place_file(&dir, &case["file"]);
        let policy = py_json_loads(case["policy"].as_str().unwrap()).unwrap();
        let mut logs = Vec::new();
        let got = build_group_map(
            case["domain"].as_str().unwrap(),
            &path,
            case["env"].as_str(),
            &policy,
            &mut |l| logs.push(l),
        );
        match case["outcome"].as_str().unwrap() {
            "ok" => {
                let map = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(
                    map.into_iter().collect::<Vec<_>>(),
                    pairs(&case["map"]),
                    "{name}: map"
                );
            }
            "error" => assert!(
                matches!(got, Err(PolicyError::MapUnreadable { .. })),
                "{name}: {got:?}"
            ),
            o => panic!("{name}: outcome {o}"),
        }
        assert_eq!(logs, strings(&case["logs"]), "{name}: logs");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

fn shipped_map(env: Option<&str>) -> BTreeMap<String, String> {
    build_group_map(
        "example.com",
        SHIPPED_MAP,
        env,
        &PyValue::Object(PyMap::new()),
        &mut |_| {},
    )
    .unwrap()
}

/// PolicyHostsTest.test_host_normalisation (the host-only part).
#[test]
fn host_normalisation() {
    for raw in [
        "grafana-a.team-a.com",
        "Grafana-A.Team-A.com",
        "GRAFANA-A.TEAM-A.COM.",
        "Grafana-A.team-a.com.:443",
        "grafana-a.team-a.com:8443",
        "grafana-a.team-a.com..",
        "grafana-a.team-a.com, evil.example.com",
    ] {
        assert_eq!(normalize_host(raw), "grafana-a.team-a.com", "{raw}");
    }
    assert_eq!(
        normalize_host("Grafana-A.Team-A.com.:443"),
        "grafana-a.team-a.com"
    );
    // Malformed hosts never normalise to the enrolled host (and deny).
    for raw in [
        "grafana-a.team-a.com:x",
        "grafana-a.team-a.com:",
        "grafana-a.team-a.com:443:443",
        "user@grafana-a.team-a.com",
        "grafana-a..team-a.com",
        "[grafana-a.team-a.com]",
        "grafana-a.team-a.com/x",
        "grafana-a.team-a.com\\x",
    ] {
        let host = normalize_host(raw);
        assert!(!valid_hostname(&host), "{raw} -> {host}");
    }
    // A subdomain normalises to itself, never to its parent.
    assert_eq!(
        normalize_host("x.grafana-a.team-a.com"),
        "x.grafana-a.team-a.com"
    );
}

/// PolicyHostsTest.test_core_hosts_from_map (the build_group_map part).
#[test]
fn core_hosts_from_map() {
    let gate = shipped_map(None);
    for sub in CORE_SUBDOMAINS {
        assert!(gate.contains_key(&format!("{sub}.example.com")), "{sub}");
    }
    assert_eq!(gate["people.example.com"], ANY_SIGNED_IN);
    assert!(CORE_SUBDOMAINS.contains(&"mcp"));
    assert_eq!(gate["mcp.example.com"], "*");
    assert_eq!(gate["grafana.example.com"], "users_grafana");
    assert_eq!(gate["example.com"], "lldap_admin");
    assert!(!gate.contains_key("grafana"));
    let want: BTreeSet<String> = std::iter::once("example.com".to_string())
        .chain(CORE_SUBDOMAINS.iter().map(|s| format!("{s}.example.com")))
        .collect();
    assert_eq!(core_hosts("example.com"), want);
    // Hub entries: core hosts keep map.conf's group, apps are overridden.
    let policy = py_json_loads(
        r#"{"groups": {"hub.example.com": "users_x", "example.com": "users_x",
                       "grafana.example.com": "users_g2"}}"#,
    )
    .unwrap();
    let gate = build_group_map("example.com", SHIPPED_MAP, None, &policy, &mut |_| {}).unwrap();
    assert_eq!(gate["hub.example.com"], "lldap_admin");
    assert_eq!(gate["example.com"], "lldap_admin");
    assert_eq!(gate["grafana.example.com"], "users_g2");
    // A map entry that is not a label is ignored.
    let gate = shipped_map(Some(
        "x.y=users_x,grafana.team-b.example.org=nobody,Wiki=users_w2",
    ));
    assert!(!gate.contains_key("x.y.example.com"));
    assert!(!gate.contains_key("grafana.team-b.example.org.example.com"));
    assert_eq!(gate["wiki.example.com"], "users_w2");
}

/// PolicyHostsTest.test_domain_required (the function part).
#[test]
fn domain_required() {
    assert!(core_hosts("").is_empty());
    assert!(gated_core_hosts("").is_empty());
    let empty = PyValue::Object(PyMap::new());
    let gate = build_group_map("", SHIPPED_MAP, None, &empty, &mut |_| {}).unwrap();
    assert!(gate.is_empty());
}

/// The start-up line `group-gate: static group mappings: {…}` prints
/// Python's dict repr of the shipped map.
#[test]
fn shipped_static_map_repr() {
    let doc = vectors();
    let shipped = doc["static_maps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "shipped")
        .unwrap();
    let map: StaticMap = load_static_map(SHIPPED_MAP, None, &mut |_| {}).unwrap();
    assert_eq!(map.py_repr(), shipped["repr"].as_str().unwrap());
    assert_eq!(map.get("people"), Some("*"));
    assert_eq!(map.len(), 16);
}

/// A map.conf that exists but can't be opened: Python raises
/// PermissionError (uncaught); Rust returns MapUnreadable (deny).
#[test]
fn unreadable_map_is_an_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch();
    let path = dir.join("map.conf");
    std::fs::write(&path, b"a=b\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read(&path).is_ok(); // root reads it anyway
    let got = load_static_map(path.to_str().unwrap(), None, &mut |_| {});
    if readable {
        assert_eq!(got.unwrap().get("a"), Some("b"));
    } else {
        let err = got.unwrap_err();
        assert!(matches!(err, PolicyError::MapUnreadable { .. }));
        assert!(
            err.to_string().starts_with("cannot read map file '"),
            "{err}"
        );
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let got = load_static_map("/nonexistent/map.conf", Some("a=b"), &mut |_| {}).unwrap();
    assert_eq!(got.get("a"), Some("b"));
}

#[test]
fn constants_and_deny_users() {
    assert_eq!(DENY_GROUP, "__portcullis_deny__");
    assert_eq!(RESERVED_GROUP, DENY_GROUP);
    assert_eq!(ANY_SIGNED_IN, "*");
    let deny: BTreeSet<String> = ["portcullis-hub".to_string()].into();
    assert!(is_deny_user(&deny, "Portcullis-Hub"));
    assert!(!is_deny_user(&deny, "alice"));
    assert!(valid_label("a") && !valid_label("a\n") && !valid_label("A"));
    assert!(!valid_hostname("example.com\n"));
}
