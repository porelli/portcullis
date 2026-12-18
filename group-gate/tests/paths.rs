//! paths.rs against the oracle's vectors (tests/vectors/paths.json) and
//! the path-only cases of PathGroupsTest / PathFragmentTest
//! (tests/test_group_gate.py).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use group_gate::paths::{
    normalize_path_candidates, normalize_prefix, path_rules_for, py_unquote, required_path_groups,
    resolve_dot_segments, signin_path, DecodeErrors, PathError,
};
use group_gate::policy::validate_policy_doc;
use group_gate::pyjson::py_json_loads;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/paths.json")).unwrap()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

fn rule_set(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r[0].as_str().unwrap().to_string(),
                r[1].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn paths_vectors() {
    let v = vectors();
    let rule_sets: Vec<Vec<(String, String)>> = v["rule_sets"]
        .as_array()
        .unwrap()
        .iter()
        .map(rule_set)
        .collect();
    let mut total = 0usize;
    for (group, cases) in v["paths"].as_object().unwrap() {
        for case in cases.as_array().unwrap() {
            total += 1;
            let raw = case["raw"].as_str().unwrap();
            let got = normalize_path_candidates(raw);
            match case.get("error") {
                Some(err) => {
                    let e = got.expect_err(&format!("{group}: {raw:?} should fail"));
                    assert_eq!(e.to_string(), err.as_str().unwrap(), "{group}: {raw:?}");
                }
                None => {
                    let c = got.unwrap_or_else(|e| panic!("{group}: {raw:?}: {e}"));
                    assert_eq!(c, strings(&case["candidates"]), "{group}: {raw:?}");
                    for (rs, want) in rule_sets.iter().zip(case["required"].as_array().unwrap()) {
                        assert_eq!(
                            required_path_groups(rs, &c),
                            strings(want),
                            "{group}: {raw:?} rules {rs:?}"
                        );
                    }
                }
            }
            let signin = case["signin"].as_array().unwrap();
            for (imp, want) in [false, true].iter().zip(signin) {
                assert_eq!(
                    signin_path("example.com", "people.example.com", raw, *imp),
                    want.as_bool().unwrap(),
                    "{group}: signin {raw:?} impersonated={imp}"
                );
            }
        }
    }
    assert!(total > 7500, "{total}");
}

#[test]
fn path_rules_vectors() {
    let v = vectors();
    let mut checked = 0usize;
    for case in v["path_rules"].as_array().unwrap() {
        let text = case["doc"].as_str().unwrap();
        let doc = py_json_loads(text).unwrap();
        let validated = validate_policy_doc(&doc, "example.com");
        if !case["valid"].as_bool().unwrap() {
            assert_eq!(
                validated.unwrap_err(),
                case["refused"].as_str().unwrap(),
                "{text}"
            );
            continue;
        }
        let policy = validated.unwrap_or_else(|e| panic!("{text}: {e}"));
        for h in case["hosts"].as_array().unwrap() {
            let host = h["host"].as_str().unwrap();
            let mut log = Vec::new();
            let got = path_rules_for(&policy, host, &mut |l| log.push(l));
            match h.get("error") {
                Some(err) => assert_eq!(
                    got.unwrap_err().to_string(),
                    err.as_str().unwrap(),
                    "{host} {text}"
                ),
                None => assert_eq!(got.unwrap(), rule_set(&h["rules"]), "{host} {text}"),
            }
            assert_eq!(log, strings(&h["log"]), "{host} {text}");
            checked += 1;
        }
    }
    assert!(checked > 3000, "{checked}");
}

/// PathGroupsTest.test_normalisation.
#[test]
fn normalisation() {
    let n = |s: &str| normalize_path_candidates(s);
    assert_eq!(n("/a//b/./c/../d?x=/admin").unwrap()[0], "/a/b/d");
    for bad in ["/a#frag", "/a?x=1#frag", "/a%23b"] {
        assert!(n(bad).is_err(), "{bad}");
    }
    assert_eq!(n("/%61dmin").unwrap()[0], "/admin");
    assert_eq!(n("").unwrap()[0], "/");
    assert_eq!(n("/x/..").unwrap()[0], "/");
    assert_eq!(n("/../../admin").unwrap()[0], "/admin");
    assert_eq!(n("http://h/admin?q").unwrap()[0], "/admin");
    assert!(n("http://h/admin\n").is_err()); // absolute-form keeps its "\n"
    assert!(n("/%2561dmin").unwrap().contains(&"/admin".to_string()));
    assert!(n("/admin;jsessionid=1/x")
        .unwrap()
        .contains(&"/admin/x".to_string()));
    assert!(n("/x\\..\\admin").unwrap().contains(&"/admin".to_string()));
    assert_eq!(n("/foo/..%2fadmin").unwrap()[0], "/admin");
    for bad in [
        "/a%00", "/a%252fb", "/a%255Cb", "/a%2500", "/%0a", "/%ff", "/a\x00b",
    ] {
        assert!(n(bad).is_err(), "{bad}");
    }
}

/// PathGroupsTest.test_prefix_segment_boundary_and_longest_wins.
#[test]
fn prefix_segment_boundary_and_longest_wins() {
    let rules = vec![
        ("/admin".to_string(), "a".to_string()),
        ("/admin/super".to_string(), "s".to_string()),
    ];
    let req = |p: &str| required_path_groups(&rules, &[p.to_string()]);
    assert_eq!(req("/admin"), ["a"]);
    assert_eq!(req("/admin/x"), ["a"]);
    assert!(req("/administrator").is_empty());
    assert_eq!(req("/admin/super/x"), ["s"]);
    assert_eq!(
        required_path_groups(
            &[("/".to_string(), "root".to_string())],
            &["/anything".to_string()]
        ),
        ["root"]
    );
}

/// The ADMIN_RULES rules, after path_rules_for.
fn admin_rules() -> Vec<(String, String)> {
    [
        ("/admin", "admin_vw"),
        ("/admin/super", "super_vw"),
        ("/api/admin", "admin_vw"),
    ]
    .iter()
    .map(|(p, g)| (p.to_string(), g.to_string()))
    .collect()
}

/// The groups a request needs on top of the host's, or None = denied
/// outright (PathError).
fn needs(rules: &[(String, String)], uri: &str) -> Option<Vec<String>> {
    normalize_path_candidates(uri)
        .ok()
        .map(|c| required_path_groups(rules, &c))
}

/// PathGroupsTest.test_group_required_in_addition_to_subdomain_group and
/// test_bypass_attempts_denied, path part: what the path adds.
#[test]
fn group_required_and_bypass_attempts() {
    let rules = admin_rules();
    assert_eq!(needs(&rules, "/"), Some(vec![]));
    assert_eq!(needs(&rules, "/administrator"), Some(vec![]));
    assert_eq!(needs(&rules, "/admin"), Some(vec!["admin_vw".to_string()]));
    assert_eq!(
        needs(&rules, "/admin/super/x"),
        Some(vec!["super_vw".to_string()])
    );
    assert_eq!(
        needs(&rules, "/api/admin/users"),
        Some(vec!["admin_vw".to_string()])
    );
    for uri in [
        "/admin/../admin",
        "//admin",
        "/./admin",
        "/x/../admin/",
        "/%61dmin",
        "/%2561dmin",
        "/Admin",
        "/ADMIN/x",
        "/admin?",
        "/admin#x",
        "/admin;x=1",
        "/foo/..%2fadmin",
        "/admin%2f",
        "/%2e%2e/admin",
        "/.%2e/admin",
        "/x\\..\\admin",
        "/admin%00",
        "admin",
        "/api//admin/x",
    ] {
        // users_vw alone: denied when the path errors or needs admin_vw.
        let n = needs(&rules, uri);
        assert!(
            n.as_ref()
                .is_none_or(|g| g.contains(&"admin_vw".to_string())),
            "{uri}: {n:?}"
        );
    }
    // test_missing_uri_is_root
    assert_eq!(needs(&rules, ""), Some(vec![]));
}

/// PathFragmentTest.test_hash_denied_on_path_rules.
#[test]
fn hash_denied_on_path_rules() {
    let rules = vec![("/admin".to_string(), "admin_x".to_string())];
    for uri in ["/x#/admin", "/x%23/../admin", "/admin%23"] {
        let n = needs(&rules, uri);
        assert!(n.as_ref().is_none_or(|g| !g.is_empty()), "{uri}: {n:?}");
    }
    assert_eq!(
        normalize_path_candidates("/x#/admin"),
        Err(PathError::Fragment)
    );
    assert_eq!(needs(&rules, "/x?a=1"), Some(vec![]));
}

/// PathGroupsTest.test_malformed_rules_fail_closed (path_rules_for's
/// part; a non-object `path_groups` is refused by validate_policy_doc) and
/// test_core_subdomains_ignore_hub_path_rules.
#[test]
fn malformed_rules_and_core_hosts() {
    let doc_with = |pg: &str| {
        let text = format!(
            r#"{{"version": 7, "methods": ["security_key"], "templates": {{"t": {{"op": "any", "items": ["security_key"]}}}},
               "default": "t", "hosts": {{}}, "core": {{}}, "people": {{}}, "add_stronger": false,
               "vpn": {{"hosts": {{}}, "server_mode": false, "admin_only": false, "public_enrol": true, "devices_file": "vpn.json"}},
               "groups": {{"vw.example.com": "users_vw"}}, "path_groups": {pg}}}"#
        );
        validate_policy_doc(&py_json_loads(&text).unwrap(), "example.com")
    };
    assert!(doc_with("[]").is_err());
    for pg in [
        r#"{"vw.example.com": {"prefix": "/a"}}"#,
        r#"{"vw.example.com": [{"prefix": "admin", "group": "g"}]}"#,
        r#"{"vw.example.com": [{"prefix": "/a", "group": ""}]}"#,
        r#"{"vw.example.com": ["x"]}"#,
        r#"{"vw.example.com": [{"prefix": "/a/../b", "group": "g"}]}"#,
        r#"{"vw.example.com": [{"prefix": "/%61", "group": "g"}]}"#,
    ] {
        let policy = doc_with(pg).unwrap_or_else(|e| panic!("{pg}: {e}"));
        assert!(
            path_rules_for(&policy, "vw.example.com", &mut |_| {}).is_err(),
            "{pg}"
        );
    }
    let policy = doc_with(r#"{"hub.example.com": [{"prefix": "/", "group": "nobody"}]}"#).unwrap();
    let mut log = Vec::new();
    assert_eq!(
        path_rules_for(&policy, "hub.example.com", &mut |l| log.push(l)).unwrap(),
        vec![]
    );
    assert_eq!(
        log,
        ["group-gate: ignoring policy-file path_groups for core host 'hub.example.com'"]
    );
}

#[test]
fn signin_needs_the_people_host_and_a_domain() {
    assert!(signin_path(
        "example.com",
        "people.example.com",
        "/signin",
        false
    ));
    assert!(!signin_path(
        "example.com",
        "hub.example.com",
        "/signin",
        false
    ));
    assert!(!signin_path("", "people.", "/signin", false));
    assert!(!signin_path(
        "bad_domain",
        "people.bad_domain",
        "/signin",
        false
    ));
    assert!(!signin_path(
        "example.com",
        "people.example.com",
        "/static/x%2f..",
        false
    ));
    assert!(!signin_path(
        "example.com",
        "people.example.com",
        "/static/x\\y",
        false
    ));
    assert!(!signin_path(
        "example.com",
        "people.example.com",
        "/impersonation/stop",
        false
    ));
    assert!(signin_path(
        "example.com",
        "people.example.com",
        "/impersonation/stop",
        true
    ));
}

#[test]
fn unquote_details() {
    let s = |x: &str| py_unquote(x, DecodeErrors::Replace).unwrap();
    assert_eq!(s("abc"), "abc");
    assert_eq!(s("%41%4a%4A"), "AJJ");
    assert_eq!(s("%"), "%");
    assert_eq!(s("%4"), "%4");
    assert_eq!(s("%zz%41"), "%zzA");
    assert_eq!(s("%%41"), "%A");
    assert_eq!(s("%c3%a9"), "\u{e9}");
    assert_eq!(s("%c3\u{e9}%a9"), "\u{fffd}\u{e9}\u{fffd}");
    assert_eq!(s("%c0%ae"), "\u{fffd}\u{fffd}");
    assert_eq!(s("%e0%80%ae"), "\u{fffd}\u{fffd}\u{fffd}");
    assert_eq!(s("%ed%a0%80"), "\u{fffd}\u{fffd}\u{fffd}");
    assert_eq!(s("%f0%9f%98"), "\u{fffd}");
    assert_eq!(s("%f4%90%80%80"), "\u{fffd}\u{fffd}\u{fffd}\u{fffd}");
    assert!(py_unquote("%c0%ae", DecodeErrors::Strict).is_err());
    assert_eq!(
        py_unquote("\u{ff0e}%2e", DecodeErrors::Strict).unwrap(),
        "\u{ff0e}."
    );
    assert_eq!(resolve_dot_segments("/a/b/.."), "/a/");
    assert_eq!(resolve_dot_segments("/"), "/");
    assert_eq!(resolve_dot_segments("/.."), "/");
    assert_eq!(normalize_prefix(" /admin/ "), "/admin");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("//a//"), "/a");
}
