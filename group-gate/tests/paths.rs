//! paths.rs against the oracle's vectors (tests/vectors/paths.json) and
//! the path-only cases of PathGroupsTest / PathFragmentTest
//! (tests/test_group_gate.py).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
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

fn sha256_hex(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn pair(v: &Value) -> [bool; 2] {
    let a = v.as_array().unwrap();
    assert_eq!(a.len(), 2, "{v}");
    [a[0].as_bool().unwrap(), a[1].as_bool().unwrap()]
}

/// The recorded `signin` answers that contract §4's new-UI Sign-in paths
/// (plan 11 Task 2) flip, hand-written in `signin_new_ui_flips.json`:
/// raw → (was, now). Each is allow-side only (false → true, never back).
fn signin_flips() -> std::collections::BTreeMap<String, ([bool; 2], [bool; 2])> {
    let f: Value = serde_json::from_str(include_str!("vectors/signin_new_ui_flips.json")).unwrap();
    assert_eq!(
        f["ruling"].as_str().unwrap(),
        "contract §4 new-UI Sign-in paths, plan 11 Task 2"
    );
    let mut out = std::collections::BTreeMap::new();
    for flip in f["flips"].as_array().unwrap() {
        let raw = flip["raw"].as_str().unwrap().to_string();
        let (was, now) = (pair(&flip["was"]), pair(&flip["now"]));
        assert_ne!(was, now, "{raw:?}: not a flip");
        for i in 0..2 {
            assert!(
                was[i] == now[i] || (!was[i] && now[i]),
                "{raw:?}: deny-side flip {was:?} -> {now:?}"
            );
        }
        assert!(
            out.insert(raw.clone(), (was, now)).is_none(),
            "{raw:?} twice"
        );
    }
    out
}

#[test]
fn paths_vectors() {
    // The fixed vectors are never edited or regenerated.
    assert_eq!(
        sha256_hex(include_bytes!("vectors/paths.json")),
        "7b3035ac5bcd5a8c13b17494bb736dbf5f4103766cb11ec3bba4b75da7c71b32"
    );
    let flips = signin_flips();
    let mut flipped = std::collections::BTreeSet::new();
    let mut differ = Vec::new();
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
            let recorded = pair(&case["signin"]);
            let want = match flips.get(raw) {
                Some((was, now)) => {
                    assert_eq!(recorded, *was, "{group}: flip {raw:?}: recorded pair");
                    flipped.insert(raw.to_string());
                    *now
                }
                None => recorded,
            };
            let got =
                [false, true].map(|imp| signin_path("example.com", "people.example.com", raw, imp));
            if got != want {
                differ.push(format!(
                    "{group}: signin {raw:?} recorded {recorded:?} want {want:?} got {got:?}"
                ));
            }
        }
    }
    assert!(
        differ.is_empty(),
        "{} differ:\n{}",
        differ.len(),
        differ.join("\n")
    );
    let listed: std::collections::BTreeSet<String> = flips.keys().cloned().collect();
    assert_eq!(flipped, listed, "every listed flip is in paths.json");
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

/// PathGroupsTest._enc: every character percent-encoded `times` times.
fn enc(s: &str, times: usize) -> String {
    let mut out: String = s.chars().map(|c| format!("%{:02x}", c as u32)).collect();
    for _ in 1..times {
        out = out.replace('%', "%25");
    }
    out
}

fn admin_only(rules: &[(String, String)], uri: &str) -> bool {
    needs(rules, uri) == Some(vec!["admin_vw".to_string()])
}

/// #164's PathGroupsTest cases, path part: refusals after the repeated
/// decode and the candidates cut at '?' / '#'.
#[test]
fn pr164_refusals_and_cut_candidates() {
    let rules = admin_rules();
    let n = normalize_path_candidates;
    let refused = |uri: &str| n(uri).is_err();
    // test_still_encoded_after_repeated_decoding_refused
    let dots5 = enc("..", 5);
    assert_eq!(dots5, "%252525252e%252525252e");
    for bad in [
        format!("/static/{dots5}/api/directory"),
        format!("/x/{dots5}/admin"),
    ] {
        assert_eq!(n(&bad), Err(PathError::StillEncoded), "{bad}");
    }
    let people = |p: &str| signin_path("example.com", "people.example.com", p, false);
    assert!(!people(&format!("/static/{dots5}/api/directory")));
    assert!(people("/static/app.js"));
    // test_four_times_encoded_dots_still_resolved
    let dots4 = enc("..", 4);
    assert_eq!(dots4, "%2525252e%2525252e");
    assert!(n(&format!("/x/{dots4}/admin"))
        .unwrap()
        .contains(&"/admin".to_string()));
    assert!(admin_only(&rules, &format!("/x/{dots4}/admin")));
    assert!(!people(&format!("/static/{dots4}/api/directory")));
    // test_delimiter_or_del_from_repeated_decoding_refused
    for bad in [
        "/admin%2523",
        "/admin%253f",
        "/admin%253F",
        "/admin%253fx=1",
        "/admin%257f",
        "/admin%25253f",
        "/a%3Fb%25253f",
    ] {
        assert_eq!(n(bad), Err(PathError::DelimiterRepeated), "{bad}");
    }
    // test_normal_query_and_encoded_question_mark_unaffected
    assert_eq!(n("/files/a?x=1&y=%253f").unwrap(), ["/files/a"]);
    assert_eq!(n("/admin?q=%2523").unwrap()[0], "/admin");
    assert_eq!(needs(&rules, "/x?next=%252e%252e%2fadmin"), Some(vec![]));
    assert!(admin_only(&rules, "/admin?x=1"));
    assert_eq!(n("/files/what%3F.txt").unwrap()[0], "/files/what?.txt");
    assert!(n("/files/what%3F%2520now.txt")
        .unwrap()
        .contains(&"/files/what? now.txt".to_string()));
    assert_eq!(needs(&rules, "/files/what%3F.txt"), Some(vec![]));
    assert_eq!(
        needs(&rules, "/remote.php/dav/files/u/what%3F.txt"),
        Some(vec![])
    );
    // test_once_encoded_question_mark_cut_candidate
    assert_eq!(n("/admin%3Fx").unwrap(), ["/admin?x", "/admin"]);
    for uri in [
        "/admin%3F",
        "/admin%3f",
        "/admin%3Fx",
        "/admin%3F/..",
        "/admin%3F/../x",
        "/admin%3F%2e%2e",
        "/admin%3Fx=1?y=2",
        "/admin;p%3Fx",
        "/admin%5C%3Fx",
        "/x/../admin%3F",
        "/admin%3F%2523",
    ] {
        let got = needs(&rules, uri);
        assert!(
            got.as_ref()
                .is_none_or(|g| g.contains(&"admin_vw".to_string())),
            "{uri}: {got:?}"
        );
    }
    for uri in ["/admin%3F", "/admin%3Fx", "/admin%3F/.."] {
        assert!(admin_only(&rules, uri), "{uri}");
    }
    for uri in ["/admin%23", "/admin%3F%23x", "/admin%23%3F"] {
        assert!(refused(uri), "{uri}");
    }
    assert_eq!(needs(&rules, "/files/a%3Fb/c.txt"), Some(vec![]));
    // test_cut_candidate_keeps_signin_and_vpn_paths (signin part)
    assert!(people("/static/what%3F.js"));
    assert!(!people("/signin%3F"));
    assert!(!people("/static%3F/x"));
    // test_invalid_utf8_from_repeated_decoding_refused
    assert_eq!(n("/x/%c0%ae%c0%ae/admin"), Err(PathError::NotUtf8));
    for bad in [
        "/x/%25c0%25ae%25c0%25ae/admin",
        "/x/%2525c0%2525ae/admin",
        "/a%25ff",
    ] {
        assert_eq!(n(bad), Err(PathError::NotUtf8Repeated), "{bad}");
    }
    assert!(n("/caf%25C3%25A9")
        .unwrap()
        .contains(&"/caf\u{e9}".to_string()));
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

/// The new UI's Sign-in paths (contract §4 "Sign-in paths of the new UI",
/// plan 11 Task 2): exact, after the same normalising, every candidate.
const NEW_UI_EXACT: [&str; 7] = [
    "/signin/",
    "/signin/index.txt",
    "/signin/__next._tree.txt",
    "/signin/__next.signin.__PAGE__.txt",
    "/theme-init.js",
    "/freshauth-callback.js",
    "/api/session",
];

/// The new UI's Stop page, only on a live impersonation.
const NEW_UI_STOP: [&str; 4] = [
    "/impersonation/stop/",
    "/impersonation/stop/index.txt",
    "/impersonation/stop/__next._tree.txt",
    "/impersonation/stop/__next.impersonation.stop.__PAGE__.txt",
];

fn on_people(p: &str, imp: bool) -> bool {
    signin_path("example.com", "people.example.com", p, imp)
}

#[test]
fn new_ui_signin_paths_exact_after_normalising() {
    for p in NEW_UI_EXACT.iter().copied().chain([
        "/_next/static/chunks/a.js",
        "/_next/static/css/x.css",
        "/./signin/",
        "/signin/?code=a&state=b",
        "/api/session?x",
    ]) {
        for imp in [false, true] {
            assert!(on_people(p, imp), "{p:?} impersonated={imp}");
        }
    }
    // An encoded separator.
    assert!(!on_people("/signin%2F", false));
    assert!(!on_people("/signin%2F", true));
}

#[test]
fn new_ui_signin_paths_refused() {
    for p in [
        "/signin/x",
        "/signin/index.html",
        "/signin/__next.people.__PAGE__.txt",
        "/people/__next._tree.txt",
        "/__next._tree.txt",
        "/index.txt",
        "/",
        "/_next/static",
        "/_next/static/",
        "/_next/data/x.json",
        "/_next/static/../api/directory",
        "/_next/static/%2e%2e/api/directory",
        "/_next/static/x%2Fy",
        "/_next/static\\x",
        "/api/session/x",
        "/api/sessions",
        "/theme-init.js/x",
        "/freshauth-callback.jsx",
    ] {
        for imp in [false, true] {
            assert!(!on_people(p, imp), "{p:?} impersonated={imp}");
        }
    }
    for host in ["hub.example.com", "example.com"] {
        for p in NEW_UI_EXACT
            .iter()
            .chain(NEW_UI_STOP.iter())
            .copied()
            .chain(["/_next/static/chunks/a.js"])
        {
            for imp in [false, true] {
                assert!(
                    !signin_path("example.com", host, p, imp),
                    "{host} {p:?} impersonated={imp}"
                );
            }
        }
    }
}

#[test]
fn new_ui_imp_signin_paths() {
    for p in NEW_UI_STOP {
        assert!(!on_people(p, false), "{p:?}");
        assert!(on_people(p, true), "{p:?}");
    }
    assert!(!on_people("/impersonation/stop/x", false));
    assert!(!on_people("/impersonation/stop/x", true));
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
