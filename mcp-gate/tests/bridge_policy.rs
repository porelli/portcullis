#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

//! internal/bridge policy (Task 16): policy_test.go's tests and the
//! oracle's policy / filter_tools / call_decision / url_elicitation
//! vectors (internal/bridge/oracle_bridge_test.go).

mod common;

use common::{load_obj, str_list, Mismatches};
use serde_json::Value;

use mcp_gate::bridge::policy::{
    self, call_decision, call_decision_raw, filter_tools, url_elicitation_allowed, CallDecision,
    Policy,
};
use mcp_gate::canon;
use mcp_gate::mcpsdk::protocol::{Tool, ToolAnnotations, ToolAnnotationsFields};

fn opt_list(v: &Value) -> Vec<String> {
    if v.is_null() {
        Vec::new()
    } else {
        str_list(v)
    }
}

struct Pol {
    mode: String,
    writes: Vec<String>,
    confirm: Vec<String>,
    never: Vec<String>,
}

impl Pol {
    fn of(v: &Value) -> Pol {
        Pol {
            mode: v["mode"].as_str().unwrap().to_string(),
            writes: opt_list(&v["writes"]),
            confirm: opt_list(&v["confirm"]),
            never: opt_list(&v["never"]),
        }
    }

    fn new(mode: &str, writes: &[&str], confirm: &[&str], never: &[&str]) -> Pol {
        let s = |x: &[&str]| x.iter().map(|s| s.to_string()).collect();
        Pol {
            mode: mode.to_string(),
            writes: s(writes),
            confirm: s(confirm),
            never: s(never),
        }
    }

    fn p(&self) -> Policy<'_> {
        Policy {
            mode: &self.mode,
            writes: &self.writes,
            confirm: &self.confirm,
            never: &self.never,
        }
    }
}

fn dec(d: CallDecision) -> String {
    let tf = |b: bool| if b { "T" } else { "F" };
    format!("{} {} {}", tf(d.allow), tf(d.confirm), d.reason)
}

fn ann(s: &str) -> Option<ToolAnnotations> {
    let f = |d: Option<bool>, ro: bool| {
        Some(ToolAnnotations(ToolAnnotationsFields {
            destructive_hint: d,
            read_only_hint: ro,
            ..ToolAnnotationsFields::default()
        }))
    };
    match s {
        "" => None,
        "none" => f(None, false),
        "true" => f(Some(true), true),
        "false" => f(Some(false), false),
        _ => panic!("ann {s}"),
    }
}

fn tool(name: &str) -> Option<Tool> {
    Some(Tool {
        name: name.to_string(),
        ..Tool::default()
    })
}

#[test]
fn policy_vectors() {
    let v = load_obj("oracle/policy.json");
    let mut m = Mismatches::default();
    for c in v["valid_tool_name"].as_array().unwrap() {
        m.checked();
        let name = c["name"].as_str().unwrap();
        let want = c["want"].as_bool().unwrap();
        if policy::valid_tool_name(name) != want {
            m.add(format!("valid_tool_name({name:?}) != {want}"));
        }
    }
    for c in v["match"].as_array().unwrap() {
        m.checked();
        let (p, t, me) = (
            c["pattern"].as_str().unwrap(),
            c["tool"].as_str().unwrap(),
            c["method"].as_str().unwrap(),
        );
        let want = c["want"].as_bool().unwrap();
        if policy::matches(p, t, me) != want {
            m.add(format!("matches({p:?}, {t:?}, {me:?}) != {want}"));
        }
    }
    m.finish("policy");
}

#[test]
fn filter_tools_vectors() {
    let v = load_obj("oracle/filter_tools.json");
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().unwrap() {
        m.checked();
        let pol = Pol::of(&c["policy"]);
        // A null list: Go's nil slice.
        let tools: Vec<Option<Tool>> = c["tools"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|t| t.as_str().and_then(tool))
            .collect();
        let got: Vec<String> = filter_tools(&pol.p(), &tools)
            .iter()
            .map(|t| t.name.clone())
            .collect();
        let want = opt_list(&c["want"]);
        if got != want {
            m.add(format!("{c}: got {got:?}"));
        }
    }
    m.finish("filter_tools");
}

#[test]
fn call_decision_vectors() {
    let v = load_obj("oracle/call_decision.json");
    let pols: Vec<Pol> = v["policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(Pol::of)
        .collect();
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().unwrap() {
        m.checked();
        let pol = &pols[c["p"].as_u64().unwrap() as usize];
        let t = c["tool"].as_str().unwrap();
        let raw: Vec<u8> = match (c.get("args_hex"), c.get("args")) {
            (Some(h), _) => hex::decode(h.as_str().unwrap()).unwrap(),
            (None, Some(a)) => a.as_str().unwrap().as_bytes().to_vec(),
            (None, None) => Vec::new(),
        };
        let a = ann(c.get("ann").and_then(Value::as_str).unwrap_or(""));
        let got = dec(call_decision_raw(&pol.p(), t, &raw, a.as_ref()));
        if got != c["raw"].as_str().unwrap() {
            m.add(format!("raw {c}: got {got}"));
        }
        let want_canon = c["canon"].as_str().unwrap();
        match canon::arguments(&raw) {
            Ok(ca) => {
                let got = dec(call_decision(&pol.p(), t, &ca, a.as_ref()));
                if got != want_canon {
                    m.add(format!("canon {c}: got {got}"));
                }
            }
            Err(_) if want_canon.is_empty() => {}
            Err(_) => m.add(format!("canon {c}: refused")),
        }
    }
    m.finish("call_decision");
}

#[test]
fn url_elicitation_vectors() {
    let v = load_obj("oracle/url_elicitation.json");
    let mut m = Mismatches::default();
    for c in v["cases"].as_array().unwrap() {
        m.checked();
        let hosts = opt_list(&c["hosts"]);
        let md = c["main_domain"].as_str().unwrap();
        let want = c["want"].as_bool().unwrap();
        if c.get("url_hex").is_some() {
            // Invalid UTF-8: a Rust &str can't carry it, and Go refuses
            // it (urlElicitationAllowed's ValidString).
            if want {
                m.add(format!("{c}: Go allowed invalid UTF-8"));
            }
            continue;
        }
        let u = c["url"].as_str().unwrap();
        if url_elicitation_allowed(&hosts, md, u) != want {
            m.add(format!("{c}: != {want}"));
        }
    }
    m.finish("url_elicitation");
}

// ---- policy_test.go

#[test]
fn test_match() {
    for (p, t, me, want) in [
        ("create_*", "create_issue", "", true),
        ("create_*", "CREATE_Issue", "", true),
        ("CREATE_*", "create_issue", "", true),
        ("*_write", "repo_write", "", true),
        ("*_write", "repo_writer", "", false),
        ("*", "anything", "", true),
        ("delete_*", "undelete_x", "", false),
        ("a*b*c", "aXXbYYc", "", true),
        ("a*b*c", "aXXcYYb", "", false),
        ("repo_write:delete", "repo_write", "delete", true),
        ("repo_write:delete", "repo_write", "DELETE", true),
        ("repo_write:delete", "repo_write", "read", false),
        ("repo_write:delete", "repo_write", "", false),
        ("repo_write:delete", "repo_read", "delete", false),
        ("list_issues", "list_issues", "", true),
        ("list_issues", "list_issue", "", false),
        ("merge_*", "MERGE_pr", "", true),
        ("delete_*", "delete_\u{212a}", "", true),
    ] {
        assert_eq!(
            policy::matches(p, t, me),
            want,
            "matches({p:?}, {t:?}, {me:?})"
        );
    }
}

fn names(tools: &[&Tool]) -> String {
    tools
        .iter()
        .map(|t| t.name.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

fn call(
    p: &Pol,
    tool: &str,
    args: &str,
    a: Option<&ToolAnnotations>,
) -> (bool, bool, &'static str) {
    let d = call_decision_raw(&p.p(), tool, args.as_bytes(), a);
    (d.allow, d.confirm, d.reason)
}

#[test]
fn test_tool_filter() {
    let writes = ["*_write", "create_*"];
    let never = ["drop_*", "repo_write:delete"];
    let ro_ann = || {
        Some(ToolAnnotations(ToolAnnotationsFields {
            read_only_hint: true,
            ..ToolAnnotationsFields::default()
        }))
    };
    let mut tools = vec![
        tool("list_issues"),
        tool("create_issue"),
        tool("repo_write"),
        tool("Create_Label"),
        tool("drop_db"),
        tool("bad:name"),
        tool(""),
        None,
        tool("get_file"),
        tool("update_write"),
    ];
    tools[8].as_mut().unwrap().annotations = ro_ann();
    tools[9].as_mut().unwrap().annotations = ro_ann();
    let ro = Pol::new("read_only", &writes, &[], &never);
    let rw = Pol::new("read_write", &writes, &[], &never);
    assert_eq!(
        names(&filter_tools(&ro.p(), &tools)),
        "list_issues,get_file"
    );
    assert_eq!(
        names(&filter_tools(&rw.p(), &tools)),
        "list_issues,create_issue,repo_write,Create_Label,get_file,update_write"
    );
    let a65 = format!(r#"{{"method":"{}"}}"#, "a".repeat(65));
    let a64 = format!(r#"{{"method":"{}"}}"#, "a".repeat(64));
    let long = "a".repeat(129);
    for (p, t, args, allow, confirm, reason) in [
        (&ro, "list_issues", "{}", true, false, "allow"),
        (&ro, "list_issues", "", true, false, "allow"),
        (&ro, "list_issues", "null", true, false, "allow"),
        (&ro, "create_issue", "{}", false, false, "read_only"),
        (&ro, "CREATE_ISSUE", "{}", false, false, "read_only"),
        (&rw, "create_issue", "{}", true, false, "allow"),
        (&rw, "drop_db", "{}", false, false, "never"),
        (&ro, "drop_db", "{}", false, false, "never"),
        (
            &rw,
            "repo_write",
            r#"{"method":"delete"}"#,
            false,
            false,
            "never",
        ),
        (
            &rw,
            "repo_write",
            r#"{"method":"DeLeTe"}"#,
            false,
            false,
            "never",
        ),
        (
            &rw,
            "repo_write",
            r#"{"method":"read"}"#,
            true,
            false,
            "allow",
        ),
        (&rw, "repo_write", "{}", true, false, "allow"),
        (
            &rw,
            "repo_write",
            r#"{"Method":"delete"}"#,
            false,
            false,
            "never",
        ),
        (
            &rw,
            "repo_write",
            r#"{"METHOD":"delete"}"#,
            false,
            false,
            "never",
        ),
        (
            &rw,
            "repo_write",
            r#"{"method":["delete"]}"#,
            false,
            false,
            "never",
        ),
        (
            &rw,
            "repo_write",
            r#"{"method":null}"#,
            false,
            false,
            "never",
        ),
        (
            &rw,
            "repo_write",
            r#"{"method":"read","method":"delete"}"#,
            false,
            false,
            "bad_arguments",
        ),
        (
            &rw,
            "repo_write",
            r#"{"method":"read","Method":"delete"}"#,
            false,
            false,
            "bad_arguments",
        ),
        (
            &rw,
            "list_issues",
            r#"{"a":{"b":1,"b":2}}"#,
            false,
            false,
            "bad_arguments",
        ),
        (&rw, "list_issues", "[1]", false, false, "bad_arguments"),
        (&rw, "list_issues", r#""x""#, false, false, "bad_arguments"),
        (
            &rw,
            "list_issues",
            r#"{"a":1} {}"#,
            false,
            false,
            "bad_arguments",
        ),
        (&rw, "bad:name", "{}", false, false, "bad_tool"),
        (&rw, "", "{}", false, false, "bad_tool"),
        (&rw, long.as_str(), "{}", false, false, "bad_tool"),
        (&rw, "repo_write", r#"{"method":""}"#, false, false, "never"),
        (
            &rw,
            "repo_write",
            r#"{"method":"read "}"#,
            false,
            false,
            "never",
        ),
        (
            &rw,
            "repo_write",
            r#"{"method":"de\u006cete\n"}"#,
            false,
            false,
            "never",
        ),
        (
            &rw,
            "repo_write",
            r#"{"method":"réad"}"#,
            false,
            false,
            "never",
        ),
        (&rw, "repo_write", a65.as_str(), false, false, "never"),
        (&rw, "repo_write", a64.as_str(), true, false, "allow"),
        (
            &rw,
            "repo_write",
            r#"{"method":"read.v2-x_y"}"#,
            true,
            false,
            "allow",
        ),
    ] {
        assert_eq!(
            call(p, t, args, None),
            (allow, confirm, reason),
            "{} {t} {args}",
            p.mode
        );
    }
    // Invalid UTF-8 inside a string.
    let d = call_decision_raw(&rw.p(), "list_issues", b"{\"a\":\"\xff\"}", None);
    assert_eq!((d.allow, d.reason), (false, "bad_arguments"));
}

#[test]
fn test_star_method_matches_missing() {
    let res = Pol::new("read_write", &[], &[], &["x:*"]);
    for args in [
        "{}",
        "",
        "null",
        r#"{"method":""}"#,
        r#"{"method":"get"}"#,
        r#"{"other":1}"#,
    ] {
        let (allow, _, reason) = call(&res, "x", args, None);
        assert!(!allow && reason == "never", "x:* against {args}: {reason}");
    }
    assert!(policy::matches("x:*", "x", "") && policy::matches("x:*", "X", ""));
    assert!(!policy::matches("x:get", "x", ""));
    assert!(call(&res, "y", "{}", None).0);
}

#[test]
fn test_annotation_adds_confirm_never_removes() {
    let a = |d: Option<bool>, ro: bool| {
        ToolAnnotations(ToolAnnotationsFields {
            destructive_hint: d,
            read_only_hint: ro,
            ..ToolAnnotationsFields::default()
        })
    };
    let res = Pol::new(
        "read_write",
        &["*_write"],
        &["delete_*", "repo_write:delete"],
        &[],
    );
    let ro = Pol::new("read_only", &["*_write"], &["delete_*"], &[]);
    let no_ro = a(Some(false), true);
    let yes = a(Some(true), false);
    let yes_ro = a(Some(true), true);
    let empty = a(None, false);
    let ro_only = a(None, true);
    for (p, t, args, an, want) in [
        (&res, "delete_repo", "{}", None, (true, true, "confirm")),
        (
            &res,
            "DELETE_repo",
            "{}",
            Some(&no_ro),
            (true, true, "confirm"),
        ),
        (
            &res,
            "repo_write",
            r#"{"method":"delete"}"#,
            None,
            (true, true, "confirm"),
        ),
        (
            &res,
            "repo_write",
            r#"{"Method":7}"#,
            None,
            (true, true, "confirm"),
        ),
        (
            &res,
            "repo_write",
            r#"{"method":"read"}"#,
            None,
            (true, false, "allow"),
        ),
        (&res, "wipe", "{}", Some(&yes), (true, true, "destructive")),
        (
            &res,
            "wipe",
            "{}",
            Some(&yes_ro),
            (true, true, "destructive"),
        ),
        (&res, "wipe", "{}", Some(&empty), (true, false, "allow")),
        (&res, "wipe", "{}", None, (true, false, "allow")),
        (
            &ro,
            "repo_write",
            "{}",
            Some(&ro_only),
            (false, false, "read_only"),
        ),
    ] {
        assert_eq!(call(p, t, args, an), want, "{t} {args}");
    }
    let mut w = tool("repo_write");
    w.as_mut().unwrap().annotations = Some(a(None, true));
    assert_eq!(names(&filter_tools(&ro.p(), &[w])), "");
}

#[test]
fn test_url_elicitation_hosts() {
    let hosts = vec![
        "gitea.example.com".to_string(),
        "git.example.org".to_string(),
    ];
    for (u, want) in [
        ("https://gitea.example.com/x", true),
        ("https://GITEA.example.com/x?y=1", true),
        ("https://git.example.org/", true),
        ("https://gitea.example.com:443/x", true),
        ("https://people.example.com/confirm", true),
        ("https://auth.example.com/realms/x", false),
        ("https://hub.example.com/", false),
        ("https://mcp.example.com/mcp", false),
        ("https://evil.example/", false),
        ("http://gitea.example.com/x", false),
        ("https://gitea.example.com:8443/x", false),
        ("https://user@gitea.example.com/x", false),
        ("https://gitea.example.com.evil.io/x", false),
        ("https://gitea.example.com./x", false),
        ("javascript:alert(1)", false),
        ("", false),
        ("//gitea.example.com/x", false),
        ("https://gitea.example.com\\@evil/x", false),
    ] {
        assert_eq!(
            url_elicitation_allowed(&hosts, "example.com", u),
            want,
            "{u:?}"
        );
    }
}
