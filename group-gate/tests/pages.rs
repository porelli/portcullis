//! pages.rs against the oracle's vectors (tests/vectors/pages.json):
//! every page group-gate.py renders, as the UTF-8 bytes its handler
//! writes, plus the CSP values, urlsplit / _safe_url (and the code points
//! it refuses), IPv6 validity and the NFKC netloc table. Pages and the
//! banner / site bar / sign-out form fragments are compared by what they
//! show (`common::html_view`'s projection), the CSP values by ruling 4's
//! rule 2 (Plan 10a Task 1, the user's rulings of 2026-12-22).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::b64decode;
use common::html_view::{compare_csp, project, projection_diff, style_hash};
use group_gate::impersonation::ImpSession;
use group_gate::pages::{
    app_name, form_action, html_escape, methods_html, portal_csp, render_banner,
    render_certificate_page, render_deny_page, render_ended_page, render_needs_page, render_portal,
    render_signed_out_page, render_signin_unavailable_page, render_signout_page, render_site_bar,
    render_stepup_page, render_vpn_page, safe_url, signed_out_csp, signin_csp, signout_csp,
    signout_form, svg_url, PageError, ARCH_SVG, FAVICON_LINK, FAVICON_SVG, GATE_SVG, MARK_HTML,
    MARK_SVG, PORTAL_CSS, SIGNED_OUT_CSS, SIGNIN_CSS,
};
use group_gate::policy::load_portal_apps;
use group_gate::pyipaddress::is_ipv6_address;
use group_gate::pyjson::{py_json_loads, PyMap, PyValue};
use group_gate::pyurl::{urlsplit, NFKC_NETLOC};
use group_gate::rules::{validate_rule, Method, MethodSet};
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::LazyLock;

static VECTORS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("vectors/pages.json")).unwrap());

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

/// assert_eq on bytes, with the first differing 200 bytes shown.
fn same_bytes(got: &[u8], want: &[u8], what: &str) {
    if got == want {
        return;
    }
    let at = got
        .iter()
        .zip(want)
        .position(|(a, b)| a != b)
        .unwrap_or(got.len().min(want.len()));
    let from = at.saturating_sub(40);
    let show = |b: &[u8]| {
        String::from_utf8_lossy(&b[from.min(b.len())..(at + 160).min(b.len())]).into_owned()
    };
    panic!(
        "{what}: bytes differ at {at} (got {} bytes, want {})\n  got:  {:?}\n  want: {:?}",
        got.len(),
        want.len(),
        show(got),
        show(want)
    );
}

/// Two pages show the same (Plan 10a Task 1: compared by projection, the
/// user's ruling of 2026-12-22).
fn same_page(got: &[u8], want: &[u8], what: &str) {
    let g = project(got).unwrap_or_else(|e| panic!("{what}: Rust page {e}"));
    let w = project(want).unwrap_or_else(|e| panic!("{what}: Python page {e}"));
    if let Some(d) = projection_diff(&g, &w) {
        panic!("{what}: the page shows something else: {d}");
    }
}

/// Two fragments (banner, site bar, sign-out form) show the same: their
/// projections inside `<body>…</body>`.
fn same_fragment(got: &str, want: &str, what: &str) {
    same_page(
        format!("<body>{got}</body>").as_bytes(),
        format!("<body>{want}</body>").as_bytes(),
        what,
    );
}

/// Rule 2 (ruling 4): the live CSP is the recorded one with its style hash
/// replaced by the live pages' (until Task 2: the recorded hash itself).
fn same_csp(got: &str, want: &str, what: &str) {
    let hash = style_hash(want).unwrap_or_else(|e| panic!("{what}: {e}"));
    if let Err(e) = compare_csp(want, got, hash) {
        panic!("{what}: {e}");
    }
}

/// Compare a page result with the oracle's {"b64"} / {"error"}.
fn check_page(got: Result<String, PageError>, want: &Value, what: &str) {
    if let Some(b) = want.get("b64") {
        let page = got.unwrap_or_else(|e| panic!("{what}: Rust raised {e}, Python rendered"));
        same_page(page.as_bytes(), &b64decode(s(b)), what);
    } else if let Some(e) = want.get("error") {
        match got {
            Err(err) => assert_eq!(err.to_string(), s(e), "{what}"),
            Ok(_) => panic!("{what}: Python raised {}, Rust rendered", s(e)),
        }
    } else if let Some(text) = want.get("str") {
        assert_eq!(
            got.unwrap_or_else(|e| panic!("{what}: Rust raised {e}")),
            s(text),
            "{what}"
        );
    } else {
        panic!("{what}: unknown expectation {want}");
    }
}

fn methods(v: &Value) -> MethodSet {
    v.as_array()
        .unwrap()
        .iter()
        .map(|m| Method::from_id(s(m)).unwrap())
        .collect()
}

fn method_list(v: &Value) -> Vec<Method> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|m| Method::from_id(s(m)).unwrap())
        .collect()
}

fn session(v: &Value) -> ImpSession {
    ImpSession {
        id: s(&v["id"]).to_string(),
        admin: s(&v["admin"]).to_string(),
        target: s(&v["target"]).to_string(),
        reason: s(&v["reason"]).to_string(),
        until: v["until"].as_f64().unwrap(),
        ended: None,
    }
}

fn apps_of(text: &str) -> Option<Vec<PyMap>> {
    match py_json_loads(text).unwrap() {
        PyValue::Null => None,
        PyValue::Array(items) => Some(
            items
                .into_iter()
                .map(|a| match a {
                    PyValue::Object(m) => m,
                    other => panic!("not an app: {other:?}"),
                })
                .collect(),
        ),
        other => panic!("not an app list: {other:?}"),
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| s(x).to_string())
        .collect()
}

/// The login theme's images (keycloak/themes/portcullis), which the gate's
/// pages inline: the same drawing on both sides of a sign-in.
const THEME_IMG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../keycloak/themes/portcullis/login/resources/img"
);

/// Python's `test_arch_and_gate_are_the_theme_copies`: ARCH_SVG / GATE_SVG
/// are the theme's files byte for byte, so an edit to either side fails
/// here until the other is copied.
#[test]
fn arch_and_gate_are_the_theme_copies() {
    for (name, svg) in [
        ("portcullis-arch.svg", ARCH_SVG),
        ("portcullis-gate.svg", GATE_SVG),
    ] {
        let file = std::fs::read(format!("{THEME_IMG}/{name}")).unwrap();
        assert_eq!(
            svg.as_bytes(),
            file.as_slice(),
            "{name}: group-gate's copy differs from the login theme's"
        );
    }
}

#[test]
fn constants_and_csp_match_python() {
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        let c = &d["constants"];
        assert_eq!(*FAVICON_LINK, s(&c["favicon_link"]));
        assert_eq!(*MARK_HTML, s(&c["mark_html"]));
        same_bytes(
            PORTAL_CSS.as_bytes(),
            s(&c["portal_css"]).as_bytes(),
            "PORTAL_CSS",
        );
        same_bytes(
            SIGNIN_CSS.as_bytes(),
            s(&c["signin_css"]).as_bytes(),
            "SIGNIN_CSS",
        );
        same_bytes(
            SIGNED_OUT_CSS.as_bytes(),
            s(&c["signed_out_css"]).as_bytes(),
            "SIGNED_OUT_CSS",
        );
        same_csp(
            &portal_csp(domain),
            s(&c["portal_csp"]),
            &format!("portal_csp({domain:?})"),
        );
        same_csp(&signin_csp(), s(&c["signin_csp"]), "signin_csp");
        same_csp(
            &signout_csp(domain),
            s(&c["signout_csp"]),
            &format!("signout_csp({domain:?})"),
        );
        same_csp(&signed_out_csp(), s(&c["signed_out_csp"]), "signed_out_csp");
        assert_eq!(form_action(domain), s(&c["form_action"]));
        assert_eq!(svg_url(ARCH_SVG), s(&c["arch_url"]));
        assert_eq!(svg_url(GATE_SVG), s(&c["gate_url"]));
        let hashes = &c["style_sha256"];
        assert!(portal_csp(domain).contains(&format!("'sha256-{}'", s(&hashes["PORTAL_CSS"]))));
        assert!(signin_csp().contains(&format!("'sha256-{}'", s(&hashes["SIGNIN_CSS"]))));
        assert!(signed_out_csp().contains(&format!("'sha256-{}'", s(&hashes["SIGNED_OUT_CSS"]))));
    }
    // The four SVG sources are byte copies (their data: URLs pin them).
    let svgs: Vec<&Value> = VECTORS["svg_url"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .take(4)
        .collect();
    for (svg, case) in [FAVICON_SVG, MARK_SVG, GATE_SVG, ARCH_SVG]
        .into_iter()
        .zip(svgs)
    {
        assert_eq!(svg, s(&case[0]));
    }
}

#[test]
fn pages_escape_hostile_input() {
    for case in VECTORS["escape"].as_array().unwrap() {
        assert_eq!(html_escape(s(&case[0])), s(&case[1]));
    }
    for case in VECTORS["svg_url"].as_array().unwrap() {
        assert_eq!(svg_url(s(&case[0])), s(&case[1]));
    }
    // No hostile value ever leaves a raw `<`, `"` or `'` in a page.
    let hostile = "<script>\"'&\u{202e}";
    let page = render_portal(
        hostile,
        &BTreeSet::new(),
        Some(&[]),
        "example.com",
        &[],
        "",
        false,
    )
    .unwrap();
    assert!(!page.contains("<script>"));
    assert!(page.contains("&lt;script&gt;&quot;&#x27;&amp;\u{202e}"));
    let page = render_ended_page(hostile, hostile);
    assert!(!page.contains("<script>") && !page.contains("\"'&"));
    let page = render_stepup_page(hostile, "passkey", "\"><b>", "", false).unwrap();
    assert!(!page.contains("<script>") && page.contains("href=\"&quot;&gt;&lt;b&gt;\""));
}

#[test]
fn urlsplit_ipv6_and_nfkc_match_python() {
    for case in VECTORS["urlsplit"].as_array().unwrap() {
        let u = s(&case[0]);
        match (urlsplit(u), &case[1]) {
            (Err(_), Value::Null) => {}
            (Ok(p), want) if !want.is_null() => {
                assert_eq!(p.scheme, s(&want["scheme"]), "{u:?}");
                assert_eq!(p.netloc, s(&want["netloc"]), "{u:?}");
                assert_eq!(p.username(), want["username"].as_str(), "{u:?}");
                assert_eq!(p.hostname().as_deref(), want["hostname"].as_str(), "{u:?}");
            }
            (got, want) => panic!("{u:?}: Rust {got:?}, Python {want}"),
        }
    }
    for case in VECTORS["ipv6"].as_array().unwrap() {
        assert_eq!(
            is_ipv6_address(s(&case[0])),
            case[1].as_bool().unwrap(),
            "{:?}",
            case[0]
        );
    }
    let table: Vec<u32> = VECTORS["nfkc_netloc_chars"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| u32::try_from(c.as_u64().unwrap()).unwrap())
        .collect();
    assert_eq!(table, NFKC_NETLOC, "Unicode {}", VECTORS["unidata_version"]);
}

#[test]
fn safe_url_matches_python() {
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for case in d["safe_url"].as_array().unwrap() {
            let u = PyValue::from_serde(&case["url"]).unwrap();
            let got = safe_url(Some(&u), domain, &strings(&case["domains"]));
            // Python's _safe_url never raises (PR #166 catches urlsplit's ValueError).
            check_page(
                Ok(got),
                &case["out"],
                &format!("_safe_url({}) on {domain:?}", case["url"]),
            );
        }
    }
}

// SafeUrlTest (tests/test_group_gate.py, PR #166), on example.com with
// the enrolled domain team-b.test.

fn safe(u: &str) -> String {
    safe_url(
        Some(&PyValue::String(u.to_string())),
        "example.com",
        &["team-b.test".to_string()],
    )
}

#[test]
fn safe_url_ordinary_urls_kept_unchanged() {
    for u in [
        "https://wiki.example.com/",
        "https://example.com",
        "https://example.com/",
        "https://WIKI.Example.COM/Path?q=1#frag",
        "HTTPS://wiki.example.com/",
        "https://a.b.example.com:8443/x/%2e%2e/y?next=https://evil.org/#@evil.org",
        "https://wiki.example.com:443/",
        "https://wiki.example.com:65535/",
        "https://xn--e1afmkfd.example.com/",
        "https://app.team-b.test/",
        "https://team-b.test/x",
    ] {
        assert_eq!(safe(u), u, "{u:?}");
    }
}

#[test]
fn safe_url_backslash_refused() {
    for u in [
        "https://evil.example\\.example.com/",
        "https://evil.org\\.example.com/",
        "https://wiki.example.com\\@evil.org/",
        "https://wiki.example.com/\\evil.org",
        "https:\\\\wiki.example.com/",
        "https:/\\wiki.example.com/",
    ] {
        assert_eq!(safe(u), "", "{u:?}");
    }
}

#[test]
fn safe_url_controls_and_whitespace_refused() {
    let chars: Vec<char> = (0u8..0x20)
        .map(char::from)
        .chain([
            '\x7f', ' ', '\u{a0}', '\u{85}', '\u{1680}', '\u{2000}', '\u{2028}', '\u{2029}',
            '\u{202f}', '\u{205f}', '\u{3000}',
        ])
        .collect();
    for c in chars {
        for u in [
            format!("https://evil.org{c}.example.com/"),
            format!("https://wiki.example.com{c}/"),
            format!("{c}https://wiki.example.com/"),
            format!("https://wiki.example.com/{c}"),
            format!("https:/{c}/wiki.example.com/"),
            format!("https://wiki.example.com/x{c}"),
        ] {
            assert_eq!(safe(&u), "", "{u:?}");
        }
    }
}

#[test]
fn safe_url_non_ascii_and_encoded_hosts_refused() {
    for u in [
        "https://wiki.example\u{ff0e}com/",
        "https://wiki\u{3002}example.com/",
        "https://evil.org\u{ff3c}.example.com/",
        "https://evil.org\u{ff0f}.example.com/",
        "https://evil.org\u{ff20}wiki.example.com/",
        "https://\u{ff57}iki.example.com/",
        "https://wiki.exampl\u{e9}.com/",
        "https://wi\u{ad}ki.example.com/",
        "https://wi\u{200b}ki.example.com/",
        "https://evil.org%5C.example.com/",
        "https://evil.org%5c.example.com/",
        "https://evil.org%2F.example.com/",
        "https://evil%2Eorg.example.com/",
        "https://wiki.example%2Ecom/",
        "https://evil.org%40wiki.example.com/",
        "https://wiki.example.com%3A443/",
        "https://%77iki.example.com/",
    ] {
        assert_eq!(safe(u), "", "{u:?}");
    }
}

#[test]
fn safe_url_authority_tricks_refused() {
    for u in [
        "https://user@wiki.example.com/",
        "https://user:pw@wiki.example.com/",
        "https://@wiki.example.com/",
        "https://example.com@evil.org/",
        "https://[::1]/",
        "https://[::1].example.com/",
        "https://x[::1].example.com/",
        "https://wiki.example.com]/",
        "https://wiki.example.com[/",
        "https://wiki.example.com:/",
        "https://wiki.example.com:65536/",
        "https://wiki.example.com::443/",
        "https://wiki.example.com:+443/",
        "https://wiki.example.com./",
        "https://wiki..example.com/",
        "https://.wiki.example.com/",
        "https://_wiki.example.com/",
        "https://example.com.evil.org/",
        "https://evilexample.com/",
        "https:wiki.example.com/",
        "https:/wiki.example.com/",
        "https:///wiki.example.com/",
        "//wiki.example.com/",
        "http://wiki.example.com/",
        "javascript:alert(1)//wiki.example.com/",
        "https://evil.org#@wiki.example.com/",
        "https://evil.org?@wiki.example.com/",
        "https://evil.org/.example.com",
    ] {
        assert_eq!(safe(u), "", "{u:?}");
    }
    let team = ["team-b.test".to_string()];
    assert_eq!(safe_url(None, "example.com", &team), "");
    assert_eq!(
        safe_url(Some(&PyValue::Int("7".to_string())), "example.com", &team),
        ""
    );
}

/// Every code point `_safe_url` refuses after a kept URL (`\`, C0, DEL,
/// `str.isspace()`), over the whole code-point range.
#[test]
fn safe_url_refused_chars_match_python() {
    let probe = s(&VECTORS["safe_url_probe"]);
    let want: Vec<u32> = VECTORS["safe_url_refused_chars"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| u32::try_from(c.as_u64().unwrap()).unwrap())
        .collect();
    let domain = s(&VECTORS["domains"][0]["domain"]);
    assert_eq!(domain, "example.com");
    let got: Vec<u32> = (0..0x11_0000u32)
        .filter_map(char::from_u32)
        .filter(|&c| {
            let u = PyValue::String(format!("{probe}{c}"));
            safe_url(Some(&u), domain, &[]).is_empty()
        })
        .map(u32::from)
        .collect();
    assert_eq!(got, want);
}

#[test]
fn pages_byte_identical() {
    let mut count = 0usize;
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for c in d["portal"].as_array().unwrap() {
            let apps = apps_of(s(&c["apps"]));
            let groups: BTreeSet<String> = strings(&c["groups"]).into_iter().collect();
            let got = render_portal(
                s(&c["user"]),
                &groups,
                apps.as_deref(),
                domain,
                &strings(&c["domains"]),
                s(&c["banner"]),
                c["impersonated"].as_bool().unwrap(),
            );
            check_page(
                got,
                &c["page"],
                &format!("render_portal on {domain:?}: {}", s(&c["apps"])),
            );
            count += 1;
        }
        for c in d["banner"].as_array().unwrap() {
            let got = render_banner(&session(&c["rec"]), c["now"].as_f64().unwrap(), domain);
            same_fragment(&got, s(&c["html"]), &format!("render_banner({})", c["rec"]));
            count += 1;
        }
        for c in d["needs"].as_array().unwrap() {
            let node = py_json_loads(s(&c["node"])).unwrap();
            let rule = validate_rule(&node, MethodSet::ALL).unwrap();
            let set_up = (!c["set_up"].is_null()).then(|| methods(&c["set_up"]));
            let imp = (!c["impersonated"].is_null()).then(|| session(&c["impersonated"]));
            let got = render_needs_page(
                s(&c["app"]),
                methods(&c["have"]),
                &rule,
                set_up,
                c["add_stronger"].as_bool().unwrap(),
                domain,
                imp.as_ref(),
                c["now"].as_f64().unwrap(),
            );
            check_page(Ok(got), &c["page"], &format!("render_needs_page {c}"));
            count += 1;
        }
        for c in d["stepup"].as_array().unwrap() {
            let got = render_stepup_page(
                s(&c["app"]),
                s(&c["method"]),
                s(&c["url"]),
                s(&c["banner"]),
                c["after_setup"].as_bool().unwrap(),
            );
            check_page(
                got,
                &c["page"],
                &format!("render_stepup_page {}", c["method"]),
            );
            count += 1;
        }
        for c in d["certificate"].as_array().unwrap() {
            let got = render_certificate_page(s(&c["app"]), s(&c["method"]), s(&c["banner"]));
            check_page(
                got,
                &c["page"],
                &format!("render_certificate_page {}", c["method"]),
            );
            count += 1;
        }
        for c in d["ended"].as_array().unwrap() {
            check_page(
                Ok(render_ended_page(s(&c["person"]), domain)),
                &c["page"],
                "render_ended_page",
            );
            count += 1;
        }
        for c in d["signout"].as_array().unwrap() {
            let got = render_signout_page(domain, c["refused"].as_bool().unwrap());
            check_page(Ok(got), &c["page"], "render_signout_page");
            count += 1;
        }
        for c in d["signin_unavailable"].as_array().unwrap() {
            check_page(
                Ok(render_signin_unavailable_page(domain)),
                &c["page"],
                "signin_unavailable",
            );
            count += 1;
        }
        for c in d["signed_out"].as_array().unwrap() {
            check_page(
                Ok(render_signed_out_page(domain)),
                &c["page"],
                "render_signed_out_page",
            );
            count += 1;
        }
        for c in d["vpn"].as_array().unwrap() {
            check_page(
                Ok(render_vpn_page(s(&c["text"]))),
                &c["page"],
                "render_vpn_page",
            );
            count += 1;
        }
        for c in d["methods_html"].as_array().unwrap() {
            let got = methods_html(&method_list(&c["methods"]), c["bold"].as_bool().unwrap());
            assert_eq!(got, s(&c["html"]));
            count += 1;
        }
        for c in d["site_bar"].as_array().unwrap() {
            let got = render_site_bar(
                s(&c["user"]),
                domain,
                c["admin"].as_bool().unwrap(),
                c["impersonated"].as_bool().unwrap(),
                s(&c["current"]),
            );
            same_fragment(&got, s(&c["html"]), &format!("render_site_bar {c}"));
            count += 1;
        }
        for c in d["signout_form"].as_array().unwrap() {
            let got = signout_form(domain, s(&c["label"]), s(&c["id"]), s(&c["cls"]));
            same_fragment(&got, s(&c["html"]), &format!("signout_form {c}"));
            count += 1;
        }
        for c in d["deny"].as_array().unwrap() {
            let got = render_deny_page(s(&c["title"]), s(&c["body"]), s(&c["banner"]));
            check_page(Ok(got), &c["page"], "_deny body");
            count += 1;
        }
    }
    assert!(count > 2000, "{count} pages");
}

#[test]
fn app_name_matches_python() {
    let dir = std::env::temp_dir().join(format!("gg-t11-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("portal-apps.json");
    let path_s = path.to_str().unwrap();
    let d = &VECTORS["domains"][0];
    let mut last: Option<String> = None;
    let mut apps = (None, Vec::new());
    for c in d["app_name"].as_array().unwrap() {
        let doc = c["doc"].as_str().map(str::to_string);
        if doc != last {
            match &doc {
                Some(text) => std::fs::write(&path, text).unwrap(),
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
            apps = load_portal_apps(path_s).unwrap();
            last = doc;
        }
        let got = app_name(apps.0.as_deref(), s(&c["host"]));
        check_page(
            got,
            &c["name"],
            &format!("app_name({}) of {:?}", c["host"], last),
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
