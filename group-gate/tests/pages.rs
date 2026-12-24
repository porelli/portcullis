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
use common::html_view::{compare_csp, project, projection_diff, BRAND};
use group_gate::impersonation::ImpSession;
use group_gate::pages::{
    app_name, b64encode, deny_tone, form_action, html_escape, impersonation_stop_url, methods_html,
    page_style_hash, portal_csp, render_banner, render_certificate_page, render_deny_page,
    render_ended_page, render_needs_page, render_portal, render_signed_out_page,
    render_signin_unavailable_page, render_signout_page, render_site_bar, render_stepup_page,
    render_vpn_page, safe_url, signed_out_csp, signin_csp, signout_csp, signout_form, PageError,
    Tone, FAVICON_LINK, MARK_HTML, MARK_SVG, PAGE_CSS,
};
use group_gate::policy::load_portal_apps;
use group_gate::pyipaddress::is_ipv6_address;
use group_gate::pyjson::{py_json_loads, PyMap, PyValue};
use group_gate::pyurl::{urlsplit, NFKC_NETLOC};
use group_gate::rules::{validate_rule, Method, MethodSet};
use scraper::{Html, Selector};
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

/// Rule 2 (ruling 4): the live CSP is the recorded one (whose one style
/// hash is one of the three old sheets') with that hash replaced by the
/// live pages' one hash, `PAGE_CSS`'s (Task 2). `compare_csp` refuses a
/// recorded value without exactly one old style hash.
fn same_csp(got: &str, want: &str, what: &str) {
    let live = format!("sha256-{}", page_style_hash());
    if let Err(e) = compare_csp(want, got, &live) {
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

#[test]
fn constants_and_csp_match_python() {
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        let c = &d["constants"];
        assert_eq!(*FAVICON_LINK, s(&c["favicon_link"]));
        // The mark's wrapper is the recorded one; its drawing now takes its
        // colours from PAGE_CSS (Plan 10a Task 3): the same paths, classes
        // for fills (pages.rs `mark_and_icons_take_their_colours_from_the_sheet`).
        let recorded = s(&c["mark_html"]);
        let wrap = "<span class=\"pc-mark\" aria-hidden=\"true\">";
        assert!(recorded.starts_with(&format!("{wrap}<svg ")));
        assert_eq!(*MARK_HTML, format!("{wrap}{}</span>", MARK_SVG.trim()));
        for path in recorded.split("d=\"").skip(1) {
            let d = path.split('"').next().unwrap();
            assert!(
                MARK_SVG.contains(&format!("d=\"{d}\"")),
                "the mark lost {d:?}"
            );
        }
        // The recorded sheets (`portal_css`, `signin_css`, `signed_out_css`)
        // are gone: every page inlines PAGE_CSS (Plan 10a Task 2,
        // `one_style_hash_for_every_page`); the CSPs are checked by
        // `csp_form_actions_unchanged`.
        assert_eq!(form_action(domain), s(&c["form_action"]));
    }
}

/// The page kinds drawn in the shared style: every page (Plan 10a Task 3:
/// the sign-in pages; Task 4 the portal; Task 5 deny and vpn).
const RESTYLED: &[&str] = &[
    "certificate",
    "deny",
    "ended",
    "needs",
    "portal",
    "signed_out",
    "signin_unavailable",
    "signout",
    "stepup",
    "vpn",
];

/// Every metric reason handler.rs denies with (`_deny`'s `reason`).
const DENY_REASONS: &[&str] = &[
    "group",
    "path_group",
    "reserved_group",
    "revoked_cert",
    "public_guard",
    "unauthenticated",
    "no_user",
    "service_account",
    "claims_unreadable",
    "policy_error",
    "attributes_unreadable",
    "app_unavailable",
    "host",
    "path_invalid",
    "revocation_unavailable",
];

/// The reason a vector deny case `i` is rendered with: the cases cycle
/// through `DENY_REASONS`, so every tone and icon is drawn.
fn deny_reason(i: usize) -> &'static str {
    DENY_REASONS[i % DENY_REASONS.len()]
}

/// One page rendered from the vectors.
struct VectorPage {
    kind: &'static str,
    domain: String,
    page: String,
    /// The HTML the caller handed in (a recorded banner, the deny body):
    /// Python's markup, not the page function's.
    foreign: Vec<String>,
}

/// Every page `pages_show_the_same` renders from the vectors; the cases
/// where Python raised (Rust's `Err`) are left out.
fn vector_pages() -> Vec<VectorPage> {
    let mut out = Vec::new();
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        let mut push = |kind: &'static str, page: Result<String, PageError>, foreign: &[&str]| {
            if let Ok(page) = page {
                out.push(VectorPage {
                    kind,
                    domain: domain.to_string(),
                    page,
                    foreign: foreign
                        .iter()
                        .filter(|f| !f.is_empty())
                        .map(|f| f.to_string())
                        .collect(),
                });
            }
        };
        for c in d["portal"].as_array().unwrap() {
            let apps = apps_of(s(&c["apps"]));
            let groups: BTreeSet<String> = strings(&c["groups"]).into_iter().collect();
            push(
                "portal",
                render_portal(
                    s(&c["user"]),
                    &groups,
                    apps.as_deref(),
                    domain,
                    &strings(&c["domains"]),
                    s(&c["banner"]),
                    c["impersonated"].as_bool().unwrap(),
                ),
                &[s(&c["banner"])],
            );
        }
        for c in d["needs"].as_array().unwrap() {
            let node = py_json_loads(s(&c["node"])).unwrap();
            let rule = validate_rule(&node, MethodSet::ALL).unwrap();
            let set_up = (!c["set_up"].is_null()).then(|| methods(&c["set_up"]));
            let imp = (!c["impersonated"].is_null()).then(|| session(&c["impersonated"]));
            push(
                "needs",
                Ok(render_needs_page(
                    s(&c["app"]),
                    methods(&c["have"]),
                    &rule,
                    set_up,
                    c["add_stronger"].as_bool().unwrap(),
                    domain,
                    imp.as_ref(),
                    c["now"].as_f64().unwrap(),
                )),
                &[],
            );
        }
        for c in d["stepup"].as_array().unwrap() {
            push(
                "stepup",
                render_stepup_page(
                    s(&c["app"]),
                    s(&c["method"]),
                    s(&c["url"]),
                    s(&c["banner"]),
                    c["after_setup"].as_bool().unwrap(),
                    domain,
                ),
                &[s(&c["banner"])],
            );
        }
        for c in d["certificate"].as_array().unwrap() {
            push(
                "certificate",
                render_certificate_page(s(&c["app"]), s(&c["method"]), s(&c["banner"]), domain),
                &[s(&c["banner"])],
            );
        }
        for c in d["ended"].as_array().unwrap() {
            push("ended", Ok(render_ended_page(s(&c["person"]), domain)), &[]);
        }
        for c in d["signout"].as_array().unwrap() {
            let refused = c["refused"].as_bool().unwrap();
            push("signout", Ok(render_signout_page(domain, refused)), &[]);
        }
        for _ in d["signin_unavailable"].as_array().unwrap() {
            push(
                "signin_unavailable",
                Ok(render_signin_unavailable_page(domain)),
                &[],
            );
        }
        for _ in d["signed_out"].as_array().unwrap() {
            push("signed_out", Ok(render_signed_out_page(domain)), &[]);
        }
        for c in d["vpn"].as_array().unwrap() {
            push("vpn", Ok(render_vpn_page(s(&c["text"]), domain)), &[]);
        }
        for (i, c) in d["deny"].as_array().unwrap().iter().enumerate() {
            push(
                "deny",
                Ok(render_deny_page(
                    s(&c["title"]),
                    s(&c["body"]),
                    s(&c["banner"]),
                    domain,
                    deny_reason(i),
                )),
                &[s(&c["body"]), s(&c["banner"])],
            );
        }
    }
    out
}

/// The page's own markup: `page` without the HTML its caller handed in.
fn own_markup(p: &VectorPage) -> String {
    p.foreign
        .iter()
        .fold(p.page.clone(), |page, f| page.replace(f.as_str(), ""))
}

/// Plan 10a Task 3: every restyled page is a whole document in the shared
/// style: doctype and `lang`, a viewport, both colour schemes, a title,
/// one sheet and the brand bar.
#[test]
fn every_page_is_a_full_document() {
    let viewport = Selector::parse("head meta[name=viewport]").unwrap();
    let scheme = Selector::parse("head meta[name=color-scheme]").unwrap();
    let title = Selector::parse("head title").unwrap();
    let bar = Selector::parse("body header.pc-top").unwrap();
    // The projection skips the bar's brand (html_view's BRAND): exactly
    // one, the bar's, and no `.pc-brand` anywhere else.
    let bar_brand = Selector::parse(BRAND[0]).unwrap();
    let any_brand = Selector::parse(".pc-brand").unwrap();
    let mut kinds: BTreeSet<&str> = BTreeSet::new();
    for p in vector_pages() {
        if !RESTYLED.contains(&p.kind) {
            continue;
        }
        let what = format!("{} on {:?}", p.kind, p.domain);
        assert!(
            p.page.starts_with("<!doctype html><html lang=\"en\">"),
            "{what}: {}",
            p.page.chars().take(80).collect::<String>()
        );
        let doc = Html::parse_document(&p.page);
        assert_eq!(doc.select(&viewport).count(), 1, "{what}: viewport");
        let schemes: Vec<_> = doc
            .select(&scheme)
            .map(|m| m.value().attr("content").unwrap_or(""))
            .collect();
        assert_eq!(schemes, ["dark light"], "{what}: color-scheme");
        let titles: Vec<String> = doc.select(&title).map(|t| t.text().collect()).collect();
        assert_eq!(titles.len(), 1, "{what}: {titles:?}");
        assert!(!titles[0].trim().is_empty(), "{what}: an empty title");
        assert_eq!(p.page.matches("<style").count(), 1, "{what}: <style>");
        assert_eq!(doc.select(&bar).count(), 1, "{what}: header.pc-top");
        assert_eq!(doc.select(&bar_brand).count(), 1, "{what}: the bar's brand");
        assert_eq!(doc.select(&any_brand).count(), 1, "{what}: .pc-brand");
        kinds.insert(p.kind);
    }
    let want: BTreeSet<&str> = RESTYLED.iter().copied().collect();
    assert_eq!(kinds, want, "restyled kinds rendered");
}

/// What makes `page` not script-free (None: nothing). The projection
/// doesn't see these, so they are refused here (Plan 10a Task 1's review):
/// `<script`, `<base`, a `javascript:` URL (a URL-bearing attribute's
/// value, read as a browser does: leading whitespace and C0 controls
/// dropped, tabs and newlines removed, any case; the same words as text
/// are only text), a `<meta http-equiv=refresh>`, an `on…`, `style`,
/// `formaction`, `formmethod`, `form` or `target` attribute (no page uses
/// `form=` / `target=`: a control tied to another form or a link opened
/// elsewhere would move behind the projection's back).
fn script_problem(page: &str) -> Option<String> {
    const BAD_ATTRS: &[&str] = &["style", "formaction", "formmethod", "form", "target"];
    // `xlink:href` needs no entry: it is `href` in scraper's attribute
    // names (the local name).
    const URL_ATTRS: &[&str] = &["href", "src", "action", "formaction"];
    let low = page.to_ascii_lowercase();
    for bad in ["<script", "<base"] {
        if low.contains(bad) {
            return Some(format!("contains {bad:?}"));
        }
    }
    let doc = Html::parse_document(page);
    let all = Selector::parse("*").unwrap();
    for el in doc.select(&all) {
        let v = el.value();
        for (name, value) in v.attrs() {
            let n = name.to_ascii_lowercase();
            if n.starts_with("on") || BAD_ATTRS.contains(&n.as_str()) {
                return Some(format!("<{}> has {name}={value:?}", v.name()));
            }
            if URL_ATTRS.contains(&n.as_str()) {
                let url: String = value
                    .trim_start_matches(|c: char| c <= ' ')
                    .chars()
                    .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
                    .collect();
                if url.to_ascii_lowercase().starts_with("javascript:") {
                    return Some(format!("<{}> has {name}={value:?}", v.name()));
                }
            }
        }
        let refresh = v
            .attr("http-equiv")
            .is_some_and(|h| h.trim().eq_ignore_ascii_case("refresh"));
        if v.name() == "base" || (v.name() == "meta" && refresh) {
            return Some(format!("a <{}> element", v.name()));
        }
    }
    None
}

/// Plan 10a Task 3: no page the gate renders from the vectors carries a
/// script, an event handler, a `javascript:` URL, an inline style or
/// anything that redirects a page or a form behind the projection's back.
#[test]
fn gate_pages_are_script_free() {
    let pages = vector_pages();
    assert!(pages.len() > 1000, "{} pages", pages.len());
    for p in &pages {
        if let Some(problem) = script_problem(&p.page) {
            panic!("{} on {:?}: {problem}", p.kind, p.domain);
        }
    }
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for c in d["banner"].as_array().unwrap() {
            let got = render_banner(&session(&c["rec"]), c["now"].as_f64().unwrap(), domain);
            assert_eq!(script_problem(&got), None, "render_banner({})", c["rec"]);
        }
        for c in d["site_bar"].as_array().unwrap() {
            assert_eq!(
                script_problem(&site_bar_of(c, domain)),
                None,
                "site bar {c}"
            );
        }
    }
    // The checker itself.
    for bad in [
        "<p onclick=\"x()\">",
        "<p ONMOUSEOVER=x>",
        "<p style=\"color:red\">",
        "<SCRIPT>",
        "<a href=\"JavaScript:x\">",
        "<a href=\" JavaScript:x\">",
        "<a href=\"\u{1}java\tscript:x\">",
        "<form action=\"javascript:x\"></form>",
        "<img src=\"JAVASCRIPT:x\">",
        "<base href=\"https://evil.org/\">",
        "<meta http-equiv=\"Refresh\" content=\"0;url=https://evil.org/\">",
        "<form><button formaction=\"https://evil.org/\">x</button></form>",
        "<form><button formmethod=\"get\">x</button></form>",
        "<button form=\"other\">x</button>",
        "<a href=\"https://example.com/\" target=\"_blank\">x</a>",
        "<svg><a xlink:href=\"javascript:x\"><text>x</text></a></svg>",
    ] {
        assert!(script_problem(bad).is_some(), "{bad}");
    }
    assert_eq!(script_problem("<p class=\"pc-sub\">on, style</p>"), None);
    // The vectors' hostile names (e.g. the ended page's person
    // `javascript:alert(1)`) are escaped text: words, not a URL.
    assert_eq!(
        script_problem("<p>Your session as javascript:alert(1) has ended.</p>"),
        None
    );
    assert_eq!(
        script_problem("<a href=\"https://x/?q=javascript:1\">x</a>"),
        None
    );
}

/// The markup the shared style replaced: today's portal classes and the
/// old sign-in sheet's `.btn`, `.container`, `.muted`, `.portcullis-sub`.
const OLD_CLASSES: &[&str] = &[
    "pn-link",
    "pn-current",
    "pn-bar",
    "portcullis-sub",
    "btn",
    "container",
    "muted",
];

/// The old classes `html` uses (each element's class tokens).
fn old_classes(html: &str) -> Vec<String> {
    let doc = Html::parse_document(html);
    let all = Selector::parse("[class]").unwrap();
    let mut out = Vec::new();
    for el in doc.select(&all) {
        for token in el.value().attr("class").unwrap().split_ascii_whitespace() {
            if OLD_CLASSES.contains(&token) {
                out.push(format!("<{} class={token}>", el.value().name()));
            }
        }
    }
    out
}

/// Plan 10a Task 3: the restyled pages (their own markup: a recorded
/// banner handed in is Python's) and the banner use the new classes only.
#[test]
fn uses_the_new_classes_only() {
    for p in vector_pages() {
        if !RESTYLED.contains(&p.kind) {
            continue;
        }
        let own = own_markup(&p);
        let old = old_classes(&own);
        assert!(old.is_empty(), "{} on {:?}: {old:?}", p.kind, p.domain);
        assert!(
            !own.contains("class=\"btn\""),
            "{} on {:?}",
            p.kind,
            p.domain
        );
    }
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for c in d["banner"].as_array().unwrap() {
            let got = render_banner(&session(&c["rec"]), c["now"].as_f64().unwrap(), domain);
            let old = old_classes(&got);
            assert!(old.is_empty(), "render_banner({}): {old:?}", c["rec"]);
        }
        for c in d["site_bar"].as_array().unwrap() {
            let got = site_bar_of(c, domain);
            let old = old_classes(&got);
            assert!(old.is_empty(), "site bar {c}: {old:?}");
            assert!(!got.contains("class=\"btn\""), "site bar {c}");
        }
    }
    assert_eq!(old_classes("<a class=\"pc-btn btn\">x</a>").len(), 1);
}

/// The site bar of a `site_bar` vector case on `domain`.
fn site_bar_of(c: &Value, domain: &str) -> String {
    render_site_bar(
        s(&c["user"]),
        domain,
        c["admin"].as_bool().unwrap(),
        c["impersonated"].as_bool().unwrap(),
        s(&c["current"]),
    )
}

/// A fragment parsed as a browser does (inside `<body>`).
fn fragment(html: &str) -> Html {
    Html::parse_document(&format!("<body>{html}</body>"))
}

/// Plan 10a Task 4: every `portal` and `site_bar` vector case shows what
/// Python's showed (the projection: words, ids, links, forms, hooks).
#[test]
fn portal_and_site_bar_show_the_same() {
    let (mut portals, mut bars) = (0usize, 0usize);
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
            portals += 1;
        }
        for c in d["site_bar"].as_array().unwrap() {
            let got = site_bar_of(c, domain);
            same_fragment(&got, s(&c["html"]), &format!("render_site_bar {c}"));
            bars += 1;
        }
    }
    assert!(portals > 100, "{portals} portal cases");
    assert!(bars > 100, "{bars} site bar cases");
}

/// Plan 10a Task 4: the bar's `#site-nav` marks exactly the current site
/// (`aria-current="page"`, no class on the links); a current site the
/// bar doesn't show (`other`, the Hub for a non-admin) marks none.
#[test]
fn site_bar_marks_the_current_site() {
    let links = Selector::parse("header.pc-top nav.pc-nav#site-nav a").unwrap();
    let current = Selector::parse("#site-nav a[aria-current=page]").unwrap();
    let mut marked = 0usize;
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for c in d["site_bar"].as_array().unwrap() {
            let doc = fragment(&site_bar_of(c, domain));
            let shown: Vec<&str> = doc
                .select(&links)
                .map(|a| {
                    assert_eq!(a.value().attr("class"), None, "{c}: a class on a site");
                    a.value().attr("data-site").unwrap()
                })
                .collect();
            let mut want = vec!["portal"];
            if c["admin"].as_bool().unwrap() {
                want.push("hub");
            }
            want.extend(["people", "signin"]);
            assert_eq!(shown, want, "{c}");
            let here: Vec<&str> = doc
                .select(&current)
                .map(|a| a.value().attr("data-site").unwrap())
                .collect();
            let cur = s(&c["current"]);
            if want.contains(&cur) {
                assert_eq!(here, [cur], "{c}");
                marked += 1;
            } else {
                assert!(here.is_empty(), "{c}: {here:?}");
            }
        }
    }
    assert!(marked > 50, "{marked} bars with a current site");
    for p in vector_pages() {
        if p.kind != "portal" {
            continue;
        }
        let doc = Html::parse_document(&own_markup(&p));
        let here: Vec<&str> = doc
            .select(&current)
            .map(|a| a.value().attr("data-site").unwrap())
            .collect();
        assert_eq!(here, ["portal"], "portal on {:?}", p.domain);
    }
}

/// Plan 10a Task 4: while impersonated, Sign out (`#pn-sign-out`) is the
/// Stop link (`impersonation_stop_url`) and the bar has no form; else it
/// is the POST form's button. Both `pc-btn pc-btn--sm` with the logout
/// icon.
#[test]
fn impersonated_bar_has_no_form() {
    let out = Selector::parse("header.pc-top div.pc-who #pn-sign-out").unwrap();
    let form = Selector::parse("form").unwrap();
    let icon = Selector::parse("#pn-sign-out > svg.ic").unwrap();
    let (mut imp, mut own) = (0usize, 0usize);
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for c in d["site_bar"].as_array().unwrap() {
            let doc = fragment(&site_bar_of(c, domain));
            let els: Vec<_> = doc.select(&out).collect();
            assert_eq!(els.len(), 1, "{c}");
            let el = els[0].value();
            assert_eq!(el.attr("class"), Some("pc-btn pc-btn--sm"), "{c}");
            assert_eq!(doc.select(&icon).count(), 1, "{c}: the logout icon");
            if c["impersonated"].as_bool().unwrap() {
                assert_eq!(el.name(), "a", "{c}");
                assert_eq!(
                    el.attr("href"),
                    Some(impersonation_stop_url(domain).as_str()),
                    "{c}"
                );
                assert_eq!(doc.select(&form).count(), 0, "{c}: a form");
                imp += 1;
            } else {
                assert_eq!(el.name(), "button", "{c}");
                let forms: Vec<_> = doc.select(&form).collect();
                assert_eq!(forms.len(), 1, "{c}");
                assert_eq!(forms[0].value().attr("method"), Some("post"), "{c}");
                own += 1;
            }
        }
    }
    assert!(imp > 10 && own > 10, "{imp} impersonated, {own} own");
}

/// Plan 10a Task 4: the Hub link (bar) and the Administration panel
/// (portal) only for admins.
#[test]
fn hub_link_only_for_admins() {
    let hub = Selector::parse("#site-nav a[data-site=hub]").unwrap();
    let panels = Selector::parse("main .pc-panels section.pc-card h2.pc-h2").unwrap();
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for c in d["site_bar"].as_array().unwrap() {
            let doc = fragment(&site_bar_of(c, domain));
            let admin = c["admin"].as_bool().unwrap();
            assert_eq!(doc.select(&hub).count(), usize::from(admin), "{c}");
        }
        for c in d["portal"].as_array().unwrap() {
            let apps = apps_of(s(&c["apps"]));
            let groups: BTreeSet<String> = strings(&c["groups"]).into_iter().collect();
            let Ok(page) = render_portal(
                s(&c["user"]),
                &groups,
                apps.as_deref(),
                domain,
                &strings(&c["domains"]),
                "",
                c["impersonated"].as_bool().unwrap(),
            ) else {
                continue;
            };
            let admin = groups.contains("lldap_admin");
            let doc = Html::parse_document(&page);
            assert_eq!(doc.select(&hub).count(), usize::from(admin), "{c}");
            let titles: Vec<String> = doc.select(&panels).map(|h| h.text().collect()).collect();
            let want: &[&str] = if admin {
                &["Administration", "Your account"]
            } else {
                &["Your account"]
            };
            assert_eq!(titles, want, "{c}");
        }
    }
}

/// Plan 10a Task 2: every vector page with a style sheet has exactly one
/// `<style>` element, its text is `PAGE_CSS`, and that text's hash is the
/// one style source of all four CSPs on every vector domain.
#[test]
fn one_style_hash_for_every_page() {
    let digest = ring::digest::digest(&ring::digest::SHA256, PAGE_CSS.as_bytes());
    let hash = b64encode(digest.as_ref());
    assert_eq!(page_style_hash(), hash);
    let mut kinds: BTreeSet<&str> = BTreeSet::new();
    let pages = vector_pages();
    for p in &pages {
        let (kind, domain, page) = (p.kind, &p.domain, &p.page);
        let what = format!("{kind} on {domain:?}");
        let n = page.matches("<style").count();
        assert_eq!(n, 1, "{what}: {n} <style> elements");
        let (_, rest) = page
            .split_once("<style>")
            .unwrap_or_else(|| panic!("{what}: a <style> with attributes"));
        let (sheet, _) = rest
            .split_once("</style>")
            .unwrap_or_else(|| panic!("{what}: an unclosed <style>"));
        same_bytes(sheet.as_bytes(), PAGE_CSS.as_bytes(), &what);
        kinds.insert(kind);
    }
    let want: BTreeSet<&str> = RESTYLED.iter().copied().collect();
    assert_eq!(kinds, want, "page kinds with a sheet");
    let source = format!("style-src 'sha256-{hash}';");
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for (name, csp) in [
            ("portal_csp", portal_csp(domain)),
            ("signin_csp", signin_csp()),
            ("signout_csp", signout_csp(domain)),
            ("signed_out_csp", signed_out_csp()),
        ] {
            assert_eq!(
                csp.matches("'sha256-").count(),
                1,
                "{name} on {domain:?}: {csp:?}"
            );
            assert!(
                csp.contains(&source),
                "{name} on {domain:?}: {csp:?} lacks {source:?}"
            );
            assert!(!csp.contains("unsafe-inline"), "{name}: {csp:?}");
        }
    }
}

/// Plan 10a Task 2: each CSP is the recorded constant with only its style
/// hash swapped (rule 2): `form-action` and every other directive as
/// recorded, on every vector domain (the invalid ones' `'none'` included).
#[test]
fn csp_form_actions_unchanged() {
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        let c = &d["constants"];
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
    }
}

#[test]
fn pages_escape_hostile_input() {
    for case in VECTORS["escape"].as_array().unwrap() {
        assert_eq!(html_escape(s(&case[0])), s(&case[1]));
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
    let page = render_stepup_page(hostile, "passkey", "\"><b>", "", false, hostile).unwrap();
    assert!(!page.contains("<script>") && page.contains("href=\"&quot;&gt;&lt;b&gt;\""));
    let page = render_certificate_page(hostile, "yubikey_cert", "", hostile).unwrap();
    assert!(!page.contains("<script>") && !page.contains("\"'&"));
    for page in [
        render_signout_page(hostile, true),
        render_signed_out_page(hostile),
        render_signin_unavailable_page(hostile),
    ] {
        assert!(!page.contains("<script>") && !page.contains("\"'&"));
    }
    // The hostile value as the domain of every page and bar that draws it
    // (the slim bar, the site bar, the portal's links and title).
    let escaped = "&lt;script&gt;&quot;&#x27;&amp;\u{202e}";
    let admin: BTreeSet<String> = ["lldap_admin".to_string()].into_iter().collect();
    for (what, page) in [
        (
            "render_deny_page",
            render_deny_page("Access Denied", "<p>No.</p>", "", hostile, "group"),
        ),
        (
            "render_vpn_page",
            render_vpn_page("This page is only reachable over the VPN.", hostile),
        ),
        (
            "render_portal",
            render_portal(
                "alice",
                &admin,
                Some(&[]),
                hostile,
                &[],
                "",
                false,
            )
            .unwrap(),
        ),
        (
            "render_site_bar",
            render_site_bar("alice", hostile, true, false, "portal"),
        ),
        (
            "render_site_bar impersonated",
            render_site_bar("alice", hostile, true, true, "portal"),
        ),
    ] {
        assert!(!page.contains("<script>"), "{what}: a raw <script>");
        assert!(!page.contains("\"'&"), "{what}: raw quotes");
        assert!(page.contains(escaped), "{what}: the domain escaped");
    }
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

/// Every vector case shows what Python's page showed (Plan 10a: the
/// projection; this was `pages_byte_identical` before the restyle).
#[test]
fn pages_show_the_same() {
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
                domain,
            );
            check_page(
                got,
                &c["page"],
                &format!("render_stepup_page {}", c["method"]),
            );
            count += 1;
        }
        for c in d["certificate"].as_array().unwrap() {
            let got =
                render_certificate_page(s(&c["app"]), s(&c["method"]), s(&c["banner"]), domain);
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
                Ok(render_vpn_page(s(&c["text"]), domain)),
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
        for (i, c) in d["deny"].as_array().unwrap().iter().enumerate() {
            let got = render_deny_page(
                s(&c["title"]),
                s(&c["body"]),
                s(&c["banner"]),
                domain,
                deny_reason(i),
            );
            check_page(Ok(got), &c["page"], "_deny body");
            count += 1;
        }
    }
    assert!(count > 2000, "{count} pages");
}

/// Plan 10a Task 5: every `deny` and `vpn` vector case shows what Python's
/// showed (the projection: words, ids, links, forms, hooks), the deny
/// page drawn with every reason's tone and icon.
#[test]
fn deny_and_vpn_show_the_same() {
    let (mut denies, mut vpns) = (0usize, 0usize);
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for c in d["vpn"].as_array().unwrap() {
            check_page(
                Ok(render_vpn_page(s(&c["text"]), domain)),
                &c["page"],
                &format!("render_vpn_page({}) on {domain:?}", c["text"]),
            );
            vpns += 1;
        }
        for c in d["deny"].as_array().unwrap() {
            for reason in DENY_REASONS {
                let got = render_deny_page(
                    s(&c["title"]),
                    s(&c["body"]),
                    s(&c["banner"]),
                    domain,
                    reason,
                );
                check_page(
                    Ok(got),
                    &c["page"],
                    &format!(
                        "render_deny_page({}, {}, banner {}) for {reason} on {domain:?}",
                        c["title"], c["body"], c["banner"]
                    ),
                );
            }
            denies += 1;
        }
    }
    assert!(denies > 100, "{denies} deny cases");
    assert!(vpns > 100, "{vpns} vpn cases");
}

/// Plan 10a Task 5: Access Denied is a whole document on every vector
/// case: the head, the slim bar, one card titled as the caller asked, and
/// one alert holding the caller's body byte for byte.
#[test]
fn deny_is_a_full_document() {
    let card_title = Selector::parse("main.pc-main section.pc-card > h1.pc-title").unwrap();
    let alerts = Selector::parse("main section.pc-card > div.pc-alert").unwrap();
    let slim = Selector::parse("body > header.pc-top > span.pc-brand").unwrap();
    let mut n = 0usize;
    for p in vector_pages().into_iter().filter(|p| p.kind == "deny") {
        let what = format!("deny on {:?}", p.domain);
        assert!(
            p.page
                .starts_with("<!doctype html><html lang=\"en\"><head>"),
            "{what}"
        );
        assert!(p.page.ends_with("</main></body></html>"), "{what}");
        let doc = Html::parse_document(&p.page);
        assert_eq!(doc.select(&slim).count(), 1, "{what}: the slim bar");
        assert_eq!(doc.select(&card_title).count(), 1, "{what}: the card");
        assert_eq!(doc.select(&alerts).count(), 1, "{what}: the alert");
        // The caller's body sits inside the alert, unchanged.
        let body = p.foreign.first().cloned().unwrap_or_default();
        assert!(!body.is_empty(), "{what}: no body");
        assert!(
            p.page
                .contains(&format!("</svg><div>{body}</div></div></section>")),
            "{what}: the body isn't the alert's, byte for byte"
        );
        n += 1;
    }
    assert!(n > 100, "{n} deny pages");
    // The title: the caller's, then the domain.
    let page = render_deny_page("Access Denied", "<p>x</p>", "", "example.com", "group");
    assert!(page.contains("<title>Access Denied · example.com</title>"));
    let page = render_deny_page("Access Denied", "<p>x</p>", "", "", "group");
    assert!(page.contains("<title>Access Denied</title>"));
    let page = render_vpn_page("x", "example.com");
    assert!(page.contains("<title>VPN only · example.com</title>"));
}

/// Plan 10a Task 5: `deny_tone`'s table (gate.html's Access Denied
/// shapes): a group or a revoked certificate is a danger, the rest warn.
#[test]
fn deny_tone_table() {
    let rows: [(&str, Tone, &str); 17] = [
        ("group", Tone::Danger, "ban"),
        ("path_group", Tone::Danger, "ban"),
        ("reserved_group", Tone::Danger, "ban"),
        ("revoked_cert", Tone::Danger, "xc"),
        ("public_guard", Tone::Warn, "link"),
        ("unauthenticated", Tone::Warn, "user"),
        ("no_user", Tone::Warn, "user"),
        ("service_account", Tone::Warn, "user"),
        ("claims_unreadable", Tone::Warn, "user"),
        ("policy_error", Tone::Warn, "alert"),
        ("attributes_unreadable", Tone::Warn, "alert"),
        ("app_unavailable", Tone::Warn, "alert"),
        ("host", Tone::Warn, "alert"),
        ("path_invalid", Tone::Warn, "alert"),
        ("revocation_unavailable", Tone::Warn, "alert"),
        ("nonsense", Tone::Warn, "alert"),
        ("", Tone::Warn, "alert"),
    ];
    let mut seen = 0usize;
    for (r, tone, icon) in rows {
        assert_eq!(deny_tone(r), (tone, icon), "{r:?}");
        if DENY_REASONS.contains(&r) {
            seen += 1;
        }
    }
    assert_eq!(
        seen,
        DENY_REASONS.len(),
        "every handler reason in the table"
    );
    // The tone shows as the alert's class and role.
    let danger = render_deny_page("Access Denied", "<p>x</p>", "", "example.com", "group");
    assert!(danger.contains("<div class=\"pc-alert pc-alert--danger\" role=\"alert\">"));
    let warn = render_deny_page("Access Denied", "<p>x</p>", "", "example.com", "nonsense");
    assert!(warn.contains("<div class=\"pc-alert pc-alert--warn\" role=\"status\">"));
    let info = render_vpn_page(
        "This app is only reachable over a Portcullis VPN. Connect your device and reload.",
        "example.com",
    );
    assert!(info.contains("<div class=\"pc-alert pc-alert--info\" role=\"status\">"));
    let other = render_vpn_page("your VPN's device list is out of date", "example.com");
    assert!(other.contains("<div class=\"pc-alert pc-alert--warn\" role=\"status\">"));
}

/// Plan 10a Task 5: with a banner, the impersonation banner comes before
/// the slim bar (`#pc-imp-banner` before `header.pc-top`), as on the
/// sign-in pages.
#[test]
fn deny_keeps_the_banner_first() {
    let mut n = 0usize;
    for d in VECTORS["domains"].as_array().unwrap() {
        let domain = s(&d["domain"]);
        for c in d["banner"].as_array().unwrap() {
            let banner = render_banner(&session(&c["rec"]), c["now"].as_f64().unwrap(), domain);
            if banner.is_empty() {
                continue;
            }
            let page = render_deny_page(
                "Access Denied",
                "<p>Not signed in.</p>",
                &banner,
                domain,
                "unauthenticated",
            );
            let at_banner = page.find("id=\"pc-imp-banner\"").expect("the banner");
            let at_bar = page.find("<header class=\"pc-top\"").expect("the bar");
            assert!(at_banner < at_bar, "banner after the bar on {domain:?}");
            let body_at = page.find("<body").unwrap();
            assert!(body_at < at_banner);
            n += 1;
        }
    }
    assert!(n > 10, "{n} banners");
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
