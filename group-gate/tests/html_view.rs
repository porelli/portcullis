//! The replays' HTML view (tests/common/html_view.rs) on small literal
//! pages and header lists: what a projection sees and ignores, and the
//! three header exceptions of ruling 4 (2026-12-22), nothing more.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

mod common;

use common::html_view::{
    compare_bodies, compare_csp, compare_html_headers, is_html, is_recorded_deny, project,
    OLD_STYLE_HASHES,
};

fn p(html: &str) -> common::html_view::Projection {
    project(html.as_bytes()).unwrap()
}

fn hs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

const CT: (&str, &str) = ("Content-Type", "text/html; charset=utf-8");
const NEW: &str = "sha256-bmV3IHN0eWxlIHNoZWV0IGhhc2ggZm9yIHRlc3Rz=";
const DENY_CSP: &str = "default-src 'none'; style-src 'sha256-bmV3IHN0eWxlIHNoZWV0IGhhc2ggZm9yIHRlc3Rz='; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn csp_with(hash: &str, form_action: &str) -> String {
    format!(
        "default-src 'none'; style-src '{hash}'; img-src data:; base-uri 'none'; form-action {form_action}; frame-ancestors 'none'"
    )
}

#[test]
fn projection_ignores_classes_tags_and_style() {
    let a = p("<head><style>.a{color:red}</style></head><p class=a>Hi <b>x</b></p>");
    let b = p("<div class=b>Hi <strong>x</strong></div>");
    assert_eq!(a, b);
    assert_eq!(a.text, ["Hi", "x"]);
}

#[test]
fn projection_sees_a_text_change() {
    assert_ne!(p("<p>Hi</p>"), p("<p>Ho</p>"));
    assert_ne!(p("<p>Hi</p>"), p("<p>Hi</p><p>more</p>"));
}

#[test]
fn projection_sees_an_id_change() {
    assert_ne!(p("<p id=\"a\">x</p>"), p("<p id=\"b\">x</p>"));
    assert_ne!(p("<p id=\"a\">x</p>"), p("<p>x</p>"));
}

#[test]
fn projection_sees_an_href_change() {
    assert_ne!(
        p("<a href=\"https://a.example.com/\">x</a>"),
        p("<a href=\"https://b.example.com/\">x</a>")
    );
    // The favicon counts too.
    assert_ne!(
        p("<link rel=\"icon\" href=\"data:a\"><p>x</p>"),
        p("<link rel=\"icon\" href=\"data:b\"><p>x</p>")
    );
}

#[test]
fn projection_sees_form_action_method_enctype() {
    let form = |action: &str, method: &str, enctype: &str| {
        p(&format!(
            "<form action=\"{action}\" method=\"{method}\" enctype=\"{enctype}\"><button type=\"submit\" id=\"go\">Go</button></form>"
        ))
    };
    let base = form(
        "https://auth.example.com/oauth2/sign_out",
        "post",
        "text/plain",
    );
    assert_eq!(
        base,
        form(
            "https://auth.example.com/oauth2/sign_out",
            "post",
            "text/plain"
        )
    );
    assert_ne!(
        base,
        form("https://evil.example.org/", "post", "text/plain")
    );
    assert_ne!(
        base,
        form(
            "https://auth.example.com/oauth2/sign_out",
            "get",
            "text/plain"
        )
    );
    assert_ne!(
        base,
        form(
            "https://auth.example.com/oauth2/sign_out",
            "post",
            "application/x-www-form-urlencoded"
        )
    );
    assert_eq!(base.forms.len(), 1);
    assert_eq!(
        base.forms[0].controls,
        [(
            "button".to_string(),
            "submit".to_string(),
            String::new(),
            String::new(),
            "go".to_string()
        )]
    );
}

#[test]
fn projection_sees_input_name_type_value() {
    let input = |ty: &str, name: &str, value: &str| {
        p(&format!(
            "<form action=\"/x\"><input type=\"{ty}\" name=\"{name}\" value=\"{value}\"></form>"
        ))
    };
    let base = input("hidden", "rd", "https://example.com/");
    assert_eq!(base, input("hidden", "rd", "https://example.com/"));
    assert_ne!(base, input("text", "rd", "https://example.com/"));
    assert_ne!(base, input("hidden", "next", "https://example.com/"));
    assert_ne!(base, input("hidden", "rd", "https://evil.example.org/"));
}

#[test]
fn projection_sees_autofocus_moving() {
    let a = p("<a id=\"a\" href=\"/\" autofocus>x</a><a id=\"b\" href=\"/\">y</a>");
    let b = p("<a id=\"a\" href=\"/\">x</a><a id=\"b\" href=\"/\" autofocus>y</a>");
    assert_eq!(a.autofocus, ["a"]);
    assert_ne!(a, b);
}

#[test]
fn projection_sees_data_and_aria_current() {
    let base = p("<a data-site=\"portal\" aria-current=\"page\" href=\"/\">Portal</a>");
    assert_eq!(
        base.hooks,
        [
            (
                "a".to_string(),
                "aria-current".to_string(),
                "page".to_string()
            ),
            (
                "a".to_string(),
                "data-site".to_string(),
                "portal".to_string()
            )
        ]
    );
    assert_ne!(
        base,
        p("<a data-site=\"people\" aria-current=\"page\" href=\"/\">Portal</a>")
    );
    assert_ne!(base, p("<a data-site=\"portal\" href=\"/\">Portal</a>"));
    assert_ne!(
        base,
        p("<a data-site=\"portal\" aria-current=\"page\" data-x=\"1\" href=\"/\">Portal</a>")
    );
}

#[test]
fn projection_skips_brand_and_svg() {
    let plain = p("<main class=\"container\"><p>x</p></main>");
    let branded = p(concat!(
        "<header class=\"pc-top\"><a class=\"pc-brand\" href=\"https://example.com/\">",
        "<svg viewBox=\"0 0 1 1\"><title>Portcullis</title></svg>Portcullis</a></header>",
        "<main class=\"container\"><span aria-hidden=\"true\"><svg><title>Mark</title>",
        "<path d=\"M0 0\"/></svg></span><p>x</p></main>"
    ));
    assert_eq!(plain, branded);
    // The old portal's brand: its header h1.
    let old = p("<main class=\"container\"><header><h1>example.com</h1></header><p>x</p></main>");
    assert_eq!(plain, old);
    // A heading elsewhere still counts.
    assert_ne!(
        plain,
        p("<main class=\"container\"><h1>example.com</h1><p>x</p></main>")
    );
    // Only the bar's brand is skipped: a `.pc-brand` elsewhere still counts.
    assert_ne!(
        plain,
        p(concat!(
            "<main class=\"container\"><a class=\"pc-brand\" href=\"https://example.com/\">",
            "Portcullis</a><p>x</p></main>"
        ))
    );
}

#[test]
fn projection_allows_only_new_ids() {
    let base = p("<nav><a href=\"/\">Portal</a></nav>");
    assert_eq!(
        base,
        p("<nav id=\"site-nav\"><a href=\"/\">Portal</a></nav>")
    );
    assert_ne!(base, p("<nav id=\"other\"><a href=\"/\">Portal</a></nav>"));
}

#[test]
fn projection_refuses_non_utf8() {
    assert!(project(b"<p>\xff</p>").is_err());
    assert_eq!(p(""), p("   "));
}

// ── rule 2: the CSP ────────────────────────────────────────────────────

#[test]
fn csp_only_the_style_hash_may_change() {
    for old in OLD_STYLE_HASHES {
        let recorded = csp_with(old, "'none'");
        // Before Task 2: the recorded hash is the live one, byte equality.
        assert_eq!(compare_csp(&recorded, &recorded, old), Ok(()));
        let live = csp_with(NEW, "'none'");
        assert_eq!(compare_csp(&recorded, &live, NEW), Ok(()));
        // The live hash must be the one given.
        assert!(compare_csp(&recorded, &recorded, NEW).is_err());
        assert!(compare_csp(&recorded, &live, old).is_err());
        let rec_h = hs(&[
            CT,
            ("Content-Security-Policy", recorded.as_str()),
            ("Cache-Control", "no-store"),
        ]);
        let got_h = hs(&[
            CT,
            ("Content-Security-Policy", live.as_str()),
            ("Cache-Control", "no-store"),
        ]);
        assert_eq!(
            compare_html_headers(&rec_h, &got_h, 10, false, NEW, ""),
            Ok(())
        );
        assert!(compare_html_headers(&rec_h, &rec_h, 10, false, NEW, "").is_err());
        assert_eq!(
            compare_html_headers(&rec_h, &rec_h, 10, false, old, ""),
            Ok(())
        );
    }
    // Any other byte of the value fails.
    let old = OLD_STYLE_HASHES[0];
    let recorded = csp_with(old, "'none'");
    let extra = format!("{}; script-src 'none'", csp_with(NEW, "'none'"));
    assert!(compare_csp(&recorded, &extra, NEW).is_err());
    let looser = csp_with(NEW, "'none'").replace("default-src 'none'", "default-src *");
    assert!(compare_csp(&recorded, &looser, NEW).is_err());
}

#[test]
fn csp_form_action_change_fails() {
    let old = OLD_STYLE_HASHES[1];
    let recorded = csp_with(old, "https://auth.example.com https://example.com");
    let moved = csp_with(NEW, "https://auth.example.com https://evil.example.org");
    assert!(compare_csp(&recorded, &moved, NEW).is_err());
    let none = csp_with(NEW, "'none'");
    assert!(compare_csp(&recorded, &none, NEW).is_err());
    let rec_h = hs(&[CT, ("Content-Security-Policy", recorded.as_str())]);
    let got_h = hs(&[CT, ("Content-Security-Policy", moved.as_str())]);
    assert!(compare_html_headers(&rec_h, &got_h, 0, false, NEW, "").is_err());
}

#[test]
fn csp_unknown_old_hash_fails() {
    let unknown = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let recorded = csp_with(unknown, "'none'");
    assert!(compare_csp(&recorded, &recorded, unknown).is_err());
    assert!(compare_csp(&recorded, &csp_with(NEW, "'none'"), NEW).is_err());
    // Two style hashes, or none, aren't rule 2's shape either.
    let two = recorded.replace(
        &format!("'{unknown}'"),
        &format!("'{}' '{}'", OLD_STYLE_HASHES[0], OLD_STYLE_HASHES[1]),
    );
    assert!(compare_csp(&two, &two, OLD_STYLE_HASHES[0]).is_err());
    let none = recorded.replace(&format!("'{unknown}'"), "'self'");
    assert!(compare_csp(&none, &none, OLD_STYLE_HASHES[0]).is_err());
    let rec_h = hs(&[CT, ("Content-Security-Policy", recorded.as_str())]);
    assert!(compare_html_headers(&rec_h, &rec_h, 0, false, unknown, "").is_err());
}

// ── rule 3: the deny page's CSP ────────────────────────────────────────

fn deny_recorded() -> Vec<(String, String)> {
    hs(&[
        CT,
        ("Set-Cookie", "a=b; Path=/"),
        ("Cache-Control", "no-store"),
    ])
}

#[test]
fn deny_gains_exactly_the_csp() {
    let rec = deny_recorded();
    let body =
        b"<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:x\"><h1></h1><p>Not signed in.</p>";
    assert!(is_recorded_deny(403, &rec, body));
    assert!(!is_recorded_deny(200, &rec, body));
    assert!(!is_recorded_deny(403, &rec, b"<!doctype html><p>x</p>"));
    let with_csp = hs(&[CT, ("Content-Security-Policy", DENY_CSP)]);
    assert!(!is_recorded_deny(403, &with_csp, body));
    let got = hs(&[
        CT,
        ("Content-Security-Policy", DENY_CSP),
        ("Set-Cookie", "a=b; Path=/"),
        ("Cache-Control", "no-store"),
    ]);
    assert_eq!(
        compare_html_headers(&rec, &got, 0, false, "", DENY_CSP),
        Ok(())
    );
    // The CSP must be there once rule 3 is on ...
    assert!(compare_html_headers(&rec, &rec, 0, false, "", DENY_CSP).is_err());
    // ... and with it off (before Task 5) the headers are byte-equal.
    assert_eq!(compare_html_headers(&rec, &rec, 0, false, "", ""), Ok(()));
    assert!(compare_html_headers(&rec, &got, 0, false, "", "").is_err());
}

#[test]
fn deny_csp_elsewhere_or_twice_fails() {
    let rec = deny_recorded();
    let last = hs(&[
        CT,
        ("Set-Cookie", "a=b; Path=/"),
        ("Cache-Control", "no-store"),
        ("Content-Security-Policy", DENY_CSP),
    ]);
    assert!(compare_html_headers(&rec, &last, 0, false, "", DENY_CSP).is_err());
    let first = hs(&[
        ("Content-Security-Policy", DENY_CSP),
        CT,
        ("Set-Cookie", "a=b; Path=/"),
        ("Cache-Control", "no-store"),
    ]);
    assert!(compare_html_headers(&rec, &first, 0, false, "", DENY_CSP).is_err());
    let twice = hs(&[
        CT,
        ("Content-Security-Policy", DENY_CSP),
        ("Content-Security-Policy", DENY_CSP),
        ("Set-Cookie", "a=b; Path=/"),
        ("Cache-Control", "no-store"),
    ]);
    assert!(compare_html_headers(&rec, &twice, 0, false, "", DENY_CSP).is_err());
    let other = hs(&[
        CT,
        ("Content-Security-Policy", "default-src *"),
        ("Set-Cookie", "a=b; Path=/"),
        ("Cache-Control", "no-store"),
    ]);
    assert!(compare_html_headers(&rec, &other, 0, false, "", DENY_CSP).is_err());
    // A recorded answer with a CSP of its own is no deny.
    let own = csp_with(OLD_STYLE_HASHES[1], "'none'");
    let has = hs(&[CT, ("Content-Security-Policy", own.as_str())]);
    assert!(compare_html_headers(&has, &has, 0, false, OLD_STYLE_HASHES[1], DENY_CSP).is_err());
}

#[test]
fn deny_with_other_new_header_fails() {
    let rec = deny_recorded();
    let added = hs(&[
        CT,
        ("Content-Security-Policy", DENY_CSP),
        ("Set-Cookie", "a=b; Path=/"),
        ("Cache-Control", "no-store"),
        ("X-Frame-Options", "DENY"),
    ]);
    assert!(compare_html_headers(&rec, &added, 0, false, "", DENY_CSP).is_err());
    let removed = hs(&[
        CT,
        ("Content-Security-Policy", DENY_CSP),
        ("Cache-Control", "no-store"),
    ]);
    assert!(compare_html_headers(&rec, &removed, 0, false, "", DENY_CSP).is_err());
    let reordered = hs(&[
        CT,
        ("Content-Security-Policy", DENY_CSP),
        ("Cache-Control", "no-store"),
        ("Set-Cookie", "a=b; Path=/"),
    ]);
    assert!(compare_html_headers(&rec, &reordered, 0, false, "", DENY_CSP).is_err());
    let changed = hs(&[
        CT,
        ("Content-Security-Policy", DENY_CSP),
        ("Set-Cookie", "a=c; Path=/"),
        ("Cache-Control", "no-store"),
    ]);
    assert!(compare_html_headers(&rec, &changed, 0, false, "", DENY_CSP).is_err());
}

// ── rule 1: Content-Length ─────────────────────────────────────────────

#[test]
fn content_length_must_match_the_body() {
    let rec = hs(&[CT, ("Content-Length", "100"), ("Date", "<date>")]);
    let got = hs(&[CT, ("Content-Length", "120"), ("Date", "<date>")]);
    assert_eq!(compare_html_headers(&rec, &got, 120, false, "", ""), Ok(()));
    assert!(compare_html_headers(&rec, &got, 119, false, "", "").is_err());
    let padded = hs(&[CT, ("Content-Length", "0120"), ("Date", "<date>")]);
    assert!(compare_html_headers(&rec, &padded, 120, false, "", "").is_err());
    let moved = hs(&[CT, ("Date", "<date>"), ("Content-Length", "120")]);
    assert!(compare_html_headers(&rec, &moved, 120, false, "", "").is_err());
    let missing = hs(&[CT, ("Date", "<date>")]);
    assert!(compare_html_headers(&rec, &missing, 120, false, "", "").is_err());
    let twice = hs(&[
        CT,
        ("Content-Length", "120"),
        ("Content-Length", "120"),
        ("Date", "<date>"),
    ]);
    assert!(compare_html_headers(&rec, &twice, 120, false, "", "").is_err());
}

#[test]
fn head_html_answer_view() {
    let rec = hs(&[CT, ("Content-Length", "1484")]);
    let got = hs(&[CT, ("Content-Length", "20311")]);
    assert_eq!(compare_html_headers(&rec, &got, 0, true, "", ""), Ok(()));
    // A body on a HEAD answer, or a length that isn't a decimal, fails.
    assert!(compare_html_headers(&rec, &got, 5, true, "", "").is_err());
    let bad = hs(&[CT, ("Content-Length", "12a")]);
    assert!(compare_html_headers(&rec, &bad, 0, true, "", "").is_err());
    let empty = hs(&[CT, ("Content-Length", "")]);
    assert!(compare_html_headers(&rec, &empty, 0, true, "", "").is_err());
    // Every other header stays byte-exact.
    let other = hs(&[("Content-Type", "text/html"), ("Content-Length", "20311")]);
    assert!(compare_html_headers(&rec, &other, 0, true, "", "").is_err());
    // Both bodies empty: the same (empty) page.
    assert_eq!(compare_bodies(&rec, b"", b""), Ok(()));
}

#[test]
fn non_html_answers_stay_bytes() {
    let html = hs(&[CT]);
    let error = hs(&[("Content-Type", "text/html;charset=utf-8")]);
    assert!(is_html(&html));
    assert!(!is_html(&error));
    assert!(!is_html(&hs(&[CT, CT])));
    assert!(!is_html(&hs(&[(
        "Content-Type",
        "text/plain; charset=utf-8"
    )])));
    let a = b"<!doctype html><p>Unsupported method ('PUT')</p>";
    let b = b"<!doctype html><p>Unsupported method ('PUX')</p>";
    assert!(compare_bodies(&error, a, b).is_err());
    assert_eq!(compare_bodies(&error, a, a), Ok(()));
    // The same markup change an HTML page may make fails on a 501 body.
    let tags = b"<!doctype html><div>Unsupported method ('PUT')</div>";
    assert_eq!(compare_bodies(&html, a, tags), Ok(()));
    assert!(compare_bodies(&error, a, tags).is_err());
    assert!(compare_bodies(&html, a, b).is_err());
}
