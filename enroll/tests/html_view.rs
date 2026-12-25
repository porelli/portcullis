//! The replays' HTML view (tests/support/html_view.rs) on small literal
//! pages and header lists: what a projection sees and ignores, and the
//! header exceptions of rulings 4/5 (2026-12-22) as applied to enroll
//! (R3–R6), nothing more. group-gate's tests/html_view.rs cases, ported.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

#[path = "support/html_view.rs"]
mod html_view;

use html_view::{
    compare_bodies, compare_framing, compare_html_headers, csp_to_gain, is_html, new_parts_in,
    project, Projection,
};

fn p(html: &str) -> Projection {
    project(html.as_bytes())
}

fn hs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

const CT: (&str, &str) = ("Content-Type", "text/html; charset=utf-8");
const CC: (&str, &str) = ("Cache-Control", "no-store");
/// A stand-in for inviteCSP(domain).
const CSP: &str = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

/// An invite page's recorded headers (Go's sorted order, then the server's).
fn page_headers(cl: &str) -> Vec<(String, String)> {
    hs(&[
        CC,
        CT,
        ("Referrer-Policy", "no-referrer"),
        ("X-Robots-Tag", "noindex"),
        ("Date", "<date>"),
        ("Content-Length", cl),
        ("Connection", "close"),
    ])
}

fn with_csp(h: &[(String, String)], csp: &str) -> Vec<(String, String)> {
    let mut out = h.to_vec();
    let ct = out.iter().position(|(k, _)| k == "Content-Type").unwrap();
    out.insert(ct, ("Content-Security-Policy".to_string(), csp.to_string()));
    out
}

// ── the projection ─────────────────────────────────────────────────────

#[test]
fn projection_ignores_classes_tags_and_style() {
    let a = p("<head><style>.a{color:red}</style></head><p class=a>Hi <b>x</b></p>");
    let b = p("<div class=b>Hi <strong>x</strong></div>");
    assert_eq!(a, b);
    // R3(b): <b> / <strong> don't break the run.
    assert_eq!(a.text, ["Hi x"]);
}

#[test]
fn projection_merges_inline_runs() {
    let a = p("<p>Hello <strong>alice</strong>. Register for <strong>example.org</strong>: ok</p>");
    assert_eq!(a.text, ["Hello alice. Register for example.org: ok"]);
    for tag in ["strong", "b", "span", "em", "i", "code", "small"] {
        assert_eq!(
            p(&format!("<p>a<{tag}>b</{tag}>c</p>")).text,
            ["abc"],
            "{tag}"
        );
    }
    // Every other element is a boundary, on both sides alike.
    assert_eq!(p("<p>a<a href=\"/\">b</a>c</p>").text, ["a", "b", "c"]);
    assert_eq!(p("<p>a</p><p>b</p>").text, ["a", "b"]);
    assert_eq!(p("<p>a<br>b</p>").text, ["a", "b"]);
    assert_ne!(p("<p>a b</p>"), p("<p>a</p><p>b</p>"));
    // Whitespace collapses across the pieces of a run.
    assert_eq!(p("<p>  a \n <em> b </em>\tc </p>").text, ["a b c"]);
}

#[test]
fn projection_sees_a_text_change() {
    assert_ne!(p("<p>Hi</p>"), p("<p>Ho</p>"));
    assert_ne!(p("<p>Hi</p>"), p("<p>Hi</p><p>more</p>"));
    assert_ne!(p("<p>Hi <b>x</b></p>"), p("<p>Hi <b>y</b></p>"));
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

/// R11: exactly one live-only head icon link with a data:image/svg+xml
/// href is accepted; a recorded one, a second, one in the body, one
/// without that href, still fail.
#[test]
fn live_only_data_icon_link() {
    let h = hs(&[CT]);
    let rec = "<html><head><title>t</title></head><body><p>x</p><a href=\"/a\">a</a></body></html>";
    let live = |head: &str, body: &str| {
        format!("<html><head><title>t</title>{head}</head><body><p>x</p><a href=\"/a\">a</a>{body}</body></html>")
    };
    let icon =
        "<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml;base64,PHN2Zy8+\">";
    let icon_plain = "<link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg/%3E\">";
    // Accepted: none, the gate's base64 form, the plain form.
    for got in [live("", ""), live(icon, ""), live(icon_plain, "")] {
        assert_eq!(
            compare_bodies(&h, rec.as_bytes(), got.as_bytes()),
            Ok(()),
            "{got}"
        );
    }
    // A recorded page with one fails, even with the same live icon.
    let rec_icon = live(icon, "");
    let e = compare_bodies(&h, rec_icon.as_bytes(), rec_icon.as_bytes()).unwrap_err();
    assert!(e.contains("recorded body holds 1 icon"), "{e}");
    // A second icon, an icon without a data: SVG href, one in the body,
    // one without an href: all fail.
    let two = live(&format!("{icon}{icon_plain}"), "");
    let fails = [
        (two.as_str(), "2 icon links"),
        (
            &*live("<link rel=\"icon\" href=\"/favicon.ico\">", ""),
            "isn't a data:image/svg+xml",
        ),
        (
            &*live(
                "<link rel=\"icon\" href=\"data:image/png;base64,AA==\">",
                "",
            ),
            "isn't a data:image/svg+xml",
        ),
        (
            &*live(
                "<link rel=\"shortcut icon\" href=\"https://x.example/i.svg\">",
                "",
            ),
            "isn't a data:image/svg+xml",
        ),
        (
            &*live("<link rel=\"icon\">", ""),
            "isn't a data:image/svg+xml",
        ),
        (&*live("", icon), "outside the head"),
    ];
    for (got, want) in fails {
        let e = compare_bodies(&h, rec.as_bytes(), got.as_bytes()).unwrap_err();
        assert!(e.contains(want), "{got}: {e}");
    }
    // Only the icon is left out: any other live difference still shows.
    let e = compare_bodies(
        &h,
        rec.as_bytes(),
        live(icon, "<a href=\"/b\">b</a>").as_bytes(),
    )
    .unwrap_err();
    assert!(e.contains("page shows something else"), "{e}");
    let e = compare_bodies(
        &h,
        rec.as_bytes(),
        live(icon, "").replace("/a", "/b").as_bytes(),
    )
    .unwrap_err();
    assert!(e.contains("links differ"), "{e}");
}

#[test]
fn projection_sees_form_action_method_enctype() {
    let form = |action: &str, method: &str, enctype: &str| {
        p(&format!(
            "<form action=\"{action}\" method=\"{method}\" enctype=\"{enctype}\"><button type=\"submit\" id=\"invite-continue\">Go</button></form>"
        ))
    };
    let base = form("", "post", "");
    assert_eq!(base, form("", "post", ""));
    assert_ne!(base, form("https://evil.example.org/", "post", ""));
    assert_ne!(base, form("", "get", ""));
    assert_ne!(base, form("", "post", "text/plain"));
    assert_eq!(base.forms.len(), 1);
    assert_eq!(
        base.forms[0].controls,
        [(
            "button".to_string(),
            "submit".to_string(),
            String::new(),
            String::new(),
            "invite-continue".to_string()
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
    let plain = p("<main><p>x</p></main>");
    let branded = p(concat!(
        "<header class=\"pc-top\"><span class=\"pc-brand\">",
        "<svg viewBox=\"0 0 1 1\"><title>Portcullis</title></svg>Portcullis</span></header>",
        "<main><span aria-hidden=\"true\"><svg><title>Mark</title>",
        "<path d=\"M0 0\"/></svg></span><p>x</p></main>"
    ));
    assert_eq!(plain, branded);
    // A link brand too.
    let linked = p(concat!(
        "<header class=\"pc-top\"><a class=\"pc-brand\" href=\"https://example.org/\">",
        "Portcullis</a></header><main><p>x</p></main>"
    ));
    assert_eq!(plain, linked);
    // A heading still counts (enroll has no old brand).
    assert_ne!(plain, p("<main><h1>example.org</h1><p>x</p></main>"));
    // Only the bar's brand is skipped: a `.pc-brand` elsewhere still counts.
    assert_ne!(
        plain,
        p(concat!(
            "<main><a class=\"pc-brand\" href=\"https://example.com/\">",
            "Portcullis</a><p>x</p></main>"
        ))
    );
    // So does other text in the bar.
    assert_ne!(
        plain,
        p("<header class=\"pc-top\"><span>Setup</span></header><main><p>x</p></main>")
    );
}

#[test]
fn new_parts_live_only_contribute_nothing() {
    let recorded = "<main><h1>Set up</h1><p>Hello <strong>alice</strong>.</p><form method=\"post\"><button id=\"invite-continue\" autofocus>Go</button></form></main>";
    let live = concat!(
        "<main><h1>Set up</h1><ol class=\"pc-steps\" id=\"steps\" data-step=\"1\">",
        "<li><a href=\"/x\">Open</a></li><li>Touch</li></ol>",
        "<p>Hello <strong>alice</strong>.</p><form method=\"post\">",
        "<button id=\"invite-continue\" autofocus>Go</button></form></main>"
    );
    assert_eq!(p(recorded), p(live));
    assert_eq!(new_parts_in(live.as_bytes()), 1);
    let h = page_headers("1");
    assert_eq!(
        compare_bodies(&h, recorded.as_bytes(), live.as_bytes()),
        Ok(())
    );
    // The 503's retry link: the whole subtree, whatever its element.
    let err =
        "<main><h1>Not usable</h1><p class=\"error\" role=\"alert\">Try in a minute.</p></main>";
    let retry = concat!(
        "<main><h1>Not usable</h1><p class=\"error\" role=\"alert\">Try in a minute.</p>",
        "<p><a id=\"invite-retry\" href=\"/invite/x\" autofocus data-x=\"1\">Try again</a></p></main>"
    );
    assert_eq!(compare_bodies(&h, err.as_bytes(), retry.as_bytes()), Ok(()));
    // Contributes nothing, not even a run boundary.
    assert_eq!(
        p("<p>a <span id=\"invite-retry\">x</span>b</p>").text,
        ["a b"]
    );
    // An `ol` without the class, or another id, is projected.
    assert_ne!(p(recorded), p(&live.replace("pc-steps", "steps")));
    assert_ne!(p(err), p(&retry.replace("invite-retry", "retry")));
}

#[test]
fn new_parts_in_a_recorded_page_fail() {
    let h = page_headers("1");
    let with = "<main><ol class=\"pc-steps\"><li>a</li></ol><p>x</p></main>";
    assert!(compare_bodies(&h, with.as_bytes(), with.as_bytes()).is_err());
    let retry = "<main><p>x</p><a id=\"invite-retry\" href=\"/\">Try again</a></main>";
    assert!(compare_bodies(&h, retry.as_bytes(), retry.as_bytes()).is_err());
    assert_eq!(new_parts_in(b"<main><p>x</p></main>"), 0);
}

#[test]
fn projection_reads_non_utf8_lossily() {
    // R5: pages.json's hostile bytes, read as U+FFFD on both sides.
    assert_eq!(p("<p>\u{FFFD}</p>"), project(b"<p>\xff</p>"));
    assert_ne!(project(b"<p>\xff</p>"), p("<p></p>"));
    let h = page_headers("1");
    assert_eq!(
        compare_bodies(&h, b"<p>a\xffb</p>", b"<p>a\xfeb</p>"),
        Ok(())
    );
    assert_eq!(p(""), p("   "));
}

// ── R6: the CSP ────────────────────────────────────────────────────────

#[test]
fn enroll_page_gains_only_the_invite_csp() {
    for status in [200u16, 403, 404, 503] {
        let rec = page_headers("1332");
        let got = with_csp(&page_headers("1500"), CSP);
        // Right before Content-Type: between Cache-Control and Content-Type.
        assert_eq!(got[1].0, "Content-Security-Policy");
        assert_eq!(
            compare_html_headers(&rec, &got, 1500, false, status, Some(CSP)),
            Ok(()),
            "{status}"
        );
        // Once on, it must be there.
        assert!(
            compare_html_headers(&rec, &page_headers("1500"), 1500, false, status, Some(CSP))
                .is_err()
        );
        // Another value fails.
        let other = with_csp(&page_headers("1500"), "default-src *");
        assert!(compare_html_headers(&rec, &other, 1500, false, status, Some(CSP)).is_err());
        let looser = with_csp(&page_headers("1500"), &format!("{CSP}; script-src *"));
        assert!(compare_html_headers(&rec, &looser, 1500, false, status, Some(CSP)).is_err());
        // Any other header added, removed, changed or moved fails.
        let mut added = got.clone();
        added.insert(3, ("X-Frame-Options".into(), "DENY".into()));
        assert!(compare_html_headers(&rec, &added, 1500, false, status, Some(CSP)).is_err());
        let mut removed = got.clone();
        removed.remove(3);
        assert!(compare_html_headers(&rec, &removed, 1500, false, status, Some(CSP)).is_err());
        let mut changed = got.clone();
        changed[3].1 = "origin".into();
        assert!(compare_html_headers(&rec, &changed, 1500, false, status, Some(CSP)).is_err());
        let mut swapped = got.clone();
        swapped.swap(3, 4);
        assert!(compare_html_headers(&rec, &swapped, 1500, false, status, Some(CSP)).is_err());
    }
    // A HEAD answer gains it too.
    let rec = page_headers("1696");
    let got = with_csp(&page_headers("2900"), CSP);
    assert_eq!(
        compare_html_headers(&rec, &got, 0, true, 200, Some(CSP)),
        Ok(())
    );
}

#[test]
fn enroll_csp_elsewhere_or_twice_fails() {
    let rec = page_headers("10");
    let mut last = page_headers("10");
    last.push(("Content-Security-Policy".into(), CSP.into()));
    assert!(compare_html_headers(&rec, &last, 10, false, 200, Some(CSP)).is_err());
    let mut first = page_headers("10");
    first.insert(0, ("Content-Security-Policy".into(), CSP.into()));
    assert!(compare_html_headers(&rec, &first, 10, false, 200, Some(CSP)).is_err());
    let mut after_ct = page_headers("10");
    after_ct.insert(2, ("Content-Security-Policy".into(), CSP.into()));
    assert!(compare_html_headers(&rec, &after_ct, 10, false, 200, Some(CSP)).is_err());
    let twice = with_csp(&with_csp(&page_headers("10"), CSP), CSP);
    assert!(compare_html_headers(&rec, &twice, 10, false, 200, Some(CSP)).is_err());
    // A lowercase name is another byte.
    let mut lower = with_csp(&page_headers("10"), CSP);
    lower[1].0 = "content-security-policy".into();
    assert!(compare_html_headers(&rec, &lower, 10, false, 200, Some(CSP)).is_err());
}

#[test]
fn none_forbids_any_csp() {
    let rec = page_headers("10");
    assert_eq!(
        compare_html_headers(&rec, &rec, 10, false, 200, None),
        Ok(())
    );
    let got = with_csp(&rec, CSP);
    for status in [200u16, 302, 404, 503] {
        assert!(compare_html_headers(&rec, &got, 10, false, status, None).is_err());
    }
    assert_eq!(csp_to_gain(200, &rec, None), None);
}

#[test]
fn redirect_bodies_gain_nothing() {
    let rec = hs(&[
        CC,
        CT,
        (
            "Location",
            "https://auth.example.org/x?code=${CODE1}&state=st",
        ),
        ("Referrer-Policy", "no-referrer"),
        (
            "Set-Cookie",
            "portcullis_invite=; Path=/invite/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
        ),
        ("X-Robots-Tag", "noindex"),
        ("Date", "<date>"),
        ("Content-Length", "161"),
        ("Connection", "close"),
    ]);
    for status in [301u16, 302, 303, 307, 308] {
        assert_eq!(csp_to_gain(status, &rec, Some(CSP)), None);
        assert_eq!(
            compare_html_headers(&rec, &rec, 161, false, status, Some(CSP)),
            Ok(())
        );
        let got = with_csp(&rec, CSP);
        assert!(compare_html_headers(&rec, &got, 161, false, status, Some(CSP)).is_err());
    }
    // The Location and the cookie stay byte-exact.
    let mut moved = rec.clone();
    moved[2].1 = "https://evil.example.org/".into();
    assert!(compare_html_headers(&rec, &moved, 161, false, 302, Some(CSP)).is_err());
    let mut cookie = rec.clone();
    cookie[4].1 = cookie[4].1.replace("Path=/invite/", "Path=/");
    assert!(compare_html_headers(&rec, &cookie, 161, false, 302, Some(CSP)).is_err());
}

#[test]
fn a_recorded_csp_stays_byte_exact() {
    let rec = with_csp(&page_headers("10"), "default-src 'none'");
    assert_eq!(csp_to_gain(200, &rec, Some(CSP)), None);
    assert_eq!(
        compare_html_headers(&rec, &rec, 10, false, 200, Some(CSP)),
        Ok(())
    );
    let got = with_csp(&page_headers("10"), CSP);
    assert!(compare_html_headers(&rec, &got, 10, false, 200, Some(CSP)).is_err());
}

// ── exception 1: Content-Length and the framing ───────────────────────

#[test]
fn content_length_must_match_the_body() {
    let rec = hs(&[CT, ("Date", "<date>"), ("Content-Length", "100")]);
    let got = hs(&[CT, ("Date", "<date>"), ("Content-Length", "120")]);
    assert_eq!(
        compare_html_headers(&rec, &got, 120, false, 200, None),
        Ok(())
    );
    assert!(compare_html_headers(&rec, &got, 119, false, 200, None).is_err());
    let padded = hs(&[CT, ("Date", "<date>"), ("Content-Length", "0120")]);
    assert!(compare_html_headers(&rec, &padded, 120, false, 200, None).is_err());
    let moved = hs(&[CT, ("Content-Length", "120"), ("Date", "<date>")]);
    assert!(compare_html_headers(&rec, &moved, 120, false, 200, None).is_err());
    let missing = hs(&[CT, ("Date", "<date>")]);
    assert!(compare_html_headers(&rec, &missing, 120, false, 200, None).is_err());
    let twice = hs(&[
        CT,
        ("Date", "<date>"),
        ("Content-Length", "120"),
        ("Content-Length", "120"),
    ]);
    assert!(compare_html_headers(&rec, &twice, 120, false, 200, None).is_err());
    // A chunked live answer where the recorded one has a length.
    let chunked = hs(&[CT, ("Date", "<date>"), ("Transfer-Encoding", "chunked")]);
    assert!(compare_html_headers(&rec, &chunked, 120, false, 200, None).is_err());
    // A bound length (a proxy scenario's ${LEN}) stays byte-exact.
    let bound = hs(&[CT, ("Content-Length", "${LEN}")]);
    assert_eq!(
        compare_html_headers(&bound, &bound, 120, false, 200, None),
        Ok(())
    );
    let digits = hs(&[CT, ("Content-Length", "120")]);
    assert!(compare_html_headers(&bound, &digits, 120, false, 200, None).is_err());
}

#[test]
fn head_html_answer_view() {
    let rec = hs(&[CT, ("Content-Length", "1696")]);
    let got = hs(&[CT, ("Content-Length", "20311")]);
    assert_eq!(compare_html_headers(&rec, &got, 0, true, 200, None), Ok(()));
    // A body on a HEAD answer, or a length that isn't a decimal, fails.
    assert!(compare_html_headers(&rec, &got, 5, true, 200, None).is_err());
    let bad = hs(&[CT, ("Content-Length", "12a")]);
    assert!(compare_html_headers(&rec, &bad, 0, true, 200, None).is_err());
    let empty = hs(&[CT, ("Content-Length", "")]);
    assert!(compare_html_headers(&rec, &empty, 0, true, 200, None).is_err());
    // Every other header stays byte-exact.
    let other = hs(&[("Content-Type", "text/html"), ("Content-Length", "20311")]);
    assert!(compare_html_headers(&rec, &other, 0, true, 200, None).is_err());
    // Both bodies empty: the same (empty) page.
    assert_eq!(compare_bodies(&rec, b"", b""), Ok(()));
}

#[test]
fn framing_follows_the_live_length_only() {
    assert_eq!(
        compare_framing("length:1332", "length:2900", Some("2900")),
        Ok(())
    );
    // The digits must be the live Content-Length's.
    assert!(compare_framing("length:1332", "length:2900", Some("2901")).is_err());
    assert!(compare_framing("length:1332", "length:2900", None).is_err());
    // A HEAD answer read as a GET keeps its ":cut".
    assert_eq!(
        compare_framing("length:1696:cut", "length:2900:cut", Some("2900")),
        Ok(())
    );
    assert!(compare_framing("length:1696:cut", "length:2900", Some("2900")).is_err());
    assert!(compare_framing("length:1332", "length:2900:cut", Some("2900")).is_err());
    // A live chunked answer where the recorded one is length-framed.
    assert!(compare_framing("length:1332", "chunked:1332,0", Some("1332")).is_err());
    assert!(compare_framing("length:1332", "close", Some("1332")).is_err());
    // Everything else byte for byte.
    assert_eq!(compare_framing("none", "none", Some("2900")), Ok(()));
    assert!(compare_framing("none", "length:0", Some("0")).is_err());
    assert_eq!(
        compare_framing("length:N", "length:N", Some("${LEN}")),
        Ok(())
    );
    assert!(compare_framing("length:N", "length:5", Some("5")).is_err());
    assert_eq!(compare_framing("chunked:5,0", "chunked:5,0", None), Ok(()));
    assert!(compare_framing("chunked:5,0", "chunked:7,0", None).is_err());
    assert!(compare_framing("chunked:5,0", "length:5", Some("5")).is_err());
}

#[test]
fn non_html_answers_stay_bytes() {
    let html = hs(&[CT]);
    let plain = hs(&[("Content-Type", "text/plain; charset=utf-8")]);
    assert!(is_html(&html));
    assert!(!is_html(&plain));
    assert!(!is_html(&hs(&[CT, CT])));
    assert!(!is_html(&hs(&[(
        "Content-Type",
        "text/html;charset=utf-8"
    )])));
    assert!(!is_html(&hs(&[("Content-Type", "application/json")])));
    // The 429's plain text (R2).
    let a = b"too many attempts, try again in a minute\n";
    let b = b"too many attempts, try again in a minute.";
    assert!(compare_bodies(&plain, a, b).is_err());
    assert_eq!(compare_bodies(&plain, a, a), Ok(()));
    // The same markup change an HTML page may make fails on a non-HTML body.
    let x = b"<!doctype html><p>x</p>";
    let y = b"<!doctype html><div>x</div>";
    assert_eq!(compare_bodies(&html, x, y), Ok(()));
    assert!(compare_bodies(&plain, x, y).is_err());
    // Even new parts are bytes there.
    let z = b"<!doctype html><p>x</p><ol class=\"pc-steps\"></ol>";
    assert!(compare_bodies(&plain, x, z).is_err());
}
