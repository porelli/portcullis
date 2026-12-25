//! gocompat::html pinned by html/template's output at each of
//! enroll/web/invite.html's sites (vectors/html_escape.json, enroll's
//! oracle_url_test.go `generateHTMLEscape`: rendered through the real
//! template, after checking the escaped tree's pipelines).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice
)]

mod common;

use common::{load_obj, records, unhex, Mismatches};

#[test]
fn html_escape_vectors() {
    let obj = load_obj("html_escape.json");
    let sites: Vec<&str> = obj["sites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    // The contexts gocompat::html documents: one condition, four text
    // outputs with the text escaper alone.
    assert_eq!(
        sites,
        [
            "{{if .Error}}",
            "{{.Error | _html_template_htmlescaper}}",
            "{{.User | _html_template_htmlescaper}}",
            "{{.Domain | _html_template_htmlescaper}}",
            "{{.Expires | _html_template_htmlescaper}}",
        ]
    );
    let mut m = Mismatches::default();
    let mut per_site = std::collections::BTreeMap::<&str, usize>::new();
    for r in records(&obj, "records") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        assert_eq!(f.len(), 3, "{r}");
        *per_site.entry(f[0]).or_default() += 1;
        let got = gocompat::html::escape_text(&unhex(&f[1][1..]));
        if got != unhex(&f[2][1..]) {
            m.add(format!("{r}: got {}", String::from_utf8_lossy(&got)));
        }
    }
    assert_eq!(
        per_site.keys().copied().collect::<Vec<_>>(),
        ["Domain", "Error", "Expires", "User"]
    );
    m.finish("html escape");
}
