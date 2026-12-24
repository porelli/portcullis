//! What an HTML answer shows, and the header rules the replays apply to
//! HTML answers (Plan 10a Task 1; the user's rulings 1 and 4 of 2026-12-22).
//!
//! The restyle changes the markup and the style sheet of every page the gate
//! renders, never what a page says or does. So the replays
//! (`diff_fixed_answers.rs`, `diff_fixed.rs`, `replay.rs`, `pages.rs`) compare
//! an answer whose `Content-Type` is exactly `text/html; charset=utf-8` by
//! its [`Projection`] (the words, ids, links, forms, autofocus and script
//! hooks it shows) and its headers by [`compare_html_headers`]: byte for
//! byte, in order, but for exactly three ruled exceptions. Every other
//! answer (`/metrics`, plain text, the 501 `text/html;charset=utf-8` error
//! bodies, `closed`, `garbage`) stays byte-exact.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use scraper::{ElementRef, Html, Node, Selector};

/// What an HTML page shows. Two pages with equal projections show the same words,
/// ids, links and forms.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Projection {
    /// Visible text runs of <body>, in order, each whitespace-collapsed and trimmed,
    /// empty runs dropped. Skipped: <head>, <style>, <script>, <svg> subtrees and BRAND.
    pub text: Vec<String>,
    /// Every `id` in document order, minus the ids in NEW_IDS.
    pub ids: Vec<String>,
    /// `href` of every <a> in <body>, in order (BRAND skipped), and of <link rel=icon>.
    pub links: Vec<String>,
    /// Per <form>: (action, method, enctype), then per control (<input>, <button>,
    /// <select>, <textarea>): (tag, type, name, value, id).
    pub forms: Vec<FormView>,
    /// Ids of elements with `autofocus`.
    pub autofocus: Vec<String>,
    /// Every `data-*` and `aria-current` attribute: (element id or tag, name, value), in order.
    pub hooks: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FormView {
    pub action: String,
    pub method: String,
    pub enctype: String,
    pub controls: Vec<(String, String, String, String, String)>,
}

/// The restyle's brand: the bar's own `.pc-brand` (the site bar's
/// `<a class="pc-brand">` and the sign-in pages' slim bar's
/// `<span class="pc-brand">`, both children of `header.pc-top`), old portal
/// `main.container > header > h1`. Only the bar's: a `.pc-brand` anywhere
/// else is projected like any other element.
pub const BRAND: &[&str] = &["header.pc-top > .pc-brand", "main.container > header > h1"];

/// Ids the restyle adds (gate.html: the nav).
pub const NEW_IDS: &[&str] = &["site-nav"];

/// The three hashes today's CSP constants carry (pages.json `constants`).
pub const OLD_STYLE_HASHES: [&str; 3] = [
    "sha256-Q+hDgI0nsmJIdMNPA7vgKcx0K+8dUAlKUI9HJmpo3jU=", // PORTAL_CSS
    "sha256-oaSX0z6F8PTg0/BrXTk8EMyOOFkwSqjXEgwgNBtCnyw=", // SIGNIN_CSS (signin, signout)
    "sha256-w1RD8Ho0qGVCLnY6lUkESIFUzFfoWp8mWzH5yuXPPV8=", // SIGNED_OUT_CSS
];

/// The one Content-Type an answer compared by projection has.
pub const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";

/// The recorded deny page's start (rule 3): the oracle's `_deny` wrote no
/// document around it, its first bytes are the favicon link.
pub const DENY_BODY_START: &[u8] = b"<link rel=\"icon\"";

// ── the projection ─────────────────────────────────────────────────────

struct Walk {
    p: Projection,
    brand: Vec<Selector>,
    /// Index in `p.forms` of the <form> being walked.
    form: Option<usize>,
}

/// Elements whose text never shows: the document head, style and script
/// bodies, drawings (an `<svg><title>` is the drawing's, not the page's).
const NO_TEXT: &[&str] = &["head", "style", "script", "svg"];

const CONTROLS: &[&str] = &["input", "button", "select", "textarea"];

fn collapse(s: &str) -> String {
    s.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

/// An element's label in `autofocus` / `hooks`: its id, else its tag.
fn label(el: &ElementRef<'_>) -> String {
    match el.value().attr("id") {
        Some(id) => id.to_string(),
        None => el.value().name().to_string(),
    }
}

impl Walk {
    fn element(&mut self, el: ElementRef<'_>, in_body: bool, no_text: bool, in_brand: bool) {
        let v = el.value();
        let name = v.name();
        let in_body = in_body || name == "body";
        let no_text = no_text || NO_TEXT.contains(&name);
        let in_brand = in_brand || self.brand.iter().any(|s| s.matches(&el));
        if let Some(id) = v.attr("id") {
            if !NEW_IDS.contains(&id) {
                self.p.ids.push(id.to_string());
            }
        }
        if name == "a" && in_body && !in_brand {
            if let Some(href) = v.attr("href") {
                self.p.links.push(href.to_string());
            }
        }
        if name == "link"
            && v.attr("rel").is_some_and(|rel| {
                rel.split_ascii_whitespace()
                    .any(|t| t.eq_ignore_ascii_case("icon"))
            })
        {
            if let Some(href) = v.attr("href") {
                self.p.links.push(href.to_string());
            }
        }
        if v.attr("autofocus").is_some() {
            self.p.autofocus.push(label(&el));
        }
        for (k, val) in v.attrs() {
            if k.starts_with("data-") || k == "aria-current" {
                self.p
                    .hooks
                    .push((label(&el), k.to_string(), val.to_string()));
            }
        }
        let attr = |k: &str| v.attr(k).unwrap_or("").to_string();
        let outer_form = self.form;
        if name == "form" {
            self.p.forms.push(FormView {
                action: attr("action"),
                method: attr("method"),
                enctype: attr("enctype"),
                controls: Vec::new(),
            });
            self.form = Some(self.p.forms.len() - 1);
        } else if CONTROLS.contains(&name) {
            if let Some(f) = self.form {
                self.p.forms[f].controls.push((
                    name.to_string(),
                    attr("type"),
                    attr("name"),
                    attr("value"),
                    attr("id"),
                ));
            }
        }
        for child in el.children() {
            match child.value() {
                Node::Text(t) => {
                    if in_body && !no_text && !in_brand {
                        let run = collapse(t);
                        if !run.is_empty() {
                            self.p.text.push(run);
                        }
                    }
                }
                Node::Element(_) => {
                    if let Some(c) = ElementRef::wrap(child) {
                        self.element(c, in_body, no_text, in_brand);
                    }
                }
                _ => {}
            }
        }
        self.form = outer_form;
    }
}

/// What `html` shows (parsed as a whole document, as a browser does: a
/// fragment such as the deny page gets its head and body from the parser).
/// Err: not UTF-8.
pub fn project(html: &[u8]) -> Result<Projection, String> {
    let text = std::str::from_utf8(html).map_err(|e| format!("not UTF-8: {e}"))?;
    let doc = Html::parse_document(text);
    let mut w = Walk {
        p: Projection {
            text: Vec::new(),
            ids: Vec::new(),
            links: Vec::new(),
            forms: Vec::new(),
            autofocus: Vec::new(),
            hooks: Vec::new(),
        },
        brand: BRAND
            .iter()
            .map(|s| Selector::parse(s).unwrap_or_else(|_| panic!("BRAND selector {s}")))
            .collect(),
        form: None,
    };
    w.element(doc.root_element(), false, false, false);
    Ok(w.p)
}

fn shorten(s: String) -> String {
    if s.chars().count() <= 600 {
        return s;
    }
    let mut out: String = s.chars().take(600).collect();
    out.push('…');
    out
}

/// The first field two projections differ in, worded (None: equal).
pub fn projection_diff(got: &Projection, recorded: &Projection) -> Option<String> {
    fn field<T: std::fmt::Debug + PartialEq>(name: &str, g: &[T], r: &[T]) -> Option<String> {
        if g == r {
            return None;
        }
        let at = g
            .iter()
            .zip(r)
            .position(|(a, b)| a != b)
            .unwrap_or(g.len().min(r.len()));
        Some(shorten(format!(
            "{name} differ at #{at}: got {:?}, recorded {:?} (got {} items, recorded {})",
            g.get(at),
            r.get(at),
            g.len(),
            r.len()
        )))
    }
    field("text runs", &got.text, &recorded.text)
        .or_else(|| field("ids", &got.ids, &recorded.ids))
        .or_else(|| field("links", &got.links, &recorded.links))
        .or_else(|| field("forms", &got.forms, &recorded.forms))
        .or_else(|| field("autofocus", &got.autofocus, &recorded.autofocus))
        .or_else(|| field("hooks", &got.hooks, &recorded.hooks))
}

// ── which answers, and their bodies ────────────────────────────────────

/// Every value of header `name` (case-insensitive), in order.
pub fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// An answer the replays compare by projection: exactly one `Content-Type`,
/// exactly `text/html; charset=utf-8` (not the 501 bodies'
/// `text/html;charset=utf-8`).
pub fn is_html(headers: &[(String, String)]) -> bool {
    header_values(headers, "Content-Type") == [HTML_CONTENT_TYPE]
}

/// Rule 3's recorded deny answer: status 403, a body that starts with
/// `<link rel="icon"`, no `Content-Security-Policy`.
pub fn is_recorded_deny(status: u16, headers: &[(String, String)], body: &[u8]) -> bool {
    status == 403
        && body.starts_with(DENY_BODY_START)
        && header_values(headers, "Content-Security-Policy").is_empty()
}

/// The bodies of a recorded and a live answer: by projection for an HTML
/// answer (`is_html(recorded_headers)`), else byte for byte.
pub fn compare_bodies(
    recorded_headers: &[(String, String)],
    recorded: &[u8],
    got: &[u8],
) -> Result<(), String> {
    if !is_html(recorded_headers) {
        if got == recorded {
            return Ok(());
        }
        let at = got
            .iter()
            .zip(recorded)
            .position(|(a, b)| a != b)
            .unwrap_or(got.len().min(recorded.len()));
        return Err(format!(
            "body bytes differ at {at} (got {} bytes, recorded {})",
            got.len(),
            recorded.len()
        ));
    }
    let want = project(recorded).map_err(|e| format!("recorded body: {e}"))?;
    let have = project(got).map_err(|e| format!("live body: {e}"))?;
    match projection_diff(&have, &want) {
        None => Ok(()),
        Some(d) => Err(format!("page shows something else: {d}")),
    }
}

// ── the header rules (ruling 4) ────────────────────────────────────────

/// The one `'sha256-…'` source of a CSP (rule 2), without its quotes: the
/// value has exactly one `style-src` directive, it holds the value's only
/// `'sha256-…'` source, and that hash is one of `OLD_STYLE_HASHES`.
pub fn style_hash(csp: &str) -> Result<&str, String> {
    let style: Vec<&str> = csp
        .split(';')
        .map(str::trim)
        .filter(|d| d.split_ascii_whitespace().next() == Some("style-src"))
        .collect();
    let &[directive] = style.as_slice() else {
        return Err(format!(
            "{} style-src directives in the recorded CSP {csp:?}",
            style.len()
        ));
    };
    if csp.matches("'sha256-").count() != 1 {
        return Err(format!(
            "the recorded CSP {csp:?} has {} 'sha256-…' sources, not one",
            csp.matches("'sha256-").count()
        ));
    }
    let Some(hash) = directive
        .split_ascii_whitespace()
        .filter_map(|s| s.strip_prefix('\'')?.strip_suffix('\''))
        .find(|h| h.starts_with("sha256-"))
    else {
        return Err(format!(
            "the recorded CSP's style-src {directive:?} has no 'sha256-…' source"
        ));
    };
    if !OLD_STYLE_HASHES.contains(&hash) {
        return Err(format!(
            "the recorded style hash {hash:?} is not one of OLD_STYLE_HASHES"
        ));
    }
    Ok(hash)
}

/// A usable new style hash: `sha256-` and base64.
fn valid_new_hash(h: &str) -> bool {
    h.strip_prefix("sha256-").is_some_and(|b| {
        !b.is_empty()
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
    })
}

/// Rule 2 on one value: `got` is `recorded` with its one style source
/// replaced by `'<new_style_hash>'`; every other byte (`form-action`
/// included) equal.
pub fn compare_csp(recorded: &str, got: &str, new_style_hash: &str) -> Result<(), String> {
    let old = style_hash(recorded)?;
    if !valid_new_hash(new_style_hash) {
        return Err(format!(
            "new style hash {new_style_hash:?} is not sha256-<base64>"
        ));
    }
    let want = recorded.replacen(&format!("'{old}'"), &format!("'{new_style_hash}'"), 1);
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "Content-Security-Policy {got:?}, want {want:?} (recorded {recorded:?})"
        ))
    }
}

/// The live pages' style hash for a recorded answer, rule 2's
/// `new_style_hash`: since Plan 10a Task 2 every page inlines the one
/// `PAGE_CSS`, so it is `'sha256-' + page_style_hash()` whatever the
/// recorded hash was; "" when the answer has no CSP (rule 2 doesn't apply).
pub fn live_style_hash(recorded_headers: &[(String, String)]) -> String {
    if header_values(recorded_headers, "Content-Security-Policy").is_empty() {
        String::new()
    } else {
        format!("sha256-{}", group_gate::pages::page_style_hash())
    }
}

/// The CSP the live gate puts on a deny page (rule 3's `deny_csp`): since
/// Plan 10a Task 5 every deny carries the sign-in pages' `signin_csp()`.
pub fn live_deny_csp() -> String {
    group_gate::pages::signin_csp()
}

/// Rule 3's `deny_csp` for one recorded answer: `live` when it is a
/// recorded deny (`is_recorded_deny`), else "".
pub fn deny_csp_for<'a>(
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    live: &'a str,
) -> &'a str {
    if is_recorded_deny(status, headers, body) {
        live
    } else {
        ""
    }
}

/// The headers of a recorded and a live text/html answer, compared by the rules below.
/// Ok = equal; Err = the first difference, worded.
///
/// Every header byte for byte, in order (callers placeholder `Date` first),
/// except:
/// 1. `Content-Length` sits at the recorded position and is the live body's
///    length; on a HEAD answer any decimal, with an empty body.
/// 2. A recorded `Content-Security-Policy` (one style hash of
///    `OLD_STYLE_HASHES`) is live with that source replaced by
///    `'<new_style_hash>'`, nothing else changed.
/// 3. With a non-empty `deny_csp` (the caller's recorded deny answer, which
///    has no CSP): the live headers are the recorded ones with exactly
///    `Content-Security-Policy: <deny_csp>` inserted right after
///    `Content-Type`.
pub fn compare_html_headers(
    recorded: &[(String, String)],
    got: &[(String, String)],
    got_body_len: usize,
    head: bool,
    new_style_hash: &str,
    deny_csp: &str,
) -> Result<(), String> {
    let mut want: Vec<(String, String)> = recorded.to_vec();
    let csps: Vec<usize> = want
        .iter()
        .enumerate()
        .filter(|(_, (k, _))| k.eq_ignore_ascii_case("Content-Security-Policy"))
        .map(|(i, _)| i)
        .collect();
    match csps.as_slice() {
        [] => {}
        [i] => {
            if !deny_csp.is_empty() {
                return Err("a deny CSP for a recorded answer that has a CSP".to_string());
            }
            let i = *i;
            let live = got
                .get(i)
                .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Security-Policy"))
                .ok_or_else(|| {
                    format!(
                        "header #{i}: got {:?}, recorded Content-Security-Policy",
                        got.get(i).map(|(k, _)| k)
                    )
                })?;
            compare_csp(&want[i].1, &live.1, new_style_hash)?;
            want[i].1 = live.1.clone();
        }
        _ => return Err("the recorded answer has more than one Content-Security-Policy".into()),
    }
    if !deny_csp.is_empty() {
        let Some(ct) = want
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        else {
            return Err("a recorded deny answer without a Content-Type".into());
        };
        want.insert(
            ct + 1,
            ("Content-Security-Policy".to_string(), deny_csp.to_string()),
        );
    }
    if head && got_body_len != 0 {
        return Err(format!("a HEAD answer with a {got_body_len}-byte body"));
    }
    for (i, (w, g)) in want.iter().zip(got).enumerate() {
        if w.0 != g.0 {
            return Err(format!(
                "header #{i}: got {:?}: {:?}, want {:?}: {:?}",
                g.0, g.1, w.0, w.1
            ));
        }
        if w.0.eq_ignore_ascii_case("Content-Length") {
            let ok = if head {
                !g.1.is_empty() && g.1.bytes().all(|c| c.is_ascii_digit())
            } else {
                g.1 == got_body_len.to_string()
            };
            if !ok {
                return Err(format!(
                    "Content-Length {:?} with a {got_body_len}-byte body (head {head})",
                    g.1
                ));
            }
        } else if w.1 != g.1 {
            return Err(format!(
                "header #{i} {:?}: got {:?}, want {:?}",
                w.0, g.1, w.1
            ));
        }
    }
    if want.len() != got.len() {
        let at = want.len().min(got.len());
        return Err(format!(
            "{} headers, want {}: first unmatched got {:?}, want {:?}",
            got.len(),
            want.len(),
            got.get(at),
            want.get(at)
        ));
    }
    Ok(())
}

/// A recorded and a live text/html answer's headers and bodies (status and
/// reason are the caller's, byte-exact): every difference, worded.
pub fn compare_html_answer(
    recorded_headers: &[(String, String)],
    recorded_body: &[u8],
    got_headers: &[(String, String)],
    got_body: &[u8],
    head: bool,
    new_style_hash: &str,
    deny_csp: &str,
) -> Vec<String> {
    let mut diff = Vec::new();
    if let Err(e) = compare_html_headers(
        recorded_headers,
        got_headers,
        got_body.len(),
        head,
        new_style_hash,
        deny_csp,
    ) {
        diff.push(format!(
            "headers: {e}\n      got {got_headers:?}\n      recorded {recorded_headers:?}"
        ));
    }
    if let Err(e) = compare_bodies(recorded_headers, recorded_body, got_body) {
        diff.push(e);
    }
    diff
}
