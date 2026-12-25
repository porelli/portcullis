//! What an HTML answer shows, and the header rules the replays apply to
//! HTML answers: the user's rulings 4 and 5 of 2026-12-22 applied to
//! enroll (Plan 10c Task 3a), a port of group-gate's
//! `tests/common/html_view.rs` (Plan 10a).
//!
//! The restyle changes the markup and the style of every invite page,
//! never what a page says or does. So the replays (`diff_fixed.rs`,
//! `pages.rs`, `invite.rs`) compare an answer whose `Content-Type` is
//! exactly `text/html; charset=utf-8` by its [`Projection`] (the words,
//! ids, links, forms, autofocus and hooks it shows) and its headers by
//! [`compare_html_headers`]: byte for byte, in order, but for exactly the
//! ruled exceptions. Every other answer stays byte-exact.
//!
//! Differences from the gate's (the controller's rulings R3, R5, R6, R11):
//! - no style-hash swap (that exception is the gate's alone: enroll's
//!   pages have no `<style>`, so their CSP holds no style hash);
//! - [`ICON_PREFIX`] (R11): the live page's head may carry exactly one
//!   `link[rel=icon]` with a `data:image/svg+xml` href (the gate's mark,
//!   R14), left out of the live projection; a recorded page holding an
//!   icon link, a second live icon, one outside the head or another href
//!   is an error;
//! - [`NEW_PARTS`] (`ol.pc-steps`, `#invite-retry`): the whole subtree
//!   contributes nothing (text, ids, links, forms, autofocus, hooks), and a
//!   recorded page holding one is an error;
//! - text runs don't break at the phrasing elements [`PHRASING`] (a run is
//!   the collapsed concatenation of the text between block boundaries);
//! - bodies are read as lossy UTF-8 on both sides (pages.json's hostile
//!   bytes);
//! - the CSP rule takes the expected CSP as a parameter: `None` = no CSP
//!   may be gained; `Some(csp)` = a recorded non-3xx answer without one
//!   gains exactly `Content-Security-Policy: <csp>` once, right before
//!   `Content-Type` (Go's sorted header order), a 3xx gains nothing.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::string_slice
)]

use scraper::{ElementRef, Html, Node, Selector};

/// What an HTML page shows. Two pages with equal projections show the same
/// words, ids, links and forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Projection {
    /// Visible text runs of <body>, in order: the text between two block
    /// boundaries (any element but [`PHRASING`]), concatenated,
    /// whitespace-collapsed and trimmed; empty runs dropped. Skipped:
    /// <head>, <style>, <script>, <svg> subtrees, BRAND and NEW_PARTS.
    pub text: Vec<String>,
    /// Every `id` in document order (NEW_PARTS skipped).
    pub ids: Vec<String>,
    /// `href` of every <a> in <body>, in order (BRAND skipped), and of <link rel=icon>.
    pub links: Vec<String>,
    /// Per <form>: (action, method, enctype), then per control (<input>, <button>,
    /// <select>, <textarea>): (tag, type, name, value, id).
    pub forms: Vec<FormView>,
    /// Ids (else tags) of elements with `autofocus`.
    pub autofocus: Vec<String>,
    /// Every `data-*` and `aria-current` attribute: (element id or tag, name, value), in order.
    pub hooks: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormView {
    pub action: String,
    pub method: String,
    pub enctype: String,
    pub controls: Vec<(String, String, String, String, String)>,
}

/// The restyle's brand: the bar's own `.pc-brand` (a child of
/// `header.pc-top`). A `.pc-brand` anywhere else is projected like any
/// other element.
pub const BRAND: &[&str] = &["header.pc-top > .pc-brand"];

/// What the restyle adds to the invite pages (the steps list, the 503's
/// "Try again" link): the whole subtree contributes nothing; a recorded
/// page holding one is an error.
pub const NEW_PARTS: &[&str] = &["ol.pc-steps", "#invite-retry"];

/// Elements a text run goes through (ruling R3(b)).
pub const PHRASING: &[&str] = &["strong", "b", "span", "em", "i", "code", "small"];

/// The one Content-Type an answer compared by projection has.
pub const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";

// ── the projection ─────────────────────────────────────────────────────

struct Walk {
    p: Projection,
    brand: Vec<Selector>,
    parts: Vec<Selector>,
    /// NEW_PARTS subtrees met.
    new_parts: usize,
    /// The text run being gathered (raw, collapsed when flushed).
    run: String,
    /// Index in `p.forms` of the <form> being walked.
    form: Option<usize>,
    /// Every `<link rel=icon>` met, in order (R11).
    icons: Vec<Icon>,
}

/// One `<link rel=icon>` (R11): its href, whether it sits in the head
/// (outside <body>), and its index in the projection's links.
struct Icon {
    href: Option<String>,
    in_head: bool,
    link: Option<usize>,
}

/// R11: the one live-only head icon link's href starts with one of these
/// (a `data:` SVG; the invite favicon is `data:image/svg+xml;base64,…`).
pub const ICON_PREFIX: [&str; 2] = ["data:image/svg+xml;base64,", "data:image/svg+xml,"];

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
    fn flush(&mut self) {
        let run = collapse(&self.run);
        self.run.clear();
        if !run.is_empty() {
            self.p.text.push(run);
        }
    }

    fn element(&mut self, el: ElementRef<'_>, in_body: bool, no_text: bool, in_brand: bool) {
        if self.parts.iter().any(|s| s.matches(&el)) {
            // Contributes nothing at all, not even a run boundary: the
            // page reads as if the subtree weren't there.
            self.new_parts += 1;
            return;
        }
        let v = el.value();
        let name = v.name();
        let block = !PHRASING.contains(&name);
        if block {
            self.flush();
        }
        let in_body = in_body || name == "body";
        let no_text = no_text || NO_TEXT.contains(&name);
        let in_brand = in_brand || self.brand.iter().any(|s| s.matches(&el));
        if let Some(id) = v.attr("id") {
            self.p.ids.push(id.to_string());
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
            // An icon link without an href is still an icon link (R11).
            self.icons.push(Icon {
                href: v.attr("href").map(str::to_string),
                in_head: !in_body,
                link: v.attr("href").map(|_| self.p.links.len()),
            });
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
                        self.run.push_str(t);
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
        if block {
            self.flush();
        }
        self.form = outer_form;
    }
}

fn walk(html: &[u8]) -> (Projection, usize, Vec<Icon>) {
    let text = String::from_utf8_lossy(html);
    let doc = Html::parse_document(&text);
    let sel = |list: &[&str]| -> Vec<Selector> {
        list.iter()
            .map(|s| Selector::parse(s).unwrap_or_else(|_| panic!("selector {s}")))
            .collect()
    };
    let mut w = Walk {
        p: Projection {
            text: Vec::new(),
            ids: Vec::new(),
            links: Vec::new(),
            forms: Vec::new(),
            autofocus: Vec::new(),
            hooks: Vec::new(),
        },
        brand: sel(BRAND),
        parts: sel(NEW_PARTS),
        new_parts: 0,
        run: String::new(),
        form: None,
        icons: Vec::new(),
    };
    w.element(doc.root_element(), false, false, false);
    w.flush();
    (w.p, w.new_parts, w.icons)
}

/// R11: a live page may carry exactly one icon link, in the head, whose
/// href starts with an [`ICON_PREFIX`]; it is left out of `have.links`.
/// None is fine (redirect bodies); anything else is an error.
fn drop_live_icon(have: &mut Projection, icons: &[Icon]) -> Result<(), String> {
    let [icon] = icons else {
        if icons.is_empty() {
            return Ok(());
        }
        return Err(format!(
            "the live body holds {} icon links, R11 allows one",
            icons.len()
        ));
    };
    let href = icon.href.as_deref().unwrap_or("");
    if !icon.in_head {
        return Err("the live icon link is outside the head (R11)".into());
    }
    if !ICON_PREFIX.iter().any(|p| href.starts_with(p)) {
        return Err(format!(
            "the live icon link's href isn't a data:image/svg+xml URI (R11): {:?}",
            shorten(href.to_string())
        ));
    }
    if let Some(i) = icon.link {
        have.links.remove(i);
    }
    Ok(())
}

/// What `html` shows (parsed as a whole document, as a browser does; bytes
/// that aren't UTF-8 read as U+FFFD, ruling R5).
pub fn project(html: &[u8]) -> Projection {
    walk(html).0
}

/// How many NEW_PARTS subtrees `html` holds.
pub fn new_parts_in(html: &[u8]) -> usize {
    walk(html).1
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
/// exactly `text/html; charset=utf-8`.
pub fn is_html(headers: &[(String, String)]) -> bool {
    header_values(headers, "Content-Type") == [HTML_CONTENT_TYPE]
}

/// The bodies of a recorded and a live answer: by projection for an HTML
/// answer (`is_html(recorded_headers)`), else byte for byte. A recorded
/// HTML body holding a NEW_PARTS subtree is an error.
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
    let (want, parts, recorded_icons) = walk(recorded);
    if parts != 0 {
        return Err(format!(
            "the recorded body holds {parts} of the restyle's new parts ({NEW_PARTS:?})"
        ));
    }
    if !recorded_icons.is_empty() {
        return Err(format!(
            "the recorded body holds {} icon link(s): R11 allows only a live-only one",
            recorded_icons.len()
        ));
    }
    let (mut have, _, icons) = walk(got);
    drop_live_icon(&mut have, &icons)?;
    match projection_diff(&have, &want) {
        None => Ok(()),
        Some(d) => Err(format!("page shows something else: {d}")),
    }
}

// ── the header rules (rulings 4/5, R6) ─────────────────────────────────

/// The CSP a recorded answer must gain (R6): `expected` for a non-3xx
/// answer without a `Content-Security-Policy`, else none.
pub fn csp_to_gain<'a>(
    status: u16,
    recorded: &[(String, String)],
    expected: Option<&'a str>,
) -> Option<&'a str> {
    let csp = expected?;
    if (300..400).contains(&status)
        || !header_values(recorded, "Content-Security-Policy").is_empty()
    {
        return None;
    }
    Some(csp)
}

/// The headers of a recorded and a live text/html answer, compared by the
/// rules below. Ok = equal; Err = the first difference, worded.
///
/// Every header byte for byte, in order (callers placeholder `Date`
/// first), except:
/// 1. `Content-Length` sits at the recorded position and is the live
///    body's length (a recorded value that isn't a decimal — a bound
///    placeholder — stays byte-exact); on a HEAD answer any decimal, with
///    an empty body.
/// 2. (the gate's style hash: no enroll case.)
/// 3. With `expected_csp` = Some(csp), a recorded non-3xx answer without a
///    CSP: the live headers are the recorded ones with exactly
///    `Content-Security-Policy: <csp>` inserted right before
///    `Content-Type`. None: nothing may be added.
pub fn compare_html_headers(
    recorded: &[(String, String)],
    got: &[(String, String)],
    got_body_len: usize,
    head: bool,
    status: u16,
    expected_csp: Option<&str>,
) -> Result<(), String> {
    let mut want: Vec<(String, String)> = recorded.to_vec();
    if let Some(csp) = csp_to_gain(status, recorded, expected_csp) {
        let Some(ct) = want
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        else {
            return Err("a recorded HTML answer without a Content-Type".into());
        };
        want.insert(ct, ("Content-Security-Policy".to_string(), csp.to_string()));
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
        let decimal = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
        if w.0.eq_ignore_ascii_case("Content-Length") && decimal(&w.1) {
            let ok = if head {
                decimal(&g.1)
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

/// Exception 1 on the replay's framing: a recorded `length:<digits><rest>`
/// is live `length:<live Content-Length><rest>` (the same `rest`, e.g.
/// `:cut`); every other framing (`none`, `chunked:…`, `close`, a bound
/// `length:N`) byte for byte. So a live chunked answer where the recorded
/// one is length-framed is a difference.
pub fn compare_framing(recorded: &str, got: &str, live_cl: Option<&str>) -> Result<(), String> {
    let split = |f: &str| -> Option<(String, String)> {
        let r = f.strip_prefix("length:")?;
        let d = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
        if d == 0 {
            return None;
        }
        Some((r[..d].to_string(), r[d..].to_string()))
    };
    let Some((_, rest)) = split(recorded) else {
        return if recorded == got {
            Ok(())
        } else {
            Err(format!("framing {got:?}, recorded {recorded:?}"))
        };
    };
    match (split(got), live_cl) {
        (Some((n, r)), Some(cl)) if r == rest && n == cl => Ok(()),
        _ => Err(format!(
            "framing {got:?} (live Content-Length {live_cl:?}), recorded {recorded:?}"
        )),
    }
}

/// A recorded and a live text/html answer's headers and bodies (status and
/// reason are the caller's, byte-exact): every difference, worded.
pub fn compare_html_answer(
    recorded_headers: &[(String, String)],
    recorded_body: &[u8],
    got_headers: &[(String, String)],
    got_body: &[u8],
    head: bool,
    status: u16,
    expected_csp: Option<&str>,
) -> Vec<String> {
    let mut diff = Vec::new();
    if let Err(e) = compare_html_headers(
        recorded_headers,
        got_headers,
        got_body.len(),
        head,
        status,
        expected_csp,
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
