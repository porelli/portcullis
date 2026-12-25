//! html — Go 1.27.4 `html/template`'s escaping at the sites of
//! `enroll/web/invite.html`, ported from
//! `$(GOTOOLCHAIN=go1.27.4 go env GOROOT)/src/html/template/`.
//!
//! The contextual escaper (escape.go `escapeAction`, :172) gives each
//! `{{…}}` output a chain by its context. invite.html (Plan 10c) has five
//! outputs (Domain twice) and four conditions, all in HTML text
//! (`stateText`, `delimNone`: element content of `<span>` / `<p>` /
//! `<strong>`, outside any tag, attribute, `<script>`, `<style>`, `<title>`
//! or comment):
//!
//! | site | context | chain (escape.go:252) |
//! |---|---|---|
//! | `{{if .Error}}`, `{{if eq .ErrorTone "danger"}}`, `{{if .Retry}}`, `{{if .Authenticator}}` | conditions, not outputs | none |
//! | `<span class="pc-brand">…{{.Domain}}</span>` (the brand bar) | text | `_html_template_htmlescaper` |
//! | `<p>{{.Error}}</p>` (in the alert) | text | `_html_template_htmlescaper` |
//! | `<strong class="pc-mono">{{.User}}</strong>` | text | `_html_template_htmlescaper` |
//! | `<strong>{{.Domain}}</strong>` | text | `_html_template_htmlescaper` |
//! | `<span class="pc-mono">{{.Expires}}</span>` | text | `_html_template_htmlescaper` |
//!
//! The oracle (enroll's oracle_url_test.go, now deleted: `generateHTMLEscape`) checked the
//! escaped tree of the pre-restyle template had exactly its four text
//! pipelines before it wrote a vector; the restyle added only text sites
//! (enroll's `pages::render_invite` escapes each; `tests/invite.rs`
//! `invite_page_escapes`). Only the text escaper is
//! ported: no attribute, URL, JS or CSS site exists. Every value enroll
//! passes there is a Go `string` (invite.go:462–530), so `stringify`
//! (content.go:151) gives `contentTypePlain` and `htmlEscaper` (html.go:45)
//! always runs the replacer.

/// Go `htmlReplacementTable` (html.go:55): the runes replaced in text and
/// quoted attributes. Index = rune; every other rune is kept.
fn replacement(r: char) -> Option<&'static [u8]> {
    match r {
        '\0' => Some("\u{FFFD}".as_bytes()),
        '"' => Some(b"&#34;"),
        '&' => Some(b"&amp;"),
        '\'' => Some(b"&#39;"),
        '+' => Some(b"&#43;"),
        '<' => Some(b"&lt;"),
        '>' => Some(b"&gt;"),
        _ => None,
    }
}

/// Go `htmlEscaper` (html.go:45) of a plain string: `htmlReplacer(s,
/// htmlReplacementTable, true)` (html.go:144). Runes are decoded as
/// `utf8.DecodeRuneInString` does: an invalid byte is `RuneError` of width
/// 1, which is past the table, so the byte is copied unchanged (badRunes
/// is a no-op there).
pub fn escape_text(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s;
    while !rest.is_empty() {
        let (r, w) = crate::utf8::decode_rune(rest);
        let w = w.max(1);
        let (head, tail) = rest.split_at(w.min(rest.len()));
        // An invalid byte decodes as U+FFFD with width 1: not in the table.
        match replacement(r) {
            Some(repl) => out.extend_from_slice(repl),
            None => out.extend_from_slice(head),
        }
        rest = tail;
    }
    out
}
