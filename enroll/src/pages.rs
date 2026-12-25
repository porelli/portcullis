//! pages — `web/invite.html` rendered as Go's `html/template` writes it
//! (`templates.ExecuteTemplate(w, "invite.html", data)`, main.go:586):
//! each text node is one `Write`, each `{{…}}` output one `Write` of its
//! escaped text (`fmt.Fprint`; an empty one writes nothing on the wire:
//! `response.write` returns at a zero length), the escaping
//! `gocompat::html::escape_text` (the four sites are all HTML text: the
//! oracle checked the escaped tree). The template is the file itself
//! (include_bytes), cut at its sixteen actions (Plan 10c Task 4: the
//! shared style, the brand bar, the alert's tone, "Try again", the
//! steps); a file whose actions differ renders nothing (`render_invite` =
//! None: the caller answers 500, fail closed). There is no raw insert:
//! every value goes through the escaper, and every value sits in element
//! text (the tone, "Try again" and the steps choose fixed text).
//!
//! The pages are over 2048 bytes now; `page` sends them whole with
//! Content-Length (`Reply::whole_body`, ruling R4), never chunked. Vectors
//! `pages.json` (every `s.page` call site × hostile strings in every
//! field; the body, the writes and the whole answer), `tests/pages.rs`,
//! compared by what the page shows (ruling R5).

use gocompat::html::escape_text;
use gocompat::http::server::Reply;
use gocompat::http::{Answer, Body, Header};

/// The invite pages' Content-Security-Policy (Plan 10c Task 3): nothing
/// but the shared CSS and fonts (`'self'`) and data: images; the form
/// posts back to enroll and its redirects end on Keycloak, so
/// `form-action` is `'self' https://auth.<domain>` — or `'self'` alone
/// when `domain` isn't a hostname by the gate's `valid_hostname` rule
/// (fail closed: nothing from the configuration but a checked hostname
/// ever reaches the header).
pub fn invite_csp(domain: &[u8]) -> String {
    let auth = match std::str::from_utf8(domain) {
        Ok(d) if valid_hostname(d) => format!(" https://auth.{d}"),
        _ => String::new(),
    };
    format!(
        "default-src 'none'; style-src 'self'; font-src 'self'; img-src data:; \
         form-action 'self'{auth}; base-uri 'none'; frame-ancestors 'none'"
    )
}

/// group-gate's `valid_hostname` (group-gate/src/hosts.rs), ported
/// without a regex: `^(?:LABEL\.)+LABEL$` with LABEL =
/// `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`, 1–253 characters — lowercase
/// LDH labels of 1–63, no edge hyphen, at least two labels, no empty
/// label, trailing dot, port or wildcard.
fn valid_hostname(value: &str) -> bool {
    if !(1..=253).contains(&value.len()) {
        return false;
    }
    let mut labels = 0usize;
    for label in value.split('.') {
        let b = label.as_bytes();
        let ldh = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-';
        let edge = |c: Option<&u8>| c.is_some_and(|c| *c != b'-');
        if !(1..=63).contains(&b.len()) || !b.iter().all(ldh) || !edge(b.first()) || !edge(b.last())
        {
            return false;
        }
        labels = labels.saturating_add(1);
    }
    labels >= 2
}

/// A refusal page's tone (Plan 10c Task 3; the template reads it from
/// Task 4): set by the handlers only, never from input.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorTone {
    /// A refusal that stays (gone, administrator, not eligible).
    #[default]
    Danger,
    /// Something down for now: the same link may work again (the 503s).
    Warn,
}

impl ErrorTone {
    /// The tone's fixed text (`danger` | `warn`).
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            ErrorTone::Danger => b"danger",
            ErrorTone::Warn => b"warn",
        }
    }
}

/// The Go template file, byte for byte.
pub const INVITE_HTML: &[u8] = include_bytes!("../web/invite.html");

/// The template's `{{if eq .ErrorTone "danger"}}`: exactly `danger` takes
/// the danger branch; anything else (empty, unknown) renders warn.
pub fn tone_is_danger(tone: &[u8]) -> bool {
    tone == b"danger"
}

/// The keys the handlers' maps carry (invite.go:479-563): Error, or User
/// and Expires; Domain always (`page` sets it). A missing key is the empty
/// value: html/template prints a missing map key as "" and `{{if}}` takes
/// it as false, as it does "".
#[derive(Debug, Clone, Default)]
pub struct PageData<'a> {
    pub error: &'a [u8],
    pub user: &'a [u8],
    pub domain: &'a [u8],
    pub expires: &'a [u8],
    /// An error page's tone: the alert's class and role.
    pub error_tone: ErrorTone,
    /// Whether an error page offers "Try again" (only the two 503s).
    pub retry: bool,
    /// The landing's steps: the invite also asks for an authenticator app
    /// (three steps instead of two).
    pub authenticator: bool,
}

impl<'a> PageData<'a> {
    /// An error page's map (`{"Error": text, "ErrorTone": tone, "Retry": retry}`).
    pub fn error(text: &'a [u8], error_tone: ErrorTone, retry: bool) -> PageData<'a> {
        PageData {
            error: text,
            error_tone,
            retry,
            ..Default::default()
        }
    }
}

/// The template's actions in file order (Plan 10c Task 4): the brand
/// bar's Domain; the error branch (the alert's tone, the text, "Try
/// again"); the landing (User, Domain, the steps, Expires).
const ACTIONS: [&[u8]; 16] = [
    b"{{.Domain}}",
    b"{{if .Error}}",
    b"{{if eq .ErrorTone \"danger\"}}",
    b"{{else}}",
    b"{{end}}",
    b"{{.Error}}",
    b"{{if .Retry}}",
    b"{{end}}",
    b"{{else}}",
    b"{{.User}}",
    b"{{.Domain}}",
    b"{{if .Authenticator}}",
    b"{{else}}",
    b"{{end}}",
    b"{{.Expires}}",
    b"{{end}}",
];

/// The number of text nodes around [`ACTIONS`].
const TEXTS: usize = 17;

/// The template's text nodes around [`ACTIONS`]: text `i` is the one
/// before action `i`, the last one after the last action.
fn texts() -> Option<[&'static [u8]; TEXTS]> {
    let mut out: [&'static [u8]; TEXTS] = [b""; TEXTS];
    let mut rest = INVITE_HTML;
    for (i, a) in ACTIONS.iter().enumerate() {
        let at = rest.windows(a.len()).position(|w| w == *a)?;
        *out.get_mut(i)? = rest.get(..at)?;
        rest = rest.get(at.checked_add(a.len())?..)?;
    }
    *out.get_mut(ACTIONS.len())? = rest;
    // No other action anywhere.
    if out.iter().any(|t| t.windows(2).any(|w| w == b"{{")) {
        return None;
    }
    Some(out)
}

/// The rendered page and its non-empty write sizes, in order. Every value
/// goes through `escape_text` (Go's `htmlEscaper`, which also escapes `"`
/// and `'`); all four sit in element text. The tone, "Try again" and the
/// steps pick fixed template text, never a value.
pub fn render_invite(d: &PageData<'_>) -> Option<(Vec<u8>, Vec<usize>)> {
    let t = texts()?;
    let [t0, t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11, t12, t13, t14, t15, t16] = t;
    let mut body = Vec::new();
    let mut writes = Vec::new();
    let mut put = |b: &[u8]| {
        if !b.is_empty() {
            body.extend_from_slice(b);
            writes.push(b.len());
        }
    };
    put(t0);
    put(&escape_text(d.domain));
    put(t1);
    if !d.error.is_empty() {
        put(t2);
        if tone_is_danger(d.error_tone.as_bytes()) {
            put(t3);
        } else {
            put(t4);
        }
        put(t5);
        put(&escape_text(d.error));
        put(t6);
        if d.retry {
            put(t7);
        }
        put(t8);
    } else {
        put(t9);
        put(&escape_text(d.user));
        put(t10);
        put(&escape_text(d.domain));
        put(t11);
        if d.authenticator {
            put(t12);
        } else {
            put(t13);
        }
        put(t14);
        put(&escape_text(d.expires));
        put(t15);
    }
    put(t16);
    Some((body, writes))
}

/// Go `page` (invite.go:479) once Domain is in `data`: noStore's three
/// headers, the invite CSP for `data.domain` (Plan 10c Task 3; the
/// header map writes sorted, so it lands between Cache-Control and
/// Content-Type as Go's would), Content-Type, `WriteHeader(status)`, the
/// page in its writes. A template that doesn't cut (never with the
/// shipped file) is a 500, as before, without the CSP.
pub fn page(status: u16, data: &PageData<'_>) -> Reply {
    let mut header = Header::new();
    crate::invite::no_store_into(&mut header);
    header.set(
        b"Content-Security-Policy",
        invite_csp(data.domain).as_bytes(),
    );
    header.set(b"Content-Type", b"text/html; charset=utf-8");
    match render_invite(data) {
        Some((body, writes)) => Reply {
            answer: Answer {
                status,
                header,
                body: Body::Plain(body),
            },
            writes: Some(writes),
            // Ruling R4: length-framed whatever the size (never chunked).
            whole_body: true,
        },
        None => gocompat::http::error(Header::new(), b"internal error", 500).into(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{render_invite, tone_is_danger, valid_hostname, ErrorTone, PageData};

    /// `{{if eq .ErrorTone "danger"}}`: only `danger`; empty or unknown
    /// tones render warn.
    #[test]
    fn unknown_tone_renders_warn() {
        assert!(tone_is_danger(b"danger"));
        for t in [&b""[..], b"warn", b"Danger", b"danger ", b"info", b"\0"] {
            assert!(!tone_is_danger(t), "{t:?}");
        }
        assert_eq!(ErrorTone::default(), ErrorTone::Danger);
        let page = |tone, retry| {
            let (b, _) = render_invite(&PageData::error(b"x", tone, retry)).unwrap();
            String::from_utf8(b).unwrap()
        };
        let d = page(ErrorTone::Danger, false);
        assert!(d.contains("<div class=\"pc-alert pc-alert--danger\" role=\"alert\">"));
        assert!(!d.contains("pc-alert--warn") && !d.contains("invite-retry"));
        let w = page(ErrorTone::Warn, true);
        assert!(w.contains("<div class=\"pc-alert pc-alert--warn\" role=\"status\">"));
        assert!(!w.contains("pc-alert--danger"));
        assert!(w.contains("<a class=\"pc-btn\" id=\"invite-retry\" href=\"\">"));
        assert!(w.contains("<div><p>x</p></div></div>"));
    }

    /// group-gate's `valid_hostname` cases: lowercase LDH labels, at
    /// least two, 1–63 each without an edge hyphen, 1–253 in all.
    #[test]
    fn valid_hostname_is_the_gates_rule() {
        let l63 = "a".repeat(63);
        let at_253 = format!("{l63}.{l63}.{l63}.{}", "d".repeat(61));
        let at_254 = format!("{at_253}d");
        for ok in [
            "example.org",
            "a.b",
            "0.9",
            "a-b.c--d.example",
            "xn--bcher-kva.example",
            &format!("{l63}.org"),
            &at_253,
        ] {
            assert!(valid_hostname(ok), "{ok}");
        }
        for bad in [
            "",
            "example",
            "Example.org",
            "EXAMPLE.ORG",
            "example.org.",
            ".example.org",
            "a..org",
            "-a.org",
            "a-.org",
            "a.-org",
            "a_b.org",
            "*.example.org",
            "example.org:443",
            "ex ample.org",
            "a;b.org",
            "a'b.org",
            "a\"b.org",
            "example.org\n",
            "\u{e9}xample.org",
            &format!("{}a.org", "a".repeat(63)),
            &at_254,
        ] {
            assert!(!valid_hostname(bad), "{bad:?}");
        }
    }
}
