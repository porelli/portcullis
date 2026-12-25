//! pages — `web/invite.html` rendered as Go's `html/template` writes it
//! (`templates.ExecuteTemplate(w, "invite.html", data)`, main.go:586):
//! each text node is one `Write`, each `{{…}}` output one `Write` of its
//! escaped text (`fmt.Fprint`; an empty one writes nothing on the wire:
//! `response.write` returns at a zero length), the escaping
//! `gocompat::html::escape_text` (the four sites are all HTML text: the
//! oracle checks the escaped tree). The template is the Go file itself
//! (include_bytes), cut at its seven actions; a file whose actions differ
//! renders nothing (`render_invite` = None: the caller answers 500, fail
//! closed). There is no raw insert: every value goes through the escaper.
//!
//! The write sizes matter on the wire: a page over 2048 bytes leaves Go's
//! `bufio.Writer` (`bufferBeforeChunkingSize`) in pieces cut by these
//! writes, so the server replays them (`Reply::writes`). Vectors
//! `pages.json` (every `s.page` call site × hostile strings in every
//! field; the body, the writes and the whole answer), `tests/pages.rs`.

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
    /// An error page's tone (Task 4's template reads it).
    pub error_tone: ErrorTone,
    /// Whether an error page offers "Try again" (only the two 503s).
    pub retry: bool,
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

const ACTIONS: [&[u8]; 7] = [
    b"{{if .Error}}",
    b"{{.Error}}",
    b"{{else}}",
    b"{{.User}}",
    b"{{.Domain}}",
    b"{{.Expires}}",
    b"{{end}}",
];

/// The template's eight text nodes around [`ACTIONS`].
fn texts() -> Option<[&'static [u8]; 8]> {
    let mut out: [&'static [u8]; 8] = [b""; 8];
    let mut rest = INVITE_HTML;
    for (i, a) in ACTIONS.iter().enumerate() {
        let at = rest.windows(a.len()).position(|w| w == *a)?;
        *out.get_mut(i)? = rest.get(..at)?;
        rest = rest.get(at.checked_add(a.len())?..)?;
    }
    *out.get_mut(7)? = rest;
    // No other action anywhere.
    if out.iter().any(|t| t.windows(2).any(|w| w == b"{{")) {
        return None;
    }
    Some(out)
}

/// The rendered page and its non-empty write sizes, in order.
pub fn render_invite(d: &PageData<'_>) -> Option<(Vec<u8>, Vec<usize>)> {
    let t = texts()?;
    let [t0, t1, t2, t3, t4, t5, t6, t7] = t;
    let mut body = Vec::new();
    let mut writes = Vec::new();
    let mut put = |b: &[u8]| {
        if !b.is_empty() {
            body.extend_from_slice(b);
            writes.push(b.len());
        }
    };
    put(t0);
    if !d.error.is_empty() {
        put(t1);
        put(&escape_text(d.error));
        put(t2);
    } else {
        put(t3);
        put(&escape_text(d.user));
        put(t4);
        put(&escape_text(d.domain));
        put(t5);
        put(&escape_text(d.expires));
        put(t6);
    }
    put(t7);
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
            whole_body: false,
        },
        None => gocompat::http::error(Header::new(), b"internal error", 500).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::valid_hostname;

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
