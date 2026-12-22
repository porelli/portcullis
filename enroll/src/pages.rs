//! pages — `web/invite.html` rendered as Go's `html/template` writes it
//! (`templates.ExecuteTemplate(w, "invite.html", data)`, main.go:586):
//! each text node is one `Write`, each `{{…}}` output one `Write` of its
//! escaped text (`fmt.Fprint`; an empty one writes nothing on the wire),
//! the escaping `gocompat::html::escape_text` (the four sites are all
//! HTML text). The template is the Go file itself (include_bytes), cut at
//! its seven actions; a file whose actions differ renders nothing
//! (`render_invite` = None: the caller answers 500, fail closed).
//!
//! Task 10 renders it for the invite handlers; Task 11 owns its vectors.

use gocompat::html::escape_text;

/// The Go template file, byte for byte.
pub const INVITE_HTML: &[u8] = include_bytes!("../web/invite.html");

/// What `page()` passes (invite.go:479): Error, or User / Expires; Domain
/// always.
#[derive(Debug, Clone, Default)]
pub struct InviteData<'a> {
    pub error: &'a [u8],
    pub user: &'a [u8],
    pub domain: &'a [u8],
    pub expires: &'a [u8],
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

/// The rendered page and its write sizes.
pub fn render_invite(d: &InviteData<'_>) -> Option<(Vec<u8>, Vec<usize>)> {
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
