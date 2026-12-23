//! Every HTML page group-gate serves (group-gate.py 704–985, 2253–2256,
//! 2491–2512, 3553–3877, `_deny`'s body 3945), byte for byte: each
//! `render_*` returns the `str` Python builds; the handler sends its UTF-8
//! bytes (`page.encode()`, `String::into_bytes`).
//!
//! Escaping: every value goes through `html.escape(v, quote=True)`
//! (`& < > " '` → `&amp; &lt; &gt; &quot; &#x27;`; Python's default `quote`
//! is True, so `html.escape(text)` is the same function); where Python
//! escapes `str(v)` of a JSON value (the portal's fields) `py_str` gives
//! that text first. Nothing else is interpolated: the CSS, the SVG mark
//! and favicon and every word are constants; banners are
//! `render_banner`'s HTML (already escaped), like Python.
//!
//! Every page (Access Denied and VPN only included, since plan 10a Task 5)
//! is a whole document that inlines the one `PAGE_CSS` (the Hub's
//! shared tokens + base sheets, `assets/`): `portal_csp`, `signin_csp`,
//! `signout_csp` and `signed_out_csp` all hash those bytes
//! (`page_style_hash`), and differ only in `form-action`.
//!
//! Where Python raises (a `KeyError` for a method without words, a
//! `TypeError` iterating a JSON number as a URL list; `_safe_url` catches
//! urlsplit's `ValueError` since PR #166, `app_name` always did) the
//! function returns `Err(PageError)`: the
//! server answers as for any handler exception (R8, a 500). A banner whose
//! `until` makes `math.ceil` raise (never from a parsed record: both
//! bounds are finite) is `""` here, which the caller denies.

use crate::hosts::{valid_hostname, DENY_GROUP};
use crate::icons;
use crate::impersonation::{valid_reason, valid_username, ImpSession};
use crate::pyfmt::py_repr_value;
use crate::pyjson::{PyMap, PyValue};
use crate::pyunicode::{py_isspace, py_lower, py_strip};
use crate::pyurl::urlsplit;
use crate::rules::{alternatives, Method, MethodSet, Rule, PASSKEY_KINDS};
use crate::session::{sign_out_url, signin_page_url};
use crate::vpn::VPN_REQUIRED_TEXT;
use num_traits::ToPrimitive;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

/// The Python exception a page function raised (its class name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageError {
    KeyError,
    TypeError,
    /// `load_portal_apps()`'s json.load past Python's nesting limit
    /// (`policy::load_portal_apps`, past `pyjson::PY_NESTING_FLOOR`).
    RecursionError,
}

impl fmt::Display for PageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PageError::KeyError => "KeyError",
            PageError::TypeError => "TypeError",
            PageError::RecursionError => "RecursionError: maximum recursion depth exceeded",
        })
    }
}

impl std::error::Error for PageError {}

// ── helpers ──────────────────────────────────────────────────────────

/// `html.escape(s, quote=True)`.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// `base64.b64encode(raw).decode()`.
pub fn b64encode(raw: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sym = |n: u32| {
        char::from(
            usize::try_from(n & 63)
                .ok()
                .and_then(|i| A.get(i))
                .copied()
                .unwrap_or(b'='),
        )
    };
    let mut out = String::with_capacity(raw.len().div_ceil(3).saturating_mul(4));
    for chunk in raw.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(sym(n >> 18));
        out.push(sym(n >> 12));
        out.push(if chunk.len() > 1 { sym(n >> 6) } else { '=' });
        out.push(if chunk.len() > 2 { sym(n) } else { '=' });
    }
    out
}

/// `base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()`.
fn sha256_b64(text: &str) -> String {
    b64encode(ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref())
}

/// Python truthiness of a `json.loads` value.
fn py_truthy(v: &PyValue) -> bool {
    match v {
        PyValue::Null => false,
        PyValue::Bool(b) => *b,
        PyValue::Int(text) => text != "0",
        PyValue::Float(f) => *f != 0.0,
        PyValue::String(s) => !s.is_empty(),
        PyValue::Array(a) => !a.is_empty(),
        PyValue::Object(m) => !m.is_empty(),
    }
}

/// `str(v)` of a `json.loads` value (a str itself, else its repr).
fn py_str(v: &PyValue) -> String {
    match v {
        PyValue::String(s) => s.clone(),
        other => py_repr_value(other),
    }
}

/// `x or default` then `str()`: the value when truthy, else `default`.
fn str_or(v: Option<&PyValue>, default: &str) -> String {
    match v {
        Some(v) if py_truthy(v) => py_str(v),
        _ => default.to_string(),
    }
}

/// The items `for u in value or []` visits (None = Python's TypeError:
/// a truthy number or True isn't iterable). A str iterates its
/// characters and a dict its keys: none of them is a dict.
fn iter_items(v: Option<&PyValue>) -> Option<&[PyValue]> {
    match v {
        None => Some(&[]),
        Some(v) if !py_truthy(v) => Some(&[]),
        Some(PyValue::Array(items)) => Some(items),
        Some(PyValue::String(_)) | Some(PyValue::Object(_)) => Some(&[]),
        Some(_) => None,
    }
}

/// `str(n)` of `math.ceil` / `max` result: an integral finite float as
/// Python's int prints it (exact, any size).
fn py_int_text(f: f64) -> String {
    if f.abs() < 9.0e15 {
        // In range: to_i64 is exact for an integral float.
        if let Some(n) = f.to_i64() {
            return n.to_string();
        }
    }
    let bits = f.to_bits();
    let exp = i32::try_from((bits >> 52) & 0x7ff).unwrap_or(0);
    let mantissa = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
    // |f| ≥ 9e15 > 2^52: the exponent is at least 1075 (shift ≥ 0).
    let shift = u32::try_from(exp.saturating_sub(1075)).unwrap_or(0);
    // A BigUint shift can't overflow.
    #[allow(clippy::arithmetic_side_effects)]
    let n = num_bigint::BigUint::from(mantissa) << shift;
    if f < 0.0 {
        format!("-{n}")
    } else {
        n.to_string()
    }
}

// ── constants ────────────────────────────────────────────────────────

/// MARK_SVG: branding concept-1's drawing (concept-1-mark-dark.svg's
/// paths), coloured by `PAGE_CSS` (`.pc-mark-bars`, `.pc-mark-arch`: the
/// arch follows the colour scheme) and sized by `.pc-brand .mark`.
pub const MARK_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" class="mark" viewBox="0 0 32 32" width="32" height="32">
  <title>Portcullis</title>
    <path class="pc-mark-bars" d="M5 11h22v2H5z M5 17h22v2H5z M9 7h2v14l-1 2.5-1-2.5z M15 4h2v17l-1 2.5-1-2.5z M21 7h2v14l-1 2.5-1-2.5z"/>
    <path class="pc-mark-arch" d="M2 30V16a14 14 0 0 1 28 0v14h-3V16a11 11 0 0 0-22 0v14z"/>
</svg>
"##;

/// FAVICON_SVG (branding favicon.svg).
pub const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="32" height="32">
  <title>Portcullis</title>
  <!-- Concept 1, redrawn on a 16 px grid so tab icons stay crisp at 1x and 2x.
       Light tabs: iron arch, brass gate. Dark tabs: mist arch, lantern gate. -->
  <style>
    .arch { fill: #1c2738; }
    .gate { fill: #c48a2c; }
    @media (prefers-color-scheme: dark) {
      .arch { fill: #e8edf5; }
      .gate { fill: #e3ac52; }
    }
  </style>
  <path class="gate" d="M3 6h10v1H3z M3 9h10v1H3z M5 3h1v8H5z M7 2h2v9H7z M10 3h1v8h-1z"/>
  <path class="arch" d="M1 15V8a7 7 0 0 1 14 0v7h-2V8a5 5 0 0 0-10 0v7z"/>
</svg>
"##;

/// ARCH_SVG (the login theme's portcullis-arch.svg).
pub const ARCH_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 34" width="32" height="34">
  <title>Portcullis: the stone arch (sign-in pages, behind the card)</title>
  <!-- Mockup gate-styles-v2 option A: the logo's arch (concept-1-mark-dark.svg) run down to the page's foot. -->
  <path fill="#e8edf5" opacity=".9" d="M2 34V16a14 14 0 0 1 28 0v18h-2V16a12 12 0 0 0-24 0v18z"/>
</svg>
"##;

/// GATE_SVG (the login theme's portcullis-gate.svg).
pub const GATE_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 68" width="32" height="68">
  <title>Portcullis: the gate (sign-in pages, behind the card)</title>
  <!-- Mockup gate-styles-v2 option A (A-bars): the logo's brass bars, three rails and five spikes,
       in the top 34 units, sized to the arch's opening (x 4-28): the rails run into the stone, the
       five bars are evenly spaced about the centre, and down (-4) the spikes touch the ground; the bottom 34 are empty on purpose: every offset the drop and rise use
       (down -4, up -38 units) then stays within one image height. Chromium paints a no-repeat SVG
       background whose offset is past one image height as if it wrapped: with a 34-unit image the
       "up" gate (-38) showed closed. -->
  <path fill="#e3ac52" opacity=".6" d="M4 9h24v1.4H4z M4 17h24v1.4H4z M4 25h24v1.4H4z M5.7 0h1.4v32l-.7 2-.7-2z M10.5 0h1.4v32l-.7 2-.7-2z M15.3 0h1.4v32l-.7 2-.7-2z M20.1 0h1.4v32l-.7 2-.7-2z M24.9 0h1.4v32l-.7 2-.7-2z"/>
</svg>
"##;

/// FAVICON_LINK.
pub static FAVICON_LINK: LazyLock<String> = LazyLock::new(|| {
    format!(
        "<link rel=\"icon\" type=\"image/svg+xml\" href=\"data:image/svg+xml;base64,{}\">",
        b64encode(FAVICON_SVG.as_bytes())
    )
});

/// MARK_HTML.
pub static MARK_HTML: LazyLock<String> = LazyLock::new(|| {
    format!(
        "<span class=\"pc-mark\" aria-hidden=\"true\">{}</span>",
        MARK_SVG.trim()
    )
});

/// The one style sheet every page inlines: the Hub 10.0 shared tokens and
/// base sheets (`assets/`, byte copies pinned in
/// `scripts/shared-css.sha256`), in that order. Every page's CSP hashes
/// these bytes; the gate adds no CSS of its own.
pub const PAGE_CSS: &str = concat!(
    include_str!("../assets/portcullis-tokens.css"),
    include_str!("../assets/portcullis-base.css"),
);

/// `sha256_b64(PAGE_CSS)`, computed once: the style hash of every CSP.
static PAGE_STYLE_HASH: LazyLock<String> = LazyLock::new(|| sha256_b64(PAGE_CSS));

/// The base64 SHA-256 of `PAGE_CSS` (without the `sha256-` prefix), the
/// one `style-src` source of `portal_csp`, `signin_csp`, `signout_csp` and
/// `signed_out_csp`.
pub fn page_style_hash() -> String {
    PAGE_STYLE_HASH.clone()
}

/// `_svg_url(svg)`: a CSS `url("data:image/svg+xml;base64,…")`.
pub fn svg_url(svg: &str) -> String {
    format!(
        "url(\"data:image/svg+xml;base64,{}\")",
        b64encode(svg.as_bytes())
    )
}

/// `_form_action(domain)`.
pub fn form_action(domain: &str) -> String {
    if valid_hostname(domain) {
        format!("https://auth.{domain} https://{domain}")
    } else {
        "'none'".to_string()
    }
}

/// PORTAL_CSP with `DOMAIN` = `domain`.
pub fn portal_csp(domain: &str) -> String {
    format!(
        "default-src 'none'; style-src 'sha256-{}'; img-src data:; base-uri 'none'; form-action {}; frame-ancestors 'none'",
        *PAGE_STYLE_HASH,
        form_action(domain)
    )
}

/// SIGNIN_CSP.
pub fn signin_csp() -> String {
    format!(
        "default-src 'none'; style-src 'sha256-{}'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        *PAGE_STYLE_HASH
    )
}

/// SIGNOUT_CSP with `DOMAIN` = `domain` (SIGNIN_CSP's `form-action 'none'`
/// replaced).
pub fn signout_csp(domain: &str) -> String {
    signin_csp().replace(
        "form-action 'none'",
        &format!("form-action {}", form_action(domain)),
    )
}

/// SIGNED_OUT_CSP.
pub fn signed_out_csp() -> String {
    format!(
        "default-src 'none'; style-src 'sha256-{}'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        *PAGE_STYLE_HASH
    )
}

// ── portal ───────────────────────────────────────────────────────────

/// `SAFE_URL_AUTHORITY_RE.fullmatch(netloc)`
/// (`([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?`) with the port ≤ 65535: the host
/// (group 1), else None.
fn safe_authority(netloc: &str) -> Option<&str> {
    let (host, port) = match netloc.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (netloc, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    if let Some(p) = port {
        if !(1..=5).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // 1–5 ASCII digits: always fits a u32.
        if p.parse::<u32>().ok()? > 65535 {
            return None;
        }
    }
    Some(host)
}

/// `_safe_url(u, domains)` with `DOMAIN` = `domain` (PR #166): `u`
/// unchanged when, in Python's order, it has no `\`, C0 control, DEL or
/// `str.isspace()` character; `urlsplit` doesn't raise (its ValueError is
/// caught: ""); the scheme is `https`; the netloc is exactly an ASCII
/// `[A-Za-z0-9.-]+` host with an optional `:<1–5 digits>` port ≤ 65535;
/// the lowercased host passes `valid_hostname` and is the domain, a
/// `domains` entry, or under one of them. Else "".
pub fn safe_url(u: Option<&PyValue>, domain: &str, domains: &[String]) -> String {
    let Some(PyValue::String(u)) = u else {
        return String::new();
    };
    if !valid_hostname(domain) {
        return String::new();
    }
    if u.chars()
        .any(|c| c == '\\' || u32::from(c) < 0x20 || c == '\x7f' || py_isspace(c))
    {
        return String::new();
    }
    let Ok(parts) = urlsplit(u) else {
        return String::new();
    };
    if parts.scheme != "https" {
        return String::new();
    }
    let Some(host) = safe_authority(&parts.netloc) else {
        return String::new();
    };
    // ASCII only (the authority check): str.lower() is to_ascii_lowercase.
    let host = host.to_ascii_lowercase();
    if !valid_hostname(&host) {
        return String::new();
    }
    let ok = std::iter::once(domain)
        .chain(domains.iter().map(String::as_str))
        .any(|d| host == d || host.strip_suffix(d).is_some_and(|h| h.ends_with('.')));
    if ok {
        u.clone()
    } else {
        String::new()
    }
}

/// `impersonation_stop_url(domain)`.
pub fn impersonation_stop_url(domain: &str) -> String {
    format!("https://people.{domain}/impersonation/stop")
}

/// `signout_form(domain, label, el_id, cls)` (Python's defaults: "Sign
/// out", "pn-sign-out", "pn-signout-btn"): a `.pc-inline-form` (10.0's
/// rule: the form adds no box, its button sits in the row) whose button
/// carries the logout icon.
pub fn signout_form(domain: &str, label: &str, el_id: &str, cls: &str) -> String {
    format!(
        "<form class=\"pc-inline-form\" method=\"post\" action=\"{}\" enctype=\"text/plain\"><button type=\"submit\" class=\"{}\" id=\"{}\">{}{}</button></form>",
        html_escape(&sign_out_url(domain)),
        html_escape(cls),
        html_escape(el_id),
        small_icon(icons::LOGOUT),
        html_escape(label)
    )
}

/// `render_site_bar(user, domain, admin, impersonated, current)`, drawn
/// as gate.html's site bar (`b10.py`'s `site_bar()`): `header.pc-top` with
/// the brand (the mark and the domain, a link to the portal), the sites
/// (`nav.pc-nav#site-nav`; the current one `aria-current="page"`) and
/// `div.pc-who`: who is signed in and Sign out (`#pn-sign-out`: the POST
/// form, or the Stop link while impersonated).
pub fn render_site_bar(
    user: &str,
    domain: &str,
    admin: bool,
    impersonated: bool,
    current: &str,
) -> String {
    let mut links: Vec<(&str, &str, String)> =
        vec![("portal", "Portal", format!("https://{domain}/"))];
    if admin {
        links.push(("hub", "Hub", format!("https://hub.{domain}/")));
    }
    links.push(("people", "People", format!("https://people.{domain}/")));
    links.push(("signin", "Sign-in", signin_page_url(domain)));
    let mut nav = String::new();
    for (k, t, u) in &links {
        let here = *k == current;
        nav.push_str(&format!(
            "<a data-site=\"{k}\" href=\"{}\"{}>{t}</a>",
            html_escape(u),
            if here { " aria-current=\"page\"" } else { "" }
        ));
    }
    let out = if impersonated {
        format!(
            "<a class=\"pc-btn pc-btn--sm\" id=\"pn-sign-out\" href=\"{}\">{}Sign out</a>",
            html_escape(&impersonation_stop_url(domain)),
            small_icon(icons::LOGOUT)
        )
    } else {
        signout_form(domain, "Sign out", "pn-sign-out", "pc-btn pc-btn--sm")
    };
    format!(
        "<header class=\"pc-top\"><a class=\"pc-brand\" href=\"{}\">{}{}</a><nav class=\"pc-nav\" id=\"site-nav\" aria-label=\"Portcullis sites\">{nav}</nav><div class=\"pc-who\"><span class=\"pc-who-l\">Signed in as <b>{}</b></span>{out}</div></header>",
        html_escape(&format!("https://{domain}/")),
        *MARK_HTML,
        html_escape(domain),
        html_escape(user)
    )
}

/// One portal card, or None when the app isn't shown.
fn portal_card(
    a: &PyMap,
    groups: &BTreeSet<String>,
    domain: &str,
    domains: &[String],
) -> Result<Option<String>, PageError> {
    // need = a.get("access_group") or ""
    let need = match a.get("access_group") {
        Some(v) if py_truthy(v) => match v {
            PyValue::String(s) => s.as_str(),
            _ => return Ok(None),
        },
        _ => "",
    };
    if (!need.is_empty() && !groups.contains(need)) || need == DENY_GROUP {
        return Ok(None);
    }
    let mut links = Vec::new();
    for u in iter_items(a.get("urls")).ok_or(PageError::TypeError)? {
        let PyValue::Object(u) = u else {
            continue;
        };
        let href = safe_url(u.get("url"), domain, domains);
        if !href.is_empty() {
            links.push(format!(
                "<a href=\"{}\">{}</a>",
                html_escape(&href),
                html_escape(&str_or(u.get("label"), &href))
            ));
        }
    }
    let is_empty_urls = matches!(a.get("urls"), Some(PyValue::Array(v)) if v.is_empty());
    if links.is_empty() && !is_empty_urls {
        return Ok(None);
    }
    let icon = match a.get("icon") {
        Some(PyValue::String(s)) => s.chars().take(4).collect::<String>(),
        _ => String::new(),
    };
    let description = html_escape(&str_or(a.get("description"), ""));
    let content = if links.is_empty() {
        format!(
            "<p>{description}</p><p class=\"note\">{}</p>",
            html_escape(&str_or(a.get("note"), "No web page."))
        )
    } else {
        format!(
            "<p>{description}</p><p class=\"links\">{}</p>",
            links.join(" · ")
        )
    };
    let name = match a.get("name") {
        Some(v) if py_truthy(v) => py_str(v),
        _ => str_or(a.get("id"), ""),
    };
    Ok(Some(format!(
        "<li class=\"pc-tile\"><h3><span class=\"em\" aria-hidden=\"true\">{}</span> {}</h3>{content}</li>",
        html_escape(&icon),
        html_escape(&name)
    )))
}

/// A portal panel's links (`ul.pc-links`): each `(icon, label, url)` an
/// icon (a constant from `icons`), the escaped label and the `ext` icon.
fn plain_list(items: &[(&str, &str, String)]) -> String {
    let mut out = String::from("<ul class=\"pc-links\">");
    for (icon, t, u) in items {
        out.push_str(&format!(
            "<li><a href=\"{}\">{icon}{}{}</a></li>",
            html_escape(u),
            html_escape(t),
            small_icon(icons::EXT)
        ));
    }
    out.push_str("</ul>");
    out
}

/// A portal panel: `section.pc-card` with an `h2.pc-h2` and its links.
fn portal_panel(title: &str, items: &[(&str, &str, String)]) -> String {
    format!(
        "<section class=\"pc-card\"><h2 class=\"pc-h2\">{}</h2>{}</section>",
        html_escape(title),
        plain_list(items)
    )
}

/// `render_portal(user, groups, apps, domain, domains, banner,
/// impersonated)` with `DOMAIN` = `domain` (the handler passes DOMAIN).
pub fn render_portal(
    user: &str,
    groups: &BTreeSet<String>,
    apps: Option<&[PyMap]>,
    domain: &str,
    domains: &[String],
    banner: &str,
    impersonated: bool,
) -> Result<String, PageError> {
    let mut cards = Vec::new();
    for a in apps.unwrap_or(&[]) {
        if let Some(card) = portal_card(a, groups, domain, domains)? {
            cards.push(card);
        }
    }
    let app_html = if apps.is_none() {
        format!(
            "<div class=\"pc-empty\">{}The app list is not available yet.</div>",
            icons::HOURGLASS
        )
    } else if !cards.is_empty() {
        format!("<ul class=\"pc-tiles\">{}</ul>", cards.concat())
    } else {
        format!(
            "<div class=\"pc-empty\">{}No apps are available to you yet.</div>",
            icons::BOXES
        )
    };
    let own = [
        (icons::USERS, "People", format!("https://people.{domain}/")),
        (
            icons::FINGERPRINT,
            "Sign-in methods",
            format!("https://people.{domain}/signin"),
        ),
    ];
    let is_admin = groups.contains("lldap_admin");
    let mut main =
        format!("<div class=\"pc-head\"><h1>Apps</h1></div>{app_html}<div class=\"pc-panels\">");
    if is_admin {
        let admin = [
            (
                icons::SHIELD,
                "Hub (apps, users & marketplace)",
                format!("https://hub.{domain}/"),
            ),
            (
                icons::KEY,
                "Keycloak (realm console)",
                format!("https://auth.{domain}/admin/portcullis/console/"),
            ),
            (
                icons::SERVER,
                "Traefik",
                format!("https://traefik.{domain}/"),
            ),
        ];
        main.push_str(&portal_panel("Administration", &admin));
    }
    main.push_str(&portal_panel("Your account", &own));
    main.push_str("</div>");
    let bar = render_site_bar(user, domain, is_admin, impersonated, "portal");
    // The title is never empty: "Apps", then the domain when there is one
    // (`document` escapes it).
    let title = if domain.is_empty() {
        "Apps".to_string()
    } else {
        format!("Apps · {domain}")
    };
    Ok(document(&title, banner, &bar, &main, true, false))
}

/// `app_name(host)` over `load_portal_apps()`'s apps: the name of the
/// first app with a URL on `host`, else the host. Err = Python's
/// TypeError (a truthy number or True as `urls`).
pub fn app_name(apps: Option<&[PyMap]>, host: &str) -> Result<String, PageError> {
    for a in apps.unwrap_or(&[]) {
        for u in iter_items(a.get("urls")).ok_or(PageError::TypeError)? {
            let Some(PyValue::String(url)) = u.as_object().and_then(|u| u.get("url")) else {
                continue;
            };
            let Ok(parts) = urlsplit(url) else {
                continue;
            };
            let h = py_lower(&parts.hostname().unwrap_or_default());
            if h == host {
                if let Some(PyValue::String(name)) = a.get("name") {
                    if !py_strip(name).is_empty() {
                        return Ok(name.clone());
                    }
                }
            }
        }
    }
    Ok(host.to_string())
}

/// `f"{type(e).__name__}: {e}"` of the exception `app_name` raised: the
/// first app whose truthy `urls` can't be iterated (a number or a bool:
/// `TypeError: 'int' object is not iterable`). None when it doesn't raise.
pub fn app_name_failure(apps: Option<&[PyMap]>) -> Option<String> {
    let bad = apps
        .unwrap_or(&[])
        .iter()
        .find_map(|a| iter_items(a.get("urls")).is_none().then(|| a.get("urls")))??;
    let type_name = match bad {
        PyValue::Bool(_) => "bool",
        PyValue::Int(_) => "int",
        PyValue::Float(_) => "float",
        _ => return None,
    };
    Some(format!("TypeError: '{type_name}' object is not iterable"))
}

// ── VPN page, impersonation banner, deny body ───────────────────────

/// A page's title: `name`, then the domain when there is one (`document`
/// escapes it). Never empty while `name` isn't.
fn titled(name: &str, domain: &str) -> String {
    if domain.is_empty() {
        name.to_string()
    } else {
        format!("{name} · {domain}")
    }
}

/// `render_vpn_page(text)` on `domain` (the slim bar's), drawn as
/// gate.html's VPN only card: one alert with the wifi icon, info for
/// VPN_REQUIRED_TEXT, a warning for every other text (not yours, stale).
pub fn render_vpn_page(text: &str, domain: &str) -> String {
    let tone = if text == VPN_REQUIRED_TEXT {
        Tone::Info
    } else {
        Tone::Warn
    };
    let body = alert(tone, icons::WIFI, &format!("<p>{}</p>", html_escape(text)));
    document(
        &titled("VPN only", domain),
        "",
        &slim_bar(domain),
        &card("VPN only", &body),
        false,
        false,
    )
}

/// `render_banner(rec, now, domain)`: "" when a name isn't a username,
/// the reason breaks its rule (the caller denies) or — Rust only, never
/// from a parsed record — `until` / `now` make `math.ceil` raise.
pub fn render_banner(rec: &ImpSession, now: f64, domain: &str) -> String {
    if !valid_username(&rec.target) || !valid_username(&rec.admin) || !valid_reason(&rec.reason) {
        return String::new();
    }
    let minutes = ((rec.until - now) / 60.0).ceil();
    if !minutes.is_finite() {
        return String::new();
    }
    let n = if minutes < 1.0 { 1.0 } else { minutes };
    format!(
        "<div class=\"pc-imp\" id=\"pc-imp-banner\" role=\"alert\">{}<span class=\"sp\">You are signed in as {} (by {}) · reason “{}” · {} min left</span><a id=\"pc-imp-stop\" class=\"pc-btn pc-btn--sm\" href=\"{}\">Stop</a></div>",
        icons::EYE,
        html_escape(&rec.target),
        html_escape(&rec.admin),
        html_escape(&rec.reason),
        py_int_text(n),
        html_escape(&impersonation_stop_url(domain))
    )
}

/// The tone and icon name (`icons::ALL`'s) of an Access Denied page, by
/// the deny's metric reason (handler.rs): a group or a revoked certificate
/// is a danger, everything else (not signed in, a public link, the
/// configuration, a transient failure) a warning.
pub fn deny_tone(reason: &str) -> (Tone, &'static str) {
    match reason {
        "group" | "path_group" | "reserved_group" => (Tone::Danger, "ban"),
        "revoked_cert" => (Tone::Danger, "xc"),
        "public_guard" => (Tone::Warn, "link"),
        "unauthenticated" | "no_user" | "service_account" | "claims_unreadable" => {
            (Tone::Warn, "user")
        }
        _ => (Tone::Warn, "alert"),
    }
}

/// The icon `icons::ALL` names `name` (the alert icon when none).
fn icon_named(name: &str) -> &'static str {
    icons::ALL
        .iter()
        .find(|(n, _)| *n == name)
        .map_or(icons::ALERT, |(_, svg)| *svg)
}

/// `_deny`'s page on `domain` (the slim bar's), drawn as gate.html's
/// Access Denied card: the banner first, the slim bar, then the escaped
/// title and one alert (`deny_tone(reason)`) holding `body_html`, the
/// caller's HTML (constants and escaped values), unchanged.
pub fn render_deny_page(
    title: &str,
    body_html: &str,
    banner: &str,
    domain: &str,
    reason: &str,
) -> String {
    let (tone, icon) = deny_tone(reason);
    let name = if title.is_empty() {
        "Access Denied"
    } else {
        title
    };
    document(
        &titled(name, domain),
        banner,
        &slim_bar(domain),
        &card(title, &alert(tone, icon_named(icon), body_html)),
        false,
        false,
    )
}

// ── sign-in pages ────────────────────────────────────────────────────

/// `METHOD_WORDS[m]`.
pub fn method_words(m: &str) -> Option<&'static str> {
    Some(match m {
        "password" => "password",
        "passkey_synced" => "passkey",
        "browser_cert" => "browser certificate",
        "passkey_device" => "device-bound passkey",
        "security_key" => "security key",
        "yubikey_cert" => "YubiKey certificate",
        "totp" => "code from an authenticator app",
        "passkey" => "passkey",
        _ => return None,
    })
}

fn word(m: Method) -> &'static str {
    method_words(m.id()).unwrap_or("")
}

/// `_methods_html(methods, bold)`: "a <b>password</b> and a <b>security
/// key</b>".
pub fn methods_html(methods: &[Method], bold: bool) -> String {
    methods
        .iter()
        .map(|m| {
            let w = html_escape(word(*m));
            if bold {
                format!("a <b>{w}</b>")
            } else {
                format!("a {w}")
            }
        })
        .collect::<Vec<_>>()
        .join(" and ")
}

// ── page chrome (plan 10a, gate.html) ────────────────────────────────
//
// Every class comes from PAGE_CSS (10.0's shared sheet): the gate adds no
// CSS of its own, no `style=` attribute and no script.

/// The gate art behind the card (`.pc-arch`, `.pc-gate`: the shared
/// sheet's data: images, drawn while the body is `.pc-art-on`).
const ART: &str = concat!(
    "<div class=\"pc-arch\" aria-hidden=\"true\"></div>",
    "<div class=\"pc-gate\" aria-hidden=\"true\"></div>",
);

/// `icon` at the size buttons use (`.ic.sm`).
fn small_icon(icon: &str) -> String {
    icon.replacen("class=\"ic\"", "class=\"ic sm\"", 1)
}

/// A whole page: the head (charset, viewport, both colour schemes, the
/// escaped title, the favicon, `PAGE_CSS`), then the body: the art when
/// `art`, the banner and the bar (both HTML), and `main` (HTML) in
/// `main.pc-main` (`.pc-main--wide` when `wide`).
fn document(title: &str, banner: &str, bar: &str, main: &str, wide: bool, art: bool) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"color-scheme\" content=\"dark light\"><title>{}</title>{}<style>{PAGE_CSS}</style></head><body class=\"pc-page{}\">{}{banner}{bar}<main class=\"pc-main{}\">{main}</main></body></html>",
        html_escape(title),
        *FAVICON_LINK,
        if art { " pc-art-on" } else { "" },
        if art { ART } else { "" },
        if wide { " pc-main--wide" } else { "" }
    )
}

/// The slim brand bar of the sign-in pages: the mark and the domain.
fn slim_bar(domain: &str) -> String {
    format!(
        "<header class=\"pc-top\"><span class=\"pc-brand\">{}{}</span></header>",
        *MARK_HTML,
        html_escape(domain)
    )
}

/// One card: the escaped title, then `body` (HTML).
fn card(title: &str, body: &str) -> String {
    format!(
        "<section class=\"pc-card\"><h1 class=\"pc-title\">{}</h1>{body}</section>",
        html_escape(title)
    )
}

/// An alert's tone (`.pc-alert--info|warn|danger`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Info,
    Warn,
    Danger,
}

/// An alert: `icon` (a constant from `icons`), then `body_html` (HTML). A
/// danger alert is `role="alert"`, the others `role="status"`.
fn alert(tone: Tone, icon: &str, body_html: &str) -> String {
    let (kind, role) = match tone {
        Tone::Info => ("info", "status"),
        Tone::Warn => ("warn", "status"),
        Tone::Danger => ("danger", "alert"),
    };
    format!(
        "<div class=\"pc-alert pc-alert--{kind}\" role=\"{role}\">{icon}<div>{body_html}</div></div>"
    )
}

/// A row of buttons (HTML items).
fn actions(items: &[String]) -> String {
    format!("<div class=\"pc-actions\">{}</div>", items.concat())
}

/// A ways-in line's icon: a certificate, else a security key, else a
/// passkey, else a password or code (gate.html's choice).
fn way_icon(alt: MethodSet) -> &'static str {
    if alt.contains(Method::YubikeyCert) || alt.contains(Method::BrowserCert) {
        icons::CERT
    } else if alt.contains(Method::SecurityKey) {
        icons::USB
    } else if alt.contains(Method::PasskeySynced) || alt.contains(Method::PasskeyDevice) {
        icons::FINGERPRINT
    } else {
        icons::KEY
    }
}

/// `_signin_page(title, body, banner)` on `domain`: the banner, the slim
/// bar, one card with the title and `body`.
fn signin_page(title: &str, body: &str, banner: &str, domain: &str) -> String {
    document(
        title,
        banner,
        &slim_bar(domain),
        &card(title, body),
        false,
        false,
    )
}

/// `render_stepup_page(app, method, url, banner, after_setup)` on
/// `domain` (the slim bar's). Err = Python's KeyError (`method` has no
/// words; read only without `after_setup`).
pub fn render_stepup_page(
    app: &str,
    method: &str,
    url: &str,
    banner: &str,
    after_setup: bool,
    domain: &str,
) -> Result<String, PageError> {
    let cont = format!(
        "<a class=\"pc-btn pc-btn--primary\" id=\"stepup-continue\" href=\"{}\" autofocus>{}Continue</a>",
        html_escape(url),
        small_icon(icons::LOGIN)
    );
    let button = actions(&[cont]);
    if after_setup {
        return Ok(signin_page(
            "You're set up",
            &format!(
                "<p id=\"setup-done\">Now sign in with it once to open {}.</p>{button}",
                html_escape(app)
            ),
            banner,
            domain,
        ));
    }
    let w = method_words(method).ok_or(PageError::KeyError)?;
    Ok(signin_page(
        &format!("{app} needs a {w}"),
        &button,
        banner,
        domain,
    ))
}

/// `render_certificate_page(app, method, banner)` on `domain` (the slim
/// bar's). Err = Python's KeyError (`method` isn't yubikey_cert or
/// browser_cert).
pub fn render_certificate_page(
    app: &str,
    method: &str,
    banner: &str,
    domain: &str,
) -> Result<String, PageError> {
    let (kind, ask, icon) = match method {
        "yubikey_cert" => (
            "YubiKey",
            "Insert your YubiKey and reload this page.",
            icons::USB,
        ),
        "browser_cert" => (
            "browser",
            "Use the browser it is installed in and reload this page.",
            icons::CERT,
        ),
        _ => return Err(PageError::KeyError),
    };
    Ok(signin_page(
        &format!("{app} needs your {kind} certificate"),
        &format!(
            "<div id=\"present-certificate\"><ul class=\"pc-list\"><li>{icon}<span>{}</span></li></ul><p class=\"pc-sub\">A revoked certificate, or another person&#x27;s, doesn&#x27;t count.</p></div>",
            html_escape(ask)
        ),
        banner,
        domain,
    ))
}

/// `render_needs_page(app, have, node, set_up, add_stronger, domain,
/// impersonated)`; `now` = the `time.time()` Python reads for the
/// impersonated form's banner.
#[allow(clippy::too_many_arguments)]
pub fn render_needs_page(
    app: &str,
    have: MethodSet,
    rule: &Rule,
    set_up: Option<MethodSet>,
    add_stronger: bool,
    domain: &str,
    impersonated: Option<&ImpSession>,
    now: f64,
) -> String {
    let e_app = html_escape(app);
    if let Some(rec) = impersonated {
        let missing: MethodSet = alternatives(rule)
            .into_iter()
            .fold(MethodSet::EMPTY, |acc, alt| acc.union(alt.difference(have)));
        let words = missing
            .iter()
            .map(|m| format!("a {}", html_escape(word(m))))
            .collect::<Vec<_>>()
            .join(" or ");
        let didnt = if words.is_empty() {
            "didn&#x27;t meet it"
        } else {
            "didn&#x27;t use them"
        };
        let words = if words.is_empty() {
            "a stronger sign-in".to_string()
        } else {
            words
        };
        let stop = html_escape(&impersonation_stop_url(domain));
        return signin_page(
            &format!("{app} needs a stronger sign-in"),
            &format!(
                "<div id=\"needs-stronger\" data-impersonated=\"true\"><p>{e_app} needs {words}. {}&#x27;s sign-in {didnt}, and a session as {} can&#x27;t add one: Stop, sign in with them, and start again.</p><div class=\"pc-actions\"><a class=\"pc-btn pc-btn--primary\" id=\"pc-imp-needs-stop\" href=\"{stop}\">Stop</a></div></div>",
                html_escape(&rec.admin),
                html_escape(&rec.target)
            ),
            &render_banner(rec, now, domain),
            domain,
        );
    }
    let strongest = have.iter().map(Method::strength_tenths).max().unwrap_or(0);
    let known = set_up.unwrap_or(MethodSet::EMPTY);
    let mut lines = String::new();
    let mut missing_all: Vec<Method> = Vec::new();
    for alt in alternatives(rule) {
        let mut not_set_up = false;
        let mut no_code = false;
        for m in alt.iter() {
            if have.contains(m) {
                continue;
            }
            if !missing_all.contains(&m) {
                missing_all.push(m);
            }
            if set_up.is_some() && !known.contains(m) {
                if PASSKEY_KINDS.contains(&m) {
                    not_set_up = true;
                } else if m == Method::Totp {
                    no_code = true;
                }
            }
        }
        let sub = if not_set_up {
            " <span class=\"pc-sub\">— you don&#x27;t have one yet</span>"
        } else if no_code {
            " <span class=\"pc-sub\">— you don&#x27;t have an authenticator app yet</span>"
        } else {
            ""
        };
        let alt_methods: Vec<Method> = alt.iter().collect();
        lines.push_str(&format!(
            "<li>{}<span>{}{sub}</span></li>",
            way_icon(alt),
            methods_html(&alt_methods, false)
        ));
    }
    let (mut passkey, mut security_key, mut authenticator, mut ask_admin) =
        (false, false, false, false);
    for m in missing_all {
        if !PASSKEY_KINDS.contains(&m) && m != Method::Totp {
            ask_admin = true;
        } else if known.contains(m) {
            continue;
        } else if add_stronger || m.strength_tenths() <= strongest {
            match m {
                Method::SecurityKey => security_key = true,
                Method::Totp => authenticator = true,
                _ => passkey = true,
            }
        } else {
            ask_admin = true;
        }
    }
    let signed_in = if have.is_empty() {
        format!("Your sign-in doesn&#x27;t count for {e_app} yet.")
    } else {
        let have_methods: Vec<Method> = have.iter().collect();
        format!("You signed in with {}.", methods_html(&have_methods, true))
    };
    let acct = html_escape(&signin_page_url(domain));
    let mut links = Vec::new();
    let set_ups = [
        (passkey, "portcullis-set-up-passkey", "Set up a passkey"),
        (
            security_key,
            "portcullis-set-up-security-key",
            "Set up a security key",
        ),
        (
            authenticator,
            "portcullis-set-up-authenticator",
            "Set up an authenticator app",
        ),
    ];
    for (_, id, text) in set_ups.iter().filter(|(on, _, _)| *on) {
        // The first set-up link is the page's primary button.
        let kind = if links.is_empty() {
            " pc-btn--primary"
        } else {
            ""
        };
        links.push(format!(
            "<a class=\"pc-btn{kind}\" id=\"{id}\" href=\"{acct}\">{text}</a>"
        ));
    }
    links.push(format!(
        "<a class=\"pc-btn pc-btn--ghost\" id=\"portcullis-sign-in-methods\" href=\"{acct}\">Sign-in methods</a>"
    ));
    if ask_admin {
        links.push("<span class=\"pc-sub\">or ask your admin</span>".to_string());
    }
    signin_page(
        &format!("{app} needs a stronger sign-in"),
        &format!(
            "<div id=\"needs-stronger\"><p>{signed_in} {e_app} accepts any one of:</p><ul class=\"pc-list\">{lines}</ul>{}</div>",
            actions(&links)
        ),
        "",
        domain,
    )
}

/// `render_ended_page(person, domain)`.
pub fn render_ended_page(person: &str, domain: &str) -> String {
    signin_page(
        "Signed in as someone else: ended",
        &format!(
            "<div id=\"impersonation-ended\"><p>Your session as {} has ended.</p><div class=\"pc-actions\"><a class=\"pc-btn pc-btn--primary\" id=\"pc-imp-sign-out\" href=\"{}\">{}Sign out</a></div></div>",
            html_escape(person),
            html_escape(&sign_out_url(domain)),
            small_icon(icons::LOGOUT)
        ),
        "",
        domain,
    )
}

/// `render_signout_page(domain, refused)`.
pub fn render_signout_page(domain: &str, refused: bool) -> String {
    let note = if refused {
        alert(
            Tone::Warn,
            icons::ALERT,
            "That sign-out request didn't come from a Portcullis page, so nothing was changed.",
        )
    } else {
        String::new()
    };
    let buttons = actions(&[
        signout_form(domain, "Sign out", "pc-sign-out", "pc-btn pc-btn--primary"),
        format!(
            "<a class=\"pc-btn pc-btn--ghost\" href=\"{}\">Cancel</a>",
            html_escape(&format!("https://{domain}/"))
        ),
    ]);
    signin_page(
        "Sign out",
        &format!(
            "<div id=\"pc-sign-out-confirm\">{note}<p>Sign out of {} in this browser?</p>{buttons}</div>",
            html_escape(domain)
        ),
        "",
        domain,
    )
}

/// SIGNIN_UNAVAILABLE_PATH, SIGNIN_UNAVAILABLE_TEXT.
pub const SIGNIN_UNAVAILABLE_PATH: &str = "/signin-unavailable";
pub const SIGNIN_UNAVAILABLE_TEXT: &str = "Sign-in is temporarily unavailable: the user directory can't be reached. You are still signed in: try again in a minute.";

/// `render_signin_unavailable_page(domain)`.
pub fn render_signin_unavailable_page(domain: &str) -> String {
    let body = format!(
        "<div id=\"pc-signin-unavailable\">{}</div>",
        alert(
            Tone::Warn,
            icons::ALERT,
            &html_escape(SIGNIN_UNAVAILABLE_TEXT),
        )
    );
    document(
        &format!("Sign-in unavailable · {domain}"),
        "",
        &slim_bar(domain),
        &card("Sign-in unavailable", &body),
        false,
        false,
    )
}

/// `render_signed_out_page(domain)`: the gate art behind the card.
pub fn render_signed_out_page(domain: &str) -> String {
    let body = format!(
        "<div id=\"pc-signed-out\"><p>You're signed out of {} in this browser.</p><p class=\"pc-sub\">Apps that keep their own sign-in may stay signed in until their own session ends.</p><div class=\"pc-actions\"><a class=\"pc-btn pc-btn--primary\" id=\"pc-sign-in-again\" href=\"{}\">{}Sign in again</a></div></div>",
        html_escape(domain),
        html_escape(&format!("https://{domain}/")),
        small_icon(icons::LOGIN)
    );
    document(
        &format!("Signed out · {domain}"),
        "",
        &slim_bar(domain),
        &card("Signed out", &body),
        false,
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_matches_html_escape() {
        assert_eq!(
            html_escape("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#x27;&amp;&#x27;&lt;/a&gt;"
        );
        assert_eq!(html_escape("é😀\u{202e}"), "é😀\u{202e}");
    }

    #[test]
    fn base64_and_ints() {
        assert_eq!(b64encode(b""), "");
        assert_eq!(b64encode(b"f"), "Zg==");
        assert_eq!(b64encode(b"fo"), "Zm8=");
        assert_eq!(b64encode(b"foo"), "Zm9v");
        assert_eq!(b64encode(&[0xff, 0xfe, 0xfd, 0x00]), "//79AA==");
        assert_eq!(py_int_text(1.0), "1");
        assert_eq!(py_int_text(1e16), "10000000000000000");
        assert_eq!(py_int_text(2f64.powi(70)), "1180591620717411303424");
    }

    #[test]
    fn chrome_helpers_draw_gate_html() {
        assert_eq!(
            card("a<b", "<p>x</p>"),
            "<section class=\"pc-card\"><h1 class=\"pc-title\">a&lt;b</h1><p>x</p></section>"
        );
        assert_eq!(
            alert(Tone::Danger, "I", "B"),
            "<div class=\"pc-alert pc-alert--danger\" role=\"alert\">I<div>B</div></div>"
        );
        assert_eq!(
            alert(Tone::Warn, "I", "B"),
            "<div class=\"pc-alert pc-alert--warn\" role=\"status\">I<div>B</div></div>"
        );
        assert_eq!(
            alert(Tone::Info, "I", "B"),
            "<div class=\"pc-alert pc-alert--info\" role=\"status\">I<div>B</div></div>"
        );
        assert_eq!(
            actions(&["a".to_string(), "b".to_string()]),
            "<div class=\"pc-actions\">ab</div>"
        );
        let bar = slim_bar("x\"y");
        assert!(bar.starts_with("<header class=\"pc-top\"><span class=\"pc-brand\">"));
        assert!(bar.ends_with("x&quot;y</span></header>"));
        let page = document("T&", "BANNER", "BAR", "MAIN", true, true);
        assert!(page.starts_with("<!doctype html><html lang=\"en\"><head>"));
        assert!(page.contains("<meta name=\"color-scheme\" content=\"dark light\">"));
        assert!(page.contains("<title>T&amp;</title>"));
        let body = format!(
            "<body class=\"pc-page pc-art-on\">{ART}BANNERBAR<main class=\"pc-main pc-main--wide\">MAIN</main></body></html>"
        );
        assert!(page.contains(&body), "{page}");
        let page = document("T", "", "", "", false, false);
        assert!(page.contains("<body class=\"pc-page\"><main class=\"pc-main\"></main>"));
        assert!(!page.contains("<div class=\"pc-arch\""));
    }

    #[test]
    fn mark_and_icons_take_their_colours_from_the_sheet() {
        assert!(!MARK_SVG.contains("fill="), "{MARK_SVG}");
        assert!(MARK_SVG.contains("<path class=\"pc-mark-bars\" d=\""));
        assert!(MARK_SVG.contains("<path class=\"pc-mark-arch\" d=\""));
        assert!(MARK_HTML.starts_with("<span class=\"pc-mark\" aria-hidden=\"true\"><svg "));
        for class in ["pc-mark-bars", "pc-mark-arch", ".mark", ".ic"] {
            assert!(PAGE_CSS.contains(class), "{class} isn't in PAGE_CSS");
        }
        let head = "<svg class=\"ic\" aria-hidden=\"true\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\">";
        for (name, svg) in icons::ALL {
            assert!(svg.starts_with(head), "{name}");
            assert!(svg.ends_with("</svg>"), "{name}");
            assert_eq!(svg.matches("<svg").count(), 1, "{name}");
            assert!(!svg.contains("style"), "{name}");
        }
        assert!(small_icon(icons::LOGIN).starts_with("<svg class=\"ic sm\" "));
    }

    #[test]
    fn ways_in_icons_follow_gate_html() {
        let set = |ms: &[Method]| ms.iter().copied().collect::<MethodSet>();
        assert_eq!(way_icon(set(&[Method::PasskeySynced])), icons::FINGERPRINT);
        assert_eq!(way_icon(set(&[Method::PasskeyDevice])), icons::FINGERPRINT);
        assert_eq!(way_icon(set(&[Method::Password, Method::Totp])), icons::KEY);
        assert_eq!(way_icon(set(&[Method::Password])), icons::KEY);
        assert_eq!(way_icon(set(&[Method::YubikeyCert])), icons::CERT);
        assert_eq!(way_icon(set(&[Method::BrowserCert])), icons::CERT);
        assert_eq!(way_icon(set(&[Method::SecurityKey])), icons::USB);
    }
}
