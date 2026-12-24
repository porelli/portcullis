//! The comparison of Go's answer with Rust's and the `SHADOW-DIFF` line.
//!
//! A diff line holds only: the endpoint (the route's pattern, its wildcards
//! as `<token>` / `<hg>`), the port and listener, both statuses, the mode,
//! the class (D4), a recorded deny-side class when one matches, the names
//! of the headers that differ with a keyed SHA-256 (HMAC-SHA256 under a
//! per-process random key, group-gate's ruling: a plain sha256 of a
//! low-entropy value such as a user name could be reversed) of each side's
//! values, and the keyed SHA-256 and length of both bodies when they
//! differ. Never a token, cookie, code, bearer, key, CSR, certificate,
//! query string or secret.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gocompat::json::{marshal, GoStr};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::http1::{self, Headers};

/// One side's answer.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub headers: Headers,
    pub body: Zeroizing<Vec<u8>>,
}

impl Answer {
    pub fn from_resp(r: http1::Resp) -> Answer {
        Answer {
            status: r.status,
            headers: r.headers,
            body: r.body,
        }
    }

    pub fn header(&self, name: &[u8]) -> Option<&[u8]> {
        http1::header(&self.headers, name)
    }
}

/// How Rust computes its answer for a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Run for real (read-only backends, in-memory state).
    Real,
    /// Run for real with Go's random values / Keycloak outcome adopted.
    Adopted,
    /// Compared by shape only (fresh keys on each side).
    Shape,
    /// Every pre-backend check runs; the mutating backend call is refused.
    ValidateOnly,
}

impl Mode {
    pub fn word(self) -> &'static str {
        match self {
            Mode::Real => "real",
            Mode::Adopted => "adopted",
            Mode::Shape => "shape",
            Mode::ValidateOnly => "validate-only",
        }
    }
}

/// A request's route: its redacted endpoint and how it is compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The mux pattern with wildcards as placeholders, or `<method>
    /// <unrouted>`.
    pub endpoint: String,
    pub mode: Mode,
    pub kind: Kind,
}

/// The routes the comparison treats specially.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Create,
    Show,
    Redeem,
    Authorize,
    Token,
    Jwks,
    BrowserCert,
    Other,
}

const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"];

/// The route of `method target` on listener `listener` (`public`, `oidc`,
/// `api`): never a path value or query in the endpoint.
pub fn route(listener: &str, method: &[u8], target: &[u8]) -> Route {
    let m = METHODS
        .iter()
        .find(|m| m.as_bytes() == method)
        .copied()
        .unwrap_or("<method>");
    let path = target.split(|&b| b == b'?').next().unwrap_or_default();
    let mk = |pattern: &str, mode: Mode, kind: Kind| Route {
        endpoint: format!("{m} {pattern}"),
        mode,
        kind,
    };
    let seg = |prefix: &[u8]| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains(&b'/'))
    };
    use Kind as K;
    use Mode as M;
    match (listener, m, path) {
        ("public", "GET", b"/healthz") => mk("/healthz", M::Real, K::Other),
        ("public", "GET", b"/invite/authorize") => {
            mk("/invite/authorize", M::Adopted, K::Authorize)
        }
        ("public", "GET", _) if seg(b"/invite/") => mk("/invite/<token>", M::Real, K::Show),
        ("public", "POST", _) if seg(b"/invite/") => mk("/invite/<token>", M::Adopted, K::Redeem),
        ("oidc", "POST", b"/oidc/token") => mk("/oidc/token", M::Adopted, K::Token),
        ("oidc", "GET", b"/oidc/jwks") => mk("/oidc/jwks", M::Shape, K::Jwks),
        ("api", "POST", b"/internal/invites") => mk("/internal/invites", M::Adopted, K::Create),
        ("api", "GET", b"/internal/certificates") => {
            mk("/internal/certificates", M::Real, K::Other)
        }
        ("api", "GET", b"/internal/ssh-roles") => mk("/internal/ssh-roles", M::Real, K::Other),
        ("api", "GET", b"/internal/ssh-ca") => mk("/internal/ssh-ca", M::Real, K::Other),
        ("api", "POST", b"/internal/browser-certificates") => mk(
            "/internal/browser-certificates",
            M::ValidateOnly,
            K::BrowserCert,
        ),
        ("api", "POST", p)
            if [
                &b"/internal/yubikey-certificates"[..],
                b"/internal/yubikey-certificates/renew",
                b"/internal/certificates/revoke",
                b"/internal/ssh-certificates",
                b"/internal/ssh-host-certificates",
                b"/internal/nodes/sign",
                b"/internal/nodes/revoke",
            ]
            .contains(&p) =>
        {
            mk(&String::from_utf8_lossy(p), M::ValidateOnly, K::Other)
        }
        ("api", "PUT" | "DELETE", _) if seg(b"/internal/ssh-roles/") => {
            mk("/internal/ssh-roles/<hg>", M::ValidateOnly, K::Other)
        }
        _ => mk("<unrouted>", M::Real, K::Other),
    }
}

/// The per-process key of the value tags (32 bytes from the OS RNG, never
/// logged or kept).
pub struct TagKey(Zeroizing<[u8; 32]>);

impl TagKey {
    pub fn generate() -> Option<TagKey> {
        let mut k = Zeroizing::new([0u8; 32]);
        crate::rng::fill(&mut k[..]).ok()?;
        Some(TagKey(k))
    }

    pub fn tag(&self, data: &[u8]) -> String {
        let Ok(mut m) = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0[..]) else {
            return String::new();
        };
        m.update(data);
        m.finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// What the comparison knows besides the two answers.
#[derive(Debug, Clone, Copy)]
pub struct Facts {
    /// Mutating backend calls Rust made (refused or adopted).
    pub rust_reached: bool,
    /// From Go's answer being complete to Rust's: the window for the
    /// values each side draws from its own clock.
    pub replay_lag: Duration,
}

/// The value of the JSON string member `"name":"…"` in `b` (enroll's own
/// compact encodings: the first such member).
fn json_str_span(b: &[u8], name: &str) -> Option<(usize, usize)> {
    let key = format!("\"{name}\":\"");
    let start = b
        .windows(key.len())
        .position(|w| w == key.as_bytes())?
        .checked_add(key.len())?;
    let rest = b.get(start..)?;
    let mut i = 0usize;
    while let Some(&c) = rest.get(i) {
        match c {
            b'\\' => i = i.checked_add(2)?,
            b'"' => return Some((start, start.checked_add(i)?)),
            _ => i = i.checked_add(1)?,
        }
    }
    None
}

pub fn json_str<'a>(b: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let (s, e) = json_str_span(b, name)?;
    b.get(s..e)
}

/// A copy of request or answer bytes, zeroed when dropped.
type Z = Zeroizing<Vec<u8>>;

fn z(b: &[u8]) -> Z {
    Zeroizing::new(b.to_vec())
}

/// `b` with `s..e` replaced by `with`, in one allocation of the exact size
/// (no copy is left behind by a growing buffer).
fn replace_span(b: &[u8], (s, e): (usize, usize), with: &[u8]) -> Z {
    let head = b.get(..s).unwrap_or_default();
    let tail = b.get(e..).unwrap_or_default();
    let n = head
        .len()
        .saturating_add(with.len())
        .saturating_add(tail.len());
    let mut out = Zeroizing::new(Vec::with_capacity(n));
    out.extend_from_slice(head);
    out.extend_from_slice(with);
    out.extend_from_slice(tail);
    out
}

/// `b` with the string member `name`'s value replaced by its length.
fn mask_str(b: &[u8], name: &str) -> Z {
    match json_str_span(b, name) {
        Some((s, e)) => replace_span(
            b,
            (s, e),
            format!("<{} bytes>", e.saturating_sub(s)).as_bytes(),
        ),
        None => z(b),
    }
}

/// The span of the number member `"name":123`'s digits in `b` (None:
/// absent, or not a number).
fn num_span(b: &[u8], name: &str) -> Option<(usize, usize)> {
    let key = format!("\"{name}\":");
    let start = b
        .windows(key.len())
        .position(|w| w == key.as_bytes())
        .and_then(|p| p.checked_add(key.len()))?;
    let rest = b.get(start..).unwrap_or_default();
    let n = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    (n > 0).then(|| (start, start.saturating_add(n)))
}

/// `b` with the number member `"name":123` replaced by `<n>`.
fn mask_num(b: &[u8], name: &str) -> Z {
    match num_span(b, name) {
        Some(sp) => replace_span(b, sp, b"<n>"),
        None => z(b),
    }
}

/// The number member `name` of `b` as unix seconds.
fn unix_num(b: &[u8], name: &str) -> Option<SystemTime> {
    let (s, e) = num_span(b, name)?;
    let secs: u64 = std::str::from_utf8(b.get(s..e)?).ok()?.parse().ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

/// Base64url without padding (Go's `RawURLEncoding`) decoded into one
/// zeroizing buffer of the final size (None: not that encoding).
pub fn raw_url_decode_z(v: &[u8]) -> Option<Z> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let val = |c: u8| -> Option<u32> {
        let p = ALPHABET.iter().position(|&x| x == c)?;
        u32::try_from(p).ok()
    };
    if v.len() % 4 == 1 {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(v.len().saturating_mul(3) / 4));
    let mut acc = Zeroizing::new(0u32);
    let mut bits = 0u32;
    // Kept to 12 bits at most (the decoded bytes are shifted out).
    for &c in v {
        *acc = ((*acc << 6) | val(c)?) & 0xfff;
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(u8::try_from((*acc >> bits) & 0xff).ok()?);
        }
    }
    // Go's (non-strict) decoder ignores the left-over bits.
    Some(out)
}

/// Go's `url.QueryUnescape` into one zeroizing buffer (None: a bad `%`
/// escape).
pub fn query_unescape_z(v: &[u8]) -> Option<Z> {
    let hex = |c: u8| -> Option<u8> {
        let p = b"0123456789abcdef"
            .iter()
            .position(|&x| x == c.to_ascii_lowercase())?;
        u8::try_from(p).ok()
    };
    let mut out = Zeroizing::new(Vec::with_capacity(v.len()));
    let mut i = 0usize;
    while let Some(&c) = v.get(i) {
        match c {
            b'%' => {
                let h = hex(*v.get(i.saturating_add(1))?)?;
                let l = hex(*v.get(i.saturating_add(2))?)?;
                out.push(h.checked_mul(16)?.checked_add(l)?);
                i = i.saturating_add(3);
            }
            b'+' => {
                out.push(b' ');
                i = i.saturating_add(1);
            }
            _ => {
                out.push(c);
                i = i.saturating_add(1);
            }
        }
    }
    Some(out)
}

/// A compact JWS's three parts (None: not three).
fn jws_parts(t: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut parts = t.split(|&b| b == b'.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) => Some((h, p, s)),
        _ => None,
    }
}

/// The decoded payload of the id_token in the token answer `b`.
fn id_token_payload(b: &[u8]) -> Option<Z> {
    let (s, e) = json_str_span(b, "id_token")?;
    let (_, p, _) = jws_parts(b.get(s..e)?)?;
    raw_url_decode_z(p)
}

/// The shape of a compact JWS: its header with `kid` masked, its payload
/// with `iat` / `exp` masked (and `auth_time` set to `auth_time` when
/// given), its signature's length.
fn jws_shape(t: &[u8], auth_time: Option<&[u8]>) -> Z {
    let Some((h, p, s)) = jws_parts(t) else {
        return z(b"<not a JWS>");
    };
    let dec = |x: &[u8]| raw_url_decode_z(x).unwrap_or_default();
    let mut payload = dec(p);
    if let (Some(v), Some(sp)) = (auth_time, num_span(&payload, "auth_time")) {
        payload = replace_span(&payload, sp, v);
    }
    let mut out = mask_str(&dec(h), "kid");
    http1::zextend(&mut out, b".");
    http1::zextend(&mut out, &mask_num(&mask_num(&payload, "iat"), "exp"));
    http1::zextend(&mut out, format!(".<{} bytes>", s.len()).as_bytes());
    out
}

fn rfc3339_time(v: &[u8]) -> Option<SystemTime> {
    let t = gocompat::gotime::parse_rfc3339(v).ok()?;
    let secs = u64::try_from(t.unix).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

/// Rust's clock reading `rust` fits Go's `go` replayed `lag` later:
/// `rust - go` within `[-1 s, lag + 1 s]` (both may be whole seconds).
fn in_window(go: SystemTime, rust: SystemTime, lag: Duration) -> bool {
    let slop = Duration::from_secs(1);
    match rust.duration_since(go) {
        Ok(x) => x <= lag.saturating_add(slop),
        Err(e) => e.duration() <= slop,
    }
}

/// Both bodies as compared: the shapes of what each side draws itself
/// (JWKS key, id_token), and Rust's own clock readings (create expiry,
/// id_token `auth_time`) as Go's when within [`in_window`] of the replay
/// lag. Returns whether anything was normalized.
fn normalized(kind: Kind, go: &[u8], rust: &[u8], lag: Duration) -> (Z, Z, bool) {
    match kind {
        Kind::Jwks => {
            let m = |b: &[u8]| mask_str(&mask_str(&mask_str(b, "kid"), "x"), "y");
            (m(go), m(rust), true)
        }
        Kind::Token => {
            let gp = id_token_payload(go);
            let rp = id_token_payload(rust);
            let adopted = match (gp.as_deref(), rp.as_deref()) {
                (Some(g), Some(r)) => match (unix_num(g, "auth_time"), unix_num(r, "auth_time")) {
                    (Some(gt), Some(rt)) if in_window(gt, rt, lag) => num_span(g, "auth_time")
                        .and_then(|(s, e)| g.get(s..e))
                        .map(z),
                    _ => None,
                },
                _ => None,
            };
            let m = |b: &[u8], at: Option<&[u8]>| match json_str_span(b, "id_token") {
                Some(sp) => {
                    replace_span(b, sp, &jws_shape(b.get(sp.0..sp.1).unwrap_or_default(), at))
                }
                None => z(b),
            };
            (
                m(go, None),
                m(rust, adopted.as_deref().map(|v| v.as_slice())),
                true,
            )
        }
        Kind::Create => {
            let (Some(gs), Some(rs)) = (
                json_str_span(go, "expires_at"),
                json_str_span(rust, "expires_at"),
            ) else {
                return (z(go), z(rust), false);
            };
            let gv = go.get(gs.0..gs.1).unwrap_or_default();
            let rv = rust.get(rs.0..rs.1).unwrap_or_default();
            match (rfc3339_time(gv), rfc3339_time(rv)) {
                (Some(g), Some(r)) if in_window(g, r, lag) => {
                    (z(go), replace_span(rust, rs, gv), true)
                }
                _ => (z(go), z(rust), false),
            }
        }
        _ => (z(go), z(rust), false),
    }
}

type View = BTreeMap<Vec<u8>, Vec<Zeroizing<Vec<u8>>>>;

fn view(h: &Headers, skip_length: bool) -> View {
    let mut out = View::new();
    for (k, v) in h {
        let k = k.to_ascii_lowercase();
        // The server's clock, never the handler's.
        if k == b"date" || (skip_length && k == b"content-length") {
            continue;
        }
        out.entry(k).or_default().push(v.clone());
    }
    out
}

/// A recorded deny-side class of `enroll/tests/vectors/accepted/README.md`
/// that this deny-side difference matches: only §4's (Rust names the
/// unimplemented algorithm in its own answer). §1/§5 (a handler panic or
/// an RNG failure: Go closes, Rust answers 500) is not matched: Rust's
/// generic 500 can't be told apart from another failure here, so such a
/// line stays unrecorded (it blocks until a person reads Rust's log).
fn recorded_class(_go: Option<&Answer>, rust: Option<&Answer>) -> Option<&'static str> {
    let r = rust?;
    if r.status == 400 && r.body.windows(23).any(|w| w == b"algorithm unimplemented") {
        return Some("accepted §4: P-224 / ML-DSA signature verification unimplemented in Rust");
    }
    None
}

/// Whether Go got past the pre-backend checks (as far as its answer
/// shows): a validate-only route's success or backend failure, redeem's
/// 303 or its Keycloak page.
fn go_reached(route: &Route, go: Option<&Answer>) -> bool {
    let Some(g) = go else { return false };
    match (route.mode, route.kind) {
        (Mode::ValidateOnly, _) => g.status < 400 || g.status >= 500,
        (_, Kind::Redeem) => {
            g.status == 303
                || (g.status == 503
                    && g.body
                        .windows(30)
                        .any(|w| w == b"The sign-in service is not rea"))
        }
        _ => false,
    }
}

/// The `SHADOW-DIFF` JSON for one request, or None when the answers agree.
pub fn diff(
    key: &TagKey,
    route: &Route,
    listener: &str,
    port: u16,
    go: Option<&Answer>,
    rust: Option<&Answer>,
    facts: Facts,
) -> Option<String> {
    let g_reached = go_reached(route, go);
    // Validate-only: Rust's refused backend call stands for Go's real one.
    if route.mode == Mode::ValidateOnly && facts.rust_reached && g_reached {
        return None;
    }
    let (gb, rb, norm) = normalized(
        route.kind,
        go.map(|a| a.body.as_slice()).unwrap_or_default(),
        rust.map(|a| a.body.as_slice()).unwrap_or_default(),
        facts.replay_lag,
    );
    let empty = Headers::new();
    let gv = view(go.map_or(&empty, |a| &a.headers), norm);
    let rv = view(rust.map_or(&empty, |a| &a.headers), norm);
    let mut names: Vec<&Vec<u8>> = gv.keys().chain(rv.keys()).collect();
    names.sort();
    names.dedup();
    let differing: Vec<&Vec<u8>> = names
        .into_iter()
        .filter(|n| gv.get(*n) != rv.get(*n))
        .collect();
    let gs = go.map(|a| a.status);
    let rs = rust.map(|a| a.status);
    let body_differs = *gb != *rb;
    if gs == rs && differing.is_empty() && !body_differs {
        return None;
    }
    let allows = |s: Option<u16>| s.is_some_and(|s| s < 400);
    // D4: allow-side = either status below 400, or a side effect on either
    // side (Go's backend reached, or Rust's mutating call made: refused
    // counts as attempted).
    let allow_side = allows(gs) || allows(rs) || g_reached || facts.rust_reached;
    let class = if allow_side {
        "allow-side"
    } else {
        "deny-side"
    };
    let recorded = if allow_side {
        None
    } else {
        recorded_class(go, rust)
    };
    let num = |s: Option<u16>| s.map_or_else(|| "null".to_string(), |s| s.to_string());
    let tag = |v: Option<&Vec<Zeroizing<Vec<u8>>>>| match v {
        None => "null".to_string(),
        Some(vs) => {
            let mut joined = Zeroizing::new(Vec::new());
            for (i, v) in vs.iter().enumerate() {
                if i > 0 {
                    http1::zextend(&mut joined, b"\n");
                }
                http1::zextend(&mut joined, v);
            }
            quote(&key.tag(&joined))
        }
    };
    let headers: Vec<String> = differing
        .iter()
        .map(|n| {
            format!(
                "{{\"name\":{},\"go_hmac\":{},\"rust_hmac\":{}}}",
                quote(&safe_name(n)),
                tag(gv.get(*n)),
                tag(rv.get(*n))
            )
        })
        .collect();
    let mut line = format!(
        "{{\"endpoint\":{},\"listener\":{},\"port\":{port},\"mode\":{},\"go_status\":{},\"rust_status\":{},\"class\":{},\"recorded_class\":{},\"rust_backend_reached\":{},\"go_backend_reached\":{},\"replay_lag_ms\":{},\"headers\":[{}]",
        quote(&route.endpoint),
        quote(listener),
        quote(route.mode.word()),
        num(gs),
        num(rs),
        quote(class),
        recorded.map_or_else(|| "null".to_string(), quote),
        facts.rust_reached,
        g_reached,
        facts.replay_lag.as_millis(),
        headers.join(",")
    );
    if body_differs {
        line.push_str(&format!(
            ",\"body\":{{\"go_hmac\":{},\"go_len\":{},\"rust_hmac\":{},\"rust_len\":{}}}",
            quote(&key.tag(&gb)),
            gb.len(),
            quote(&key.tag(&rb)),
            rb.len()
        ));
    }
    line.push('}');
    Some(line)
}

/// A header name as it may appear in a line: token characters, 64 at most.
fn safe_name(n: &[u8]) -> String {
    let s: String = n
        .iter()
        .take(64)
        .map(|&b| {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect();
    s
}

fn quote(s: &str) -> String {
    String::from_utf8_lossy(&marshal(&GoStr(s.as_bytes()))).into_owned()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn routes_are_redacted() {
        let r = route("public", b"POST", b"/invite/abcRDSECRET?x=1");
        assert_eq!(r.endpoint, "POST /invite/<token>");
        assert_eq!(r.kind, Kind::Redeem);
        assert_eq!(
            route("public", b"GET", b"/invite/authorize?code=1").kind,
            Kind::Authorize
        );
        assert_eq!(
            route("api", b"PUT", b"/internal/ssh-roles/RDSECRET").endpoint,
            "PUT /internal/ssh-roles/<hg>"
        );
        assert_eq!(
            route("api", b"GET", b"/RDSECRET").endpoint,
            "GET <unrouted>"
        );
        assert_eq!(route("api", b"BREW", b"/").endpoint, "<method> <unrouted>");
    }

    #[test]
    fn shapes_mask_fresh_values() {
        let a = br#"{"keys":[{"use":"sig","kty":"EC","kid":"aaa","crv":"P-256","alg":"ES256","x":"xx","y":"yy"}]}"#;
        let b = br#"{"keys":[{"use":"sig","kty":"EC","kid":"bbb","crv":"P-256","alg":"ES256","x":"zz","y":"ww"}]}"#;
        let (x, y, _) = normalized(Kind::Jwks, a, b, Duration::ZERO);
        assert_eq!(x, y);
    }

    #[test]
    fn zeroizing_decoders_match_go() {
        for v in [
            &b""[..],
            b"Zg",
            b"Zh",
            b"Zm8",
            b"Zm9v",
            b"_-8",
            b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert_eq!(
                raw_url_decode_z(v).as_deref().map(|x| x.as_slice()),
                gocompat::base64::raw_url_decode(v).ok().as_deref(),
                "{v:?}"
            );
        }
        for bad in [&b"Z"[..], b"a=", b"a b"] {
            assert!(raw_url_decode_z(bad).is_none(), "{bad:?}");
            assert!(gocompat::base64::raw_url_decode(bad).is_err(), "{bad:?}");
        }
        for v in [&b"a%20b+c"[..], b"%2F%2f", b"plain"] {
            assert_eq!(
                query_unescape_z(v).as_deref().map(|x| x.as_slice()),
                gocompat::url::query_unescape(v).ok().as_deref(),
                "{v:?}"
            );
        }
        for bad in [&b"%"[..], b"%2", b"%zz"] {
            assert!(query_unescape_z(bad).is_none());
            assert!(gocompat::url::query_unescape(bad).is_err());
        }
    }

    /// D4: a deny-side status pair with a side effect on either side is
    /// allow-side; only §4 is a recorded deny-side class.
    #[test]
    fn classes_follow_d4() {
        let key = TagKey::generate().unwrap();
        let ans = |s: u16, b: &[u8]| Answer {
            status: s,
            headers: Headers::new(),
            body: Zeroizing::new(b.to_vec()),
        };
        let r = route("api", b"GET", b"/internal/ssh-ca");
        let f = |rust_reached| Facts {
            rust_reached,
            replay_lag: Duration::ZERO,
        };
        let l = diff(
            &key,
            &r,
            "api",
            8444,
            Some(&ans(403, b"a")),
            Some(&ans(404, b"b")),
            f(false),
        )
        .unwrap();
        assert!(l.contains("\"class\":\"deny-side\""), "{l}");
        assert!(l.contains("\"recorded_class\":null"), "{l}");
        let l = diff(
            &key,
            &r,
            "api",
            8444,
            Some(&ans(403, b"a")),
            Some(&ans(404, b"b")),
            f(true),
        )
        .unwrap();
        assert!(l.contains("\"class\":\"allow-side\""), "{l}");
        let l = diff(
            &key,
            &r,
            "api",
            8444,
            None,
            Some(&ans(500, b"internal error\n")),
            f(false),
        )
        .unwrap();
        assert!(l.contains("\"recorded_class\":null"), "{l}");
        let l = diff(
            &key,
            &r,
            "api",
            8444,
            Some(&ans(403, b"x")),
            Some(&ans(400, b"x509: algorithm unimplemented")),
            f(false),
        )
        .unwrap();
        assert!(
            !l.contains("\"recorded_class\":null") && l.contains("P-224"),
            "{l}"
        );
    }

    fn ok(status: u16, body: &[u8]) -> Answer {
        Answer {
            status,
            headers: Headers::new(),
            body: Zeroizing::new(body.to_vec()),
        }
    }

    fn lagged(secs: u64) -> Facts {
        Facts {
            rust_reached: true,
            replay_lag: Duration::from_secs(secs),
        }
    }

    /// A create replayed 6 s late: Rust's expiry 6 s after Go's is within
    /// the measured lag + 1 s; more than that, or 1 s+ early, still diffs.
    #[test]
    fn create_expiry_follows_replay_lag() {
        let key = TagKey::generate().unwrap();
        let r = route("api", b"POST", b"/internal/invites");
        let body =
            |t: &str| format!(r#"{{"token":"t","link":"l","expires_at":"{t}","pending":false}}"#);
        let go = ok(201, body("2026-12-24T10:00:00Z").as_bytes());
        let run = |t: &str, lag: u64| {
            diff(
                &key,
                &r,
                "api",
                8444,
                Some(&go),
                Some(&ok(201, body(t).as_bytes())),
                lagged(lag),
            )
        };
        // In the window: lag 6 s, Rust 6 s and 7 s later, 1 s earlier.
        assert_eq!(run("2026-12-24T10:00:06Z", 6), None);
        assert_eq!(run("2026-12-24T10:00:07Z", 6), None);
        assert_eq!(run("2026-12-24T09:59:59Z", 6), None);
        // Out of it: past lag + 1 s, 2 s early, or 6 s late without the lag.
        for (t, lag) in [
            ("2026-12-24T10:00:08Z", 6),
            ("2026-12-24T09:59:58Z", 6),
            ("2026-12-24T10:00:06Z", 0),
        ] {
            let l = run(t, lag);
            assert!(l.is_some(), "{t} lag {lag}: no diff");
            let l = l.unwrap();
            assert!(
                l.contains(&format!("\"replay_lag_ms\":{}", lag * 1000)),
                "{l}"
            );
            assert!(l.contains("\"body\""), "{l}");
        }
    }

    /// The id_token's `auth_time` is compared within the same window; a
    /// wrong `sub` (or an auth_time outside it) still diffs.
    #[test]
    fn token_auth_time_follows_replay_lag() {
        let key = TagKey::generate().unwrap();
        let r = route("oidc", b"POST", b"/oidc/token");
        let enc = gocompat::base64::url_nopad_encode;
        let raw = |sub: &str, auth: &str, iat: u64| {
            let h = enc(br#"{"alg":"ES256","kid":"k1","typ":"JWT"}"#);
            let p = enc(format!(
                r#"{{"iss":"i","sub":"{sub}","aud":"a","exp":{},"iat":{iat},"auth_time":{auth},"nonce":"n"}}"#,
                iat + 300
            )
            .as_bytes());
            let body = format!(
                r#"{{"access_token":"x","token_type":"Bearer","expires_in":300,"id_token":"{h}.{p}.sig"}}"#
            );
            ok(200, body.as_bytes())
        };
        let token = |sub: &str, auth: u64, iat: u64| raw(sub, &auth.to_string(), iat);
        let go = token("alice", 1_000, 1_000);
        let run = |g: &Answer, a: &Answer, lag: u64| {
            diff(&key, &r, "oidc", 8445, Some(g), Some(a), lagged(lag))
        };
        // auth_time (and iat) 6 s later, replayed 6 s late: no diff.
        assert_eq!(run(&go, &token("alice", 1_006, 1_006), 6), None);
        assert_eq!(run(&go, &token("alice", 999, 1_000), 6), None);
        // Out of the window, or another subject: diffs.
        for (a, lag) in [
            (token("alice", 1_008, 1_000), 6),
            (token("alice", 998, 1_000), 6),
            (token("alice", 1_006, 1_000), 0),
            (token("bob", 1_000, 1_000), 6),
        ] {
            let l = run(&go, &a, lag).unwrap();
            assert!(l.contains("\"body\""), "{l}");
        }
        // A non-number auth_time is compared as is.
        let sg = raw("alice", r#""1000""#, 1_000);
        assert_eq!(run(&sg, &raw("alice", r#""1000""#, 1_000), 6), None);
        assert!(run(&sg, &raw("alice", r#""1001""#, 1_000), 6).is_some());
    }
}
