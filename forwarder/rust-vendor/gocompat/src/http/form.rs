//! form — Go 1.27.4's `Request.ParseForm` (request.go:1350) with
//! `parsePostForm` (request.go:1286), `mime.ParseMediaType`
//! (mime/mediatype.go:142) and `Request.BasicAuth` (request.go:983).
//!
//! `ParseMediaType`'s parameters are parsed (their errors are Go's) but
//! not returned: enroll reads only the media type. Multipart bodies are
//! not parsed (Go's `ParseForm` leaves them to `ParseMultipartForm`,
//! which enroll never calls).

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::io::{read_all, GoReader, LimitReader};
use super::Header;
use crate::strings::{to_lower, trim_left_func, trim_space};
use crate::unicode::is_space;
use crate::url::{parse_query, Values};

/// Go `errNoMediaType` and the other `checkMediaTypeDisposition` errors
/// (mediatype.go:98), `ErrInvalidMediaParameter` (:130) and
/// `errDuplicateParamName` (:237).
pub const ERR_NO_MEDIA_TYPE: &str = "mime: no media type";
pub const ERR_NO_SLASH_AFTER_FIRST_TOKEN: &str = "mime: expected slash after first token";
pub const ERR_NO_TOKEN_AFTER_SLASH: &str = "mime: expected token after slash";
pub const ERR_UNEXPECTED_CONTENT_AFTER_MEDIA_SUBTYPE: &str =
    "mime: unexpected content after media subtype";
pub const ERR_INVALID_MEDIA_PARAMETER: &str = "mime: invalid media parameter";
pub const ERR_DUPLICATE_PARAM_NAME: &str = "mime: duplicate parameter name";

/// Go `ParseForm`'s cap on a form body without a `MaxBytesReader`
/// (request.go:1303): 10 MiB.
pub const MAX_FORM_SIZE: u64 = 10 << 20;

/// Go `errors.New("http: POST too large")` (request.go:1314).
pub const ERR_POST_TOO_LARGE: &str = "http: POST too large";

/// Go `isTokenChar` (mime/grammar.go:40): RFC 1521 token bytes (`tchar`
/// plus `{` and `}`).
fn is_token_char(c: u8) -> bool {
    super::valid_header_field_byte(c) || c == b'{' || c == b'}'
}

/// Go `isTSpecial` (mime/grammar.go:9).
fn is_tspecial(c: u8) -> bool {
    matches!(
        c,
        b'(' | b')'
            | b'<'
            | b'>'
            | b'@'
            | b','
            | b';'
            | b':'
            | b'\\'
            | b'"'
            | b'/'
            | b'['
            | b']'
            | b'?'
            | b'='
    )
}

/// Go `consumeToken` (mediatype.go:265).
fn consume_token(v: &[u8]) -> (&[u8], &[u8]) {
    let i = v.iter().position(|&c| !is_token_char(c)).unwrap_or(v.len());
    v.split_at(i)
}

/// Go `consumeValue` (mediatype.go:279).
fn consume_value(v: &[u8]) -> (Vec<u8>, &[u8]) {
    if v.is_empty() {
        return (Vec::new(), v);
    }
    if v.first() != Some(&b'"') {
        let (t, rest) = consume_token(v);
        return (t.to_vec(), rest);
    }
    // parse a quoted-string
    let mut buffer = Vec::new();
    let mut i = 1usize;
    while let Some(&r) = v.get(i) {
        if r == b'"' {
            return (buffer, v.get(i.saturating_add(1)..).unwrap_or_default());
        }
        // When MSIE sends a full file path (in "intranet mode"), it does
        // not escape backslashes: "C:\dev\go\foo.txt", not
        // "C:\\dev\\go\\foo.txt".
        //
        // No known MIME generators emit unnecessary backslash escapes for
        // simple token characters like numbers and letters.
        //
        // If we see an unnecessary backslash escape, assume it is from
        // MSIE and intended as a literal backslash. This makes Go servers
        // deal better with MSIE without affecting the way they handle
        // conforming MIME generators.
        if r == b'\\' {
            if let Some(&next) = v.get(i.saturating_add(1)) {
                if is_tspecial(next) {
                    buffer.push(next);
                    i = i.saturating_add(2);
                    continue;
                }
            }
        }
        if r == b'\r' || r == b'\n' {
            return (Vec::new(), v);
        }
        buffer.push(r);
        i = i.saturating_add(1);
    }
    // Did not find end quote.
    (Vec::new(), v)
}

/// Go `consumeMediaParam` (mediatype.go:318): (param, value, rest); an
/// empty param = none.
fn consume_media_param(v: &[u8]) -> (Vec<u8>, Vec<u8>, &[u8]) {
    let rest = trim_left_func(v, is_space);
    let Some(rest) = rest.strip_prefix(b";") else {
        return (Vec::new(), Vec::new(), v);
    };
    let rest = trim_left_func(rest, is_space);
    let (param, rest) = consume_token(rest);
    let param = to_lower(param);
    if param.is_empty() {
        return (Vec::new(), Vec::new(), v);
    }
    let rest = trim_left_func(rest, is_space);
    let Some(rest) = rest.strip_prefix(b"=") else {
        return (Vec::new(), Vec::new(), v);
    };
    let rest = trim_left_func(rest, is_space);
    let (value, rest2) = consume_value(rest);
    if value.is_empty() && rest2.len() == rest.len() {
        return (Vec::new(), Vec::new(), v);
    }
    (param, value, rest2)
}

/// Go `checkMediaTypeDisposition` (mediatype.go:98).
fn check_media_type_disposition(s: &[u8]) -> Result<(), &'static str> {
    let (typ, rest) = consume_token(s);
    if typ.is_empty() {
        return Err(ERR_NO_MEDIA_TYPE);
    }
    if rest.is_empty() {
        return Ok(());
    }
    let Some(rest) = rest.strip_prefix(b"/") else {
        return Err(ERR_NO_SLASH_AFTER_FIRST_TOKEN);
    };
    let (subtype, rest) = consume_token(rest);
    if subtype.is_empty() {
        return Err(ERR_NO_TOKEN_AFTER_SLASH);
    }
    if !rest.is_empty() {
        return Err(ERR_UNEXPECTED_CONTENT_AFTER_MEDIA_SUBTYPE);
    }
    Ok(())
}

/// Go `mime.ParseMediaType` (mediatype.go:142): the lowercased media
/// type and the error. As in Go, `ErrInvalidMediaParameter` comes with
/// the media type; every other error with an empty one.
pub fn parse_media_type(v: &[u8]) -> (Vec<u8>, Option<&'static str>) {
    let base_len = v.iter().position(|&c| c == b';').unwrap_or(v.len());
    let base = v.get(..base_len).unwrap_or_default();
    let mediatype = trim_space(&to_lower(base)).to_vec();
    if let Err(e) = check_media_type_disposition(&mediatype) {
        return (Vec::new(), Some(e));
    }

    let mut params: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    // Map of base parameter name -> parameter name -> value for
    // parameters containing a '*' character.
    let mut continuation: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, Vec<u8>>> = BTreeMap::new();

    let mut v = v.get(base_len..).unwrap_or_default();
    while !v.is_empty() {
        v = trim_left_func(v, is_space);
        if v.is_empty() {
            break;
        }
        let (key, value, rest) = consume_media_param(v);
        if key.is_empty() {
            if trim_space(rest) == b";" {
                // Ignore trailing semicolons.
                // Not an error.
                break;
            }
            // Parse error.
            return (mediatype, Some(ERR_INVALID_MEDIA_PARAMETER));
        }
        let pmap = match key.iter().position(|&c| c == b'*') {
            Some(i) => {
                let base_name = key.get(..i).unwrap_or_default().to_vec();
                continuation.entry(base_name).or_default()
            }
            None => &mut params,
        };
        if let Some(existing) = pmap.get(&key) {
            if *existing != value {
                // Duplicate parameter names are incorrect, but we allow
                // them if they are equal.
                return (Vec::new(), Some(ERR_DUPLICATE_PARAM_NAME));
            }
        }
        pmap.insert(key, value);
        v = rest;
    }
    // The continuations (RFC 2231) only fill parameters, which are not
    // returned (module doc); they raise no error.
    (mediatype, None)
}

/// Go `copyValues` (request.go:1280): `src`'s values appended to `dst`'s.
fn copy_values(dst: &mut Values, src: &Values) {
    for (k, vs) in src {
        dst.entry(k.clone()).or_default().extend(vs.iter().cloned());
    }
}

/// Go `Request.PostForm` and `Request.Form` after `ParseForm`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Form {
    pub post_form: Values,
    pub form: Values,
}

/// Go `parsePostForm` (request.go:1286) for a body that is not a
/// `MaxBytesReader` unless `body_is_max_bytes`: an urlencoded body is read
/// whole (past [`MAX_FORM_SIZE`] → "http: POST too large") and parsed.
fn parse_post_form(
    header: &Header,
    body: &mut dyn GoReader,
    body_is_max_bytes: bool,
) -> (Option<Values>, Option<String>) {
    let mut ct = header.get(b"Content-Type").to_vec();
    // RFC 7231, section 3.1.1.5 - empty type
    //   MAY be treated as application/octet-stream
    if ct.is_empty() {
        ct = b"application/octet-stream".to_vec();
    }
    let (ct, e) = parse_media_type(&ct);
    let mut err = e.map(str::to_string);
    let mut vs = None;
    if ct == b"application/x-www-form-urlencoded" {
        let (b, e) = if body_is_max_bytes {
            read_all(body)
        } else {
            // 10 MB is a lot of text.
            let mut limited = LimitReader::new(body, MAX_FORM_SIZE.saturating_add(1));
            read_all(&mut limited)
        };
        if let Some(e) = e {
            if err.is_none() {
                err = Some(e.to_string());
            }
            return (vs, err);
        }
        if !body_is_max_bytes && u64::try_from(b.len()).unwrap_or(u64::MAX) > MAX_FORM_SIZE {
            return (None, Some(ERR_POST_TOO_LARGE.to_string()));
        }
        let (parsed, e) = parse_query(&b);
        vs = Some(parsed);
        if err.is_none() {
            err = e;
        }
    }
    // multipart/form-data: handled by ParseMultipartForm (not ported).
    (vs, err)
}

/// Go `Request.ParseForm` (request.go:1350) on a fresh request: `method`,
/// its header, its URL's `RawQuery` and its body (`body_is_max_bytes`:
/// wrapped in `http.MaxBytesReader`, so Go's 10 MiB cap is off). Returns
/// both maps and the error Go returns (the forms are filled anyway).
pub fn parse_form(
    method: &[u8],
    header: &Header,
    raw_query: &[u8],
    body: &mut dyn GoReader,
    body_is_max_bytes: bool,
) -> (Form, Option<String>) {
    let mut err = None;
    let mut post_form = None;
    if method == b"POST" || method == b"PUT" || method == b"PATCH" {
        let (pf, e) = parse_post_form(header, body, body_is_max_bytes);
        post_form = pf;
        err = e;
    }
    let post_form = post_form.unwrap_or_default();
    let mut form = Values::new();
    if !post_form.is_empty() {
        copy_values(&mut form, &post_form);
    }
    let (new_values, e) = parse_query(raw_query);
    if err.is_none() {
        err = e;
    }
    copy_values(&mut form, &new_values);
    (Form { post_form, form }, err)
}

/// Go `Request.BasicAuth` (request.go:983) → `parseBasicAuth` (:1003):
/// the username and password of an `Authorization: Basic` header. The
/// password (and the decoded buffer) stay in zeroizing memory.
pub fn basic_auth(header: &Header) -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let auth = header.get(b"Authorization");
    if auth.is_empty() {
        return None;
    }
    const PREFIX: &[u8] = b"Basic ";
    // Case insensitive prefix match. See Issue 22736.
    let head = auth.get(..PREFIX.len())?;
    if !head.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let c = Zeroizing::new(crate::base64::std_decode(auth.get(PREFIX.len()..)?).ok()?);
    let i = c.iter().position(|&b| b == b':')?;
    let username = c.get(..i)?.to_vec();
    let password = Zeroizing::new(c.get(i.saturating_add(1)..)?.to_vec());
    Some((username, password))
}
