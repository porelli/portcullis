//! vault — hashicorp/vault/api v1.23.0's client as enroll uses it
//! (`vault.NewClient(&vault.Config{Address})`, `ClearToken` / `SetToken`,
//! `Logical().{Read,List,Write,Delete}WithContext`), ported line by line
//! (ruling E4; the HTTP client is [`crate::goclient`], ruling E4a).
//!
//! vault/api's behaviour kept: `Config{Address}` leaves MaxRetries 0 and
//! Timeout 0 (one attempt, no client timeout: the caller's deadline is
//! the only one), CheckRedirect = ErrUseLastResponse with vault/api's own
//! single follow of a 301 / 302 / 307 (client.go rawRequestWithContext;
//! the body is sent again, the Host header stays the first, the
//! request's params replace the Location's query), the token check
//! (client.go:1936), `Response.Error` (response.go:31) and
//! `ResponseError.Error` (:109), `ParseSecret` (secret.go:335) with its
//! "no top-level data" fallback, and the 404 rules of logical.go
//! (`ParseRawResponseAndCloseBody` :138 for read / list, `write` :352 for
//! write / delete). Every request goes to `path.Join(addr.Path,
//! "/v1/"+path)` with `X-Vault-Request: true`.
//!
//! What vault/api reads from the environment and the port never does
//! (D13): VAULT_ADDR, VAULT_AGENT_ADDR, VAULT_MAX_RETRIES, VAULT_CACERT,
//! VAULT_CACERT_BYTES, VAULT_CAPATH, VAULT_CLIENT_CERT, VAULT_CLIENT_KEY,
//! VAULT_RATE_LIMIT, VAULT_CLIENT_TIMEOUT, VAULT_SKIP_VERIFY,
//! VAULT_SRV_LOOKUP, VAULT_TLS_SERVER_NAME, VAULT_HTTP_PROXY,
//! VAULT_PROXY_ADDR, VAULT_DISABLE_REDIRECTS, VAULT_TOKEN (enroll clears
//! it), VAULT_NAMESPACE, VAULT_HEADERS, VAULT_WRAP_TTL, and cleanhttp's
//! HTTP_PROXY / HTTPS_PROXY / NO_PROXY.

use std::fmt;

use gocompat::json::{
    self, DecodeError, DecodeOpts, Decoder, GoEncode, GoMap, GoTime, Slice, Value,
};
use gocompat::url::Url;
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

use crate::goclient::{self, Transport};

/// A Vault token (Go string bytes), zeroed on drop, never printed.
#[derive(Clone, Default)]
pub struct Token(Zeroizing<Vec<u8>>);

impl Token {
    /// A token from its bytes.
    pub fn new(b: Vec<u8>) -> Token {
        Token(Zeroizing::new(b))
    }
    /// No token (`ClearToken`).
    pub fn empty() -> Token {
        Token::default()
    }
    /// The bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
    /// `token == ""`.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// A context's error (Go `context.DeadlineExceeded` / `context.Canceled`):
/// what `errors.Is` finds in a wrapped error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtxErr {
    Deadline,
    Canceled,
}

impl CtxErr {
    /// Go's `err.Error()`.
    pub fn text(self) -> &'static str {
        match self {
            CtxErr::Deadline => "context deadline exceeded",
            CtxErr::Canceled => "context canceled",
        }
    }
}

/// A vault/api error: `err.Error()` as Go bytes, the `*ResponseError`'s
/// status (0 for any other error), the context error it is (retryablehttp
/// returns `ctx.Err()` itself) and, for a write / delete answered 404
/// with data or warnings, the secret Go returns next to the error.
pub struct VaultError {
    text: Vec<u8>,
    status: u16,
    ctx: Option<CtxErr>,
    secret: Option<Box<Secret>>,
}

impl VaultError {
    /// An error with Go's text.
    pub fn new(text: impl Into<Vec<u8>>) -> VaultError {
        VaultError {
            text: text.into(),
            status: 0,
            ctx: None,
            secret: None,
        }
    }
    /// The context's own error (`ctx.Err()`, unwrapped).
    pub fn from_ctx(e: CtxErr) -> VaultError {
        let mut v = VaultError::new(e.text());
        v.ctx = Some(e);
        v
    }
    fn deadline() -> VaultError {
        VaultError::from_ctx(CtxErr::Deadline)
    }
    /// `errors.Is(err, context.DeadlineExceeded)` /
    /// `errors.Is(err, context.Canceled)`: which one, if any.
    pub fn ctx_err(&self) -> Option<CtxErr> {
        self.ctx
    }
    /// `err.Error()` (Go bytes: a raw Vault answer may hold invalid UTF-8).
    pub fn text_bytes(&self) -> &[u8] {
        &self.text
    }
    /// `err.Error()` with invalid UTF-8 replaced (for Rust callers).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.text).into_owned()
    }
    /// The `*ResponseError`'s StatusCode, else 0.
    pub fn status(&self) -> u16 {
        self.status
    }
    /// `errors.As(err, &re) && re.StatusCode == http.StatusForbidden`.
    pub fn is_forbidden(&self) -> bool {
        self.status == 403
    }
    /// The secret a 404 write / delete returned with the error.
    pub fn secret(&self) -> Option<&Secret> {
        self.secret.as_deref()
    }
    /// The text with a prefix (`fmt.Errorf("<prefix>%w", err)`); the
    /// status and the context error stay (errors.As / errors.Is still
    /// find them).
    pub fn wrap(mut self, prefix: &str) -> VaultError {
        let mut t = prefix.as_bytes().to_vec();
        t.append(&mut self.text);
        self.text = t;
        self
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.text))
    }
}

impl fmt::Debug for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VaultError({:?}, status {})", self.text(), self.status)
    }
}

impl std::error::Error for VaultError {}

impl From<goclient::Error> for VaultError {
    fn from(e: goclient::Error) -> VaultError {
        match e {
            goclient::Error::Deadline => VaultError::deadline(),
            goclient::Error::Text(t) => VaultError::new(t),
        }
    }
}

gocompat::go_struct! {
    both:
    #[derive(Default, Clone)]
    pub struct MfaMethodId: "api.MFAMethodID", "MFAMethodID" {
        pub method_type: String => "type,omitempty",
        pub id: String => "id,omitempty",
        pub uses_passcode: bool => "uses_passcode,omitempty",
        pub name: String => "name,omitempty",
        pub self_enrollment_enabled: bool => "self_enrollment_enabled,omitempty",
    }
}

gocompat::go_struct! {
    both:
    #[derive(Default, Clone)]
    pub struct MfaConstraintAny: "api.MFAConstraintAny", "MFAConstraintAny" {
        pub any: Slice<Option<MfaMethodId>> => "any,omitempty",
    }
}

gocompat::go_struct! {
    both:
    #[derive(Default, Clone)]
    pub struct MfaRequirement: "api.MFARequirement", "MFARequirement" {
        pub mfa_request_id: String => "mfa_request_id,omitempty",
        pub mfa_constraints: GoMap<Option<MfaConstraintAny>> => "mfa_constraints,omitempty",
    }
}

gocompat::go_struct! {
    both:
    #[derive(Default, Clone)]
    pub struct SecretAuth: "api.SecretAuth", "SecretAuth" {
        pub client_token: String => "client_token",
        pub accessor: String => "accessor",
        pub policies: Slice<String> => "policies",
        pub token_policies: Slice<String> => "token_policies",
        pub identity_policies: Slice<String> => "identity_policies",
        pub metadata: GoMap<String> => "metadata",
        pub orphan: bool => "orphan",
        pub entity_id: String => "entity_id",
        pub lease_duration: i64 => "lease_duration",
        pub renewable: bool => "renewable",
        pub mfa_requirement: Option<MfaRequirement> => "mfa_requirement",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Default, Clone)]
    pub struct SecretWrapInfo: "api.SecretWrapInfo", "SecretWrapInfo" {
        pub token: String => "token",
        pub accessor: String => "accessor",
        pub ttl: i64 => "ttl",
        pub creation_time: GoTime => "creation_time",
        pub creation_path: String => "creation_path",
        pub wrapped_accessor: String => "wrapped_accessor",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Default)]
    pub struct Secret: "api.Secret", "Secret" {
        pub request_id: String => "request_id",
        pub lease_id: String => "lease_id",
        pub lease_duration: i64 => "lease_duration",
        pub renewable: bool => "renewable",
        pub data: GoMap<Value> => "data",
        pub warnings: Slice<String> => "warnings",
        pub auth: Option<SecretAuth> => "auth,omitempty",
        pub wrap_info: Option<SecretWrapInfo> => "wrap_info,omitempty",
        pub mount_type: String => "mount_type,omitempty",
    }
}

impl fmt::Debug for SecretAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretAuth(<redacted>)")
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Zeroes every string of a value (iteratively).
fn zeroize_value(v: &mut Value) {
    let mut stack: Vec<&mut Value> = vec![v];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => s.zeroize(),
            Value::Array(a) => stack.extend(a.iter_mut()),
            Value::Object(m) => stack.extend(m.values_mut()),
            _ => {}
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        if let Some(m) = self.data.0.as_mut() {
            for v in m.values_mut() {
                zeroize_value(v);
            }
        }
        if let Some(a) = self.auth.as_mut() {
            a.client_token.zeroize();
            a.accessor.zeroize();
        }
        if let Some(w) = self.wrap_info.as_mut() {
            w.token.zeroize();
            w.accessor.zeroize();
            w.wrapped_accessor.zeroize();
        }
    }
}

impl Secret {
    /// `reflect.DeepEqual(secret, Secret{})` (nil maps / slices / pointers).
    fn is_zero(&self) -> bool {
        self.request_id.is_empty()
            && self.lease_id.is_empty()
            && self.lease_duration == 0
            && !self.renewable
            && self.data.0.is_none()
            && self.warnings.is_nil()
            && self.auth.is_none()
            && self.wrap_info.is_none()
            && self.mount_type.is_empty()
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Default)]
    struct ErrorResponse: "api.ErrorResponse", "ErrorResponse" {
        errors: Slice<String> => "Errors",
    }
}

/// `fmt.Errorf(format)` with no arguments: Go's fmt `doPrintf` over a
/// format string with no operands (`%%` is `%`, a verb is
/// `%!v(MISSING)`, any `[n]` index `%!v(BADINDEX)`, `*` `%!(BADWIDTH)` /
/// `%!(BADPREC)`, a trailing `%` `%!(NOVERB)`).
fn errorf_noargs(format: &[u8]) -> Vec<u8> {
    let end = format.len();
    let at = |i: usize| format.get(i).copied();
    let mut out = Vec::with_capacity(end);
    let mut i = 0usize;
    // argNumber: any "[...]" is a bad index here (no operands).
    let arg_number = |i: usize, good: &mut bool| -> usize {
        if at(i) != Some(b'[') {
            return i;
        }
        *good = false;
        let rest = format.get(i..).unwrap_or_default();
        if rest.len() < 3 {
            return i.saturating_add(1);
        }
        match rest.iter().skip(1).position(|&b| b == b']') {
            Some(j) => i.saturating_add(j).saturating_add(2),
            None => i.saturating_add(1),
        }
    };
    // parsenum: digits; a number past 1e6 skips to the end.
    let parse_num = |mut i: usize| -> usize {
        let mut num: i64 = 0;
        while let Some(d) = at(i).filter(u8::is_ascii_digit) {
            if num > 1_000_000 {
                return end;
            }
            num = num
                .saturating_mul(10)
                .saturating_add(i64::from(d.wrapping_sub(b'0')));
            i = i.saturating_add(1);
        }
        i
    };
    while i < end {
        let Some(c) = at(i) else { break };
        if c != b'%' {
            out.push(c);
            i = i.saturating_add(1);
            continue;
        }
        i = i.saturating_add(1);
        let mut good = true;
        while matches!(at(i), Some(b'#' | b'0' | b'+' | b'-' | b' ')) {
            i = i.saturating_add(1);
        }
        i = arg_number(i, &mut good);
        if at(i) == Some(b'*') {
            out.extend_from_slice(b"%!(BADWIDTH)");
            i = i.saturating_add(1);
        } else {
            i = parse_num(i);
        }
        if i.saturating_add(1) < end && at(i) == Some(b'.') {
            i = i.saturating_add(1);
            i = arg_number(i, &mut good);
            if at(i) == Some(b'*') {
                out.extend_from_slice(b"%!(BADPREC)");
                i = i.saturating_add(1);
            } else {
                i = parse_num(i);
            }
        }
        i = arg_number(i, &mut good);
        let Some(rest) = format.get(i..).filter(|r| !r.is_empty()) else {
            out.extend_from_slice(b"%!(NOVERB)");
            break;
        };
        let (verb, size) = gocompat::utf8::decode_rune(rest);
        i = i.saturating_add(size.max(1));
        if verb == '%' {
            out.push(b'%');
            continue;
        }
        out.extend_from_slice(b"%!");
        gocompat::utf8::append_rune(&mut out, verb);
        out.extend_from_slice(if good { b"(MISSING)" } else { b"(BADINDEX)" });
    }
    out
}

/// A ParseSecret failure: io.EOF, or another error.
enum ParseErr {
    Eof,
    Err(VaultError),
}

fn decode_err(e: DecodeError) -> ParseErr {
    match e {
        DecodeError::Eof => ParseErr::Eof,
        e => ParseErr::Err(VaultError::new(e.text())),
    }
}

/// api.ParseSecret over a body read whole.
fn parse_secret(body: &[u8]) -> Result<Option<Secret>, ParseErr> {
    if body.is_empty() {
        return Ok(None);
    }
    let mut secret = Secret::default();
    Decoder::new(body, DecodeOpts::default())
        .decode(&mut secret)
        .map_err(decode_err)?;
    if secret.is_zero() {
        let mut data: GoMap<Value> = GoMap(Some(Default::default()));
        Decoder::new(body, DecodeOpts::default())
            .decode(&mut data)
            .map_err(decode_err)?;
        let err_raw = data.get("errors");
        if data.len() == 1 && err_raw.is_some() {
            return Ok(None);
        }
        if let Some(raw) = err_raw {
            let bytes = json::marshal(raw);
            let errs: Slice<String> = Decoder::new(&bytes, DecodeOpts::default())
                .decode_into()
                .map_err(decode_err)?;
            let joined: Vec<u8> = errs
                .as_slice()
                .iter()
                .map(|s| s.as_bytes())
                .collect::<Vec<_>>()
                .join(&b' ');
            return Err(ParseErr::Err(VaultError::new(errorf_noargs(&joined))));
        }
        if !data.is_empty() {
            secret.data = data;
        }
    }
    Ok(Some(secret))
}

/// Go path.Clean.
fn path_clean(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b".".to_vec();
    }
    let rooted = path.first() == Some(&b'/');
    let n = path.len();
    let at = |i: usize| path.get(i).copied();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut r, mut dotdot) = (0usize, 0usize);
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        let next = r.saturating_add(1);
        // Go: empty path element, or a "." element.
        if at(r) == Some(b'/') || (at(r) == Some(b'.') && (next == n || at(next) == Some(b'/'))) {
            r = next;
        } else if at(r) == Some(b'.')
            && at(next) == Some(b'.')
            && (r.saturating_add(2) == n || at(r.saturating_add(2)) == Some(b'/'))
        {
            r = r.saturating_add(2);
            if out.len() > dotdot {
                // lazybuf: w--, then back while buf[w] != '/'.
                let mut x = out.pop();
                while out.len() > dotdot && x != Some(b'/') {
                    x = out.pop();
                }
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && at(r) != Some(b'/') {
                if let Some(c) = at(r) {
                    out.push(c);
                }
                r = r.saturating_add(1);
            }
        }
    }
    if out.is_empty() {
        return b".".to_vec();
    }
    out
}

/// Go path.Join(a, b) (b non-empty).
fn path_join(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut j = Vec::new();
    if !a.is_empty() {
        j.extend_from_slice(a);
        j.push(b'/');
    }
    j.extend_from_slice(b);
    path_clean(&j)
}

/// validateToken (client.go:1936): every rune printable (unicode.IsPrint).
fn valid_token(t: &[u8]) -> bool {
    gocompat::utf8::runes(t).all(|(_, r)| gocompat::strconv::is_print(r))
}

/// What rawRequestWithContext answered: the response's status, body,
/// request URL and namespace header.
struct Raw {
    method: &'static str,
    status: u16,
    body: Result<Zeroizing<Vec<u8>>, VaultError>,
    url: Url,
    namespace: Vec<u8>,
}

impl Raw {
    /// Response.Error (response.go:31).
    fn error(&self) -> Option<VaultError> {
        if (200..400).contains(&self.status) {
            return None;
        }
        if self.status == 429 && self.url.path == b"/v1/sys/health" {
            return None;
        }
        let body = match &self.body {
            Ok(b) => b,
            Err(e) => return Some(VaultError::new(e.text_bytes().to_vec())),
        };
        let (raw, errors): (bool, Vec<Vec<u8>>) =
            match Decoder::new(body, DecodeOpts::default()).decode_into::<ErrorResponse>() {
                Ok(r) => (
                    false,
                    r.errors
                        .as_slice()
                        .iter()
                        .map(|s| s.as_bytes().to_vec())
                        .collect(),
                ),
                Err(_) => (true, vec![body.to_vec()]),
            };
        let mut t = b"Error making API request.\n\n".to_vec();
        if !self.namespace.is_empty() && self.namespace != b"root/" {
            t.extend_from_slice(b"Namespace: ");
            t.extend_from_slice(&self.namespace);
            t.push(b'\n');
        }
        t.extend_from_slice(b"URL: ");
        t.extend_from_slice(self.method.as_bytes());
        t.push(b' ');
        t.extend_from_slice(&url_text(&self.url));
        t.extend_from_slice(
            format!(
                "\nCode: {}. {}:\n\n",
                self.status,
                if raw { "Raw Message" } else { "Errors" }
            )
            .as_bytes(),
        );
        if raw && errors.len() == 1 {
            if let Some(e) = errors.first() {
                t.extend_from_slice(e);
            }
        } else {
            for e in &errors {
                t.extend_from_slice(b"* ");
                t.extend_from_slice(e);
            }
        }
        Some(VaultError {
            text: t,
            status: self.status,
            ctx: None,
            secret: None,
        })
    }
}

/// Every text built from a Vault URL goes through here: Go net/http's
/// `stripPassword` (a password shows as `***`), so no error text or log
/// line can print one — even a redirect's Location with user information.
pub fn url_text(u: &Url) -> Vec<u8> {
    goclient::strip_password(u)
}

/// The address as main.go's `Vault AppRole login OK (%s)` prints it (as
/// given), or `url_text` of it if it ever held user information (refused
/// at start-up; defence in depth), or a fixed text if it doesn't parse.
pub fn addr_for_log(addr: &str) -> Vec<u8> {
    match gocompat::url::parse(addr.as_bytes()) {
        Ok(u) if u.user.is_none() => addr.as_bytes().to_vec(),
        Ok(u) => url_text(&u),
        Err(_) => b"<VAULT_ADDR is not a valid URL>".to_vec(),
    }
}

/// One vault.Client (its own connection pool, as enroll makes one per
/// vaultAuth.client call).
pub struct Vault {
    addr: Url,
    transport: Transport,
}

impl Vault {
    /// `vault.NewClient(&vault.Config{Address: addr})` + `ClearToken()`:
    /// the address parsed as url.Parse does (its error text as Go's).
    /// unix:// addresses are refused (Go would dial a unix socket).
    pub fn new(addr: &str) -> Result<Vault, VaultError> {
        if addr.starts_with("unix://") {
            return Err(VaultError::new(
                "enroll: unix:// Vault addresses are not supported",
            ));
        }
        // main refuses both at start-up (config::startup_url_check), so
        // these are defence in depth; the texts never hold the address
        // (Go's parse error quotes it, and userinfo would put a password
        // into every error text).
        let u = gocompat::url::parse(addr.as_bytes())
            .map_err(|_| VaultError::new("VAULT_ADDR is not a valid URL"))?;
        if u.user.is_some() {
            return Err(VaultError::new(
                "VAULT_ADDR must not carry user information",
            ));
        }
        Ok(Vault {
            addr: u,
            transport: Transport::default(),
        })
    }

    /// rawRequestWithContext (+ the body read every caller does).
    async fn raw(
        &self,
        method: &'static str,
        path: &[u8],
        list: bool,
        body: Option<Zeroizing<Vec<u8>>>,
        token: &Token,
        deadline: Option<Instant>,
    ) -> Result<Raw, VaultError> {
        // Shadow mode (shadow branch only): a mutating call is refused
        // here, before any network I/O.
        if let Some(t) = crate::shadow::backend::vault_refusal(method, path, list) {
            return Err(VaultError::new(t));
        }
        if !valid_token(token.expose()) {
            return Err(VaultError::new(
                "configured Vault token contains non-printable characters and cannot be used",
            ));
        }
        let mut req_path = b"/v1/".to_vec();
        req_path.extend_from_slice(path);
        let mut url = Url {
            scheme: self.addr.scheme.clone(),
            // Vault::new refused an address with user information.
            user: None,
            host: self.addr.host.clone(),
            path: path_join(&self.addr.path, &req_path),
            ..Url::default()
        };
        let host = self.addr.host.clone();
        let mut redirects = 0u8;
        loop {
            // toRetryableHTTP: the params replace the query.
            url.raw_query = if list {
                b"list=true".to_vec()
            } else {
                Vec::new()
            };
            let ruri = url.request_uri();
            let mut hu = gocompat::url::parse(&ruri).map_err(VaultError::new)?;
            hu.user = url.user.clone();
            hu.scheme = url.scheme.clone();
            hu.host = url.host.clone();
            let mut header = gocompat::http::Header::new();
            header.set(b"X-Vault-Request", b"true");
            // The token only ever in a zeroed secret slot.
            let mut secret_header = Vec::new();
            if !token.is_empty() {
                secret_header.push(goclient::SecretHeader::new(
                    b"X-Vault-Token",
                    token.expose(),
                ));
            }
            let req = goclient::Request {
                method,
                url: hu.clone(),
                host: host.clone(),
                header,
                secret_header,
                body: body.clone(),
            };
            let res = goclient::client_do(&self.transport, req, deadline).await;
            // retryablehttp's DefaultRetryPolicy: the context first.
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(VaultError::deadline());
            }
            let resp = res?;
            let st = resp.status;
            if st == 0 || st == 429 || st == 412 || (st >= 500 && st != 501) {
                // Not a clean success with RetryMax 0: CloseIdleConnections.
                self.transport.close_idle();
            }
            if matches!(st, 301 | 302 | 307) && redirects == 0 {
                let loc = resp.header.get(b"Location").to_vec();
                if loc.is_empty() {
                    return Err(VaultError::new("http: no Location header in response"));
                }
                let next = hu.parse_ref(&loc).map_err(VaultError::new)?;
                if hu.scheme == b"https" && next.scheme != b"https" {
                    return Err(VaultError::new("redirect would cause protocol downgrade"));
                }
                // The 3xx body is left unread (its connection is dropped).
                drop(resp);
                url = next;
                redirects = redirects.saturating_add(1);
                continue;
            }
            let namespace = resp.header.get(b"X-Vault-Namespace").to_vec();
            let body = resp.body.read_all(deadline).await.map_err(VaultError::from);
            return Ok(Raw {
                method,
                status: st,
                body,
                url: hu,
                namespace,
            });
        }
    }

    /// ParseRawResponseAndCloseBody (logical.go:138): read and list.
    async fn read_like(
        &self,
        token: &Token,
        path: &[u8],
        list: bool,
        deadline: Option<Instant>,
    ) -> Result<Option<Secret>, VaultError> {
        let raw = self.raw("GET", path, list, None, token, deadline).await?;
        let err = raw.error();
        let body = match &raw.body {
            Ok(b) => b,
            Err(e) => return Err(VaultError::new(e.text_bytes().to_vec())),
        };
        if raw.status == 404 {
            let secret = match parse_secret(body) {
                Ok(s) => s,
                Err(ParseErr::Eof) => return Ok(None),
                Err(ParseErr::Err(e)) => return Err(e),
            };
            return Ok(secret.filter(|s| !s.warnings.is_empty() || !s.data.is_empty()));
        }
        if let Some(e) = err {
            return Err(e);
        }
        match parse_secret(body) {
            Ok(s) => Ok(s),
            Err(ParseErr::Eof) => Err(VaultError::new("EOF")),
            Err(ParseErr::Err(e)) => Err(e),
        }
    }

    /// Logical().write (logical.go:352): write and delete.
    async fn write_like(
        &self,
        method: &'static str,
        token: &Token,
        path: &[u8],
        body: Option<Zeroizing<Vec<u8>>>,
        deadline: Option<Instant>,
    ) -> Result<Option<Secret>, VaultError> {
        let raw = self.raw(method, path, false, body, token, deadline).await?;
        let err = raw.error();
        let body = match &raw.body {
            Ok(b) => b,
            Err(e) => return Err(VaultError::new(e.text_bytes().to_vec())),
        };
        if raw.status == 404 {
            match parse_secret(body) {
                Ok(Some(s)) if !s.warnings.is_empty() || !s.data.is_empty() => {
                    if let Some(mut e) = err {
                        e.secret = Some(Box::new(s));
                        return Err(e);
                    }
                    return Ok(Some(s));
                }
                Ok(_) => {}
                Err(ParseErr::Eof) => return Ok(None),
                Err(ParseErr::Err(e)) => return Err(e),
            }
        }
        if let Some(e) = err {
            return Err(e);
        }
        match parse_secret(body) {
            Ok(s) => Ok(s),
            Err(ParseErr::Eof) => Err(VaultError::new("EOF")),
            Err(ParseErr::Err(e)) => Err(e),
        }
    }

    /// `Logical().ReadWithContext(ctx, path)`.
    pub async fn read(
        &self,
        token: &Token,
        path: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Option<Secret>, VaultError> {
        self.read_like(token, path, false, deadline).await
    }

    /// `Logical().ListWithContext(ctx, path)` (GET ?list=true).
    pub async fn list(
        &self,
        token: &Token,
        path: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Option<Secret>, VaultError> {
        self.read_like(token, path, true, deadline).await
    }

    /// `Logical().WriteWithContext(ctx, path, data)`: PUT with
    /// json.Marshal(data).
    pub async fn write<T: GoEncode + ?Sized>(
        &self,
        token: &Token,
        path: &[u8],
        data: &T,
        deadline: Option<Instant>,
    ) -> Result<Option<Secret>, VaultError> {
        let body = Zeroizing::new(json::marshal(data));
        self.write_like("PUT", token, path, Some(body), deadline)
            .await
    }

    /// `Logical().DeleteWithContext(ctx, path)`.
    pub async fn delete(
        &self,
        token: &Token,
        path: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Option<Secret>, VaultError> {
        self.write_like("DELETE", token, path, None, deadline).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Defence in depth behind main's start-up refusal: no text built
    /// from a Vault address can print its password or the raw value.
    #[test]
    fn address_texts_never_print_a_password() {
        for (addr, want) in [
            (
                "http://u:RDSECRETVAULT@vault:8200",
                "VAULT_ADDR must not carry user information",
            ),
            (
                "http://RDSECRETVAULT@vault:8200",
                "VAULT_ADDR must not carry user information",
            ),
            (
                "http://u:RDSECRETVAULT@[::1",
                "VAULT_ADDR is not a valid URL",
            ),
        ] {
            assert_eq!(
                Vault::new(addr).err().map(|e| e.text()),
                Some(want.to_string())
            );
        }
        let u = gocompat::url::parse(b"http://u:RDSECRETVAULT@vault:8200/v1/a");
        assert_eq!(
            u.map(|u| url_text(&u)),
            Ok(b"http://u:***@vault:8200/v1/a".to_vec())
        );
        assert_eq!(
            addr_for_log("http://vault:8200//pre/"),
            b"http://vault:8200//pre/"
        );
        assert_eq!(
            addr_for_log("http://u:RDSECRETVAULT@vault:8200"),
            b"http://u:***@vault:8200"
        );
        assert_eq!(
            addr_for_log("http://u:RDSECRETVAULT@[::1"),
            b"<VAULT_ADDR is not a valid URL>"
        );
    }

    #[test]
    fn errorf_noargs_is_gos() {
        for (f, want) in [
            ("a b", "a b"),
            ("100%", "100%!(NOVERB)"),
            ("%%", "%"),
            ("%s", "%!s(MISSING)"),
            ("%d x", "%!d(MISSING) x"),
            ("%-5.2f", "%!f(MISSING)"),
            ("%*d", "%!(BADWIDTH)%!d(MISSING)"),
            ("%[x]d", "%!d(BADINDEX)"),
            ("%[1]s", "%!s(BADINDEX)"),
            ("%.", "%!.(MISSING)"),
            ("%5", "%!(NOVERB)"),
        ] {
            assert_eq!(
                String::from_utf8_lossy(&errorf_noargs(f.as_bytes())),
                want,
                "{f}"
            );
        }
    }

    #[test]
    fn path_clean_is_gos() {
        for (p, want) in [
            ("", "."),
            ("/", "/"),
            ("/v1/a//b", "/v1/a/b"),
            ("/v1/a/../../b", "/b"),
            ("/v1/./x", "/v1/x"),
            ("a/../..", ".."),
            ("/../x", "/x"),
            ("abc/def/../../..", ".."),
            ("/v1/x/", "/v1/x"),
        ] {
            assert_eq!(
                String::from_utf8_lossy(&path_clean(p.as_bytes())),
                want,
                "{p}"
            );
        }
        assert_eq!(path_join(b"", b"/v1/"), b"/v1".to_vec());
        assert_eq!(path_join(b"/pre/", b"/v1/a"), b"/pre/v1/a".to_vec());
    }
}
