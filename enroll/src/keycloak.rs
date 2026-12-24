//! keycloak — keycloak.go's client (ruling E5, Task 9): the service
//! account `portcullis-enroll`'s client-credentials token, cached until
//! 15 s before it expires (the secret file re-read for every new token),
//! and `RequirePasskey` / `RequireTotp`, which add a required action to
//! the Keycloak user named exactly like the invite's (once).
//!
//! Ported as gocloak v14.0.4 over resty v2.17.2 drive Go's net/http
//! (pinned by the Go oracle's keycloak_transcript vectors):
//!
//! - gocloak: `NewClient` (the base path's trailing `/` trimmed),
//!   `getRealmURL` / `getAdminRealmURL` (strings joined with `/`, the
//!   realm and the user id as given), `GetRequestWithBasicAuth`
//!   (`QueryEscape(id):QueryEscape(secret)`), `LoginClient` → `GetToken`
//!   (`TokenOptions.FormData`: client_id, grant_type, response_type),
//!   `GetUsers` (`GetQueryParams`: `exact=true&username=<the name as JSON
//!   gives it back>`), `GetUserByID` (the empty-id refusal), `UpdateUser`
//!   (`{"id","requiredActions"}`), `checkForError` (`APIError` texts:
//!   "<what>: <err>", "<status>[: <HTTPErrorResponse>]"), and the models
//!   the answers decode into (`JWT`, `User` with every field and type,
//!   `HTTPErrorResponse`) through Go's `json.Unmarshal`.
//! - resty: `parseRequestURL` (url.Parse, the query appended),
//!   `parseRequestHeader` (its User-Agent; Accept = a JSON Content-Type),
//!   the form / JSON bodies (HTML-escaped json.Marshal), `execute` (the
//!   body read whole), `parseResponseBody` (204: nothing; a JSON
//!   Content-Type by resty's regexps: a 2xx into the result, its error
//!   returned; a > 399 into the error struct, its error ignored), the
//!   15 s client timeout (Go's `Client.Timeout` texts) inside the call's
//!   30 s context.
//! - net/http: `goclient` (the transport and `Client.do`), one transport
//!   (connection pool) per client.
//!
//! Refused where Go would go on (recorded in PORTING, never an allow):
//! redirects Go would follow (a 301/302/303/307/308 with a Location),
//! answers that set cookies (resty's cookie jar), XML answers that would
//! be decoded into a result (resty's xml.Unmarshal), https and non-ASCII
//! hosts. An XML error answer reads as an empty error body. A `[null]`
//! user list is [`KeycloakError::NilUser`]: Go dereferences it and panics
//! (the HTTP server recovers and drops the connection).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gocompat::http::Header;
use gocompat::json::{self, Any, Float32, GoElem, GoMap, GoStr, Int32, Int64, Slice};
use gocompat::strconv::quote_bytes;
use gocompat::url::{self, Url};
use tokio::sync::Mutex;
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{self, SecretBytes};
use crate::goclient::{self, Error as HttpError, Request, SecretHeader, Transport};
use crate::vault_auth::Clock;

/// Go `passkeyAction`.
pub const PASSKEY_ACTION: &[u8] = b"webauthn-register-passwordless";
/// Go `totpAction`.
pub const TOTP_ACTION: &[u8] = b"CONFIGURE_TOTP";

/// resty's `hdrUserAgentValue`.
const USER_AGENT: &[u8] = b"go-resty/2.17.2 (https://github.com/go-resty/resty)";
/// `SetTimeout(15 * time.Second)` (http.Client.Timeout).
const CLIENT_TIMEOUT: Duration = Duration::from_secs(15);
/// requireAction's `context.WithTimeout(..., 30*time.Second)`.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Seconds from Go's year 1 to the Unix epoch (time.Time's `ext`).
const UNIX_TO_INTERNAL: i64 = 62_135_596_800;

/// An error of `RequirePasskey` / `RequireTotp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeycloakError {
    /// Go's err.Error().
    Text(Vec<u8>),
    /// The user search answered a list whose one entry is `null`: Go's
    /// `users[0].Username` panics there ("runtime error: invalid memory
    /// address or nil pointer dereference"); net/http recovers the panic
    /// and drops the connection without an answer.
    NilUser,
}

impl KeycloakError {
    /// The error's text (the panic's value for [`KeycloakError::NilUser`]).
    pub fn text(&self) -> Vec<u8> {
        match self {
            KeycloakError::Text(t) => t.clone(),
            KeycloakError::NilUser => {
                b"runtime error: invalid memory address or nil pointer dereference".to_vec()
            }
        }
    }
}

/// A boxed future of [`RequireActions`].
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The Keycloak calls of the invite service (the Go code's
/// `requirePasskey` / `requireTotp` func fields; tests fake them).
pub trait RequireActions: Send + Sync {
    /// Go `requirePasskey`.
    fn require_passkey<'a>(&'a self, username: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>>;
    /// Go `requireTotp`.
    fn require_totp<'a>(&'a self, username: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>>;
    /// Whether `requireTotp` is wired (Go: a nil func = invites with the
    /// authenticator option are refused).
    fn has_totp(&self) -> bool {
        true
    }
}

// ---- gocloak's models (models.go, token.go, errors.go)

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct Jwt: "gocloak.JWT", "JWT" {
        access_token: String => "access_token",
        id_token: String => "id_token",
        expires_in: i64 => "expires_in",
        refresh_expires_in: i64 => "refresh_expires_in",
        refresh_token: String => "refresh_token",
        token_type: String => "token_type",
        not_before_policy: i64 => "not-before-policy",
        session_state: String => "session_state",
        scope: String => "scope",
    }
}

/// The tokens are wiped when the answer is dropped.
impl Drop for Jwt {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.id_token.zeroize();
        self.refresh_token.zeroize();
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct HttpErrorResponse: "gocloak.HTTPErrorResponse", "HTTPErrorResponse" {
        error: String => "error,omitempty",
        message: String => "errorMessage,omitempty",
        description: String => "error_description,omitempty",
    }
}

impl HttpErrorResponse {
    /// `HTTPErrorResponse.String`.
    fn string(&self) -> String {
        [&self.error, &self.message, &self.description]
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(": ")
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct MultiValuedHashMap: "gocloak.MultiValuedHashMap", "MultiValuedHashMap" {
        empty: Option<bool> => "empty,omitempty",
        load_factor: Option<Float32> => "loadFactor,omitempty",
        threshold: Option<Int32> => "threshold,omitempty",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct CredentialRepresentation: "gocloak.CredentialRepresentation", "CredentialRepresentation" {
        created_date: Option<Int64> => "createdDate,omitempty",
        temporary: Option<bool> => "temporary,omitempty",
        typ: Option<String> => "type,omitempty",
        value: Option<String> => "value,omitempty",
        algorithm: Option<String> => "algorithm,omitempty",
        config: Option<MultiValuedHashMap> => "config,omitempty",
        counter: Option<Int32> => "counter,omitempty",
        device: Option<String> => "device,omitempty",
        digits: Option<Int32> => "digits,omitempty",
        hash_iterations: Option<Int32> => "hashIterations,omitempty",
        hashed_salted_value: Option<String> => "hashedSaltedValue,omitempty",
        period: Option<Int32> => "period,omitempty",
        salt: Option<String> => "salt,omitempty",
        credential_data: Option<String> => "credentialData,omitempty",
        id: Option<String> => "id,omitempty",
        priority: Option<Int32> => "priority,omitempty",
        secret_data: Option<String> => "secretData,omitempty",
    }
}

/// 17 pointers.
impl GoElem for CredentialRepresentation {
    const GO_SIZE: usize = 136;
    const GO_NOSCAN: bool = false;
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct User: "gocloak.User", "User" {
        id: Option<String> => "id,omitempty",
        created_timestamp: Option<Int64> => "createdTimestamp,omitempty",
        username: Option<String> => "username,omitempty",
        enabled: Option<bool> => "enabled,omitempty",
        totp: Option<bool> => "totp,omitempty",
        email_verified: Option<bool> => "emailVerified,omitempty",
        first_name: Option<String> => "firstName,omitempty",
        last_name: Option<String> => "lastName,omitempty",
        email: Option<String> => "email,omitempty",
        federation_link: Option<String> => "federationLink,omitempty",
        attributes: GoMap<Slice<String>> => "attributes,omitempty",
        disableable_credential_types: Slice<Any> => "disableableCredentialTypes,omitempty",
        required_actions: Slice<String> => "requiredActions,omitempty",
        access: GoMap<bool> => "access,omitempty",
        client_roles: GoMap<Slice<String>> => "clientRoles,omitempty",
        realm_roles: Slice<String> => "realmRoles,omitempty",
        groups: Slice<String> => "groups,omitempty",
        service_account_client_id: Option<String> => "serviceAccountClientId,omitempty",
        credentials: Slice<CredentialRepresentation> => "credentials,omitempty",
    }
}

// ---- resty's content-type checks (client.go:65)

/// `(?i:(application|text)/(.*<word>.*)(;|$))` on a header value (no
/// newlines): "application/" or "text/" and, after it, `word`; letters
/// case-folded as RE2 folds them (`s` also matches U+017F).
fn type_matches(ct: &[u8], word: &[u8]) -> bool {
    // The length of a match of `pat` at `s`, if any.
    fn lit(s: &[u8], pat: &[u8]) -> Option<usize> {
        let mut i = 0usize;
        for &p in pat {
            let c = *s.get(i)?;
            if c.to_ascii_lowercase() == p {
                i = i.saturating_add(1);
            } else if p == b's' && c == 0xc5 && s.get(i.saturating_add(1)) == Some(&0xbf) {
                i = i.saturating_add(2);
            } else {
                return None;
            }
        }
        Some(i)
    }
    for start in 0..ct.len() {
        let rest = ct.get(start..).unwrap_or_default();
        let after = lit(rest, b"application/").or_else(|| lit(rest, b"text/"));
        let Some(n) = after else {
            continue;
        };
        let tail = rest.get(n..).unwrap_or_default();
        if (0..tail.len()).any(|j| lit(tail.get(j..).unwrap_or_default(), word).is_some()) {
            return true;
        }
    }
    false
}

fn is_json_type(ct: &[u8]) -> bool {
    type_matches(ct, b"json")
}

fn is_xml_type(ct: &[u8]) -> bool {
    type_matches(ct, b"xml")
}

// ---- the Go clock (time.Time; the production Clock is monotonic-backed)

/// A Go wall time: seconds since year 1 and nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct GoInstant {
    sec: i64,
    nsec: i64,
}

impl GoInstant {
    fn from_system(t: SystemTime) -> GoInstant {
        let (sec, nsec) = match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (
                i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                i64::from(d.subsec_nanos()),
            ),
            Err(e) => {
                let d = e.duration();
                let s = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
                match d.subsec_nanos() {
                    0 => (s.saturating_neg(), 0),
                    n => (
                        s.saturating_neg().saturating_sub(1),
                        1_000_000_000i64.saturating_sub(i64::from(n)),
                    ),
                }
            }
        };
        GoInstant {
            sec: sec.saturating_add(UNIX_TO_INTERNAL),
            nsec,
        }
    }

    /// `Time.Add(d)` (time.go): nanoseconds carried, the seconds added
    /// saturating (`addSec` without a monotonic reading).
    fn add(self, d: i64) -> GoInstant {
        let mut dsec = d / 1_000_000_000;
        let mut nsec = self.nsec.saturating_add(d % 1_000_000_000);
        if nsec >= 1_000_000_000 {
            dsec = dsec.saturating_add(1);
            nsec = nsec.saturating_sub(1_000_000_000);
        } else if nsec < 0 {
            dsec = dsec.saturating_sub(1);
            nsec = nsec.saturating_add(1_000_000_000);
        }
        let sec = match self.sec.checked_add(dsec) {
            Some(s) => s,
            None if dsec > 0 => i64::MAX,
            None => i64::MIN.saturating_add(1),
        };
        GoInstant { sec, nsec }
    }
}

#[derive(Default)]
struct Cache {
    token: Zeroizing<Vec<u8>>,
    exp: GoInstant,
}

/// Go `keycloakClient`.
pub struct Keycloak {
    base: Vec<u8>,
    realm: Vec<u8>,
    client_id: Vec<u8>,
    secret_file: PathBuf,
    transport: Transport,
    clock: Clock,
    cache: Mutex<Cache>,
}

/// Where a request failed, for the client-timeout texts.
enum Stage {
    Headers,
    Body,
}

/// A response as resty hands it to gocloak.
struct Resp {
    status: u16,
    status_text: Vec<u8>,
    header: Header,
    body: Zeroizing<Vec<u8>>,
}

impl Resp {
    fn is_success(&self) -> bool {
        (200..=299).contains(&self.status)
    }
    fn is_error(&self) -> bool {
        self.status > 399
    }
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn text(e: impl Into<Vec<u8>>) -> KeycloakError {
    KeycloakError::Text(e.into())
}

/// `fmt.Errorf("<prefix>: %w", err)`.
fn wrapped(prefix: &str, e: KeycloakError) -> KeycloakError {
    match e {
        KeycloakError::Text(t) => text(concat(&[prefix.as_bytes(), b": ", &t])),
        other => other,
    }
}

/// http.removeEmptyPort.
fn remove_empty_port(host: &[u8]) -> Vec<u8> {
    let colon = host.iter().rposition(|&c| c == b':');
    let bracket = host.iter().rposition(|&c| c == b']');
    let has_port = match (colon, bracket) {
        (Some(c), Some(b)) => c > b,
        (Some(_), None) => true,
        _ => false,
    };
    if has_port {
        if let Some(h) = host.strip_suffix(b":") {
            return h.to_vec();
        }
    }
    host.to_vec()
}

impl Keycloak {
    /// Go `newKeycloakClient(base, realm, clientID, secretFile)` as main
    /// builds it: the clock is [`crate::vault_auth::system_clock`], the
    /// wall time at start plus the monotonic time since, so like Go's
    /// `clockNow().Before(k.exp)` (both readings monotonic) a wall-clock
    /// jump never expires or extends the cached token (Task 9b, I2).
    pub fn with_system_clock(
        base: &[u8],
        realm: &[u8],
        client_id: &[u8],
        secret_file: PathBuf,
    ) -> Keycloak {
        Keycloak::new(
            base,
            realm,
            client_id,
            secret_file,
            crate::vault_auth::system_clock(),
        )
    }

    /// `newKeycloakClient` with a given clock (tests and the test-hooks
    /// clock; production uses [`Keycloak::with_system_clock`]).
    pub fn new(
        base: &[u8],
        realm: &[u8],
        client_id: &[u8],
        secret_file: PathBuf,
        clock: Clock,
    ) -> Keycloak {
        let mut b = base;
        while let Some(s) = b.strip_suffix(b"/") {
            b = s;
        }
        Keycloak {
            base: b.to_vec(),
            realm: realm.to_vec(),
            client_id: client_id.to_vec(),
            secret_file,
            transport: Transport::for_service("Keycloak"),
            clock,
            cache: Mutex::new(Cache::default()),
        }
    }

    /// Test hook: the wired clock's reading.
    #[cfg(feature = "test-hooks")]
    pub fn clock_now(&self) -> std::time::SystemTime {
        (self.clock)()
    }

    fn now(&self) -> GoInstant {
        GoInstant::from_system((self.clock)())
    }

    /// gocloak's `makeURL` of base, then `parts`.
    fn url(&self, parts: &[&[u8]]) -> Vec<u8> {
        let mut out = self.base.clone();
        for p in parts {
            out.push(b'/');
            out.extend_from_slice(p);
        }
        out
    }

    /// resty `parseRequestURL` + `http.NewRequest`'s parse: the URL the
    /// request goes to, or the error resty returns.
    fn request_url(raw: &[u8], query: Option<&[u8]>) -> Result<Url, Vec<u8>> {
        let mut u = url::parse(raw).map_err(String::into_bytes)?;
        if !u.is_abs() {
            let mut s = u.string();
            if !s.is_empty() && s.first() != Some(&b'/') {
                s.insert(0, b'/');
            }
            u = url::parse(&s).map_err(String::into_bytes)?;
        }
        if let Some(q) = query {
            if gocompat::strings::trim_space(&u.raw_query).is_empty() {
                u.raw_query = q.to_vec();
            } else {
                u.raw_query.push(b'&');
                u.raw_query.extend_from_slice(q);
            }
        }
        let s = u.string();
        let mut u = url::parse(&s).map_err(String::into_bytes)?;
        u.host = remove_empty_port(&u.host);
        Ok(u)
    }

    /// One resty request: the response with its body read, or the error
    /// `execute` returns (its text).
    async fn exchange(
        &self,
        method: &'static str,
        raw_url: &[u8],
        query: Option<&[u8]>,
        (header, secret_header): (Header, Vec<SecretHeader>),
        body: Option<Zeroizing<Vec<u8>>>,
        ctx: Instant,
    ) -> Result<Resp, Vec<u8>> {
        let u = Self::request_url(raw_url, query)?;
        // Shadow mode (shadow branch only): a Keycloak update is refused
        // here, before any network I/O.
        if let Some(t) = crate::shadow::backend::keycloak_refusal(method, &u.path) {
            return Err(t.to_vec());
        }
        let host = u.host.clone();
        let req = Request {
            method,
            url: u,
            host,
            header,
            secret_header,
            body,
        };
        let client_deadline = Instant::now().checked_add(CLIENT_TIMEOUT).unwrap_or(ctx);
        let client_first = client_deadline <= ctx;
        let deadline = client_deadline.min(ctx);
        let timeout = |stage: Stage| -> Vec<u8> {
            match (stage, client_first) {
                (Stage::Headers, true) => goclient::url_error(
                    method,
                    &req.url,
                    b"context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
                ),
                (Stage::Headers, false) => {
                    goclient::url_error(method, &req.url, b"context deadline exceeded")
                }
                (Stage::Body, true) => b"context deadline exceeded (Client.Timeout or context cancellation while reading body)".to_vec(),
                (Stage::Body, false) => b"context deadline exceeded".to_vec(),
            }
        };
        let resp = match goclient::client_do(
            &self.transport,
            Request { ..req_clone(&req) },
            Some(deadline),
        )
        .await
        {
            Ok(r) => r,
            Err(HttpError::Deadline) => return Err(timeout(Stage::Headers)),
            Err(HttpError::Text(t)) => return Err(t),
        };
        // net/http would follow a redirect: refused (fail closed).
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308)
            && !resp.header.get(b"Location").is_empty()
        {
            return Err(goclient::url_error(
                method,
                &req.url,
                b"enroll: redirects from Keycloak are not followed",
            ));
        }
        let status = resp.status;
        let status_text = resp.status_text.clone();
        let header = resp.header.clone();
        let body = match resp.body.read_all(Some(deadline)).await {
            Ok(b) => b,
            Err(HttpError::Deadline) => return Err(timeout(Stage::Body)),
            Err(HttpError::Text(t)) => return Err(t),
        };
        let r = Resp {
            status,
            status_text,
            header,
            body,
        };
        // resty's cookie jar would keep a cookie for later requests:
        // refused (fail closed), after the status so an error answer
        // (> 399) keeps gocloak's "<status>: …" text (Task 9b, M3).
        if !r.is_error() && !r.header.values(b"Set-Cookie").is_empty() {
            return Err(goclient::url_error(
                method,
                &req.url,
                b"enroll: cookies from Keycloak are not supported",
            ));
        }
        Ok(r)
    }

    /// The bearer request's headers (`GetRequestWithBearerAuth` +
    /// `parseRequestHeader` + `addCredentials`).
    fn bearer_header(token: &[u8]) -> (Header, Vec<SecretHeader>) {
        let mut h = Header::new();
        let mut auth: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        goclient::push_secret(&mut auth, b"Bearer ");
        goclient::push_secret(&mut auth, token);
        let secret = vec![SecretHeader::new(
            b"Authorization",
            gocompat::strings::trim_space(&auth),
        )];
        h.set(b"Content-Type", b"application/json");
        h.set(b"User-Agent", USER_AGENT);
        h.set(b"Accept", b"application/json");
        (h, secret)
    }

    /// `checkForError` for an answer: None = no error.
    fn check(resp: &Resp) -> Option<Vec<u8>> {
        if !resp.is_error() {
            return None;
        }
        let mut msg = resp.status_text.clone();
        let ct = resp.header.get(b"Content-Type");
        if is_json_type(ct) {
            let mut e = HttpErrorResponse::default();
            let _ = json::unmarshal_bytes(&resp.body, &mut e);
            let s = e.string();
            if !s.is_empty() {
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(s.as_bytes());
            }
        }
        Some(msg)
    }

    /// The result of a 2xx JSON answer (`parseResponseBody`): the decode's
    /// error, if any. Other answers leave `v` as it is.
    fn decode<T: json::GoDecode>(resp: &Resp, v: &mut T) -> Result<(), Vec<u8>> {
        if resp.status == 204 || !resp.is_success() {
            return Ok(());
        }
        let ct = resp.header.get(b"Content-Type");
        if !is_json_type(ct) {
            // resty would decode an XML result with encoding/xml: refused.
            if is_xml_type(ct) {
                return Err(b"enroll: XML answers from Keycloak are not supported".to_vec());
            }
            return Ok(());
        }
        json::unmarshal_bytes(&resp.body, v).map_err(|e| e.text().into_bytes())
    }

    /// Go `accessToken`: the cached token, or a new one (the lock held
    /// meanwhile, as Go's mutex).
    async fn access_token(&self, ctx: Instant) -> Result<Zeroizing<Vec<u8>>, KeycloakError> {
        let mut cache = self.cache.lock().await;
        if !cache.token.is_empty() && self.now() < cache.exp {
            return Ok(cache.token.clone());
        }
        let path = self.secret_file.to_string_lossy().into_owned();
        let secret: SecretBytes = config::read_invite_secret(&config::read_file, &path)
            .map_err(|e| text(format!("client secret {path}: {e}")))?;
        let mut tok = self
            .login_client(secret.expose(), ctx)
            .await
            .map_err(|e| text(concat(&[b"token endpoint: ", &e])))?;
        if tok.access_token.is_empty() {
            return Err(text("token endpoint: no access_token"));
        }
        // Go's `time.Duration(ExpiresIn-15) * time.Second` wraps when
        // either step overflows int64; here such an answer caches the
        // token for no time (fetched again on the next use), and any
        // other for at most TOKEN_CACHE_MAX (24 h): never a wrapped or
        // absurd span. Below the cap the value is Go's (<= 0 after the
        // 15 s: already expired).
        let d = tok
            .expires_in
            .checked_sub(15)
            .and_then(|s| s.checked_mul(1_000_000_000))
            .map_or(0, |d| d.min(crate::vault_auth::TOKEN_CACHE_MAX_NS));
        cache.token = Zeroizing::new(std::mem::take(&mut tok.access_token).into_bytes());
        cache.exp = self.now().add(d);
        Ok(cache.token.clone())
    }

    /// gocloak `LoginClient` → `GetToken`.
    async fn login_client(&self, secret: &[u8], ctx: Instant) -> Result<Jwt, Vec<u8>> {
        const WHAT: &[u8] = b"could not get token";
        let mut h = Header::new();
        h.set(b"Content-Type", b"application/x-www-form-urlencoded");
        let mut cred: Zeroizing<Vec<u8>> = Zeroizing::new(url::query_escape(&self.client_id));
        cred.push(b':');
        let escaped = Zeroizing::new(url::query_escape(secret));
        goclient::push_secret(&mut cred, &escaped);
        let mut auth: Zeroizing<Vec<u8>> = Zeroizing::new(b"Basic ".to_vec());
        let encoded = Zeroizing::new(gocompat::base64::std_encode(&cred));
        goclient::push_secret(&mut auth, encoded.as_bytes());
        let secret = vec![SecretHeader {
            key: b"Authorization",
            value: auth,
        }];
        h.set(b"User-Agent", USER_AGENT);
        // FormData's map, url.Values.Encode (sorted keys).
        let id = url::query_escape(&self.client_id);
        let rest: &[u8] = b"&grant_type=client_credentials&response_type=token";
        let mut form: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(
            b"client_id="
                .len()
                .saturating_add(id.len())
                .saturating_add(rest.len()),
        ));
        goclient::push_secret(&mut form, b"client_id=");
        goclient::push_secret(&mut form, &id);
        goclient::push_secret(&mut form, rest);
        let u = self.url(&[b"realms", &self.realm, b"protocol/openid-connect/token"]);
        let resp = self
            .exchange("POST", &u, None, (h, secret), Some(form), ctx)
            .await
            .map_err(|e| concat(&[WHAT, b": ", &e]))?;
        let mut tok = Jwt::default();
        Self::decode(&resp, &mut tok).map_err(|e| concat(&[WHAT, b": ", &e]))?;
        if let Some(m) = Self::check(&resp) {
            return Err(m);
        }
        Ok(tok)
    }

    /// Go `RequirePasskey`.
    pub async fn require_passkey(&self, username: &[u8]) -> Result<(), KeycloakError> {
        self.require_action(username, PASSKEY_ACTION).await
    }

    /// Go `RequireTotp`.
    pub async fn require_totp(&self, username: &[u8]) -> Result<(), KeycloakError> {
        self.require_action(username, TOTP_ACTION).await
    }

    /// Go `requireAction`.
    async fn require_action(&self, username: &[u8], action: &[u8]) -> Result<(), KeycloakError> {
        let ctx = Instant::now()
            .checked_add(CALL_TIMEOUT)
            .unwrap_or_else(Instant::now);
        let tok = self.access_token(ctx).await?;
        let users = self
            .get_users(&tok, username, ctx)
            .await
            .map_err(|e| wrapped("user search", text(e)))?;
        let users = users.as_slice();
        let not_found = || {
            text(format!(
                "user {} not found in Keycloak",
                quote_bytes(username)
            ))
        };
        if users.len() != 1 {
            return Err(not_found());
        }
        let Some(Some(first)) = users.first() else {
            // users[0] is nil: Go's users[0].Username panics.
            return Err(KeycloakError::NilUser);
        };
        let name = first.username.as_deref().unwrap_or_default();
        let Some(id) = first.id.as_deref() else {
            return Err(not_found());
        };
        if name.as_bytes() != username {
            return Err(not_found());
        }
        let u = self
            .get_user_by_id(&tok, id.as_bytes(), ctx)
            .await
            .map_err(|e| wrapped("get user", text(e)))?;
        let mut actions: Vec<Vec<u8>> = u
            .required_actions
            .as_slice()
            .iter()
            .map(|a| a.as_bytes().to_vec())
            .collect();
        if actions.iter().any(|a| a == action) {
            return Ok(());
        }
        actions.push(action.to_vec());
        self.update_user(&tok, id.as_bytes(), &actions, ctx)
            .await
            .map_err(|e| wrapped("update user", text(e)))
    }

    /// gocloak `GetUsers` with `{Username, Exact: true}`.
    async fn get_users(
        &self,
        tok: &[u8],
        username: &[u8],
        ctx: Instant,
    ) -> Result<Slice<Option<User>>, Vec<u8>> {
        const WHAT: &[u8] = b"could not get users";
        // GetQueryParams: json.Marshal then Unmarshal into map[string]string
        // (invalid UTF-8 becomes U+FFFD), url.Values.Encode.
        let mut name = Vec::with_capacity(username.len());
        for (_, r) in gocompat::utf8::runes(username) {
            gocompat::utf8::append_rune(&mut name, r);
        }
        let query = concat(&[b"exact=true&username=", &url::query_escape(&name)]);
        let u = self.url(&[b"admin/realms", &self.realm, b"users"]);
        let resp = self
            .exchange("GET", &u, Some(&query), Self::bearer_header(tok), None, ctx)
            .await
            .map_err(|e| concat(&[WHAT, b": ", &e]))?;
        let mut users: Slice<Option<User>> = Slice::nil();
        Self::decode(&resp, &mut users).map_err(|e| concat(&[WHAT, b": ", &e]))?;
        if let Some(m) = Self::check(&resp) {
            return Err(m);
        }
        Ok(users)
    }

    /// gocloak `GetUserByID`.
    async fn get_user_by_id(&self, tok: &[u8], id: &[u8], ctx: Instant) -> Result<User, Vec<u8>> {
        const WHAT: &[u8] = b"could not get user by id";
        if id.is_empty() {
            return Err(concat(&[WHAT, b": userID shall not be empty"]));
        }
        let u = self.url(&[b"admin/realms", &self.realm, b"users", id]);
        let resp = self
            .exchange("GET", &u, None, Self::bearer_header(tok), None, ctx)
            .await
            .map_err(|e| concat(&[WHAT, b": ", &e]))?;
        let mut user = User::default();
        Self::decode(&resp, &mut user).map_err(|e| concat(&[WHAT, b": ", &e]))?;
        if let Some(m) = Self::check(&resp) {
            return Err(m);
        }
        Ok(user)
    }

    /// gocloak `UpdateUser` with only id + requiredActions.
    async fn update_user(
        &self,
        tok: &[u8],
        id: &[u8],
        actions: &[Vec<u8>],
        ctx: Instant,
    ) -> Result<(), Vec<u8>> {
        const WHAT: &[u8] = b"could not update user";
        // json.Marshal(gocloak.User{ID, RequiredActions}): omitempty drops
        // every other field.
        let list: Vec<GoStr<'_>> = actions.iter().map(|a| GoStr(a)).collect();
        let body = concat(&[
            b"{\"id\":",
            &json::marshal(&GoStr(id)),
            b",\"requiredActions\":",
            &json::marshal(&list),
            b"}",
        ]);
        let u = self.url(&[b"admin/realms", &self.realm, b"users", id]);
        let resp = self
            .exchange(
                "PUT",
                &u,
                None,
                Self::bearer_header(tok),
                Some(Zeroizing::new(body)),
                ctx,
            )
            .await
            .map_err(|e| concat(&[WHAT, b": ", &e]))?;
        match Self::check(&resp) {
            Some(m) => Err(m),
            None => Ok(()),
        }
    }
}

/// A copy of a request (client_do takes it by value; the original stays
/// for the error texts).
fn req_clone(r: &Request) -> Request {
    Request {
        method: r.method,
        url: r.url.clone(),
        host: r.host.clone(),
        header: r.header.clone(),
        // Zeroizing copies.
        secret_header: r.secret_header.clone(),
        body: r.body.clone(),
    }
}

impl RequireActions for Keycloak {
    fn require_passkey<'a>(&'a self, username: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>> {
        Box::pin(Keycloak::require_passkey(self, username))
    }
    fn require_totp<'a>(&'a self, username: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>> {
        Box::pin(Keycloak::require_totp(self, username))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_types_as_resty() {
        for ct in [
            &b"application/json"[..],
            b"Application/JSON; charset=utf-8",
            b"text/json",
            b"application/jsonx",
            b"application/problem+json",
            b"image/png; text/json",
            "application/j\u{17f}on".as_bytes(),
        ] {
            assert!(is_json_type(ct), "{ct:?}");
        }
        for ct in [
            &b"application/xml"[..],
            b"text/plain",
            b"",
            b"json",
            b"application",
        ] {
            assert!(!is_json_type(ct), "{ct:?}");
        }
        assert!(is_xml_type(b"text/xml; charset=x"));
    }

    #[test]
    fn go_time_add_saturates() {
        let t = GoInstant { sec: 10, nsec: 5 };
        assert_eq!(
            t.add(1_500_000_000),
            GoInstant {
                sec: 11,
                nsec: 500_000_005
            }
        );
        assert_eq!(
            t.add(-10),
            GoInstant {
                sec: 9,
                nsec: 999_999_995
            }
        );
        let max = GoInstant {
            sec: i64::MAX - 1,
            nsec: 0,
        };
        assert_eq!(max.add(i64::MAX).sec, i64::MAX);
    }
}
