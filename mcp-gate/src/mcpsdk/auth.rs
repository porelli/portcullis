//! go-sdk v1.9.1's `auth.RequireBearerToken` (auth/auth.go) as the gate
//! calls it: `RequireBearerToken(verifier, nil)` (no options, so no
//! resource metadata URL, no scopes, no missing-expiration allowance, no
//! clock skew).
//!
//! The answers are Go's, byte for byte (`http.Error`):
//!
//! - an `Authorization` header that isn't two fields, the first `bearer`
//!   folded (`strings.Fields`, `strings.ToLower`): 401 `no bearer token`,
//!   no `WWW-Authenticate`;
//! - the verifier's error: [`VerifyError::InvalidToken`] 401 with
//!   `WWW-Authenticate: Bearer error="invalid_token"`,
//!   [`VerifyError::OAuth`] 400, any other 500, each with the error's
//!   text;
//! - no token info: 500 `token validation failed`;
//! - no expiration: 401 `token missing expiration`, expired: 401
//!   `token expired` (both `invalid_token`).
//!
//! The token info reaches the inner handler as an argument (Go's
//! `TokenInfoFromContext`), see [`TokenHandler`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use gocompat::http::server::{Body, Handler, HandlerFuture, Reply, Request};
use gocompat::http::{self, Header};
use gocompat::json::Value;
use gocompat::{strconv, strings};

/// `auth.TokenInfo`.
#[derive(Debug, Default)]
pub struct TokenInfo {
    /// `Scopes`.
    pub scopes: Vec<String>,
    /// `Expiration` (`None` = the zero time).
    pub expiration: Option<SystemTime>,
    /// `UserID`: the streamable handler binds sessions to it.
    pub user_id: String,
    /// `Extra`.
    pub extra: BTreeMap<String, Value>,
}

/// A verifier's error (Go: an error wrapping `ErrInvalidToken`, wrapping
/// `ErrOAuth`, or any other), with its `Error()` text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// `errors.Is(err, auth.ErrInvalidToken)` (`invalid token`).
    InvalidToken(String),
    /// `errors.Is(err, auth.ErrOAuth)` (`oauth error`).
    OAuth(String),
    /// Anything else.
    Other(String),
}

/// `auth.TokenVerifier`: `Ok(None)` is Go's `(nil, nil)`.
pub type Verifier =
    Arc<dyn Fn(&Request, &[u8]) -> Result<Option<TokenInfo>, VerifyError> + Send + Sync>;

/// The handler behind the bearer check: Go's `handler.ServeHTTP` with the
/// token info in the request's context.
pub trait TokenHandler: Send + Sync + 'static {
    fn serve_token<'a, 'c: 'a>(
        &'a self,
        req: &'a Request,
        body: &'a mut Body<'c>,
        token: Arc<TokenInfo>,
    ) -> HandlerFuture<'a>;
}

/// `RequireBearerToken(verifier, nil)(inner)`.
pub struct RequireBearerToken<H> {
    verifier: Verifier,
    inner: H,
}

/// `auth.RequireBearerToken(verifier, nil)` around `inner`.
pub fn require_bearer_token<H: TokenHandler>(
    verifier: Verifier,
    inner: H,
) -> RequireBearerToken<H> {
    RequireBearerToken { verifier, inner }
}

/// `verify`'s refusal: the text, the status and the challenge's `error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub text: String,
    pub code: u16,
    pub challenge: &'static str,
}

fn refusal(text: impl Into<String>, code: u16, challenge: &'static str) -> Refusal {
    Refusal {
        text: text.into(),
        code,
        challenge,
    }
}

/// `verify(req, verifier, nil)` at `now`.
pub fn verify(req: &Request, verifier: &Verifier, now: SystemTime) -> Result<TokenInfo, Refusal> {
    let auth_header = req.header.get(b"Authorization");
    let fields = strings::fields(auth_header);
    let (scheme, token) = match fields.as_slice() {
        [scheme, token] => (*scheme, *token),
        _ => return Err(refusal("no bearer token", 401, "")),
    };
    if strings::to_lower(scheme) != b"bearer" {
        return Err(refusal("no bearer token", 401, ""));
    }
    let info = match verifier(req, token) {
        Ok(Some(info)) => info,
        Ok(None) => return Err(refusal("token validation failed", 500, "")),
        Err(VerifyError::InvalidToken(t)) => return Err(refusal(t, 401, "invalid_token")),
        Err(VerifyError::OAuth(t)) => return Err(refusal(t, 400, "")),
        Err(VerifyError::Other(t)) => return Err(refusal(t, 500, "")),
    };
    match info.expiration {
        None => return Err(refusal("token missing expiration", 401, "invalid_token")),
        // `Expiration.Add(0).Before(time.Now())`.
        Some(exp) if exp < now => return Err(refusal("token expired", 401, "invalid_token")),
        Some(_) => {}
    }
    Ok(info)
}

/// The refusal's answer (`WWW-Authenticate` on 401 / 403 with a
/// challenge, then `http.Error`).
pub fn refusal_answer(r: &Refusal) -> http::Answer {
    let mut header = Header::new();
    if (r.code == 401 || r.code == 403) && !r.challenge.is_empty() {
        let value = format!("Bearer error={}", strconv::quote(r.challenge));
        header.add(b"WWW-Authenticate", value.as_bytes());
    }
    http::error(header, r.text.as_bytes(), r.code)
}

impl<H: TokenHandler> Handler for RequireBearerToken<H> {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        match verify(req, &self.verifier, SystemTime::now()) {
            Ok(info) => self.inner.serve_token(req, body, Arc::new(info)),
            Err(r) => {
                let answer = refusal_answer(&r);
                Box::pin(async move { Reply::from(answer) })
            }
        }
    }
}
