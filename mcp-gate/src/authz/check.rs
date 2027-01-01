//! authz.go's `Check`: the bearer token against the resource the request
//! names (§15.2), in Go's order, every refusal with Go's status, reason,
//! message and `WWW-Authenticate`.
//!
//! The token's verification is go-oidc v3.22.0's `IDTokenVerifier.Verify`
//! as the gate configures it (RS256 / ES256, no client-id or expiry check:
//! the gate's own below) over [`KeySet::verify`], then the gate's claims
//! decode ([`jose::gate_claims`]). The Go `Verifier`'s issuer pin is ""
//! in production (main.go `NewVerifier("", …)`), so it isn't ported.

use std::sync::Arc;

use gocompat::gotime::Time;
use gocompat::strings;
use zeroize::Zeroizing;

use super::keyset::KeySet;
use super::target::Request;
use crate::config::{valid_username, Resource, Snapshot};
use crate::jose;
use crate::signin::{token_methods, Methods};

/// authz.go `OffMessage`.
pub const OFF_MESSAGE: &str = "AI support is off on this Portcullis";
/// authz.go `ImpersonatedMessage`.
pub const IMPERSONATED_MESSAGE: &str = "a session as someone else can't use AI tools";
/// The clock leeway on exp / nbf / iat (contract §15.2), seconds.
const LEEWAY: i64 = 60;
/// The largest bearer token read (16 KiB).
const MAX_TOKEN_BYTES: usize = 16 << 10;

/// Why a request was refused (the access log's `deny:<reason>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    BadTarget,
    Config,
    Off,
    NoResource,
    NoToken,
    BadToken,
    Typ,
    Expired,
    NotYetValid,
    Client,
    Audience,
    Scope,
    Impersonated,
    Population,
    SignIn,
    Origin,
}

impl DenyReason {
    /// Go's `Decision.Reason` text.
    pub fn as_str(self) -> &'static str {
        match self {
            DenyReason::BadTarget => "bad_target",
            DenyReason::Config => "config",
            DenyReason::Off => "off",
            DenyReason::NoResource => "no_resource",
            DenyReason::NoToken => "no_token",
            DenyReason::BadToken => "bad_token",
            DenyReason::Typ => "typ",
            DenyReason::Expired => "expired",
            DenyReason::NotYetValid => "not_yet_valid",
            DenyReason::Client => "client",
            DenyReason::Audience => "audience",
            DenyReason::Scope => "scope",
            DenyReason::Impersonated => "impersonated",
            DenyReason::Population => "population",
            DenyReason::SignIn => "sign_in",
            DenyReason::Origin => "origin",
        }
    }
}

/// A refused request: what the answer and the access log need.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub status: u16,
    pub reason: DenyReason,
    pub message: String,
    pub www_authenticate: Option<String>,
    /// The token's user (403s only; "" when not a valid username).
    pub user: String,
    /// The token's azp (403s only).
    pub client: String,
    /// The resource the request named (401s and 403s): the snapshot's
    /// shared value, as Go's `*config.Resource`.
    pub resource: Option<Arc<Resource>>,
    /// The token's sign-in methods (403s only).
    pub methods: Methods,
}

/// An admitted request. Made only by [`check`]: nothing outside this
/// module can build one, so holding one proves the checks passed.
pub struct Admitted {
    /// The snapshot's shared resource (Go's `*config.Resource`): never a
    /// copy of its roster.
    resource: Arc<Resource>,
    path: String,
    user: String,
    client: String,
    methods: Methods,
    token: Zeroizing<String>,
}

impl std::fmt::Debug for Admitted {
    // The token never reaches Debug.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admitted")
            .field("resource", &self.resource.url)
            .field("user", &self.user)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl Admitted {
    /// The lowercase username.
    pub fn user(&self) -> &str {
        &self.user
    }
    /// The token's azp.
    pub fn client(&self) -> &str {
        &self.client
    }
    /// The resource.
    pub fn resource(&self) -> &Resource {
        &self.resource
    }
    /// The resource as the snapshot's shared value (a refcount).
    pub fn shared_resource(&self) -> Arc<Resource> {
        Arc::clone(&self.resource)
    }
    /// The resource's URL path.
    pub fn path(&self) -> &str {
        &self.path
    }
    /// The token's sign-in methods (switched-on ones only).
    pub fn methods(&self) -> Methods {
        self.methods
    }
    /// The bearer token (zeroed on drop).
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Tests only (feature `test-hooks`, never in a release build): Go's
    /// tests hand `Serve` an `authz.Decision{Status: 200, User, Client,
    /// Resource}` literal; this is that literal (no token, no methods).
    #[cfg(feature = "test-hooks")]
    pub fn for_tests(resource: Resource, user: &str, client: &str) -> Admitted {
        Admitted {
            path: String::new(),
            resource: Arc::new(resource),
            user: user.to_string(),
            client: client.to_string(),
            methods: Methods::default(),
            token: Zeroizing::new(String::new()),
        }
    }

    /// Tests only: the literal's `Methods` (the aggregate's tests hand it
    /// `signin.TokenMethods(amr, f.Methods)`).
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_methods_for_tests(mut self, methods: Methods) -> Admitted {
        self.methods = methods;
        self
    }
}

/// `Check`'s outcome.
#[derive(Debug)]
pub enum Decision {
    Allowed(Admitted),
    Refused(Refusal),
}

impl Decision {
    /// Go's `Decision.Status`.
    pub fn status(&self) -> u16 {
        match self {
            Decision::Allowed(_) => 200,
            Decision::Refused(r) => r.status,
        }
    }
}

fn refuse(status: u16, reason: DenyReason, message: &str) -> Decision {
    Decision::Refused(Refusal {
        status,
        reason,
        message: message.to_string(),
        www_authenticate: None,
        user: String::new(),
        client: String::new(),
        resource: None,
        methods: Methods::default(),
    })
}

/// Go's `time.Unix(n, 0).After(now.Add(d))` on Go's internal seconds:
/// `time.Unix` adds `unixToInternal` with int64 wrap-around, `Add`
/// saturates (time.go `addSec`), `After` compares seconds then
/// nanoseconds. A huge `exp` wraps negative and is expired, as in Go.
fn unix_after(n: i64, now: Time, d: i64) -> bool {
    const UNIX_TO_INTERNAL: i64 = 62_135_596_800;
    let t = n.wrapping_add(UNIX_TO_INTERNAL);
    let u = now.unix.wrapping_add(UNIX_TO_INTERNAL);
    let u = u
        .checked_add(d)
        .unwrap_or(if d > 0 { i64::MAX } else { -i64::MAX });
    // time.Unix(n, 0)'s nanoseconds are 0: never after now's on a tie.
    t > u
}

/// `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`.
fn compact_jws(t: &[u8]) -> bool {
    let parts: Vec<&[u8]> = t.split(|c| *c == b'.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
        })
}

/// authz.go's bearer shape check, passed: `len(tok) <= maxTokenBytes &&
/// compactJWS.MatchString(tok)`.
fn shape_ok(tok: &[u8]) -> bool {
    tok.len() <= MAX_TOKEN_BYTES && compact_jws(tok)
}

/// [`check`]'s own bearer shape check (the fuzz differential's and the
/// jws_compact target's gate, never a copy of it).
#[cfg(feature = "test-hooks")]
pub fn token_shape_ok(tok: &[u8]) -> bool {
    shape_ok(tok)
}

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
fn raw_username(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// `bearer`: `<scheme> <token>` with the scheme `Bearer` case-folded.
fn bearer(h: &[u8]) -> Option<&[u8]> {
    let i = h.iter().position(|c| *c == b' ')?;
    let (scheme, tok) = (h.get(..i)?, h.get(i.checked_add(1)?..)?);
    strings::equal_fold(scheme, b"Bearer").then_some(tok)
}

/// `audienceOK`: the resource URL is an audience and no other audience is
/// an http(s) URL.
fn audience_ok(aud: &[String], url: &str) -> bool {
    let mut found = false;
    for a in aud {
        if a == url {
            found = true;
            continue;
        }
        let l = strings::to_lower_str(a);
        if l.starts_with("http://") || l.starts_with("https://") {
            return false;
        }
    }
    found
}

/// `Check`.
pub async fn check(r: &Request, sn: &Snapshot, keys: &KeySet, now: Time) -> Decision {
    if r.bad_target {
        return refuse(400, DenyReason::BadTarget, "bad request target");
    }
    if sn.err.is_some() {
        return refuse(
            503,
            DenyReason::Config,
            "AI support is unavailable: the gate's configuration can't be read",
        );
    }
    let gate = match &sn.file {
        Some(g) if !sn.off && g.file().enabled => g,
        _ => return refuse(503, DenyReason::Off, OFF_MESSAGE),
    };
    let found = std::str::from_utf8(&r.path)
        .ok()
        .and_then(|p| sn.resource(&r.host, p));
    let Some(res) = found else {
        return refuse(404, DenyReason::NoResource, "not found");
    };
    let meta = res.metadata_url();
    let deny401 = |reason: DenyReason| {
        Decision::Refused(Refusal {
            status: 401,
            reason,
            message: "sign in required".to_string(),
            www_authenticate: Some(format!(
                "Bearer resource_metadata=\"{meta}\", scope=\"{}\"",
                res.scope
            )),
            user: String::new(),
            client: String::new(),
            resource: Some(res.shared()),
            methods: Methods::default(),
        })
    };
    let tok = match bearer(&r.authorization) {
        Some(t) if !t.is_empty() => t,
        _ => return deny401(DenyReason::NoToken),
    };
    if !shape_ok(tok) {
        return deny401(DenyReason::BadToken);
    }
    // compact_jws: ASCII only.
    let Ok(tok) = std::str::from_utf8(tok) else {
        return deny401(DenyReason::BadToken);
    };
    let file = gate.file();
    let Ok(payload) = keys.verify(tok).await else {
        return deny401(DenyReason::BadToken);
    };
    let Ok(id) = jose::id_token(&payload) else {
        return deny401(DenyReason::BadToken);
    };
    if jose::check_issuer(&file.issuer, &id.iss).is_err() {
        return deny401(DenyReason::BadToken);
    }
    let Ok(c) = jose::gate_claims(&payload) else {
        return deny401(DenyReason::BadToken);
    };
    if c.typ != "Bearer" {
        return deny401(DenyReason::Typ);
    }
    match c.exp {
        Some(exp) if unix_after(exp, now, -LEEWAY) => {}
        _ => return deny401(DenyReason::Expired),
    }
    let late = |t: Option<i64>| t.is_some_and(|t| unix_after(t, now, LEEWAY));
    if late(c.nbf) || late(c.iat) {
        return deny401(DenyReason::NotYetValid);
    }
    if !res.allows_client(&c.azp) {
        return deny401(DenyReason::Client);
    }
    if !audience_ok(c.aud.as_deref().unwrap_or_default(), &res.url) {
        return deny401(DenyReason::Audience);
    }
    let mut user = String::new();
    if raw_username(&c.preferred_username) {
        let u = strings::to_lower_str(&c.preferred_username);
        if valid_username(&u) {
            user = u;
        }
    }
    let methods = token_methods(
        c.amr.as_deref().unwrap_or_default(),
        file.methods.as_slice(),
    );
    let deny403 = |reason: DenyReason, message: String, www: Option<String>| {
        Decision::Refused(Refusal {
            status: 403,
            reason,
            message,
            www_authenticate: www,
            user: user.clone(),
            client: c.azp.clone(),
            resource: Some(res.shared()),
            methods,
        })
    };
    if !strings::fields(c.scope.as_bytes()).contains(&res.scope.as_bytes()) {
        return deny403(
            DenyReason::Scope,
            "insufficient scope".to_string(),
            Some(format!(
                "Bearer error=\"insufficient_scope\", scope=\"{}\", resource_metadata=\"{meta}\"",
                res.scope
            )),
        );
    }
    if c.act.is_some() || c.pc_imp.is_some() {
        return deny403(
            DenyReason::Impersonated,
            IMPERSONATED_MESSAGE.to_string(),
            None,
        );
    }
    if user.is_empty() || !res.member(&user, now) {
        return deny403(DenyReason::Population, "not allowed".to_string(), None);
    }
    if !res.rule.satisfied(&methods) {
        return deny403(
            DenyReason::SignIn,
            format!(
                "{} needs a stronger sign-in than this connection has",
                res.label
            ),
            None,
        );
    }
    if !r.origin.is_empty()
        && !file
            .allowed_origins
            .as_slice()
            .iter()
            .any(|o| o.as_bytes() == r.origin.as_slice())
    {
        return deny403(DenyReason::Origin, "not allowed".to_string(), None);
    }
    Decision::Allowed(Admitted {
        resource: res.shared(),
        path: res.path().to_string(),
        user,
        client: c.azp.clone(),
        methods,
        token: Zeroizing::new(tok.to_string()),
    })
}

/// `admitted_has_no_public_constructor`: an [`Admitted`] comes only from
/// [`check`]. Each block below must fail to compile.
///
/// No struct literal (private fields):
/// ```compile_fail,E0451
/// let _ = mcp_gate::authz::Admitted {
///     resource: Default::default(),
///     path: String::new(),
///     user: "alice".into(),
///     client: "c".into(),
///     methods: Default::default(),
///     token: Default::default(),
/// };
/// ```
/// No `Default`:
/// ```compile_fail,E0599
/// let _ = mcp_gate::authz::Admitted::default();
/// ```
/// No `Clone` (one admission, one use; `clone` copies the reference):
/// ```compile_fail,E0308
/// fn f(a: &mcp_gate::authz::Admitted) -> mcp_gate::authz::Admitted { a.clone() }
/// ```
/// No `Decision::Allowed` without one:
/// ```compile_fail,E0277
/// let _ = mcp_gate::authz::Decision::Allowed(Default::default());
/// ```
#[cfg(doctest)]
pub mod admitted_has_no_public_constructor {}
