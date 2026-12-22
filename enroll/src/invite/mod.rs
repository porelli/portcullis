//! invite — the setup-link state machine, the rate limit, the OIDC token
//! endpoint / JWKS and the invite API (invite.go). The Go code is the
//! spec; each function names its Go original.
//!
//! The crypto (SHA-256, the CSPRNG, the ES256 key) is behind
//! [`crypto::InviteCrypto`]; everything else is here. Secrets (tokens,
//! cookies, codes, the client and API secrets) live in zeroizing buffers
//! and are never logged: the log lines are Go's, which name users and
//! client IPs only.

pub mod crypto;
pub mod jwks;
pub mod oidc;
pub mod rate;
pub mod state;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime};

use gocompat::http::cookie::{self, Cookie, SameSite};
use gocompat::http::server::{self as gserver, Body, Reply, Request};
use gocompat::http::{Answer, Body as AnswerBody, Header};
use gocompat::json::{marshal, DecodeOpts, Decoder, GoStr};
use gocompat::url::{values_get, Values};
use zeroize::{Zeroize, Zeroizing};

use crate::keycloak::{KeycloakError, RequireActions};
use crate::ldap::UserLookup;
use crate::server::recovered_panic;
use crate::vault_auth::Clock;

pub use crypto::{random_token, InviteCrypto, RngError, SignError};
pub use rate::{client_ip, INVITE_FAIL_PER_MIN};
use state::{AuthCode, Invite, Key, Redemption, State};

/// Go `inviteTokenPattern` / `inviteTokenRe` (invite.go:98, :101). Proven on
/// Go's answers by tests/regexp.rs.
pub const INVITE_TOKEN_RE: &str = r"^[A-Za-z0-9_-]{43}$";

/// Go's constants (invite.go:81-98).
pub const INVITE_IDP_ALIAS: &[u8] = b"portcullis-invite";
pub const INVITE_CLIENT_ID: &[u8] = b"keycloak";
pub const INVITE_COOKIE: &[u8] = b"portcullis_invite";
pub const INVITE_DEFAULT_TTL: Duration = Duration::from_secs(72 * 3600);
pub const INVITE_MAX_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
pub const REDEMPTION_TTL: Duration = Duration::from_secs(10 * 60);
pub const CODE_TTL: Duration = Duration::from_secs(60);
pub const ID_TOKEN_TTL: Duration = Duration::from_secs(5 * 60);
pub const INVITE_API_ADDR: &str = ":8444";
pub const INVITE_LOCAL_ADDR: &str = "127.0.0.1:8446";
pub const HUB_SERVICE_ACCOUNT: &[u8] = b"portcullis-hub";
pub const READINESS_USER: &[u8] = b"portcullis-readiness-none";
pub const BOOTSTRAP_ADMIN: &[u8] = b"admin";

/// The routes' patterns (invite.go:870-897): the panic-class answers
/// name them.
pub const ROUTE_AUTHORIZE: &str = "GET /invite/authorize";
pub const ROUTE_SHOW: &str = "GET /invite/{token}";
pub const ROUTE_REDEEM: &str = "POST /invite/{token}";
pub const ROUTE_TOKEN: &str = "POST /oidc/token";
pub const ROUTE_JWKS: &str = "GET /oidc/jwks";
pub const ROUTE_API_CREATE: &str = "POST /internal/invites";

/// The refusals of Create / checkNotProtected (invite.go:136-145, :299-307).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteError {
    /// errNoUser.
    NoUser,
    /// errProtected.
    Protected,
    /// errGroupCheck.
    GroupCheck,
    /// errNameNotEligible (ruling 2026-12-22).
    NameNotEligible,
    /// errAuthenticatorCLI.
    AuthenticatorCli,
    /// errAuthenticatorUnavailable.
    AuthenticatorUnavailable,
    /// `fmt.Errorf("ttl above %s", inviteMaxTTL)`.
    TtlAbove,
    /// `fmt.Errorf("landing URL must be https://%s or a subdomain", domain)`.
    Landing(Vec<u8>),
    /// randomToken's panic (D23).
    Rng,
}

impl InviteError {
    /// Go's err.Error().
    pub fn text(&self) -> Vec<u8> {
        match self {
            InviteError::NoUser => b"no such LLDAP user".to_vec(),
            InviteError::Protected => b"protected account: administrators are recovered from the server only (./portcullis invite <user>)".to_vec(),
            InviteError::GroupCheck => b"cannot verify the user's groups in LLDAP; refusing the invite".to_vec(),
            InviteError::NameNotEligible => b"this account can't use a setup link; ask an administrator".to_vec(),
            InviteError::AuthenticatorCli => b"the authenticator-app step is only for setup links made in the Hub".to_vec(),
            InviteError::AuthenticatorUnavailable => b"the authenticator-app step isn't available on this server".to_vec(),
            InviteError::TtlAbove => b"ttl above 168h0m0s".to_vec(),
            InviteError::Landing(d) => {
                let mut t = b"landing URL must be https://".to_vec();
                t.extend_from_slice(d);
                t.extend_from_slice(b" or a subdomain");
                t
            }
            InviteError::Rng => b"crypto/rand: read failed".to_vec(),
        }
    }
}

/// The page texts (invite.go:487-530).
const PAGE_NOT_ELIGIBLE: &[u8] = b"This account can't use a setup link. Ask an administrator.";
const PAGE_DIRECTORY: &[u8] =
    b"The directory is not reachable right now. Try the same link again in a minute.";
const PAGE_ADMIN: &[u8] = b"This link can no longer be used: the account is now an administrator account. Administrators get their setup link from the server (./portcullis invite).";
const PAGE_GONE: &[u8] =
    b"This setup link is invalid, expired or already used. Ask an administrator for a new one.";
const PAGE_KEYCLOAK: &[u8] =
    b"The sign-in service is not reachable right now. Try the same link again in a minute.";
const TOO_MANY: &[u8] = b"too many attempts, try again in a minute";
const BAD_BODY: &[u8] =
    b"body must be JSON {\"username\", \"ttl\", \"landing\", \"authenticator\"}";

fn pattern(
    re: &'static str,
    cell: &'static OnceLock<Option<gocompat::regexp::Pattern>>,
) -> Option<&'static gocompat::regexp::Pattern> {
    cell.get_or_init(|| gocompat::regexp::Pattern::new(re).ok())
        .as_ref()
}

/// Go `usernameRe.MatchString` (a pattern that fails to compile matches
/// nothing: fail closed).
fn username_ok(user: &[u8]) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    pattern(crate::certapi::USERNAME_RE, &RE).is_some_and(|p| p.is_match(user))
}

/// Go `inviteTokenRe.MatchString`.
fn token_ok(token: &[u8]) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    pattern(INVITE_TOKEN_RE, &RE).is_some_and(|p| p.is_match(token))
}

/// Go `reservedUser` (invite.go:361).
pub fn reserved_user(user: &[u8]) -> bool {
    gocompat::strings::equal_fold(user, HUB_SERVICE_ACCOUNT)
        || gocompat::strings::equal_fold(user, READINESS_USER)
}

/// Go `validLanding` (invite.go:230) for `domain`.
pub fn valid_landing(domain: &[u8], raw: &[u8]) -> bool {
    let Ok(u) = gocompat::url::parse(raw) else {
        return false;
    };
    if u.scheme != b"https" || u.user.is_some() || u.host.is_empty() || !u.port().is_empty() {
        return false;
    }
    let h = u.hostname();
    if h.iter().any(|&b| b >= 0x80) {
        return false;
    }
    let h = gocompat::strings::to_lower(h);
    if h == domain {
        return true;
    }
    let mut suffix = b".".to_vec();
    suffix.extend_from_slice(domain);
    h.ends_with(&suffix)
}

fn bool_text(b: bool) -> &'static [u8] {
    if b {
        b"true"
    } else {
        b"false"
    }
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

fn log(parts: &[&[u8]]) {
    gocompat::log::printf_bytes(&cat(parts));
}

/// Go `time.Time.Add(d)` on the clock's instants (saturating: a clock
/// past the representable end never wraps to the past).
fn add(t: SystemTime, d: Duration) -> SystemTime {
    t.checked_add(d).unwrap_or(t)
}

fn unix(t: SystemTime) -> i64 {
    gocompat::gotime::Time::from_system_time(t).unix
}

fn rfc3339(t: SystemTime) -> String {
    gocompat::gotime::format_rfc3339(gocompat::gotime::Time::from_system_time(t))
}

/// The invite service (Go `inviteService`'s invite part).
pub struct InviteService {
    domain: Vec<u8>,
    client_secret: Zeroizing<Vec<u8>>,
    api_secret: Zeroizing<Vec<u8>>,
    directory: Arc<dyn UserLookup>,
    /// Go's `userGroups != nil` (tests unwire it: every check then
    /// refuses with errGroupCheck).
    groups_wired: bool,
    protected: BTreeSet<Vec<u8>>,
    keycloak: Arc<dyn RequireActions>,
    crypto: Arc<dyn InviteCrypto>,
    clock: Clock,
    kid: String,
    state: Mutex<State>,
}

/// What the service is built from.
pub struct InviteDeps {
    pub domain: Vec<u8>,
    pub client_secret: Zeroizing<Vec<u8>>,
    pub api_secret: Zeroizing<Vec<u8>>,
    pub directory: Arc<dyn UserLookup>,
    pub protected: BTreeSet<Vec<u8>>,
    pub keycloak: Arc<dyn RequireActions>,
    pub crypto: Arc<dyn InviteCrypto>,
    /// `vault_auth::system_clock()` in production (monotonic); tests
    /// inject theirs.
    pub clock: Clock,
}

impl InviteService {
    /// Go `newInviteService` (invite.go:193): the key comes with the
    /// crypto, the key id is randomToken(9).
    pub fn new(d: InviteDeps) -> Result<InviteService, RngError> {
        let kid = random_token(&*d.crypto, 9)?;
        Ok(InviteService {
            domain: d.domain,
            client_secret: d.client_secret,
            api_secret: d.api_secret,
            directory: d.directory,
            groups_wired: true,
            protected: d.protected,
            keycloak: d.keycloak,
            crypto: d.crypto,
            clock: d.clock,
            kid: kid.to_string(),
            state: Mutex::new(State::default()),
        })
    }

    /// Go's `userGroups = nil` (tests).
    pub fn without_user_groups(mut self) -> Self {
        self.groups_wired = false;
        self
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    fn now(&self) -> SystemTime {
        (self.clock)()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // No code panics while holding it; a poisoned lock keeps its
        // state (every reader re-checks expiry).
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` on the state (tests inspect and seed it).
    pub fn with_state<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.lock())
    }

    /// Go `hashKey`.
    pub fn hash_key(&self, secret: &[u8]) -> Key {
        self.crypto.sha256(secret)
    }

    /// Go `randomToken(n)` with this service's CSPRNG.
    pub fn random_token(&self, n: usize) -> Result<Zeroizing<String>, RngError> {
        random_token(&*self.crypto, n)
    }

    /// Go `issuer()`.
    pub fn issuer(&self) -> Vec<u8> {
        cat(&[b"https://enroll.", &self.domain, b"/invite"])
    }

    /// Go `redirectURI()`.
    pub fn redirect_uri(&self) -> Vec<u8> {
        cat(&[
            b"https://auth.",
            &self.domain,
            b"/realms/portcullis/broker/",
            INVITE_IDP_ALIAS,
            b"/endpoint",
        ])
    }

    /// Go `validLanding`.
    pub fn valid_landing(&self, raw: &[u8]) -> bool {
        valid_landing(&self.domain, raw)
    }

    /// Go `limited(ip)`.
    pub fn limited(&self, ip: &[u8]) -> bool {
        let now = self.now();
        self.lock().limited(ip, now)
    }

    /// Go `fail(ip)`.
    pub fn fail(&self, ip: &[u8]) {
        let now = self.now();
        self.lock().fail(ip, now);
    }

    /// Go `gc()` (under the lock).
    pub fn gc(&self) {
        let now = self.now();
        self.lock().gc(now);
    }

    /// Go `cancelAPI(user)`.
    pub fn cancel_api(&self, user: &[u8]) -> usize {
        self.lock().cancel_api(user)
    }

    /// Go `Create` (invite.go:309). `ttl_ns` is a Go Duration (≤ 0 =
    /// the default). Returns the token and the expiry.
    pub async fn create(
        &self,
        user: &[u8],
        landing: &[u8],
        ttl_ns: i64,
        allow_admin: bool,
        authenticator: bool,
    ) -> Result<(Zeroizing<String>, SystemTime), InviteError> {
        if reserved_user(user)
            || (gocompat::strings::equal_fold(user, BOOTSTRAP_ADMIN) && !allow_admin)
        {
            return Err(InviteError::Protected);
        }
        if authenticator && allow_admin {
            return Err(InviteError::AuthenticatorCli);
        }
        if authenticator && !self.keycloak.has_totp() {
            return Err(InviteError::AuthenticatorUnavailable);
        }
        if !allow_admin {
            self.check_not_protected(user, "create").await?;
        }
        let ttl = if ttl_ns <= 0 {
            INVITE_DEFAULT_TTL
        } else {
            Duration::from_nanos(u64::try_from(ttl_ns).unwrap_or(u64::MAX))
        };
        if ttl > INVITE_MAX_TTL {
            return Err(InviteError::TtlAbove);
        }
        let landing = if landing.is_empty() {
            cat(&[b"https://", &self.domain, b"/"])
        } else {
            landing.to_vec()
        };
        if !self.valid_landing(&landing) {
            return Err(InviteError::Landing(self.domain.clone()));
        }
        let u = match self.directory.lookup_user(user).await {
            Ok(u) if u.username == user => u,
            _ => return Err(InviteError::NoUser),
        };
        let token = self.random_token(32).map_err(|_| InviteError::Rng)?;
        let exp = add(self.now(), ttl);
        let key = self.hash_key(token.as_bytes());
        let revoked = {
            let now = self.now();
            let mut st = self.lock();
            st.gc(now);
            let before = st.invites.len();
            st.invites.retain(|_, v| v.user != u.username);
            let revoked = before.saturating_sub(st.invites.len());
            st.invites.insert(
                key,
                Invite {
                    user: u.username.clone(),
                    landing: landing.clone(),
                    expires: exp,
                    api_created: !allow_admin,
                    authenticator,
                },
            );
            revoked
        };
        log(&[
            b"INVITE created user=",
            &u.username,
            b" expires=",
            rfc3339(exp).as_bytes(),
            b" landing=",
            &landing,
            b" authenticator=",
            bool_text(authenticator),
            b" revoked=",
            revoked.to_string().as_bytes(),
        ]);
        Ok((token, exp))
    }

    /// Go `checkNotProtected` (invite.go:378). The grammar refusal is
    /// errNameNotEligible (ruling 2026-12-22), logged without the name.
    pub async fn check_not_protected(&self, user: &[u8], step: &str) -> Result<(), InviteError> {
        if reserved_user(user) || gocompat::strings::equal_fold(user, BOOTSTRAP_ADMIN) {
            self.cancel_api(user);
            return Err(InviteError::Protected);
        }
        if !username_ok(user) {
            log(&[
                b"INVITE refused step=",
                step.as_bytes(),
                b": the username is outside the LLDAP username grammar; its groups can't be verified",
            ]);
            return Err(InviteError::NameNotEligible);
        }
        if !self.groups_wired {
            return Err(InviteError::GroupCheck);
        }
        let groups = match self.directory.user_groups(user).await {
            Ok(g) => g,
            Err(e) => {
                log(&[
                    b"INVITE refused user=",
                    user,
                    b" step=",
                    step.as_bytes(),
                    b": group lookup: ",
                    &e.text(),
                ]);
                return Err(InviteError::GroupCheck);
            }
        };
        for g in &groups {
            if self.protected.contains(g) {
                let n = self.cancel_api(user);
                log(&[
                    b"INVITE refused user=",
                    user,
                    b" step=",
                    step.as_bytes(),
                    b": member of protected group ",
                    g,
                    b" (API invite); cancelled ",
                    n.to_string().as_bytes(),
                    b" pending",
                ]);
                return Err(InviteError::Protected);
            }
        }
        Ok(())
    }

    /// Go `peek` (invite.go:431).
    pub fn peek(&self, token: &[u8]) -> Option<Invite> {
        if !token_ok(token) {
            return None;
        }
        let k = self.hash_key(token);
        let now = self.now();
        let mut st = self.lock();
        st.gc(now);
        st.invites.get(&k).cloned()
    }

    /// Go `consume` (invite.go:446).
    pub fn consume(&self, token: &[u8]) -> Option<Invite> {
        if !token_ok(token) {
            return None;
        }
        let k = self.hash_key(token);
        let now = self.now();
        let mut st = self.lock();
        st.gc(now);
        st.invites.remove(&k)
    }

    // ------------------------------------------------------------ pages

    /// Go `page` (invite.go:479).
    fn page(&self, status: u16, data: pages_data::Data<'_>) -> Reply {
        let data = pages_data::Data {
            domain: &self.domain,
            ..data
        };
        let mut header = no_store();
        header.set(b"Content-Type", b"text/html; charset=utf-8");
        match crate::pages::render_invite(&data.view()) {
            Some((body, writes)) => Reply {
                answer: Answer {
                    status,
                    header,
                    body: AnswerBody::Plain(body),
                },
                writes: Some(writes),
            },
            None => gocompat::http::error(Header::new(), b"internal error", 500).into(),
        }
    }

    fn error_page(&self, status: u16, text: &'static [u8]) -> Reply {
        self.page(status, pages_data::Data::error(text))
    }

    /// Go `refuseProtected` (invite.go:487).
    fn refuse_protected(&self, err: &InviteError) -> Reply {
        match err {
            InviteError::NameNotEligible => self.error_page(403, PAGE_NOT_ELIGIBLE),
            InviteError::GroupCheck => self.error_page(503, PAGE_DIRECTORY),
            _ => self.error_page(403, PAGE_ADMIN),
        }
    }

    /// Go `gone` (invite.go:505).
    fn gone(&self, ip: &[u8], why: &str) -> Reply {
        self.fail(ip);
        log(&[
            b"INVITE rejected ip=",
            ip,
            b" reason=",
            gocompat::strconv::quote(why).as_bytes(),
        ]);
        self.error_page(404, PAGE_GONE)
    }

    fn too_many() -> Reply {
        gocompat::http::error(Header::new(), TOO_MANY, 429).into()
    }

    // ------------------------------------------------------------ routes

    /// Go `handleShow` (invite.go:515): GET /invite/{token}.
    pub fn show(&self, req: &Request, token: &[u8]) -> Reply {
        let ip = client_ip(&req.header, &req.remote_addr);
        if self.limited(&ip) {
            return Self::too_many();
        }
        let Some(inv) = self.peek(token) else {
            return self.gone(&ip, "unknown or expired token (show)");
        };
        log(&[b"INVITE opened user=", &inv.user, b" ip=", &ip]);
        let expires = gocompat::gotime::format_2006_01_02_15_04_mst(
            gocompat::gotime::Time::from_system_time(inv.expires),
        );
        self.page(
            200,
            pages_data::Data {
                user: &inv.user,
                expires: expires.as_bytes(),
                ..Default::default()
            },
        )
    }

    /// Go `handleRedeem` (invite.go:532): POST /invite/{token}.
    pub async fn redeem(&self, req: &Request, token: &[u8]) -> Reply {
        let ip = client_ip(&req.header, &req.remote_addr);
        if self.limited(&ip) {
            return Self::too_many();
        }
        let Some(inv) = self.peek(token) else {
            return self.gone(&ip, "unknown, expired or used token (redeem)");
        };
        if inv.api_created {
            if let Err(e) = self.check_not_protected(&inv.user, "redeem").await {
                return self.refuse_protected(&e);
            }
        }
        let mut err = self.keycloak.require_passkey(&inv.user).await.err();
        if err.is_none() && inv.authenticator {
            err = if self.keycloak.has_totp() {
                self.keycloak.require_totp(&inv.user).await.err()
            } else {
                Some(KeycloakError::Text(
                    InviteError::AuthenticatorUnavailable.text(),
                ))
            };
        }
        match err {
            None => {}
            Some(KeycloakError::NilUser) => return recovered_panic(ROUTE_REDEEM),
            Some(e) => {
                log(&[
                    b"INVITE redeem failed user=",
                    &inv.user,
                    b": keycloak: ",
                    &e.text(),
                ]);
                return self.error_page(503, PAGE_KEYCLOAK);
            }
        }
        let Some(inv) = self.consume(token) else {
            return self.gone(&ip, "token used concurrently (redeem)");
        };
        let Ok(cookie_value) = self.random_token(32) else {
            return recovered_panic(ROUTE_REDEEM);
        };
        let k = self.hash_key(cookie_value.as_bytes());
        let exp = add(self.now(), REDEMPTION_TTL);
        self.lock().redemptions.insert(
            k,
            Redemption {
                user: inv.user.clone(),
                landing: inv.landing.clone(),
                expires: exp,
                api_created: inv.api_created,
                authenticator: inv.authenticator,
            },
        );
        let mut header = Header::new();
        let mut c = invite_cookie(cookie_value.as_bytes(), 600);
        set_cookie(&mut header, &c);
        c.value.zeroize();
        log(&[
            b"INVITE redeemed user=",
            &inv.user,
            b" ip=",
            &ip,
            b" authenticator=",
            bool_text(inv.authenticator),
        ]);
        let mut q = Values::new();
        q.insert(b"rd".to_vec(), vec![inv.landing.clone()]);
        q.insert(b"kc_idp_hint".to_vec(), vec![INVITE_IDP_ALIAS.to_vec()]);
        q.insert(b"prompt".to_vec(), vec![b"login".to_vec()]);
        let location = cat(&[
            b"https://auth.",
            &self.domain,
            b"/oauth2/start?",
            &gocompat::url::encode(&q),
        ]);
        no_store_into(&mut header);
        gocompat::http::redirect(header, &req.method, &req.url, &location, 303).into()
    }

    /// Go `handleAuthorize` (invite.go:594): GET /invite/authorize.
    pub async fn authorize(&self, req: &Request) -> Reply {
        let ip = client_ip(&req.header, &req.remote_addr);
        if self.limited(&ip) {
            return Self::too_many();
        }
        let q = req.url.query();
        let redirect_uri = self.redirect_uri();
        if values_get(&q, b"client_id") != INVITE_CLIENT_ID
            || values_get(&q, b"redirect_uri") != redirect_uri.as_slice()
            || values_get(&q, b"response_type") != b"code"
            || values_get(&q, b"state").is_empty()
            || values_get(&q, b"code_challenge").is_empty()
            || values_get(&q, b"code_challenge_method") != b"S256"
        {
            return self.gone(&ip, "bad authorization request");
        }
        let Some(mut c) = cookie::cookie(&req.header, INVITE_COOKIE) else {
            return self.gone(
                &ip,
                "no redemption cookie (open the setup link in this browser)",
            );
        };
        let k = self.hash_key(&c.value);
        c.value.zeroize();
        let red = {
            let now = self.now();
            let mut st = self.lock();
            st.gc(now);
            st.redemptions.remove(&k)
        };
        let mut header = Header::new();
        set_cookie(&mut header, &invite_cookie(b"", -1));
        let Some(red) = red else {
            return self.gone_with(header, &ip, "unknown, expired or used redemption");
        };
        if red.api_created {
            if let Err(e) = self.check_not_protected(&red.user, "authorize").await {
                return with_header(self.refuse_protected(&e), header);
            }
        }
        self.authorize_code(header, req, &ip, &q, &red)
    }

    fn authorize_code(
        &self,
        mut header: Header,
        req: &Request,
        ip: &[u8],
        q: &Values,
        red: &Redemption,
    ) -> Reply {
        let Ok(code) = self.random_token(32) else {
            return recovered_panic(ROUTE_AUTHORIZE);
        };
        let k = self.hash_key(code.as_bytes());
        let exp = add(self.now(), CODE_TTL);
        let redirect_uri = self.redirect_uri();
        self.lock().codes.insert(
            k,
            AuthCode {
                user: red.user.clone(),
                nonce: values_get(q, b"nonce").to_vec(),
                redirect_uri: redirect_uri.clone(),
                challenge: values_get(q, b"code_challenge").to_vec(),
                expires: exp,
                api_created: red.api_created,
            },
        );
        log(&[b"INVITE authorize user=", &red.user, b" ip=", ip]);
        no_store_into(&mut header);
        let mut v = Values::new();
        v.insert(b"code".to_vec(), vec![code.as_bytes().to_vec()]);
        v.insert(b"state".to_vec(), vec![values_get(q, b"state").to_vec()]);
        let mut location = Zeroizing::new(redirect_uri);
        location.push(b'?');
        location.extend_from_slice(&Zeroizing::new(gocompat::url::encode(&v)));
        let mut a = gocompat::http::redirect(header, &req.method, &req.url, &location, 302);
        // The body (a GET's <a href>) carries the code.
        if let AnswerBody::Plain(b) = std::mem::take(&mut a.body) {
            a.body = AnswerBody::Secret(Zeroizing::new(b));
        }
        a.into()
    }

    /// `gone` on a writer whose header already holds `header` (authorize's
    /// clearing Set-Cookie).
    fn gone_with(&self, header: Header, ip: &[u8], why: &str) -> Reply {
        with_header(self.gone(ip, why), header)
    }

    /// Go `handleToken` (invite.go:649): POST /oidc/token.
    pub async fn token(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        let (form, err) = gserver::parse_form(req, body, None).await;
        if err.is_some() {
            return oidc_error(400, b"invalid_request");
        }
        let (id, secret): (Vec<u8>, Zeroizing<Vec<u8>>) =
            match gocompat::http::form::basic_auth(&req.header) {
                Some(b) => b,
                None => (
                    values_get(&form.post_form, b"client_id").to_vec(),
                    Zeroizing::new(values_get(&form.post_form, b"client_secret").to_vec()),
                ),
            };
        if self.client_secret.is_empty()
            || id != INVITE_CLIENT_ID
            || !gocompat::subtle::constant_time_compare(&secret, &self.client_secret)
        {
            log(&[b"INVITE token rejected: client authentication failed"]);
            return oidc_error(401, b"invalid_client");
        }
        if values_get(&form.post_form, b"grant_type") != b"authorization_code" {
            return oidc_error(400, b"unsupported_grant_type");
        }
        let k = self.hash_key(values_get(&form.post_form, b"code"));
        let ac = {
            let now = self.now();
            let mut st = self.lock();
            st.gc(now);
            st.codes.remove(&k)
        };
        let Some(ac) = ac.filter(|ac| {
            values_get(&form.post_form, b"redirect_uri") == ac.redirect_uri.as_slice()
        }) else {
            log(&[b"INVITE token rejected: unknown, expired or used code"]);
            return oidc_error(400, b"invalid_grant");
        };
        let sum = self
            .crypto
            .sha256(values_get(&form.post_form, b"code_verifier"));
        let s256 = gocompat::base64::url_nopad_encode(&sum);
        if !gocompat::subtle::constant_time_compare(s256.as_bytes(), &ac.challenge) {
            log(&[
                b"INVITE token rejected: PKCE verifier mismatch user=",
                &ac.user,
            ]);
            return oidc_error(400, b"invalid_grant");
        }
        if ac.api_created {
            if let Err(e) = self.check_not_protected(&ac.user, "token").await {
                // errNameNotEligible: its own status; the body stays.
                let status = if e == InviteError::NameNotEligible {
                    403
                } else {
                    400
                };
                return oidc_error(status, b"invalid_grant");
            }
        }
        let now = unix(self.now());
        let issuer = self.issuer();
        let claims = oidc::Claims {
            issuer: &issuer,
            user: &ac.user,
            audience: INVITE_CLIENT_ID,
            now,
            ttl_secs: 300,
            nonce: &ac.nonce,
        };
        let Ok(idt) = oidc::id_token(&*self.crypto, self.kid.as_bytes(), &claims) else {
            return oidc_error(500, b"server_error");
        };
        log(&[b"INVITE token issued user=", &ac.user]);
        let Ok(access) = self.random_token(32) else {
            return recovered_panic(ROUTE_TOKEN);
        };
        let mut header = Header::new();
        header.set(b"Content-Type", b"application/json");
        header.set(b"Cache-Control", b"no-store");
        Answer {
            status: 0,
            header,
            body: AnswerBody::Secret(oidc::token_body(&access, &idt)),
        }
        .into()
    }

    /// Go `handleJWKS` (invite.go:730): GET /oidc/jwks.
    pub fn jwks(&self) -> Answer {
        let (x, y) = self.crypto.public_xy();
        jwks::jwks_answer(self.kid.as_bytes(), &x, &y)
    }

    /// Go `apiAuthorized` (invite.go:754): None = authorized.
    fn api_refusal(&self, req: &Request) -> Option<Reply> {
        let (got, ok) = gocompat::strings::cut_prefix(req.header.get(b"Authorization"), b"Bearer ");
        if self.api_secret.is_empty()
            || !ok
            || got.is_empty()
            || !gocompat::subtle::constant_time_compare(got, &self.api_secret)
        {
            log(&[
                b"INVITE api rejected: bad or missing bearer secret (",
                &req.method,
                b" ",
                &req.url.path,
                b", remote=",
                req.remote_addr.as_bytes(),
                b")",
            ]);
            return Some(json_error(401, b"invalid invite API secret"));
        }
        None
    }

    /// Go `handleAPICreate(local)` (invite.go:821): POST /internal/invites.
    pub async fn api_create(&self, req: &Request, body: &mut Body<'_>, local: bool) -> Reply {
        if !local {
            if let Some(r) = self.api_refusal(req) {
                return r;
            }
        }
        let (data, rerr) = gserver::read_all(&mut gserver::Limit::new(&mut *body, 4096)).await;
        let opts = DecodeOpts {
            disallow_unknown_fields: true,
        };
        let mut dec = match rerr {
            Some(_) => Decoder::with_read_error(&data, opts, "read error"),
            None => Decoder::new(&data, opts),
        };
        let parsed: Result<InviteRequest, _> = dec.decode_into();
        let mut r = match parsed {
            Ok(r) if !dec.more() => r,
            _ => return json_error(400, BAD_BODY),
        };
        let mut ttl: i64 = 0;
        if !r.ttl.is_empty() {
            match gocompat::gotime::parse_duration(r.ttl.as_bytes()) {
                Ok(d) => ttl = d,
                Err(_) => return json_error(400, b"bad ttl"),
            }
        }
        let user = gocompat::strings::trim_space(r.username.as_bytes()).to_vec();
        let res = self
            .create(&user, r.landing.as_bytes(), ttl, local, r.authenticator)
            .await;
        r.username.zeroize();
        let (token, exp) = match res {
            Ok(v) => v,
            Err(InviteError::Rng) => return recovered_panic(ROUTE_API_CREATE),
            Err(e) => {
                let status = match e {
                    InviteError::Protected => 409,
                    InviteError::NameNotEligible => 403,
                    InviteError::NoUser => 404,
                    InviteError::GroupCheck | InviteError::AuthenticatorUnavailable => 503,
                    _ => 400,
                };
                return json_error(status, &e.text());
            }
        };
        let url = Zeroizing::new(cat(&[
            b"https://enroll.",
            &self.domain,
            b"/invite/",
            token.as_bytes(),
        ]));
        let mut b = Zeroizing::new(Vec::with_capacity(url.len().saturating_add(96)));
        b.extend_from_slice(b"{\"expires_at\":");
        b.extend_from_slice(&marshal(&GoStr(rfc3339(exp).as_bytes())));
        b.extend_from_slice(b",\"url\":");
        b.extend_from_slice(&Zeroizing::new(marshal(&GoStr(&url))));
        b.extend_from_slice(b"}\n");
        let mut header = Header::new();
        header.set(b"Content-Type", b"application/json");
        header.set(b"Cache-Control", b"no-store");
        Answer {
            status: 201,
            header,
            body: AnswerBody::Secret(b),
        }
        .into()
    }

    /// Runs the invite route `pattern` (one of the `ROUTE_*`); None = not
    /// an invite route. `local` = the loopback API listener.
    pub async fn dispatch(
        &self,
        pattern: &str,
        path_token: &[u8],
        req: &Request,
        body: &mut Body<'_>,
        local: bool,
    ) -> Option<Reply> {
        Some(match pattern {
            ROUTE_AUTHORIZE => self.authorize(req).await,
            ROUTE_SHOW => self.show(req, path_token),
            ROUTE_REDEEM => self.redeem(req, path_token).await,
            ROUTE_TOKEN => self.token(req, body).await,
            ROUTE_JWKS => self.jwks().into(),
            ROUTE_API_CREATE => self.api_create(req, body, local).await,
            _ => return None,
        })
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct InviteRequest: "main.inviteRequest", "inviteRequest" {
        pub username: String => "username",
        pub ttl: String => "ttl,omitempty",
        pub landing: String => "landing,omitempty",
        pub authenticator: bool => "authenticator,omitempty",
    }
}

/// The page data with `Domain` filled by `page`.
mod pages_data {
    #[derive(Debug, Default, Clone)]
    pub struct Data<'a> {
        pub error: &'a [u8],
        pub user: &'a [u8],
        pub expires: &'a [u8],
        pub domain: &'a [u8],
    }

    impl<'a> Data<'a> {
        pub fn error(text: &'a [u8]) -> Data<'a> {
            Data {
                error: text,
                ..Default::default()
            }
        }

        pub fn view(&self) -> crate::pages::InviteData<'a> {
            crate::pages::InviteData {
                error: self.error,
                user: self.user,
                domain: self.domain,
                expires: self.expires,
            }
        }
    }
}

/// Go `noStore` (invite.go:473) on a fresh header.
fn no_store() -> Header {
    let mut h = Header::new();
    no_store_into(&mut h);
    h
}

fn no_store_into(h: &mut Header) {
    h.set(b"Cache-Control", b"no-store");
    h.set(b"Referrer-Policy", b"no-referrer");
    h.set(b"X-Robots-Tag", b"noindex");
}

/// The setup cookie (invite.go:576, :614).
fn invite_cookie(value: &[u8], max_age: i64) -> Cookie {
    Cookie {
        name: INVITE_COOKIE.to_vec(),
        value: value.to_vec(),
        path: b"/invite/".to_vec(),
        max_age,
        secure: true,
        http_only: true,
        same_site: SameSite::Lax,
        ..Default::default()
    }
}

/// Go `http.SetCookie`; its log lines (none for these valid cookies)
/// printed as Go prints them.
fn set_cookie(h: &mut Header, c: &Cookie) {
    for l in cookie::set_cookie(h, c) {
        gocompat::log::printf(&l);
    }
}

/// A reply whose writer already held `header`'s entries (Go handlers set
/// headers before the answer's own).
fn with_header(mut r: Reply, header: Header) -> Reply {
    for (k, vs) in header.iter() {
        if !r.answer.header.contains_raw(k) {
            r.answer.header.insert_raw(k.clone(), vs.clone());
        } else {
            for v in vs {
                r.answer.header.add_raw(k.clone(), v.clone());
            }
        }
    }
    r
}

/// Go `oidcError` (invite.go:641).
fn oidc_error(status: u16, code: &[u8]) -> Reply {
    let mut header = Header::new();
    header.set(b"Content-Type", b"application/json");
    header.set(b"Cache-Control", b"no-store");
    Answer {
        status,
        header,
        body: AnswerBody::Plain(oidc::error_body(code)),
    }
    .into()
}

/// Go `jsonError` (invite.go:746).
fn json_error(status: u16, msg: &[u8]) -> Reply {
    let mut header = Header::new();
    header.set(b"Content-Type", b"application/json");
    let mut b = b"{\"error\":".to_vec();
    b.extend_from_slice(&marshal(&GoStr(msg)));
    b.extend_from_slice(b"}\n");
    Answer {
        status,
        header,
        body: AnswerBody::Plain(b),
    }
    .into()
}
