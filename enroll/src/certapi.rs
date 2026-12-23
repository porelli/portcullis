//! certapi — the certificate API's frame (certapi.go:228-508, invite.go's
//! `apiAuthorized` and `handleAPICertificates`) and the certificates
//! listing (main.go `issuedCerts` / `issuedCertsWith` / `mountCertsWith`).
//! The Go code is the spec; each item names its Go original.
//!
//! Every action handler runs Go's checks in Go's order: the Hub's bearer
//! ([`api_authorized`], the only way to get an [`Authorized`] proof, which
//! [`with_deadline`] requires), the operation being wired (else 503), the
//! strict body ([`decode_action`]: ≤ 64 KiB, else 413; one object with
//! the documented fields, else 400), the user ([`action_user`]: 409 for
//! the protected names, 400 outside the LLDAP grammar), then the
//! operation under the 15 s deadline ([`with_deadline`]; a late result is
//! discarded and its secrets cleared) and Go's answer for its error
//! ([`action_failed`]). The operations are injected like Go's function
//! fields: the YubiKey issue / renew and the revocation
//! ([`issue_yubikey_cert`], [`renew_yubikey_cert`], [`revoke_cert`],
//! wired by [`wire_yubikey`]; certapi.go:66-226) and the browser
//! certificates (Task 15).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use gocompat::http::server::{self as gserver, Body, Ctx, Reply, Request};
use gocompat::http::{Answer, Body as AnswerBody, Header};
use gocompat::json::{
    DecodeError, DecodeOpts, Encoder, GoDecode, GoEncode, GoStr, ReaderDecoder, Value,
};
use tokio::sync::{oneshot, Notify};
use tokio::time::Instant;
use zeroize::Zeroizing;

use gocompat::gotime::Time;
use gocompat::x509::{parse_certificate, Cert};

use crate::answer::{json_error, write_created, SecretBytes};
use crate::browsercert::{
    cert_kind, instant_ns, protected_cert_name, sign_on, BrowserCertResult, SignWant, CERT_MOUNTS,
    MOUNT_YUBIKEY, SIGN_SKEW,
};
use crate::csr::{client_leaf, issued_by, revocation_state, validate_csr};
use crate::ldap::{existing_user, ExistingError, User, UserLookup, ERR_NO_USER};
use crate::self_renew::{cert_serial, check_renewal, lookup_issued, IssuedCert};
use crate::server::{caught, recovered_panic};
use crate::vault::{CtxErr, Secret, Token, Vault, VaultError};
use crate::vault_auth::{Clock, VaultAuth};

/// Go `serialRe` (certapi.go:61). Proven on Go's answers by tests/regexp.rs.
pub const SERIAL_RE: &str = r"^[0-9a-f]{2}(:[0-9a-f]{2}){0,63}$";

/// Go `usernameRe` (certapi.go:266). Proven on Go's answers by
/// tests/regexp.rs.
pub const USERNAME_RE: &str = r"^[a-z0-9][a-z0-9._-]{0,63}$";

/// Go `maxActionBody` (certapi.go:43): a certificate action's request cap.
pub const MAX_ACTION_BODY: u64 = 64 << 10;
/// Go `maxErrorText` (certapi.go:45): an `{"error"}` text's characters.
pub const MAX_ERROR_TEXT: usize = 200;
/// Go `certOpTimeout` (certapi.go:50).
pub const CERT_OP_TIMEOUT: Duration = Duration::from_secs(15);
/// Go `certListTimeout` (invite.go:769).
pub const CERT_LIST_TIMEOUT: Duration = Duration::from_secs(15);

/// The routes' patterns (invite.go:888-892): the panic-class answers
/// name them.
pub const ROUTE_CERTIFICATES: &str = "GET /internal/certificates";
pub const ROUTE_BROWSER_CERT: &str = "POST /internal/browser-certificates";
pub const ROUTE_YUBIKEY_ISSUE: &str = "POST /internal/yubikey-certificates";
pub const ROUTE_YUBIKEY_RENEW: &str = "POST /internal/yubikey-certificates/renew";
pub const ROUTE_REVOKE: &str = "POST /internal/certificates/revoke";
/// Every route of this module, in invite.go's registration order.
pub const ROUTES: [&str; 5] = [
    ROUTE_CERTIFICATES,
    ROUTE_BROWSER_CERT,
    ROUTE_YUBIKEY_ISSUE,
    ROUTE_YUBIKEY_RENEW,
    ROUTE_REVOKE,
];

const BAD_BODY: &[u8] = b"body must be one JSON object with the documented fields";
const BAD_USER: &[u8] = b"user must be an LLDAP username (a-z, 0-9, . _ -)";

fn log(parts: &[&[u8]]) {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    gocompat::log::printf_bytes(&v);
}

// ---------------------------------------------------------------- bearer

/// The Hub's bearer (`apiSecret`).
pub struct HubBearer;

/// Which bearer a node route's request carried ([`node_authorized`]): the
/// invites' one or nodeadm's own (Go's `nodeadm` flag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeBearer {
    /// The invites' bearer (`apiSecret`).
    Hub,
    /// nodeadm's own bearer (`nodeadmSecret`).
    Nodeadm,
}

/// Proof that a request carried bearer `B`: only [`api_authorized`] and
/// [`node_authorized`] make one (the field is private, so nothing else
/// can).
pub struct Authorized<B> {
    bearer: B,
}

impl Authorized<NodeBearer> {
    /// The bearer the request carried.
    pub fn bearer(&self) -> NodeBearer {
        self.bearer
    }

    /// Go's `nodeadm`: the request carried nodeadm's own bearer.
    pub fn is_nodeadm(&self) -> bool {
        self.bearer == NodeBearer::Nodeadm
    }
}

/// A node route hands its proof to the operation it runs on its own task
/// (the operation reads the bearer from it); a copy needs the original,
/// so it is still made only by [`node_authorized`].
impl Clone for Authorized<NodeBearer> {
    fn clone(&self) -> Self {
        Authorized {
            bearer: self.bearer,
        }
    }
}

/// Go `apiAuthorized` (invite.go:754): `Bearer <secret>` by Go's prefix
/// cut and a constant-time compare; missing, empty, another scheme, a
/// wrong secret or no secret configured is 401 with Go's text and log
/// line (method, path and peer only: never the header).
pub fn api_authorized(req: &Request, secret: &[u8]) -> Result<Authorized<HubBearer>, Reply> {
    let (got, ok) = gocompat::strings::cut_prefix(req.header.get(b"Authorization"), b"Bearer ");
    if secret.is_empty()
        || !ok
        || got.is_empty()
        || !gocompat::subtle::constant_time_compare(got, secret)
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
        return Err(json_error(401, b"invalid invite API secret"));
    }
    Ok(Authorized { bearer: HubBearer })
}

/// Go `nodeAuthorized` (nodes.go:263): the node routes' bearers. nodeadm's
/// own ([`NodeBearer::Nodeadm`]) when the header is `Bearer <secret>` by Go's
/// prefix cut, not empty, nodeadm's secret is set and differs from the
/// invites' one, and the two compare equal in constant time; otherwise
/// the invites' bearer by [`api_authorized`] ([`NodeBearer::Hub`], or its
/// 401 with Go's text and log line). Go compares the two configured
/// secrets with `!=`; here that compare is constant time too (the same
/// answer either way).
pub fn node_authorized(
    req: &Request,
    api_secret: &[u8],
    nodeadm_secret: &[u8],
) -> Result<Authorized<NodeBearer>, Reply> {
    let (got, ok) = gocompat::strings::cut_prefix(req.header.get(b"Authorization"), b"Bearer ");
    if ok
        && !got.is_empty()
        && !nodeadm_secret.is_empty()
        && !gocompat::subtle::constant_time_compare(nodeadm_secret, api_secret)
        && gocompat::subtle::constant_time_compare(got, nodeadm_secret)
    {
        return Ok(Authorized {
            bearer: NodeBearer::Nodeadm,
        });
    }
    api_authorized(req, api_secret).map(|_| Authorized {
        bearer: NodeBearer::Hub,
    })
}

// ---------------------------------------------------------------- body

/// The decode of [`decode_action`] on Go's decoder: one value, then
/// `Decode(&extra)` must be `io.EOF`; the status of a refusal is 413 when
/// the error is the `MaxBytesReader`'s (`errors.As(err,
/// &*http.MaxBytesError)`), else 400.
pub async fn decode_action_with<T, R>(dec: &mut ReaderDecoder<'_, R>) -> Result<T, u16>
where
    T: GoDecode + Default,
    R: gserver::AsyncGoReader + ?Sized,
{
    let status = |e: &DecodeError| match e {
        DecodeError::Io(t) if t == gocompat::http::io::MAX_BYTES_ERROR => 413,
        _ => 400,
    };
    match dec.decode_into::<T>().await {
        Err(e) => Err(status(&e)),
        Ok(v) => match dec.decode_raw().await {
            Err(DecodeError::Eof) => Ok(v),
            // "trailing data"
            Ok(_) => Err(400),
            Err(e) => Err(status(&e)),
        },
    }
}

/// Go `decodeActionMax` (certapi.go:237): `r.Body =
/// http.MaxBytesReader(w, r.Body, max)`, one strict JSON object (no
/// unknown field, nothing but whitespace after it) else 400 "body must be
/// one JSON object with the documented fields", past `max` 413 "request
/// too large".
///
/// The body is read as Go's decoder reads it, read by read
/// ([`ReaderDecoder`] over [`gserver::MaxBytes`], one decode resumed
/// at each read, as Go's): the
/// decision, the limit's trip (`requestTooLarge`: `Connection: close`)
/// and what is left in the body for the server after the handler (its
/// unread size, its EOF, the drain) are Go's. Every request-body JSON
/// decode of enroll (nodes, ssh) goes through here.
pub async fn decode_action<T: GoDecode + Default>(
    body: &mut Body<'_>,
    max: u64,
) -> Result<T, Reply> {
    let opts = DecodeOpts {
        disallow_unknown_fields: true,
    };
    let mut mb = gserver::MaxBytes::new(&mut *body, max);
    let mut dec = ReaderDecoder::new(&mut mb, opts);
    let out = decode_action_with::<T, _>(&mut dec).await;
    match out {
        Ok(v) => Ok(v),
        Err(413) => Err(json_error(413, b"request too large")),
        Err(_) => Err(json_error(400, BAD_BODY)),
    }
}

/// Go `usernameRe.MatchString` (a pattern that fails to compile matches
/// nothing: fail closed).
pub fn username_ok(user: &[u8]) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    RE.get_or_init(|| gocompat::regexp::Pattern::new(USERNAME_RE).ok())
        .as_ref()
        .is_some_and(|p| p.is_match(user))
}

/// Go `actionUser` (certapi.go:271): the request's user, trimmed; 409
/// "protected account" for the protected names (any case), then 400
/// unless it is a plain LLDAP username.
pub fn action_user(user: &[u8]) -> Result<Vec<u8>, Reply> {
    let u = gocompat::strings::trim_space(user);
    if protected_cert_name(u) {
        return Err(json_error(409, b"protected account"));
    }
    if !username_ok(u) {
        return Err(json_error(400, BAD_USER));
    }
    Ok(u.to_vec())
}

/// Go `clipText` (certapi.go:285): `s` without control characters
/// (`unicode.IsControl`), at most 200 runes; an invalid byte is U+FFFD.
pub fn clip_text(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len().min(MAX_ERROR_TEXT.saturating_mul(4)));
    let mut n = 0usize;
    let mut rest = s;
    while !rest.is_empty() {
        let (r, size) = gocompat::utf8::decode_rune(rest);
        rest = rest.get(size.max(1)..).unwrap_or_default();
        if gocompat::unicode::is_control(r) {
            continue;
        }
        if n == MAX_ERROR_TEXT {
            break;
        }
        gocompat::utf8::append_rune(&mut out, r);
        n = n.saturating_add(1);
    }
    out
}

// ---------------------------------------------------------------- errors

/// An operation's error, as `actionFailed` tells them apart: a refusal
/// (`*opError`: its status and text), an error that is (or wraps) a
/// context's (`errors.Is` DeadlineExceeded / Canceled), any other error,
/// or an operation that panicked (Go would crash the process; here the
/// route's panic answer, D23).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpError {
    Refused { status: u16, msg: Vec<u8> },
    Failed { text: Vec<u8>, ctx: Option<CtxErr> },
    Panicked,
}

impl OpError {
    /// Go `refuse(status, "%s", msg)` (browsercert.go:76).
    pub fn refuse(status: u16, msg: impl Into<Vec<u8>>) -> OpError {
        OpError::Refused {
            status,
            msg: msg.into(),
        }
    }

    /// Any other error with Go's text.
    pub fn failed(text: impl Into<Vec<u8>>) -> OpError {
        OpError::Failed {
            text: text.into(),
            ctx: None,
        }
    }

    /// `ctx.Err()`.
    pub fn from_ctx(e: CtxErr) -> OpError {
        OpError::Failed {
            text: e.text().as_bytes().to_vec(),
            ctx: Some(e),
        }
    }

    /// `fmt.Errorf("<prefix>%w", err)`: a refusal stays itself
    /// (`errors.As` finds it, its text is its own).
    pub fn wrap(self, prefix: &str) -> OpError {
        match self {
            OpError::Failed { text, ctx } => {
                let mut t = prefix.as_bytes().to_vec();
                t.extend_from_slice(&text);
                OpError::Failed { text: t, ctx }
            }
            e => e,
        }
    }

    /// Go's `err.Error()`.
    pub fn text(&self) -> Vec<u8> {
        match self {
            OpError::Refused { msg, .. } => msg.clone(),
            OpError::Failed { text, .. } => text.clone(),
            OpError::Panicked => b"panic".to_vec(),
        }
    }
}

impl From<VaultError> for OpError {
    fn from(e: VaultError) -> OpError {
        OpError::Failed {
            text: e.text_bytes().to_vec(),
            ctx: e.ctx_err(),
        }
    }
}

/// Go `actionFailed` (certapi.go:303): a refusal with its status and its
/// clipped text; a missed deadline (or a cancelled request) and any other
/// failure a 503 with a fixed text; the log line carries the full error.
/// `route` names the route for an operation that panicked.
pub fn action_failed(route: &str, action: &str, user: &[u8], err: OpError) -> Reply {
    match err {
        OpError::Refused { status, msg } => {
            log(&[
                b"CERTIFICATES ",
                action.as_bytes(),
                b" for ",
                user,
                b" refused (",
                status.to_string().as_bytes(),
                b"): ",
                &msg,
            ]);
            json_error(status, &clip_text(&msg))
        }
        OpError::Failed { text, ctx } => {
            log(&[
                b"CERTIFICATES ",
                action.as_bytes(),
                b" for ",
                user,
                b": ",
                &text,
            ]);
            if ctx.is_some() {
                json_error(503, b"the certificate authority did not answer in time")
            } else {
                json_error(503, b"the certificate authority is unavailable")
            }
        }
        OpError::Panicked => recovered_panic(route),
    }
}

// ---------------------------------------------------------------- deadline

/// A Go `context.WithTimeout(parent, d)` for an operation: done at the
/// deadline (DeadlineExceeded), when the parent (the request's context)
/// is cancelled or when [`OpCtx::cancel`] is called (Canceled), whichever
/// comes first.
#[derive(Clone)]
pub struct OpCtx(Arc<OpInner>);

struct OpInner {
    deadline: Instant,
    err: Mutex<Option<CtxErr>>,
    notify: Notify,
}

impl OpCtx {
    /// `context.WithTimeout(parent, d)` (needs a tokio runtime: a watcher
    /// task ends it at the deadline or with the parent).
    pub fn with_timeout(parent: &Ctx, d: Duration) -> OpCtx {
        let now = Instant::now();
        let deadline = now
            .checked_add(d)
            .unwrap_or_else(|| now.checked_add(Duration::from_secs(1 << 30)).unwrap_or(now));
        let c = OpCtx(Arc::new(OpInner {
            deadline,
            err: Mutex::new(None),
            notify: Notify::new(),
        }));
        if parent.is_done() {
            c.set(CtxErr::Canceled);
            return c;
        }
        let w = c.clone();
        let p = parent.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = p.done() => w.set(CtxErr::Canceled),
                _ = tokio::time::sleep_until(deadline) => w.set(CtxErr::Deadline),
                _ = w.wait_set() => {}
            }
        });
        c
    }

    fn set(&self, e: CtxErr) {
        {
            let mut g = self.0.err.lock().unwrap_or_else(|p| p.into_inner());
            if g.is_none() {
                *g = Some(e);
            }
        }
        self.0.notify.notify_waiters();
    }

    fn stored(&self) -> Option<CtxErr> {
        *self.0.err.lock().unwrap_or_else(|p| p.into_inner())
    }

    async fn wait_set(&self) {
        loop {
            let n = self.0.notify.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.stored().is_some() {
                return;
            }
            n.await;
        }
    }

    /// The deadline (`ctx.Deadline()`).
    pub fn deadline(&self) -> Instant {
        self.0.deadline
    }

    /// Go `ctx.Err()`.
    pub fn err(&self) -> Option<CtxErr> {
        if let Some(e) = self.stored() {
            return Some(e);
        }
        if Instant::now() >= self.0.deadline {
            self.set(CtxErr::Deadline);
            return self.stored();
        }
        None
    }

    /// The `CancelFunc`.
    pub fn cancel(&self) {
        self.set(CtxErr::Canceled);
    }

    /// Go `<-ctx.Done()`.
    pub async fn done(&self) {
        tokio::select! {
            _ = self.wait_set() => {}
            _ = tokio::time::sleep_until(self.0.deadline) => self.set(CtxErr::Deadline),
        }
    }

    /// Resolves only once the context is cancelled (never for the
    /// deadline: the Vault client answers that one itself, with Go's
    /// text).
    async fn canceled(&self) {
        loop {
            self.wait_set().await;
            if self.stored() == Some(CtxErr::Canceled) {
                return;
            }
            if self.stored().is_some() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// A Vault call made with this context (`…WithContext(ctx, …)`): it
    /// gets the deadline, fails at once with the context's error when the
    /// context is already done (net/http checks it before dialling), and
    /// is dropped with "context canceled" when the request goes away
    /// (retryablehttp's CheckRetry returns `ctx.Err()`).
    pub async fn vault<T, F>(&self, f: impl FnOnce(Option<Instant>) -> F) -> Result<T, VaultError>
    where
        F: Future<Output = Result<T, VaultError>>,
    {
        if let Some(e) = self.err() {
            return Err(VaultError::from_ctx(e));
        }
        let fut = f(Some(self.0.deadline));
        tokio::select! {
            biased;
            r = fut => r,
            _ = self.canceled() => Err(VaultError::from_ctx(CtxErr::Canceled)),
        }
    }
}

/// What `withDeadline`'s `discard` does with a late result: clears its
/// secrets (Go: `b.clear()` for a browser certificate, nothing for the
/// others).
pub trait Discard: Send + 'static {
    fn discard(&mut self);
}

impl Discard for BrowserCertResult {
    fn discard(&mut self) {
        #[cfg(feature = "test-hooks")]
        let had_p12 = self.p12.is_some();
        self.clear();
        #[cfg(feature = "test-hooks")]
        if had_p12 {
            crate::browsercert::test_hooks::note_discard(
                self.p12.is_none() && self.password.is_empty(),
            );
        }
    }
}

impl Discard for YubiKeyCertResult {
    fn discard(&mut self) {}
}

impl Discard for () {
    fn discard(&mut self) {}
}

/// Go `withDeadline` (certapi.go:321): `op` runs on its own task under a
/// `timeout` context derived from the request's. Its result is the
/// answer when it comes first (also when it is ready as the deadline
/// fires); past the deadline (or once the request is cancelled) the
/// answer is the context's error whatever `op` is doing, and a result
/// that arrives later is discarded ([`Discard`]). `route` names the
/// route if `op` panics.
pub async fn with_deadline<B, T, F, Fut>(
    _auth: &Authorized<B>,
    route: &'static str,
    parent: &Ctx,
    timeout: Duration,
    op: F,
) -> Result<T, OpError>
where
    T: Discard,
    F: FnOnce(OpCtx) -> Fut,
    Fut: Future<Output = Result<T, OpError>> + Send + 'static,
{
    let ctx = OpCtx::with_timeout(parent, timeout);
    let fut = op(ctx.clone());
    let (tx, mut rx) = oneshot::channel::<Result<T, OpError>>();
    let c2 = ctx.clone();
    tokio::spawn(async move {
        let r = caught(route, fut).await.unwrap_or(Err(OpError::Panicked));
        // done <- result, then the deferred cancel.
        let _ = tx.send(r);
        c2.cancel();
    });
    tokio::select! {
        biased;
        r = &mut rx => return r.unwrap_or(Err(OpError::Panicked)),
        _ = ctx.done() => {}
    }
    if let Ok(r) = rx.try_recv() {
        return r;
    }
    let e = ctx.err().unwrap_or(CtxErr::Deadline);
    tokio::spawn(async move {
        if let Ok(Ok(mut v)) = rx.await {
            v.discard();
        }
    });
    Err(OpError::from_ctx(e))
}

// ---------------------------------------------------------------- results

/// Go `yubiKeyCertResult` (certapi.go:54): a signed YubiKey certificate.
#[derive(Debug, Clone)]
pub struct YubiKeyCertResult {
    pub pem: String,
    pub serial: String,
    pub not_after: gocompat::gotime::Time,
}

fn rfc3339(t: gocompat::gotime::Time) -> String {
    gocompat::gotime::format_rfc3339(t)
}

/// handleBrowserCert's answer struct (certapi.go:398).
struct BrowserAnswer<'a>(&'a BrowserCertResult);

impl GoEncode for BrowserAnswer<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let r = self.0;
        let mut first = true;
        e.begin_object();
        e.field(
            &mut first,
            "p12",
            &SecretBytes(r.p12.as_deref().map(|v| v.as_slice())),
        );
        e.field(&mut first, "password", &GoStr(r.password.as_bytes()));
        e.field(&mut first, "serial", &GoStr(r.serial.as_bytes()));
        e.field(&mut first, "not_after", rfc3339(r.not_after).as_str());
        e.field(&mut first, "filename", &GoStr(r.filename.as_bytes()));
        e.end_object();
    }
}

/// Go `issuedAnswer` (certapi.go:407).
struct IssuedAnswer<'a>(&'a YubiKeyCertResult);

impl GoEncode for IssuedAnswer<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let r = self.0;
        let mut first = true;
        e.begin_object();
        e.field(&mut first, "certificate", &GoStr(r.pem.as_bytes()));
        e.field(&mut first, "serial", &GoStr(r.serial.as_bytes()));
        e.field(&mut first, "not_after", rfc3339(r.not_after).as_str());
        e.end_object();
    }
}

// ---------------------------------------------------------------- requests

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct BrowserCertReq: "struct { User string \"json:\\\"user\\\"\"; Days int \"json:\\\"days\\\"\"; MaxDays int \"json:\\\"max_days\\\"\"; MaxActive int \"json:\\\"max_active\\\"\" }", "" {
        pub user: String => "user",
        pub days: i64 => "days",
        pub max_days: i64 => "max_days",
        pub max_active: i64 => "max_active",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct YubiKeyIssueReq: "struct { User string \"json:\\\"user\\\"\"; CSR string \"json:\\\"csr\\\"\" }", "" {
        pub user: String => "user",
        pub csr: String => "csr",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct YubiKeyRenewReq: "struct { User string \"json:\\\"user\\\"\"; Presented string \"json:\\\"presented\\\"\"; CSR string \"json:\\\"csr\\\"\" }", "" {
        pub user: String => "user",
        pub presented: String => "presented",
        pub csr: String => "csr",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    pub struct RevokeReq: "struct { User string \"json:\\\"user\\\"\"; Serial string \"json:\\\"serial\\\"\" }", "" {
        pub user: String => "user",
        pub serial: String => "serial",
    }
}

// ---------------------------------------------------------------- the operations

/// An operation's future (owned: it runs on its own task).
pub type OpFuture<T> = Pin<Box<dyn Future<Output = Result<T, OpError>> + Send>>;
/// `listCertificates`.
pub type ListOp = Arc<dyn Fn(OpCtx) -> OpFuture<Vec<CertRecord>> + Send + Sync>;
/// `issueBrowser(ctx, user, days, maxDays, maxActive)`.
pub type BrowserOp =
    Arc<dyn Fn(OpCtx, String, i64, i64, i64) -> OpFuture<BrowserCertResult> + Send + Sync>;
/// `issueYubiKey(ctx, user, csrPEM)`.
pub type YubiKeyIssueOp =
    Arc<dyn Fn(OpCtx, String, String) -> OpFuture<YubiKeyCertResult> + Send + Sync>;
/// `renewYubiKey(ctx, user, presentedPEM, csrPEM)`.
pub type YubiKeyRenewOp =
    Arc<dyn Fn(OpCtx, String, String, String) -> OpFuture<YubiKeyCertResult> + Send + Sync>;
/// `revoke(ctx, user, serial)`.
pub type RevokeOp = Arc<dyn Fn(OpCtx, String, String) -> OpFuture<()> + Send + Sync>;

/// Go's injected function fields (invite.go:164-176); None = 503.
#[derive(Default, Clone)]
pub struct CertOps {
    pub list_certificates: Option<ListOp>,
    pub issue_browser: Option<BrowserOp>,
    pub issue_yubikey: Option<YubiKeyIssueOp>,
    pub renew_yubikey: Option<YubiKeyRenewOp>,
    pub revoke: Option<RevokeOp>,
}

/// The certificate API (Go `inviteService`'s certificate part).
pub struct CertApi {
    api_secret: Zeroizing<Vec<u8>>,
    ops: CertOps,
    op_timeout: Duration,
    list_timeout: Duration,
}

fn user_string(u: &[u8]) -> String {
    // action_user admits ASCII only.
    String::from_utf8_lossy(u).into_owned()
}

/// The listing on its own task (Go's goroutine), under the route's panic
/// guard: only with the bearer's proof.
fn spawn_list(
    _auth: &Authorized<HubBearer>,
    list: ListOp,
    ctx: &OpCtx,
) -> oneshot::Receiver<Option<Result<Vec<CertRecord>, OpError>>> {
    let (tx, rx) = oneshot::channel();
    let fut = list(ctx.clone());
    tokio::spawn(async move {
        let _ = tx.send(caught(ROUTE_CERTIFICATES, fut).await);
    });
    rx
}

impl CertApi {
    pub fn new(api_secret: Zeroizing<Vec<u8>>, ops: CertOps) -> CertApi {
        CertApi {
            api_secret,
            ops,
            op_timeout: CERT_OP_TIMEOUT,
            list_timeout: CERT_LIST_TIMEOUT,
        }
    }

    /// Go's tests set `certOpTimeout` / `certListTimeout` (vars there).
    #[cfg(feature = "test-hooks")]
    pub fn with_timeouts(mut self, op: Duration, list: Duration) -> CertApi {
        self.op_timeout = op;
        self.list_timeout = list;
        self
    }

    /// Go `handleAPICertificates` (invite.go:777): GET
    /// /internal/certificates.
    pub async fn certificates(&self, req: &Request) -> Reply {
        let auth = match api_authorized(req, &self.api_secret) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let Some(list) = self.ops.list_certificates.clone() else {
            return json_error(503, b"certificates unavailable");
        };
        let ctx = OpCtx::with_timeout(&req.ctx, self.list_timeout);
        let rx = spawn_list(&auth, list, &ctx);
        let listing = |e: CtxErr| {
            let mut t = b"listing the certificates: ".to_vec();
            t.extend_from_slice(e.text().as_bytes());
            t
        };
        let res: Result<Vec<CertRecord>, Vec<u8>> = tokio::select! {
            // At the deadline Go's select sees ctx.Done() first: the
            // listing's own error comes back later.
            biased;
            _ = ctx.done() => Err(listing(ctx.err().unwrap_or(CtxErr::Deadline))),
            r = rx => match r {
                Ok(Some(Ok(c))) => Ok(c),
                Ok(Some(Err(e))) => Err(e.text()),
                _ => {
                    ctx.cancel();
                    return recovered_panic(ROUTE_CERTIFICATES);
                }
            },
        };
        let res = match res {
            Ok(c) => match ctx.err() {
                Some(e) => Err(listing(e)),
                None => Ok(c),
            },
            e => e,
        };
        ctx.cancel();
        let certs = match res {
            Ok(c) => c,
            Err(t) => {
                log(&[b"CERTIFICATES api: ", &t]);
                return json_error(503, b"cannot read the issued certificates from Vault");
            }
        };
        let mut header = Header::new();
        header.set(b"Content-Type", b"application/json");
        header.set(b"Cache-Control", b"no-store");
        Answer {
            status: 0,
            header,
            body: AnswerBody::Plain(gocompat::json::encode(&CertList(&certs))),
        }
        .into()
    }

    /// Go `handleBrowserCert` (certapi.go:368).
    pub async fn browser_cert(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        let auth = match api_authorized(req, &self.api_secret) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let Some(op) = self.ops.issue_browser.clone() else {
            return json_error(503, b"browser certificates unavailable");
        };
        let r: BrowserCertReq = match decode_action(body, MAX_ACTION_BODY).await {
            Ok(v) => v,
            Err(a) => return a,
        };
        let user = match action_user(r.user.as_bytes()) {
            Ok(u) => u,
            Err(a) => return a,
        };
        let u = user_string(&user);
        let (days, max_days, max_active) = (r.days, r.max_days, r.max_active);
        let res = with_deadline(
            &auth,
            ROUTE_BROWSER_CERT,
            &req.ctx,
            self.op_timeout,
            move |ctx| op(ctx, u, days, max_days, max_active),
        )
        .await;
        match res {
            Err(e) => action_failed(ROUTE_BROWSER_CERT, "browser certificate", &user, e),
            Ok(mut res) => {
                let reply = write_created(&BrowserAnswer(&res));
                res.clear();
                reply
            }
        }
    }

    /// Go `handleYubiKeyIssue` (certapi.go:416).
    pub async fn yubikey_issue(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        let auth = match api_authorized(req, &self.api_secret) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let Some(op) = self.ops.issue_yubikey.clone() else {
            return json_error(503, b"YubiKey certificates unavailable");
        };
        let r: YubiKeyIssueReq = match decode_action(body, MAX_ACTION_BODY).await {
            Ok(v) => v,
            Err(a) => return a,
        };
        let user = match action_user(r.user.as_bytes()) {
            Ok(u) => u,
            Err(a) => return a,
        };
        let u = user_string(&user);
        let csr = r.csr;
        let res = with_deadline(
            &auth,
            ROUTE_YUBIKEY_ISSUE,
            &req.ctx,
            self.op_timeout,
            move |ctx| op(ctx, u, csr),
        )
        .await;
        match res {
            Err(e) => action_failed(ROUTE_YUBIKEY_ISSUE, "yubikey certificate", &user, e),
            Ok(res) => write_created(&IssuedAnswer(&res)),
        }
    }

    /// Go `handleYubiKeyRenew` (certapi.go:447).
    pub async fn yubikey_renew(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        let auth = match api_authorized(req, &self.api_secret) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let Some(op) = self.ops.renew_yubikey.clone() else {
            return json_error(503, b"YubiKey renewal unavailable");
        };
        let r: YubiKeyRenewReq = match decode_action(body, MAX_ACTION_BODY).await {
            Ok(v) => v,
            Err(a) => return a,
        };
        let user = match action_user(r.user.as_bytes()) {
            Ok(u) => u,
            Err(a) => return a,
        };
        let u = user_string(&user);
        let (presented, csr) = (r.presented, r.csr);
        let res = with_deadline(
            &auth,
            ROUTE_YUBIKEY_RENEW,
            &req.ctx,
            self.op_timeout,
            move |ctx| op(ctx, u, presented, csr),
        )
        .await;
        match res {
            Err(e) => action_failed(ROUTE_YUBIKEY_RENEW, "yubikey renewal", &user, e),
            Ok(res) => write_created(&IssuedAnswer(&res)),
        }
    }

    /// Go `handleRevoke` (certapi.go:479).
    pub async fn revoke(&self, req: &Request, body: &mut Body<'_>) -> Reply {
        let auth = match api_authorized(req, &self.api_secret) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let Some(op) = self.ops.revoke.clone() else {
            return json_error(503, b"revocation unavailable");
        };
        let r: RevokeReq = match decode_action(body, MAX_ACTION_BODY).await {
            Ok(v) => v,
            Err(a) => return a,
        };
        let user = match action_user(r.user.as_bytes()) {
            Ok(u) => u,
            Err(a) => return a,
        };
        let u = user_string(&user);
        let serial = r.serial;
        let res = with_deadline(&auth, ROUTE_REVOKE, &req.ctx, self.op_timeout, move |ctx| {
            op(ctx, u, serial)
        })
        .await;
        if let Err(e) = res {
            return action_failed(ROUTE_REVOKE, "revoke", &user, e);
        }
        let mut header = Header::new();
        header.set(b"Cache-Control", b"no-store");
        Answer {
            status: 204,
            header,
            body: AnswerBody::default(),
        }
        .into()
    }

    /// Runs the route `pattern` (one of [`ROUTES`]); None = not one of
    /// this module's.
    pub async fn dispatch(
        &self,
        pattern: &str,
        req: &Request,
        body: &mut Body<'_>,
    ) -> Option<Reply> {
        Some(match pattern {
            ROUTE_CERTIFICATES => self.certificates(req).await,
            ROUTE_BROWSER_CERT => self.browser_cert(req, body).await,
            ROUTE_YUBIKEY_ISSUE => self.yubikey_issue(req, body).await,
            ROUTE_YUBIKEY_RENEW => self.yubikey_renew(req, body).await,
            ROUTE_REVOKE => self.revoke(req, body).await,
            _ => return None,
        })
    }
}

// ---------------------------------------------------------------- the listing

/// Go `certRecord` (main.go:409): one entry of GET /internal/certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRecord {
    pub user: Vec<u8>,
    pub serial: Vec<u8>,
    pub kind: &'static str,
    pub not_before: String,
    pub not_after: String,
    pub revoked: bool,
}

impl GoEncode for CertRecord {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        e.field(&mut first, "user", &GoStr(&self.user));
        e.field(&mut first, "serial", &GoStr(&self.serial));
        e.field(&mut first, "kind", self.kind);
        e.field(&mut first, "not_before", self.not_before.as_str());
        e.field(&mut first, "not_after", self.not_after.as_str());
        e.field(&mut first, "revoked", &self.revoked);
        e.end_object();
    }
}

/// `map[string]any{"certificates": certs}` (a nil list is `[]`: Go makes
/// it empty first).
struct CertList<'a>(&'a [CertRecord]);

impl GoEncode for CertList<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        let mut first = true;
        e.begin_object();
        e.field(
            &mut first,
            "certificates",
            &gocompat::json::Slice::from_vec(self.0.to_vec()),
        );
        e.end_object();
    }
}

/// Go's `%v` of a decoded JSON value (an `interface{}`): strings and
/// numbers as their text, `<nil>`, `true` / `false`, `[a b]`, `map[k:v]`
/// with sorted keys.
pub fn go_fmt_v(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    // Iterative: (value, or a literal to write).
    enum Item<'a> {
        V(&'a Value),
        Lit(&'static [u8]),
        Key(&'a str),
    }
    let mut stack = vec![Item::V(v)];
    while let Some(it) = stack.pop() {
        match it {
            Item::Lit(l) => out.extend_from_slice(l),
            Item::Key(k) => {
                out.extend_from_slice(k.as_bytes());
                out.push(b':');
            }
            Item::V(v) => match v {
                Value::Null => out.extend_from_slice(b"<nil>"),
                Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
                Value::Number(n) => out.extend_from_slice(n.as_str().as_bytes()),
                Value::String(s) => out.extend_from_slice(s.as_bytes()),
                Value::Array(a) => {
                    out.push(b'[');
                    stack.push(Item::Lit(b"]"));
                    for (i, x) in a.iter().enumerate().rev() {
                        stack.push(Item::V(x));
                        if i > 0 {
                            stack.push(Item::Lit(b" "));
                        }
                    }
                }
                Value::Object(m) => {
                    out.extend_from_slice(b"map[");
                    stack.push(Item::Lit(b"]"));
                    for (i, (k, x)) in m.iter().enumerate().rev() {
                        stack.push(Item::V(x));
                        stack.push(Item::Key(k));
                        if i > 0 {
                            stack.push(Item::Lit(b" "));
                        }
                    }
                }
            },
        }
    }
    out
}

fn wrapped(prefix: String, e: VaultError) -> VaultError {
    e.wrap(&prefix)
}

/// Go `mountCertsWith` (main.go:446): one mount's client certificates
/// with Vault's revocation state; anything unreadable fails the whole
/// list (never a guessed `revoked:false`).
pub async fn mount_certs_with(
    ctx: &OpCtx,
    v: &Vault,
    t: &Token,
    mount: &str,
) -> Result<Vec<CertRecord>, VaultError> {
    let list_path = format!("{mount}/certs");
    let secret = ctx
        .vault(|d| v.list(t, list_path.as_bytes(), d))
        .await
        .map_err(|e| wrapped(format!("list {mount}/certs: "), e))?;
    let keys = match secret.as_ref().and_then(|s| s.data.get("keys")) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(k)) => k,
        Some(_) => {
            return Err(VaultError::new(format!(
                "list {mount}/certs: unexpected response shape"
            )))
        }
    };
    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        let serial = match k {
            Value::String(s)
                if !s.is_empty() && !gocompat::strings::contains_any(s.as_bytes(), b"/?#") =>
            {
                s.as_str()
            }
            _ => {
                let mut t = format!("list {mount}/certs: unexpected key ").into_bytes();
                t.extend_from_slice(&go_fmt_v(k));
                return Err(VaultError::new(t));
            }
        };
        if let Some(e) = ctx.err() {
            return Err(VaultError::from_ctx(e));
        }
        let path = format!("{mount}/cert/{serial}");
        let cs = ctx
            .vault(|d| v.read(t, path.as_bytes(), d))
            .await
            .map_err(|e| wrapped(format!("read {mount}/cert/{serial}: "), e))?;
        let data = match cs.as_ref().and_then(|s| s.data.0.as_ref()) {
            Some(d) => d,
            None => {
                return Err(VaultError::new(format!(
                    "read {mount}/cert/{serial}: no data"
                )))
            }
        };
        let cert_pem: &[u8] = match data.get("certificate") {
            Some(Value::String(s)) => s.as_bytes(),
            _ => b"",
        };
        let Some((block, _)) = gocompat::pem::decode(cert_pem) else {
            return Err(VaultError::new(format!(
                "{mount}/cert/{serial}: no certificate"
            )));
        };
        let parsed = gocompat::x509::parse_certificate(&block.bytes)
            .map_err(|e| VaultError::new(format!("{mount}/cert/{serial}: {e}")))?;
        if !client_leaf(&parsed) {
            continue; // the CA chain, Traefik's server certificate, …
        }
        let revoked = revocation_state(data.get("revocation_time"))
            .map_err(|e| VaultError::new(format!("{mount}/cert/{serial}: {e}")))?;
        out.push(CertRecord {
            user: gocompat::strings::to_lower(parsed.subject.common_name.as_bytes()),
            serial: gocompat::strings::to_lower(serial.as_bytes()),
            kind: cert_kind(mount),
            not_before: rfc3339(parsed.not_before),
            not_after: rfc3339(parsed.not_after),
            revoked,
        });
    }
    Ok(out)
}

/// Go `issuedCertsWith` (main.go:433): both mounts, pki_int first.
pub async fn issued_certs_with(
    ctx: &OpCtx,
    v: &Vault,
    t: &Token,
) -> Result<Vec<CertRecord>, VaultError> {
    let mut out = Vec::new();
    for mount in CERT_MOUNTS {
        out.extend(mount_certs_with(ctx, v, t, mount).await?);
    }
    Ok(out)
}

/// Go `(*Config).issuedCerts` (main.go:417): the listing with an
/// authenticated client (`vaultAuth.do`: once more after a fresh login
/// when Vault answers 403). [`VaultAuth::do_op`]'s steps written out: a
/// future through its `AsyncFnMut` isn't `Send` (rustc's higher-ranked
/// `Send` limit), and this one runs on its own task.
pub async fn issued_certs(auth: &VaultAuth, ctx: &OpCtx) -> Result<Vec<CertRecord>, VaultError> {
    let (v, t) = auth.client(false).await?;
    match issued_certs_with(ctx, &v, &t).await {
        Err(e) if e.is_forbidden() => {
            gocompat::log::printf("vault: 403 with cached token, logging in again");
            let (v, t) = auth.client(true).await?;
            issued_certs_with(ctx, &v, &t).await
        }
        r => r,
    }
}

/// main.go:681 `inv.listCertificates = cfg.issuedCerts`.
pub fn list_op(auth: Arc<VaultAuth>) -> ListOp {
    Arc::new(move |ctx: OpCtx| {
        let auth = auth.clone();
        Box::pin(async move { issued_certs(&auth, &ctx).await.map_err(OpError::from) })
    })
}

// ---------------------------------------------------------------- Vault calls

/// `cfg.vault.do(func(vc) { vc.Logical().ReadWithContext(ctx, path) })`:
/// [`VaultAuth::do_op`]'s steps written out (see [`issued_certs`]: the
/// callback form's future isn't `Send`).
pub async fn vault_read(
    auth: &VaultAuth,
    ctx: &OpCtx,
    path: &[u8],
) -> Result<Option<Secret>, VaultError> {
    let (v, t) = auth.client(false).await?;
    match ctx.vault(|d| v.read(&t, path, d)).await {
        Err(e) if e.is_forbidden() => {
            gocompat::log::printf("vault: 403 with cached token, logging in again");
            let (v, t) = auth.client(true).await?;
            ctx.vault(|d| v.read(&t, path, d)).await
        }
        r => r,
    }
}

/// `cfg.vault.do(func(vc) { vc.Logical().WriteWithContext(ctx, path,
/// data) })`, written out like [`vault_read`].
pub async fn vault_write<T: GoEncode + Sync + ?Sized>(
    auth: &VaultAuth,
    ctx: &OpCtx,
    path: &[u8],
    data: &T,
) -> Result<Option<Secret>, VaultError> {
    let (v, t) = auth.client(false).await?;
    match ctx.vault(|d| v.write(&t, path, data, d)).await {
        Err(e) if e.is_forbidden() => {
            gocompat::log::printf("vault: 403 with cached token, logging in again");
            let (v, t) = auth.client(true).await?;
            ctx.vault(|d| v.write(&t, path, data, d)).await
        }
        r => r,
    }
}

// ---------------------------------------------------------------- YubiKey certificates

/// Go `Config`'s part the certificate operations read: Vault
/// (`cfg.vault`), the LLDAP lookup (`findUser`), `CERT_TTL`, `PKI_ROLE`
/// and the clock (`cfg.clock()`).
pub struct CertConfig {
    pub vault: Arc<VaultAuth>,
    pub users: Arc<dyn UserLookup>,
    pub cert_ttl: String,
    pub pki_role: String,
    pub clock: Clock,
}

/// Go `existingUser` (browsercert.go:163) as an operation's error: 404
/// "no such LLDAP user" (an `*opError`), else "ldap lookup: …".
pub(crate) async fn existing(cfg: &CertConfig, user: &str) -> Result<User, OpError> {
    existing_user(&*cfg.users, user.as_bytes())
        .await
        .map_err(|e| match e {
            ExistingError::NotFound => OpError::refuse(404, ERR_NO_USER),
            e => OpError::failed(e.text()),
        })
}

/// Go `(*Config).signYubiKey` (certapi.go:131): `csr_pem` signed on
/// `pki_int/sign/<PKIRole>` for `user`, `CERT_TTL`; the leaf must be a
/// client leaf of `ca`, pki_int's CA (`sign_on`).
pub async fn sign_yubikey(
    cfg: &CertConfig,
    ctx: &OpCtx,
    user: &str,
    csr_pem: &[u8],
    ca: &Cert,
) -> Result<YubiKeyCertResult, OpError> {
    let signed = sign_on(
        &cfg.vault,
        &cfg.clock,
        ctx,
        MOUNT_YUBIKEY,
        &cfg.pki_role,
        user,
        csr_pem,
        &cfg.cert_ttl,
        SignWant {
            ca: Some(ca),
            client: true,
            node: false,
            eku: &[],
        },
        &[],
    )
    .await?;
    let block = gocompat::pem::Block {
        type_: b"CERTIFICATE".to_vec(),
        headers: Default::default(),
        bytes: signed.leaf.raw.clone(),
    };
    let pem = gocompat::pem::encode_to_memory(&block).unwrap_or_default();
    Ok(YubiKeyCertResult {
        pem: String::from_utf8_lossy(&pem).into_owned(),
        serial: signed.serial,
        not_after: signed.leaf.not_after,
    })
}

/// Go `(*Config).issueYubiKeyCert` (certapi.go:66): an admin-submitted
/// CSR signed on pki_int for `user`. The user must exist (404 / 503) and
/// the CSR pass `validateCSR` against the LLDAP record (400 with its
/// text), then pki_int's CA is read (`ca_cert`) before Vault is asked to
/// sign.
pub async fn issue_yubikey_cert(
    cfg: &CertConfig,
    ctx: &OpCtx,
    user: &str,
    csr_pem: &str,
) -> Result<YubiKeyCertResult, OpError> {
    let u = existing(cfg, user).await?;
    if let Err(e) = validate_csr(csr_pem.as_bytes(), user, &u.email) {
        return Err(OpError::refuse(400, e));
    }
    let ca = ca_cert(cfg, ctx, MOUNT_YUBIKEY).await?;
    let res = sign_yubikey(cfg, ctx, user, csr_pem.as_bytes(), &ca).await?;
    log(&[
        b"yubikey certificate ",
        res.serial.as_bytes(),
        b" for ",
        user.as_bytes(),
    ]);
    Ok(res)
}

const NOT_PRESENTED: &str = "presented must be one PEM CERTIFICATE block";

/// Go `parsePresented` (certapi.go:139): the one certificate of a PEM
/// CERTIFICATE block with nothing but white space after it.
pub fn parse_presented(s: &[u8]) -> Result<Cert, &'static str> {
    let Some((b, rest)) = gocompat::pem::decode(s) else {
        return Err(NOT_PRESENTED);
    };
    if b.type_ != b"CERTIFICATE" || !gocompat::strings::trim_space(rest).is_empty() {
        return Err(NOT_PRESENTED);
    }
    parse_certificate(&b.bytes).map_err(|_| NOT_PRESENTED)
}

/// Go `(*Config).caCert` (certapi.go:152): `mount`'s CA certificate
/// (`<mount>/cert/ca`). A certificate that doesn't parse is the parse
/// error alone (Go returns it unwrapped).
pub async fn ca_cert(cfg: &CertConfig, ctx: &OpCtx, mount: &str) -> Result<Cert, OpError> {
    let path = format!("{mount}/cert/ca");
    let secret = vault_read(&cfg.vault, ctx, path.as_bytes())
        .await
        .map_err(|e| OpError::from(e).wrap(&format!("read {mount}/cert/ca: ")))?;
    let Some(data) = secret.as_ref().and_then(|s| s.data.0.as_ref()) else {
        return Err(OpError::failed(format!("read {mount}/cert/ca: no data")));
    };
    let cert_pem: &[u8] = match data.get("certificate") {
        Some(Value::String(s)) => s.as_bytes(),
        _ => b"",
    };
    let der = match gocompat::pem::decode(cert_pem) {
        Some((b, _)) if b.type_ == b"CERTIFICATE" => b.bytes,
        _ => {
            return Err(OpError::failed(format!(
                "read {mount}/cert/ca: no certificate"
            )))
        }
    };
    parse_certificate(&der).map_err(OpError::failed)
}

/// Go `(*Config).renewYubiKeyCert` (certapi.go:91): renews `user`'s
/// YubiKey certificate. `presented_pem` must be one PEM CERTIFICATE
/// block (400) issued by pki_int — its issuer DN pki_int's CA subject
/// and its signature verified with that CA's key (403) —, the user must
/// exist (404 / 503), then `checkRenewal` (403 with its text; a failed
/// lookup on pki_int is "renewal lookup: …", 503) before Vault signs.
pub async fn renew_yubikey_cert(
    cfg: &CertConfig,
    ctx: &OpCtx,
    user: &str,
    presented_pem: &str,
    csr_pem: &str,
) -> Result<YubiKeyCertResult, OpError> {
    let presented =
        parse_presented(presented_pem.as_bytes()).map_err(|e| OpError::refuse(400, e))?;
    let ca = ca_cert(cfg, ctx, MOUNT_YUBIKEY).await?;
    if !issued_by(&presented, &ca) {
        return Err(OpError::refuse(
            403,
            "the presented certificate is not a YubiKey certificate of this Portcullis",
        ));
    }
    let u = existing(cfg, user).await?;
    let mut lookup_err: Option<OpError> = None;
    let slot = &mut lookup_err;
    let now = Time::from_system_time((cfg.clock)());
    let checked = check_renewal(
        user,
        Some(&presented),
        csr_pem.as_bytes(),
        &u.email,
        now,
        |serial: String| async move {
            let r = lookup_issued(&cfg.vault, ctx, MOUNT_YUBIKEY, &serial).await;
            if let Err(e) = &r {
                *slot = Some(e.clone());
            }
            r
        },
    )
    .await;
    if let Err(text) = checked {
        if let Some(e) = lookup_err {
            return Err(e.wrap("renewal lookup: "));
        }
        return Err(OpError::refuse(403, text));
    }
    let res = sign_yubikey(cfg, ctx, user, csr_pem.as_bytes(), &ca).await?;
    log(&[
        b"yubikey certificate ",
        res.serial.as_bytes(),
        b" for ",
        user.as_bytes(),
        b" (renewing ",
        cert_serial(&presented).as_bytes(),
        b")",
    ]);
    Ok(res)
}

/// Go `serialRe.MatchString` (fail closed if it doesn't compile).
fn serial_ok(s: &[u8]) -> bool {
    static RE: OnceLock<Option<gocompat::regexp::Pattern>> = OnceLock::new();
    RE.get_or_init(|| gocompat::regexp::Pattern::new(SERIAL_RE).ok())
        .as_ref()
        .is_some_and(|p| p.is_match(s))
}

/// `revoke`'s body: `map[string]interface{}{"serial_number": s}`.
struct RevokeBody<'a>(&'a [u8]);

impl GoEncode for RevokeBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "serial_number", &GoStr(self.0));
        e.end_object();
    }
}

/// Go `revokeConfirmed` (certapi.go:184): Vault's revoke answer confirms it
/// — `state` "revoked" and a `revocation_time` json.Number whose Int64
/// is positive (Vault 2.2.2's answer, the original time again for a
/// serial already revoked).
pub fn revoke_confirmed(s: Option<&Secret>) -> bool {
    let Some(data) = s.and_then(|s| s.data.0.as_ref()) else {
        return false;
    };
    let state_ok = matches!(data.get("state"), Some(Value::String(st)) if st == "revoked");
    match data.get("revocation_time") {
        Some(Value::Number(n)) if state_ok => n.int64().is_ok_and(|n| n > 0),
        _ => false,
    }
}

/// Go `errCertExpired` (certapi.go:199): Vault 2.2.2 refuses to put an
/// expired certificate on the CRL, so its revoke would never be
/// confirmed: 409, never retried.
pub fn err_cert_expired() -> OpError {
    OpError::refuse(
        409,
        "the certificate has expired, and Vault doesn't revoke expired certificates",
    )
}

/// Go `expiredBeyondSkew` (certapi.go:208): now is past `c`'s NotAfter by
/// more than `SIGN_SKEW`, so enroll answers `err_cert_expired` without
/// asking Vault; within the margin Vault is always asked.
pub fn expired_beyond_skew(now: Time, c: &Cert) -> bool {
    instant_ns(now) > instant_ns(c.not_after).saturating_add(i128::from(SIGN_SKEW))
}

/// Go `nearExpiry` (certapi.go:216): by enroll's clock `c` is at or within
/// `SIGN_SKEW` of its end, so Vault's "already expired" answer is
/// believable (409); further from its end that answer is unconfirmed.
pub fn near_expiry(now: Time, c: &Cert) -> bool {
    instant_ns(now) >= instant_ns(c.not_after).saturating_sub(i128::from(SIGN_SKEW))
}

/// Go `revokeRefusedExpired` (certapi.go:226): Vault's answer to a revoke of
/// a certificate that has expired by Vault's clock — exactly no data,
/// no auth or wrap info and the one warning "certificate with serial
/// <serial> already expired; refusing to add to CRL" (Vault 2.2.2).
pub fn revoke_refused_expired(a: Option<&Secret>, serial: &str) -> bool {
    let Some(a) = a else {
        return false;
    };
    let want = format!("certificate with serial {serial} already expired; refusing to add to CRL");
    a.data.0.as_ref().is_none_or(|m| m.is_empty())
        && a.auth.is_none()
        && a.wrap_info.is_none()
        && matches!(a.warnings.as_slice(), [w] if *w == want)
}

/// Go `errRevokeUnconfirmed` (certapi.go:233): Vault's revoke answer doesn't
/// confirm it: 503, never a 204 or a "revoked" log line.
pub fn err_revoke_unconfirmed() -> OpError {
    OpError::refuse(503, "revocation not confirmed by Vault; try again")
}

/// Go `(*Config).rotateCRL` (certapi.go:240): rotates `mount`'s full CRL. A
/// failed call (its text), or an answer without `success` true ("vault
/// did not confirm the rotation"), is the error; callers only log it.
pub async fn rotate_crl(auth: &VaultAuth, ctx: &OpCtx, mount: &str) -> Result<(), Vec<u8>> {
    let path = format!("{mount}/crl/rotate");
    let secret = vault_read(auth, ctx, path.as_bytes())
        .await
        .map_err(|e| e.text_bytes().to_vec())?;
    match secret
        .as_ref()
        .and_then(|s| s.data.0.as_ref())
        .and_then(|d| d.get("success"))
    {
        Some(Value::Bool(true)) => Ok(()),
        _ => Err(b"vault did not confirm the rotation".to_vec()),
    }
}

/// Go `(*Config).revokeCert` (certapi.go:266): revokes `user`'s
/// certificate `serial` on whichever mount holds it (pki_int, then
/// pki_file). Not Vault's serial form, not found on either, not a client
/// leaf or another CN (compared exactly): 404 "no such certificate".
/// Already revoked: logged, no second revoke. Expired more than
/// `SIGN_SKEW` ago: 409, no revoke asked; otherwise Vault is asked, and
/// its own expired answer is the same 409 when `near_expiry`, else 503.
/// Vault's answer must confirm
/// the revoke (else 503). Then that mount's CRL is rotated; a failed or
/// unconfirmed rotate is only logged.
pub async fn revoke_cert(
    cfg: &CertConfig,
    ctx: &OpCtx,
    user: &str,
    serial: &str,
) -> Result<(), OpError> {
    let s = gocompat::strings::to_lower(gocompat::strings::trim_space(serial.as_bytes()));
    let not_found = || OpError::refuse(404, "no such certificate");
    if !serial_ok(&s) {
        return Err(not_found());
    }
    // serialRe admits ASCII only.
    let s = String::from_utf8_lossy(&s).into_owned();
    let mut found: Option<(&str, IssuedCert)> = None;
    for m in CERT_MOUNTS {
        if let Some(ic) = lookup_issued(&cfg.vault, ctx, m, &s).await? {
            found = Some((m, ic));
            break;
        }
    }
    let Some((mount, ic)) = found else {
        return Err(not_found());
    };
    let c = parse_certificate(&ic.der)
        .map_err(|e| OpError::failed(format!("{mount}/cert/{s}: {e}")))?;
    if !client_leaf(&c) || c.subject.common_name != user {
        return Err(not_found());
    }
    let kind = cert_kind(mount).as_bytes();
    if ic.revoked {
        log(&[
            kind,
            b" certificate ",
            s.as_bytes(),
            b" of ",
            user.as_bytes(),
            b": already revoked",
        ]);
        return Ok(());
    }
    if expired_beyond_skew(Time::from_system_time((cfg.clock)()), &c) {
        return Err(err_cert_expired());
    }
    let path = format!("{mount}/revoke");
    let answer = vault_write(&cfg.vault, ctx, path.as_bytes(), &RevokeBody(s.as_bytes()))
        .await
        .map_err(|e| OpError::from(e).wrap(&format!("revoke {s} on {mount}: ")))?;
    if revoke_refused_expired(answer.as_ref(), &s)
        && near_expiry(Time::from_system_time((cfg.clock)()), &c)
    {
        return Err(err_cert_expired());
    }
    if !revoke_confirmed(answer.as_ref()) {
        return Err(err_revoke_unconfirmed());
    }
    log(&[
        b"revoked ",
        kind,
        b" certificate ",
        s.as_bytes(),
        b" of ",
        user.as_bytes(),
    ]);
    if let Err(e) = rotate_crl(&cfg.vault, ctx, mount).await {
        log(&[
            b"WARNING: ",
            mount.as_bytes(),
            b"/crl/rotate after revoking ",
            s.as_bytes(),
            b" failed (the delta CRL catches up within 2 min): ",
            &e,
        ]);
    }
    Ok(())
}

/// main.go:683-685 `inv.issueYubiKey = cfg.issueYubiKeyCert`,
/// `inv.renewYubiKey = cfg.renewYubiKeyCert`, `inv.revoke =
/// cfg.revokeCert`.
pub fn wire_yubikey(cfg: &Arc<CertConfig>, ops: &mut CertOps) {
    let c = cfg.clone();
    ops.issue_yubikey = Some(Arc::new(move |ctx: OpCtx, user: String, csr: String| {
        let c = c.clone();
        Box::pin(async move { issue_yubikey_cert(&c, &ctx, &user, &csr).await })
    }));
    let c = cfg.clone();
    ops.renew_yubikey = Some(Arc::new(
        move |ctx: OpCtx, user: String, presented: String, csr: String| {
            let c = c.clone();
            Box::pin(async move { renew_yubikey_cert(&c, &ctx, &user, &presented, &csr).await })
        },
    ));
    let c = cfg.clone();
    ops.revoke = Some(Arc::new(move |ctx: OpCtx, user: String, serial: String| {
        let c = c.clone();
        Box::pin(async move { revoke_cert(&c, &ctx, &user, &serial).await })
    }));
}
