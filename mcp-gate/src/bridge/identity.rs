//! identity.go: identity injection (contract §15.5). The upstream gets
//! only what the resource's identity mode defines plus the MCP transport
//! headers the gate's own SDK client sets; nothing the person's client
//! sent can reach it (the bridge never copies a client header, and this
//! transport keeps an allowlist on top). Without the identity it never
//! calls the upstream.
//!
//! Pinned by the oracle (`tests/vectors/oracle/identity_headers.json`,
//! internal/bridge/oracle_bridge_test.go): the request bytes on the wire,
//! the refusals, the answer's header and body, the limit's refusals and
//! the mint counts.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use gocompat::gotime::Time;
use gocompat::http::client::SECRET_HEADER_KEYS;
use gocompat::http::client::{self as goclient, ClientError as HttpError, SecretHeader};
use gocompat::http::{canonical_mime_header_key, Header};
use gocompat::{base64, strings, url};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::config::{CredKey, Res, Snapshot, KIND_COMPANION};
use crate::hubapi::{self, HubError, MintRequest};
use crate::limits::Limits;
use crate::mcpsdk::client::Ctx;
use crate::mcpsdk::streamable_client::{BoxFuture, RoundTrip, RtBody, RtError, RtResponse};
use crate::singleflight::Group;

/// `DefaultMintWait`: how long a request waits for a minted credential.
pub const DEFAULT_MINT_WAIT: Duration = Duration::from_secs(20);
/// The file poll while waiting for a minted credential.
pub const DEFAULT_MINT_POLL: Duration = Duration::from_millis(250);
/// `userAgent`.
pub const USER_AGENT: &str = "portcullis-mcp-gate";
/// `errTooLarge`'s text.
pub const ERR_TOO_LARGE: &str = "result too large";

/// `upstreamHeaders`: the upstream request headers the gate's SDK client
/// may set; everything else is dropped before the identity is added.
/// Last-Event-ID only ever carries an id the upstream itself sent (SSE
/// resumption); Mcp-Param-* are derived by the SDK from the
/// already-checked arguments (SEP-2243).
const UPSTREAM_HEADERS: [&[u8]; 7] = [
    b"Content-Type",
    b"Accept",
    b"Mcp-Protocol-Version",
    b"Mcp-Method",
    b"Mcp-Name",
    b"Mcp-Session-Id",
    b"Last-Event-Id",
];

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ------------------------------------------------------------------ errors

/// `IdentityError`: a refusal before the upstream is called. `reason` is
/// the access log's deny reason; `message` is for the person; `tool` says
/// whether a tools/call answers it as an isError result (G26) instead of
/// a JSON-RPC error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityError {
    pub reason: &'static str,
    pub message: String,
    pub tool: bool,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for IdentityError {}

fn ie(reason: &'static str, message: String) -> IdentityError {
    IdentityError {
        reason,
        message,
        tool: false,
    }
}

/// `hubUnavailable`.
pub fn hub_unavailable() -> IdentityError {
    IdentityError {
        reason: "hub_unavailable",
        message: "can't check this right now; try again".to_string(),
        tool: true,
    }
}

/// `preparing`.
fn preparing(label: &str) -> IdentityError {
    ie(
        "mint_pending",
        format!("Preparing your access to {label}, try again in a moment"),
    )
}

fn off() -> IdentityError {
    ie("off", "AI support is off on this Portcullis".to_string())
}

// ----------------------------------------------------------------- headers

/// The identity headers of one request. No public constructor: only
/// [`compute`] (and the transport) make one, so nothing but the identity
/// mode's own fields can ever be added to an upstream request.
///
/// ```compile_fail,E0451
/// let _ = mcp_gate::bridge::identity::Headers { plain: Default::default(), secret: Vec::new() };
/// ```
/// ```compile_fail,E0599
/// let _ = mcp_gate::bridge::identity::Headers::default();
/// ```
/// ```compile_fail,E0599
/// let _ = mcp_gate::bridge::identity::Headers::new();
/// ```
#[derive(Clone)]
pub struct Headers {
    /// Fields without a secret key (their values zeroed on drop).
    plain: Header,
    /// Authorization / Proxy-Authorization / X-Vault-Token: the client
    /// writes them only from here.
    secret: Vec<SecretHeader>,
}

impl fmt::Debug for Headers {
    // Never a value: the keys only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut keys: Vec<String> = self
            .plain
            .iter()
            .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
            .collect();
        keys.extend(
            self.secret
                .iter()
                .map(|s| String::from_utf8_lossy(s.key).into_owned()),
        );
        f.debug_tuple("Headers").field(&keys).finish()
    }
}

impl Headers {
    fn empty() -> Headers {
        Headers {
            plain: Header::new(),
            secret: Vec::new(),
        }
    }

    /// Go `out.Set(key, value)`.
    fn set(&mut self, key: &str, value: &str) {
        let k = canonical_mime_header_key(key.as_bytes());
        match SECRET_HEADER_KEYS.iter().find(|s| **s == k.as_slice()) {
            Some(sk) => {
                self.secret.retain(|s| s.key != *sk);
                self.secret.push(SecretHeader::new(sk, value.as_bytes()));
            }
            None => self.plain.set(&k, value.as_bytes()),
        }
    }

    /// The canonical keys (tests: the allowlist checks).
    pub fn keys(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .plain
            .iter()
            .map(|(k, _)| String::from_utf8_lossy(k).into_owned())
            .collect();
        out.extend(
            self.secret
                .iter()
                .map(|s| String::from_utf8_lossy(s.key).into_owned()),
        );
        out.sort();
        out
    }
}

/// `identity`'s computation once the credential (if any) is there: the
/// identity headers of `user` on `res`. An app_token resource without an
/// active credential is `mint_pending` here (the transport mints first).
pub fn compute(sn: &Snapshot, res: &Res<'_>, user: &str) -> Result<Headers, IdentityError> {
    let id = &res.identity;
    let mut out = Headers::empty();
    match id.mode.as_str() {
        "app_token" => return app_token(sn, res, user, &cred_key(res, user)),
        "identity_headers" => {
            let secret = sn.secrets.get(&id.secret_ref);
            let Some(secret) = secret.filter(|s| !s.is_empty()) else {
                return Err(ie(
                    "no_secret",
                    format!(
                        "{} is not ready for AI access yet; try again in a moment",
                        res.label
                    ),
                ));
            };
            out.set("X-Forwarded-User", user);
            if let Some(p) = res.people.get(user) {
                if !p.email.is_empty() {
                    out.set("X-Forwarded-Email", &p.email);
                }
                if !p.groups.is_empty() {
                    out.set("X-Auth-Request-Groups", &p.groups.as_slice().join(","));
                }
            }
            if let Some(a) = &sn.attrs {
                for h in a.headers(&res.host, user) {
                    out.set(&h.name, &h.value);
                }
            }
            // The caller secret last: it wins over any same-named header.
            let v = Zeroizing::new(id.format.replace("{secret}", secret.expose()));
            out.set(&id.header, &v);
        }
        _ => {
            return Err(ie(
                "identity",
                format!("{} has no AI identity mode", res.label),
            ))
        }
    }
    Ok(out)
}

/// Go `identity`'s `case "app_token"` from the credential lookup on: the
/// credential under `key` with `res`'s identity, whatever its mode. After
/// a mint Go stays in this branch with the re-read resource (a mode
/// changed during the wait never reaches the identity_headers branch) and
/// the key it started with.
fn app_token(
    sn: &Snapshot,
    res: &Res<'_>,
    user: &str,
    key: &CredKey,
) -> Result<Headers, IdentityError> {
    let id = &res.identity;
    let mut out = Headers::empty();
    let Some(cred) = sn.creds.get(key) else {
        return Err(preparing(&res.label));
    };
    let secret = cred.secret.expose();
    if secret.is_empty() {
        return Err(preparing(&res.label));
    }
    if !id.basic_user.is_empty() && id.format.is_empty() {
        let u = id.basic_user.replace("{username}", user);
        if u.contains(':') {
            return Err(ie(
                "identity",
                format!("{} is not set up for AI access correctly", res.label),
            ));
        }
        let mut pair = Zeroizing::new(String::with_capacity(
            u.len().saturating_add(secret.len()).saturating_add(1),
        ));
        pair.push_str(&u);
        pair.push(':');
        pair.push_str(secret);
        let enc = Zeroizing::new(base64::std_encode(pair.as_bytes()));
        let mut v = Zeroizing::new(String::from("Basic "));
        v.push_str(&enc);
        out.set(&id.header, &v);
    } else {
        let v = Zeroizing::new(id.format.replace("{credential}", secret));
        out.set(&id.header, &v);
    }
    Ok(out)
}

fn cred_key(res: &Res<'_>, user: &str) -> CredKey {
    CredKey {
        instance: res.instance.clone(),
        companion: res.companion.clone(),
        user: user.to_string(),
    }
}

/// `lookupURL`: a resource by its URL.
pub fn lookup_url<'s>(sn: &'s Snapshot, raw: &str) -> Option<Res<'s>> {
    let u = url::parse(raw.as_bytes()).ok()?;
    let path = String::from_utf8(u.path.clone()).ok()?;
    let res = sn.resource(&u.host, &path)?;
    (res.url == raw).then_some(res)
}

// ------------------------------------------------------------------ minting

/// The minter outcomes the bridge words for the person (Go's sentinel
/// errors); `Other` = anything else, the Hub unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintError {
    /// 409 no_account: never signed in to the app.
    NoAccount,
    /// 502 mint_failed.
    MintFailed,
    /// 403: not in the population.
    NotAllowed,
    /// The gate's own mints_per_minute.
    RateLimited,
    /// Anything else (no upstream bytes: the text is the gate's own).
    Other(String),
}

/// `Minter`: asks the Hub to mint the person's credential for a companion
/// (POST /internal/credentials, §15.7). `Ok` when the Hub has an active
/// entry in its file. The future is bounded by `deadline` by the caller
/// too.
pub trait Minter: Send + Sync + 'static {
    fn mint(
        &self,
        resource: &str,
        user: &str,
        deadline: Instant,
    ) -> BoxFuture<'static, Result<(), MintError>>;
}

/// gate.go `hubMinter`: the gate's mints_per_minute, then the Hub's POST
/// /internal/credentials. Hub errors other than the listed answers stay
/// `Other` (the bridge answers them "can't check this right now; try
/// again", G26).
pub struct HubMinter {
    hub: Arc<hubapi::Client>,
    lim: Arc<Limits>,
}

impl HubMinter {
    pub fn new(hub: Arc<hubapi::Client>, lim: Arc<Limits>) -> HubMinter {
        HubMinter { hub, lim }
    }
}

impl Minter for HubMinter {
    fn mint(
        &self,
        resource: &str,
        user: &str,
        deadline: Instant,
    ) -> BoxFuture<'static, Result<(), MintError>> {
        if !self.lim.allow_mint(user) {
            return Box::pin(async { Err(MintError::RateLimited) });
        }
        let hub = Arc::clone(&self.hub);
        let req = MintRequest {
            resource: resource.to_string(),
            user: user.to_string(),
        };
        Box::pin(async move {
            match hub.credentials(&req, Some(deadline)).await {
                Ok(_) => Ok(()),
                Err(HubError::NoAccount { .. }) => Err(MintError::NoAccount),
                Err(HubError::MintFailed) => Err(MintError::MintFailed),
                Err(HubError::NotAllowed) => Err(MintError::NotAllowed),
                Err(e) => Err(MintError::Other(e.to_string())),
            }
        })
    }
}

/// The snapshot source: the store's current view (`None` = Go's nil).
pub type SnapshotSource = Arc<dyn Fn() -> Option<Arc<Snapshot>> + Send + Sync>;
/// The clock (`time.Now`).
pub type Clock = Arc<dyn Fn() -> Time + Send + Sync>;

/// What one mint is for: the resource's URL, the person, the label and
/// app URL its refusals name, and the credential the file must get.
struct MintTarget {
    resource: String,
    user: String,
    label: String,
    app_url: String,
    key: CredKey,
}

/// `mintGate`: the single flight per (resource, user) plus the wait for
/// the entry to appear in the gate's file. Share one per gate.
pub struct MintGate {
    m: Option<Arc<dyn Minter>>,
    wait: Duration,
    poll: Duration,
    g: Group<String, Result<(), IdentityError>>,
}

impl fmt::Debug for MintGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintGate")
            .field("wait", &self.wait)
            .field("poll", &self.poll)
            .finish_non_exhaustive()
    }
}

impl MintGate {
    /// `newMintGate`: a zero wait is 20 s, a zero poll 250 ms.
    pub fn new(m: Option<Arc<dyn Minter>>, wait: Duration, poll: Duration) -> MintGate {
        MintGate {
            m,
            wait: if wait.is_zero() {
                DEFAULT_MINT_WAIT
            } else {
                wait
            },
            poll: if poll.is_zero() {
                DEFAULT_MINT_POLL
            } else {
                poll
            },
            g: Group::new(),
        }
    }

    /// Flights in progress (tests).
    pub fn in_flight(&self) -> usize {
        self.g.in_flight()
    }

    /// `await`: mints once per (resource, user) and waits until the entry
    /// is in the file or the wait is over. Every caller waits for the
    /// shared flight but gives up on its own context; the flight never
    /// depends on a caller (`context.WithoutCancel`).
    async fn await_mint(
        &self,
        ctx: &Ctx,
        sn: &SnapshotSource,
        t: MintTarget,
    ) -> Result<(), IdentityError> {
        let Some(m) = self.m.clone() else {
            return Err(preparing(&t.label));
        };
        let give_up = preparing(&t.label);
        let flight_key = format!("{}\0{}", t.resource, t.user);
        let MintTarget {
            resource,
            user,
            label,
            app_url,
            key,
        } = t;
        let (wait, poll, sn) = (self.wait, self.poll, Arc::clone(sn));
        let rx = self.g.do_chan(flight_key, move || async move {
            let deadline = crate::mcpsdk::server::add_instant(Instant::now(), wait);
            let pending = || preparing(&label);
            let r = tokio::time::timeout_at(deadline, m.mint(&resource, &user, deadline)).await;
            match r {
                Err(_) => return Err(pending()),
                Ok(Err(e)) => {
                    return Err(match e {
                        MintError::NoAccount => ie(
                            "no_account",
                            format!("Open {label} ({app_url}) in your browser once, then try again"),
                        ),
                        MintError::MintFailed => ie(
                            "mint_failed",
                            format!("Preparing your access to {label} failed; try again later"),
                        ),
                        MintError::NotAllowed => {
                            ie("population", format!("you don't have access to {label}"))
                        }
                        MintError::RateLimited => IdentityError {
                            reason: "rate_limited",
                            message: format!(
                                "Too many requests to prepare your access to {label}; try again in a minute"
                            ),
                            tool: true,
                        },
                        MintError::Other(_) if Instant::now() >= deadline => pending(),
                        MintError::Other(_) => hub_unavailable(),
                    })
                }
                Ok(Ok(())) => {}
            }
            loop {
                if let Some(s) = sn() {
                    if s.err.is_none() && s.creds.contains_key(&key) {
                        return Ok(());
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep_until(deadline) => return Err(pending()),
                    () = tokio::time::sleep(poll) => {}
                }
            }
        });
        tokio::select! {
            r = rx => match r {
                Ok(s) => s.val,
                // The flight's task died: fail closed.
                Err(_) => Err(hub_unavailable()),
            },
            _ = ctx.done() => Err(give_up),
        }
    }
}

// --------------------------------------------------------------- transport

/// What [`IdentityTransport::new`] needs (Go `newIdentityTransport`).
pub struct TransportOpts {
    /// The HTTP client's round trip (the bridge's base transport).
    pub base: Arc<dyn RoundTrip>,
    pub snapshot: SnapshotSource,
    /// The resource's URL: looked up again on every request.
    pub resource_url: String,
    /// The resource's upstream as it was when the transport was built.
    pub upstream: String,
    pub user: String,
    pub gate: Arc<MintGate>,
    pub now: Clock,
    /// The result limit (0 = none).
    pub max_bytes: u64,
    /// Called when a response exceeds `max_bytes`.
    pub too_large: Option<Arc<dyn Fn() + Send + Sync>>,
}

struct Inner {
    base: Arc<dyn RoundTrip>,
    sn: SnapshotSource,
    url: String,
    upstream: Option<url::Url>,
    user: String,
    gate: Arc<MintGate>,
    now: Clock,
    max_bytes: u64,
    too_large: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Identity of the last request: only for the session's DELETE.
    last: Mutex<Option<Headers>>,
}

/// `IdentityTransport`: injects the person's identity on every upstream
/// request. On every request it re-reads the resource from the current
/// snapshot (gone, changed upstream, or the person out of its population
/// = refused), sets only the allowlisted transport headers and the
/// identity mode's own, and strips Set-Cookie from the answer. With
/// app_token and no active credential it asks the mint gate once per
/// (resource, user) and waits up to 20 s for the entry; it never calls
/// the upstream without the identity.
#[derive(Clone)]
pub struct IdentityTransport(Arc<Inner>);

impl fmt::Debug for IdentityTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityTransport")
            .field("url", &self.0.url)
            .field("user", &self.0.user)
            .finish_non_exhaustive()
    }
}

/// Go's `url.Parse(res.Upstream)` (nil on an error).
fn parse_upstream(raw: &str) -> Option<url::Url> {
    url::parse(raw.as_bytes()).ok()
}

impl IdentityTransport {
    pub fn new(o: TransportOpts) -> IdentityTransport {
        IdentityTransport(Arc::new(Inner {
            base: o.base,
            sn: o.snapshot,
            url: o.resource_url,
            upstream: parse_upstream(&o.upstream),
            user: o.user,
            gate: o.gate,
            now: o.now,
            max_bytes: o.max_bytes,
            too_large: o.too_large,
            last: Mutex::new(None),
        }))
    }

    /// `Ready`: makes sure the identity is there (minting and waiting if
    /// needed) without calling the upstream.
    pub async fn ready(&self, ctx: &Ctx) -> Result<(), IdentityError> {
        self.0.identity(ctx).await.map(|_| ())
    }
}

/// The snapshot and the resource's label / app URL / URL as `current`
/// found them (the resource borrows the snapshot).
fn current<'s>(t: &Inner, sn: Option<&'s Arc<Snapshot>>) -> Result<Res<'s>, IdentityError> {
    let (Some(sn), Some(up)) = (sn, t.upstream.as_ref()) else {
        return Err(off());
    };
    if sn.err.is_some() || sn.off || sn.file.is_none() {
        return Err(off());
    }
    let Some(res) = lookup_url(sn, &t.url) else {
        return Err(config_changed());
    };
    if res.kind != KIND_COMPANION || res.upstream.as_bytes() != up.string().as_slice() {
        return Err(config_changed());
    }
    if !res.member(&t.user, (t.now)()) {
        return Err(ie(
            "population",
            format!("you no longer have access to {}", res.label),
        ));
    }
    Ok(res)
}

fn config_changed() -> IdentityError {
    ie(
        "config_changed",
        "this app's AI access changed; reconnect".to_string(),
    )
}

impl Inner {
    /// `identity`: the identity headers, minting first if needed.
    async fn identity(&self, ctx: &Ctx) -> Result<Headers, IdentityError> {
        let sn = (self.sn)();
        // Go captures the mode and the credential key once, here; only the
        // resource and the snapshot are re-read after the mint.
        let (target, key) = {
            let res = current(self, sn.as_ref())?;
            let Some(s) = sn.as_ref() else {
                return Err(off());
            };
            let key = cred_key(&res, &self.user);
            if res.identity.mode != "app_token" || s.creds.contains_key(&key) {
                return compute(s, &res, &self.user);
            }
            let target = MintTarget {
                resource: res.url.clone(),
                user: self.user.clone(),
                label: res.label.clone(),
                app_url: res.app_url.clone(),
                key: key.clone(),
            };
            (target, key)
        };
        self.gate.await_mint(ctx, &self.sn, target).await?;
        let sn = (self.sn)();
        let res = current(self, sn.as_ref())?;
        let Some(s) = sn.as_ref() else {
            return Err(off());
        };
        // Still the app_token branch: the re-read resource's identity
        // (header, format, basic user) with the credential under the key
        // the wait started with, whatever mode the file says now.
        app_token(s, &res, &self.user, &key)
    }

    /// The exact upstream URL: scheme, host, path (unescaped as
    /// written), no query, no userinfo.
    fn exact_upstream(&self, u: &url::Url) -> bool {
        let Some(up) = self.upstream.as_ref() else {
            return false;
        };
        u.scheme == up.scheme
            && u.host == up.host
            && u.user.is_none()
            && u.path == up.path
            && u.escaped_path() == up.escaped_path()
            && u.raw_path.is_empty()
            && u.raw_query.is_empty()
            && !u.force_query
            && u.opaque.is_empty()
    }

    async fn round_trip(
        self: Arc<Self>,
        method: &'static str,
        req: goclient::Request,
        deadline: Option<Instant>,
    ) -> Result<RtResponse, RtError> {
        if !self.exact_upstream(&req.url) {
            return Err(refused(ie(
                "upstream",
                "refused: not this resource's upstream".to_string(),
            )));
        }
        let ctx = match deadline {
            Some(d) => Ctx::background().with_deadline(d),
            None => Ctx::background(),
        };
        let ident = match self.identity(&ctx).await {
            Ok(h) => {
                *lock(&self.last) = Some(h.clone());
                h
            }
            Err(e) if req.method == "DELETE" => {
                // Ending the session of a person who just left: with the
                // identity last used on it (memory only), or not at all.
                match lock(&self.last).clone() {
                    Some(h) => h,
                    None => return Err(refused(e)),
                }
            }
            Err(e) => return Err(refused(e)),
        };
        let mut header = Header::new();
        for k in UPSTREAM_HEADERS {
            let v = req.header.values(k);
            if !v.is_empty() {
                header.insert_raw(canonical_mime_header_key(k), v.to_vec());
            }
        }
        for (k, v) in req.header.iter() {
            let ck = canonical_mime_header_key(k);
            if ck.starts_with(b"Mcp-Param-") {
                header.insert_raw(ck, v.clone());
            }
        }
        for (k, v) in ident.plain.iter() {
            header.insert_raw(k.clone(), v.clone());
        }
        let mut secret_header = Vec::new();
        for s in &ident.secret {
            // An identity key replaces the allowlist's copy of it.
            header.remove_raw(s.key);
            secret_header.push(s.clone());
        }
        header.set(b"User-Agent", USER_AGENT.as_bytes());
        let out = goclient::Request {
            method: req.method,
            url: req.url.clone(),
            host: Vec::new(),
            header,
            secret_header,
            body: req.body.clone(),
        };
        drop(req);
        let mut resp = self.base.round_trip(method, out, deadline).await?;
        resp.header.del(b"Set-Cookie");
        resp.header.del(b"Set-Cookie2");
        if self.max_bytes > 0 {
            let ct = strings::to_lower(resp.header.get(b"Content-Type"));
            let sse = strings::trim_space(&ct).starts_with(b"text/event-stream");
            let body = std::mem::replace(&mut resp.body, Box::new(Ended));
            resp.body = if sse {
                Box::new(SseLimit {
                    body,
                    max: self.max_bytes,
                    cur: 0,
                    nl: 0,
                    over: false,
                    on_exceed: self.too_large.clone(),
                })
            } else {
                Box::new(TotalLimit {
                    body,
                    left: Some(self.max_bytes),
                    on_exceed: self.too_large.clone(),
                })
            };
        }
        Ok(resp)
    }
}

/// An identity refusal as the round trip's typed error (Go: `RoundTrip`
/// returns the `*IdentityError`, found again with `errors.As`).
fn refused(e: IdentityError) -> RtError {
    RtError::Refused {
        text: e.message.clone(),
        cause: Arc::new(e),
    }
}

impl RoundTrip for IdentityTransport {
    fn round_trip(
        &self,
        method: &'static str,
        req: goclient::Request,
        deadline: Option<Instant>,
    ) -> BoxFuture<'static, Result<RtResponse, RtError>> {
        Box::pin(Arc::clone(&self.0).round_trip(method, req, deadline))
    }
}

// ------------------------------------------------------------ result limit

/// A body already handed on (never read).
struct Ended;

impl RtBody for Ended {
    fn next_chunk(
        &mut self,
        _: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, HttpError>> {
        Box::pin(async { Ok(None) })
    }
}

fn too_large() -> HttpError {
    HttpError::Text(ERR_TOO_LARGE.as_bytes().to_vec())
}

/// `totalLimit`: a JSON answer bounded to max bytes in total. The read
/// that crosses the bound is refused whole (Go discards its bytes);
/// `onExceed` runs once. `left` None = Go's `left < 0`.
struct TotalLimit {
    body: Box<dyn RtBody>,
    left: Option<u64>,
    on_exceed: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl RtBody for TotalLimit {
    fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, HttpError>> {
        Box::pin(async move {
            let Some(left) = self.left else {
                return Err(too_large());
            };
            let c = self.body.next_chunk(deadline).await?;
            let Some(c) = c else {
                return Ok(None);
            };
            let n = u64::try_from(c.len()).unwrap_or(u64::MAX);
            match left.checked_sub(n) {
                Some(l) => {
                    self.left = Some(l);
                    Ok(Some(c))
                }
                None => {
                    self.left = None;
                    if let Some(f) = &self.on_exceed {
                        f();
                    }
                    Err(too_large())
                }
            }
        })
    }
}

/// `sseLimit`: an SSE stream bounded to max bytes per event (the bytes
/// since the last blank line; a long-lived stream may carry many
/// results).
struct SseLimit {
    body: Box<dyn RtBody>,
    max: u64,
    cur: u64,
    /// Consecutive line ends seen (ignoring `\r`).
    nl: u32,
    over: bool,
    on_exceed: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl RtBody for SseLimit {
    fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, HttpError>> {
        Box::pin(async move {
            if self.over {
                return Err(too_large());
            }
            let c = self.body.next_chunk(deadline).await?;
            let Some(c) = c else {
                return Ok(None);
            };
            for &b in c.iter() {
                match b {
                    b'\n' => {
                        self.nl = self.nl.saturating_add(1);
                        if self.nl >= 2 {
                            self.cur = 0;
                            continue;
                        }
                    }
                    b'\r' => {}
                    _ => self.nl = 0,
                }
                self.cur = self.cur.saturating_add(1);
                if self.cur > self.max {
                    self.over = true;
                    if let Some(f) = &self.on_exceed {
                        f();
                    }
                    return Err(too_large());
                }
            }
            Ok(Some(c))
        })
    }
}
