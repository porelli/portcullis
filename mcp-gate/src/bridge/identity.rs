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

use std::collections::VecDeque;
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
use crate::limits::{Limits, Pool, PoolLease};
use crate::mcpsdk::client::Ctx;
use crate::mcpsdk::streamable_client::{
    BoxFuture, Budget, Lease, RoundTrip, RtBody, RtError, RtResponse,
};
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
    /// C2 / I-C: no Hub mint starts once the gate stops.
    drain: Option<Arc<crate::drain::Drain>>,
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
            drain: None,
        }
    }

    /// The gate's drain: every mint is an upstream request (to the Hub),
    /// decided at [`crate::drain::Phase::Begin`] (I-C).
    pub fn with_drain(mut self, d: Option<Arc<crate::drain::Drain>>) -> MintGate {
        self.drain = d;
        self
    }

    /// The send invariant at [`crate::drain::Phase::Begin`] (C2 / I-C):
    /// before the identity, and so before any mint.
    pub(crate) fn begin(&self) -> crate::drain::At {
        crate::drain::at(crate::drain::Phase::Begin, self.drain.as_deref(), "")
    }

    /// The same decision for one upstream round trip, before its identity:
    /// Hold never returns (the claim's context is cancelled: the caller's
    /// cancel path ends it, as [`crate::drain::DrainRt`]); Refuse is the
    /// transport's [`crate::drain::refused`], which the client never
    /// retries.
    async fn begin_rt(&self, method: &str) -> Result<(), RtError> {
        match crate::drain::at(crate::drain::Phase::Begin, self.drain.as_deref(), method) {
            crate::drain::At::Send => Ok(()),
            crate::drain::At::Hold => std::future::pending().await,
            crate::drain::At::Refuse => Err(crate::drain::refused()),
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
        // I-C: the send invariant before a mint (a Hub request): after
        // SIGTERM no mint starts, for a claim sent or not and for a
        // claimless request. Every upstream request has been decided at
        // the same point already (the transport's round trip); this one
        // covers a connect's Ready. Hold = the claim's context is
        // cancelled: Go's cancel path (`give_up` once `ctx` ends).
        match self.begin() {
            crate::drain::At::Send => {}
            crate::drain::At::Hold => {
                ctx.done().await;
                return Err(give_up);
            }
            crate::drain::At::Refuse => return Err(give_up),
        }
        let stopped = self.drain.clone();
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
            // A flight starts on its own task: a SIGTERM landing after the
            // decision above still starts no mint.
            if stopped.as_ref().is_some_and(|d| d.stopping()) {
                return Err(pending());
            }
            let r =tokio::time::timeout_at(deadline, m.mint(&resource, &user, deadline)).await;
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
    /// I3: the gate-wide pool every response's bytes are charged to (28×,
    /// as they arrive; a call's never waiting, its refusal the call's
    /// [`Budget`]'s); `None` = no charge.
    pub pool: Option<Pool>,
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
    pool: Option<Pool>,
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
            pool: o.pool,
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
        // C2 / I-C: decided before the identity, so before any mint.
        self.gate.begin_rt(req.method).await?;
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
        // The body moves on (round 5: not a copy of a large call).
        let goclient::Request {
            method: req_method,
            url,
            body,
            host: _,
            header: old_header,
            secret_header: old_secret,
        } = req;
        drop((old_header, old_secret));
        let out = goclient::Request {
            method: req_method,
            url,
            host: Vec::new(),
            header,
            secret_header,
            body,
        };
        let mut resp = self.base.round_trip(method, out, deadline).await?;
        resp.header.del(b"Set-Cookie");
        resp.header.del(b"Set-Cookie2");
        let ct = strings::to_lower(resp.header.get(b"Content-Type"));
        let sse = strings::trim_space(&ct).starts_with(b"text/event-stream");
        if self.max_bytes > 0 {
            let body = std::mem::replace(&mut resp.body, Box::new(Ended));
            resp.body = if sse {
                Box::new(SseLimit {
                    body,
                    count: SseCount::new(self.max_bytes),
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
        if let Some(pool) = &self.pool {
            // Outside the limit: a response Go refuses as too large is
            // refused so before any charge (Go's outcome, Go's label).
            let body = std::mem::replace(&mut resp.body, Box::new(Ended));
            // Fix round 2: every charge is a person's (the link's), so no
            // response, the standalone stream included, is outside the
            // per-person share.
            let person: Arc<str> = Arc::from(self.user.as_str());
            resp.body = Box::new(PoolCharge {
                body,
                pool: pool.clone(),
                sse,
                cur: pool.lease_for(Some(&person)),
                done: VecDeque::new(),
                mirror: SseMirror::default(),
                ended: false,
                busy: false,
                budget: None,
                person,
            });
        }
        Ok(resp)
    }
}

/// The I3 refusal's text (a body that found no room in the pool).
pub const ERR_RESULT_BUDGET: &str =
    "Portcullis is busy with other large answers; try again in a moment";

/// I3: a response's bytes charged to the gate-wide pool as they arrive
/// (28× each, at once or refused: never waiting, so a call holding a body
/// charge can't deadlock on its result). A JSON body is one lease; an SSE
/// stream one per event the client's parser yields (the bytes up to and
/// including its blank line), handed on by [`RtBody::take_lease`] with the
/// event's message, so a long stream doesn't build up charges; an event
/// the parser skips (comments, fields without a value) gives its bytes
/// back at its blank line (n1).
///
/// A call's response (its [`Budget`]: the client sets it before the first
/// read) also takes the person's share ([`crate::limits::PER_PERSON_CAP`]);
/// no room = [`Budget::refuse`]: the call's own context is cancelled, so
/// the client takes Go's cancel path for that call alone (no reconnect,
/// `notifications/cancelled`), and the body ends with
/// [`ERR_RESULT_BUDGET`] (never a partial result). Fix round 2: every
/// charge is a person's (the link's user, the identity transport's
/// `user`), within [`crate::limits::PER_PERSON_CAP`]. A long-lived
/// stream's response (the standalone GET, `subscriptions/listen`: a
/// [`Budget::stream`]) and a body with no budget wait for room up to
/// [`crate::limits::BUDGET_WAIT`], never longer; past it the stream's own
/// budget is refused (that stream alone ends as a cancelled read).
struct PoolCharge {
    body: Box<dyn RtBody>,
    pool: Pool,
    sse: bool,
    cur: PoolLease,
    done: VecDeque<PoolLease>,
    mirror: SseMirror,
    ended: bool,
    busy: bool,
    budget: Option<Budget>,
    /// Whose share every lease takes: the link's person.
    person: Arc<str>,
}

/// `mcpsdk::sse::Parser`'s event boundaries without its buffers: lines end
/// at `\n`, trailing `\r` / `\n` are trimmed, a blank line ends an event,
/// and only an event with a non-empty `event` / `id` / `retry` / joined
/// `data` is yielded (the parser's `is_empty`). The field name is kept up
/// to 8 bytes (longer is no field); values only by length.
#[derive(Default)]
struct SseMirror {
    only_cr: bool,
    started: bool,
    colon: bool,
    field: [u8; 8],
    field_len: usize,
    field_cr: usize,
    value_len: usize,
    value_space: bool,
    value_cr: usize,
    name: usize,
    id: usize,
    retry: usize,
    data: Option<usize>,
}

impl SseMirror {
    /// `rest` up to and including its next event end: (the bytes taken,
    /// `Some(the event is yielded)` at an end, None once `rest` is used
    /// up without one). `rest` is left after the bytes taken. Byte for
    /// byte [`SseMirror::feed`] (the tests hold it to that over random
    /// chunk splits), with a run of a value's bytes that are neither `\n`
    /// nor `\r` taken at once (CI 52336782773 sse_100x64k: the per-byte
    /// state machine over every 64 KiB event). One end at a time, so the
    /// caller charges each before the next is looked for and nothing is
    /// collected per end (a chunk of only blank lines allocates nothing).
    fn step(&mut self, rest: &mut &[u8]) -> (usize, Option<bool>) {
        let mut n = 0usize;
        while let Some((&b, tail)) = rest.split_first() {
            if self.colon && b != b'\n' && b != b'\r' {
                let cur: &[u8] = rest;
                let (value, tail) = cur.split_at(plain_run(cur));
                *rest = tail;
                self.value_run(value);
                n = n.saturating_add(value.len());
                continue;
            }
            *rest = tail;
            n = n.saturating_add(1);
            if let Some(yields) = self.feed(b) {
                return (n, Some(yields));
            }
        }
        (n, None)
    }

    /// `feed` of each byte of `v`: a non-empty run of a value's bytes
    /// (after the line's colon), none `\n` or `\r`. `feed` only counts
    /// them: the line has started and isn't only `\r`, the value's
    /// leading space is its first byte's, and its trailing `\r`s are none.
    fn value_run(&mut self, v: &[u8]) {
        if self.value_len == 0 {
            self.value_space = v.first() == Some(&b' ');
        }
        self.only_cr = false;
        self.value_len = self.value_len.saturating_add(v.len());
        self.value_cr = 0;
    }

    /// One byte: at a blank line's `\n`, `Some(the event is yielded)`.
    fn feed(&mut self, b: u8) -> Option<bool> {
        if b == b'\n' {
            return self.end_line();
        }
        if !self.started {
            self.started = true;
            self.only_cr = true;
        }
        if b != b'\r' {
            self.only_cr = false;
        }
        if !self.colon {
            if b == b':' {
                self.colon = true;
            } else {
                if let Some(s) = self.field.get_mut(self.field_len) {
                    *s = b;
                }
                self.field_len = self.field_len.saturating_add(1);
                self.field_cr = if b == b'\r' {
                    self.field_cr.saturating_add(1)
                } else {
                    0
                };
            }
            return None;
        }
        if self.value_len == 0 {
            self.value_space = b == b' ';
        }
        self.value_len = self.value_len.saturating_add(1);
        self.value_cr = if b == b'\r' {
            self.value_cr.saturating_add(1)
        } else {
            0
        };
        None
    }

    fn end_line(&mut self) -> Option<bool> {
        let blank = !self.started || self.only_cr;
        let (colon, flen, fcr) = (self.colon, self.field_len, self.field_cr);
        let mut v = self.value_len.saturating_sub(self.value_cr);
        if self.value_space && v > 0 {
            v = v.saturating_sub(1);
        }
        self.started = false;
        self.colon = false;
        self.field_len = 0;
        self.field_cr = 0;
        self.value_len = 0;
        self.value_space = false;
        self.value_cr = 0;
        if blank {
            let yields =
                self.name > 0 || self.id > 0 || self.retry > 0 || self.data.is_some_and(|d| d > 0);
            self.name = 0;
            self.id = 0;
            self.retry = 0;
            self.data = None;
            return Some(yields);
        }
        let n = if colon {
            flen
        } else {
            flen.saturating_sub(fcr)
        };
        if !colon {
            v = 0;
        }
        let field = if n <= self.field.len() {
            self.field.get(..n).unwrap_or_default()
        } else {
            &[][..]
        };
        match field {
            b"event" => self.name = v,
            b"id" => self.id = v,
            b"retry" => self.retry = v,
            b"data" => {
                self.data = Some(match self.data {
                    None => v,
                    Some(d) => d.saturating_add(1).saturating_add(v),
                });
            }
            _ => {}
        }
        None
    }
}

impl PoolCharge {
    fn refuse(&mut self) -> HttpError {
        if !self.busy {
            self.busy = true;
            if let Some(b) = &self.budget {
                b.refuse();
            }
        }
        HttpError::Text(ERR_RESULT_BUDGET.as_bytes().to_vec())
    }

    /// `raw` more bytes of the current lease: at once or refused for a
    /// call's response; any other (the standalone stream, a response with
    /// no budget) waits for room up to `BUDGET_WAIT`, never longer. Always
    /// within the person's share.
    async fn grow(&mut self, raw: usize) -> bool {
        match &self.budget {
            Some(b) if !b.waits() => self.cur.grow(raw),
            _ => self.cur.grow_within(raw, crate::limits::BUDGET_WAIT).await,
        }
    }

    fn lease(&self) -> PoolLease {
        self.pool.lease_for(Some(&self.person))
    }

    /// Charges `c`, splitting an SSE chunk at its events' ends.
    async fn charge(&mut self, c: &[u8]) -> bool {
        if !self.sse {
            return self.grow(c.len()).await;
        }
        let mut rest = c;
        while !rest.is_empty() {
            let (n, end) = self.mirror.step(&mut rest);
            let Some(yields) = end else {
                return self.grow(n).await;
            };
            if !self.grow(n).await {
                return false;
            }
            let next = self.lease();
            let ev = std::mem::replace(&mut self.cur, next);
            if yields {
                self.done.push_back(ev);
            }
            // else: a skipped event's bytes go back now (n1).
        }
        // The chunk ended at an event's end (or was empty): grow(0), true.
        true
    }
}

impl RtBody for PoolCharge {
    fn next_chunk(
        &mut self,
        deadline: Option<Instant>,
    ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, HttpError>> {
        Box::pin(async move {
            if self.busy {
                return Err(self.refuse());
            }
            let c = self.body.next_chunk(deadline).await?;
            let Some(c) = c else {
                self.ended = true;
                return Ok(None);
            };
            if !self.charge(&c).await {
                return Err(self.refuse());
            }
            Ok(Some(c))
        })
    }

    fn take_lease(&mut self) -> Option<Lease> {
        if !self.sse {
            let next = self.lease();
            return Some(Box::new(std::mem::replace(&mut self.cur, next)));
        }
        if let Some(l) = self.done.pop_front() {
            return Some(Box::new(l));
        }
        if self.ended {
            let next = self.lease();
            return Some(Box::new(std::mem::replace(&mut self.cur, next)));
        }
        None
    }

    fn set_budget(&mut self, budget: Option<Budget>) {
        // Before any read: the current lease is still empty. The call's
        // person is the link's (m3: one key for bodies and results).
        if let Some(p) = budget.as_ref().and_then(Budget::person) {
            self.person = Arc::from(p);
        }
        self.cur = self.lease();
        self.budget = budget;
    }
}

/// I3 for another transport (Task 18: the aggregate's people sessions to
/// the Hub): `body` charged to `pool` as `person`'s, as the identity
/// transport charges a companion's ([`PoolCharge`]).
pub(crate) fn pool_charge(
    body: Box<dyn RtBody>,
    pool: &Pool,
    sse: bool,
    person: &str,
) -> Box<dyn RtBody> {
    let person: Arc<str> = Arc::from(person);
    Box::new(PoolCharge {
        body,
        pool: pool.clone(),
        sse,
        cur: pool.lease_for(Some(&person)),
        done: VecDeque::new(),
        mirror: SseMirror::default(),
        ended: false,
        busy: false,
        budget: None,
        person,
    })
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
    count: SseCount,
    over: bool,
    on_exceed: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// [`SseLimit`]'s count: the bytes of the current event and the line ends
/// in a row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SseCount {
    max: u64,
    cur: u64,
    /// Consecutive line ends seen (ignoring `\r`).
    nl: u32,
}

/// The length of `c`'s leading run with no `\n` or `\r`.
fn plain_run(c: &[u8]) -> usize {
    c.iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .unwrap_or(c.len())
}

impl SseCount {
    fn new(max: u64) -> SseCount {
        SseCount { max, cur: 0, nl: 0 }
    }

    /// One chunk: true once an event passes `max` (the stream's end).
    /// Byte for byte the loop it replaced (`add_bytewise`, the tests'
    /// oracle), with a run of bytes that are neither `\n` nor `\r` taken
    /// at once (CI 52336782773 sse_100x64k: the per-byte loop over every
    /// 64 KiB event). Such a run only resets the line ends and counts its
    /// bytes, and the count passes `max` inside the run exactly when it
    /// does at its end; past `max` nothing of the chunk is used.
    fn add(&mut self, c: &[u8]) -> bool {
        let mut rest = c;
        while let Some((&b, tail)) = rest.split_first() {
            if b != b'\n' && b != b'\r' {
                let (run, tail) = rest.split_at(plain_run(rest));
                rest = tail;
                self.nl = 0;
                let k = u64::try_from(run.len()).unwrap_or(u64::MAX);
                self.cur = self.cur.saturating_add(k);
                if self.cur > self.max {
                    return true;
                }
                continue;
            }
            rest = tail;
            if b == b'\n' {
                self.nl = self.nl.saturating_add(1);
                if self.nl >= 2 {
                    self.cur = 0;
                    continue;
                }
            }
            self.cur = self.cur.saturating_add(1);
            if self.cur > self.max {
                return true;
            }
        }
        false
    }

    /// The per-byte loop [`SseCount::add`] replaced (the tests' oracle).
    #[cfg(test)]
    fn add_bytewise(&mut self, c: &[u8]) -> bool {
        for &b in c {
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
                return true;
            }
        }
        false
    }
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
            if self.count.add(&c) {
                self.over = true;
                if let Some(f) = &self.on_exceed {
                    f();
                }
                return Err(too_large());
            }
            Ok(Some(c))
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::{BoxFuture, HttpError, Instant, RtBody, SseCount, SseMirror, Zeroizing};
    use crate::mcpsdk::sse::Parser;

    /// Random SSE-ish streams for the run-step twins: the mirror test's
    /// parts plus long values, values with a `\r` inside, `\r` line ends
    /// and colon-less fields.
    const RUN_PARTS: [&[u8]; 22] = [
        b"data:",
        b"data: x",
        b"data",
        b"id:",
        b"id: 7",
        b"retry:",
        b"retry: 9",
        b"event:",
        b"event: message",
        b": comment",
        b":",
        b" ",
        b"x",
        b"\r",
        b"\n",
        b"\r\n",
        b"data: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        b"data:  two spaces",
        b"data: a\rb\r",
        b"datadatadatadata",
        b"event: m\r",
        b"\n\n",
    ];

    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(self.0 >> 33).unwrap()
        }

        fn stream(&mut self) -> Vec<u8> {
            let mut s = Vec::new();
            for _ in 0..1 + self.next() % 40 {
                s.extend_from_slice(RUN_PARTS[self.next() % RUN_PARTS.len()]);
            }
            s
        }

        /// `s` cut at random points (empty chunks too).
        fn split<'a>(&mut self, s: &'a [u8]) -> Vec<&'a [u8]> {
            let mut out = Vec::new();
            let mut rest = s;
            while !rest.is_empty() {
                let k = (self.next() % 12).min(rest.len());
                let (a, b) = rest.split_at(k);
                out.push(a);
                rest = b;
            }
            out
        }
    }

    /// Each event end as (its bytes since the previous end, yielded),
    /// then the bytes after the last end: byte at a time through `feed`.
    fn ends_bytewise(s: &[u8]) -> (Vec<(usize, bool)>, usize) {
        let mut m = SseMirror::default();
        let (mut ends, mut run) = (Vec::new(), 0usize);
        for &b in s {
            run += 1;
            if let Some(y) = m.feed(b) {
                ends.push((run, y));
                run = 0;
            }
        }
        (ends, run)
    }

    /// The same through `step`, chunk after chunk (what `charge` grows).
    fn ends_scanned(chunks: &[&[u8]]) -> (Vec<(usize, bool)>, usize) {
        let mut m = SseMirror::default();
        let (mut ends, mut carry) = (Vec::new(), 0usize);
        for c in chunks {
            let mut rest = *c;
            while !rest.is_empty() {
                let before = rest.len();
                let (n, end) = m.step(&mut rest);
                assert_eq!(n, before - rest.len());
                carry += n;
                if let Some(y) = end {
                    ends.push((carry, y));
                    carry = 0;
                }
            }
        }
        (ends, carry)
    }

    /// The security review's case: a chunk of only blank lines (4096
    /// bytes, the client's largest read) is one end per byte. `step`
    /// hands them out one at a time, each after exactly its own byte, so
    /// `charge` grows and lets go of each before it looks for the next
    /// and keeps nothing per end. These 1-byte steps are the proof (a
    /// collect-then-charge `charge` would pass the pool part too).
    /// Through `PoolCharge` on a pool with room for one byte's weight the
    /// chunk passes and leaves the pool whole (every skipped event's bytes
    /// given back at its end); one byte under it is refused. Paused time:
    /// that refusal is a body with no budget, which waits `BUDGET_WAIT`.
    #[tokio::test(start_paused = true)]
    async fn blank_line_chunk_is_charged_one_end_at_a_time() {
        let chunk = vec![b'\n'; 4096];
        let mut m = SseMirror::default();
        let mut rest = &chunk[..];
        let mut ends = 0usize;
        while !rest.is_empty() {
            let before = rest.len();
            assert_eq!(m.step(&mut rest), (1, Some(false)));
            assert_eq!(rest.len(), before - 1);
            ends += 1;
        }
        assert_eq!(ends, 4096);

        let weight = crate::limits::RESULT_FACTOR;
        let pool = crate::limits::Pool::new(weight);
        let body: Box<dyn RtBody> = Box::new(Chunks(vec![chunk.clone()]));
        let mut b = super::pool_charge(body, &pool, true, "alice");
        let got = b.next_chunk(None).await.ok().flatten().unwrap();
        assert_eq!(&got[..], &chunk[..]);
        assert_eq!(pool.available(), usize::try_from(weight).unwrap());
        assert_eq!(pool.share_of("alice"), 0);
        // One more byte than that weight per event is refused: the
        // review's chunk is charged, never waved through.
        let small = crate::limits::Pool::new(weight - 1);
        let body: Box<dyn RtBody> = Box::new(Chunks(vec![b"\n".to_vec()]));
        let mut b = super::pool_charge(body, &small, true, "alice");
        assert!(b.next_chunk(None).await.is_err());
    }

    /// A body of fixed chunks.
    struct Chunks(Vec<Vec<u8>>);

    impl RtBody for Chunks {
        fn next_chunk(
            &mut self,
            _deadline: Option<Instant>,
        ) -> BoxFuture<'_, Result<Option<Zeroizing<Vec<u8>>>, HttpError>> {
            let c = (!self.0.is_empty()).then(|| Zeroizing::new(self.0.remove(0)));
            Box::pin(async move { Ok(c) })
        }
    }

    /// The run step: `step` over random chunk splits ends the same events,
    /// with the same yields and the same bytes per event, as `feed` byte
    /// at a time (`\r` / `\r\n` / `\n` ends across chunk boundaries and
    /// colon-less fields included), over 4000 streams of a fixed seed;
    /// and a stream fed whole.
    #[test]
    fn sse_mirror_scan_matches_feed_over_random_splits() {
        let mut r = Lcg(0x5eed_2828);
        let mut yields = 0usize;
        for _ in 0..4000 {
            let s = r.stream();
            let want = ends_bytewise(&s);
            assert_eq!(
                ends_scanned(&r.split(&s)),
                want,
                "{:?}",
                String::from_utf8_lossy(&s)
            );
            assert_eq!(ends_scanned(&[&s]), want);
            yields += want.0.iter().filter(|e| e.1).count();
        }
        assert!(yields > 2000, "{yields}");
        // The hard cases named in the ruling, fixed.
        for chunks in [
            &[&b"data: x\r"[..], b"\n\r", b"\n"][..],
            &[b"data: x\r\n", b"\r\n"],
            &[b"data: xx", b"x\n", b"\n"],
            &[b"data", b"\n", b"\n"],
            &[b"datax: y\n\n"],
            &[b"data: ", b" y\r\r", b"\n\n"],
        ] {
            let whole: Vec<u8> = chunks.concat();
            assert_eq!(ends_scanned(chunks), ends_bytewise(&whole), "{chunks:?}");
        }
    }

    /// SseCount's run step refuses exactly the chunk the per-byte loop
    /// refuses, and leaves the same count after every chunk before it
    /// (`\r` at a chunk's end and `\r\n` split across chunks included),
    /// over 4000 streams of a fixed seed and caps 0..48.
    #[test]
    fn sse_count_add_matches_bytewise_over_random_splits() {
        let mut r = Lcg(0x5eed_3939);
        let mut refused = 0usize;
        for _ in 0..4000 {
            let s = r.stream();
            let max = u64::try_from(r.next() % 48).unwrap();
            let (mut a, mut b) = (SseCount::new(max), SseCount::new(max));
            for c in r.split(&s) {
                let (x, y) = (a.add(c), b.add_bytewise(c));
                assert_eq!(x, y, "max {max} {:?}", String::from_utf8_lossy(&s));
                if x {
                    refused += 1;
                    break;
                }
                assert_eq!(a, b);
            }
        }
        assert!(refused > 500, "{refused}");
        for (max, chunks) in [
            (3u64, &[&b"ab\r"[..], b"\n", b"\n", b"abc"][..]),
            (3, &[b"ab\r", b"\nx"]),
            (2, &[b"a\r", b"\n\r\n", b"ab"]),
            (4, &[b"abcd", b"\r"]),
        ] {
            let (mut a, mut b) = (SseCount::new(max), SseCount::new(max));
            for c in chunks {
                let (x, y) = (a.add(c), b.add_bytewise(c));
                assert_eq!(x, y, "{max} {chunks:?}");
                if x {
                    break;
                }
                assert_eq!(a, b);
            }
        }
    }

    /// I3 n1: the pool's event boundaries are the client parser's. Fed the
    /// same bytes one at a time, the mirror says "an event is yielded"
    /// exactly where `sse::Parser` yields one (comments, value-less
    /// fields, `\r` endings, field-less lines and repeated blank lines
    /// included), over 4000 random streams of a fixed seed.
    #[test]
    fn sse_mirror_yields_where_the_parser_does() {
        const PARTS: [&[u8]; 16] = [
            b"data:",
            b"data: x",
            b"data",
            b"id:",
            b"id: 7",
            b"retry:",
            b"retry: 9",
            b"event:",
            b"event: message",
            b": comment",
            b":",
            b" ",
            b"x",
            b"\r",
            b"\n",
            b"\r\n",
        ];
        let mut seed: u64 = 0x5eed_1717;
        let mut next = || {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(seed >> 33).unwrap()
        };
        let mut yields = 0usize;
        for _ in 0..4000 {
            let mut p = Parser::new(1 << 20);
            let mut m = SseMirror::default();
            let n = 1 + next() % 40;
            for _ in 0..n {
                for &b in PARTS[next() % PARTS.len()] {
                    let parser = p.push(&[b]).into_iter().filter(|e| e.is_ok()).count();
                    let mirror = usize::from(m.feed(b) == Some(true));
                    assert_eq!(parser, mirror);
                    yields += mirror;
                }
            }
        }
        assert!(yields > 500, "{yields}");
    }
}
