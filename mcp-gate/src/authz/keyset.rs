//! The realm's JWKS as the gate's `oidc.KeySet` (keyset.go): never more
//! fetches than the throttle allows (60 s between attempts once a fetch
//! succeeded, 5 s before), one fetch in flight gate-wide (the others wait
//! for it), a re-fetch before verifying once the last success is 10 min
//! old, the fetched set replacing the old one (a key no longer published
//! stops verifying) and a failed fetch keeping it. The fetch: GET with
//! `Accept: application/json`, no redirect, 200 only, at most 1 MiB, 10 s.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use gocompat::http::client::{self as goclient, Body, Client, ClientConfig, ClientError, Request};
use gocompat::http::Header;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::jose;

/// `refreshEvery`: the throttle once a fetch succeeded.
pub const REFRESH_EVERY: Duration = Duration::from_secs(60);
/// `refreshEmpty`: the throttle before the first success.
pub const REFRESH_EMPTY: Duration = Duration::from_secs(5);
/// `keyMaxAge`: a known kid is re-fetched before verifying past this.
pub const KEY_MAX_AGE: Duration = Duration::from_secs(600);
/// `jwksMaxBytes`.
pub const JWKS_MAX_BYTES: usize = 1 << 20;
/// `jwksTimeout`: the fetch's whole budget.
pub const JWKS_TIMEOUT: Duration = Duration::from_secs(10);

/// The JWKS endpoint's answer: the status and the body read up to the
/// limit (or the read's error text).
pub struct Answer {
    pub status: u16,
    pub body: Result<Vec<u8>, String>,
}

/// The fetcher: `Client.Do` of a GET (redirects never followed) and the
/// body read through `io.LimitReader(limit)`. `Err` is Go's error text.
pub trait Fetch: Send + Sync + 'static {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, String>> + Send + 'a>>;
}

/// `fetch` past `Client.Do`: the status, the size bound and the set.
pub fn answer_to_keys(status: u16, body: &[u8]) -> Result<jose::KeySet, String> {
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    if body.len() > JWKS_MAX_BYTES {
        return Err("key set too large".into());
    }
    jose::parse_jwks(body).map_err(|_| "not a JWK set".to_string())
}

/// The gate's own fetcher (`jwksClient(nil)`): no proxy, 5 s dials, the
/// response headers within 10 s, two idle connections, 10 s in all.
struct HttpFetch {
    client: Client,
}

/// The gate's JWKS fetcher.
pub fn http_fetch() -> Arc<dyn Fetch> {
    Arc::new(HttpFetch {
        client: Client::new(ClientConfig {
            name: "mcp-gate",
            service: "Keycloak",
            dial_timeout: Duration::from_secs(5),
            // net.Dialer's KeepAlive 0 = 15 s.
            keep_alive: Duration::from_secs(15),
            disable_compression: false,
            max_idle_conns: 2,
            max_idle_conns_per_host: 2,
            idle_conn_timeout: Duration::from_secs(90),
            response_header_timeout: Some(JWKS_TIMEOUT),
        }),
    })
}

impl HttpFetch {
    async fn fetch(&self, url: &str, accept: &str, limit: usize) -> Result<Answer, String> {
        let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
        // The context's deadline comes first (it is made before
        // Client.Do adds Client.Timeout's): its plain texts.
        let deadline = Instant::now().checked_add(JWKS_TIMEOUT);
        let u = gocompat::url::parse(url.as_bytes())?;
        let mut header = Header::new();
        header.set(b"Accept", accept.as_bytes());
        let req = Request {
            method: "GET",
            host: u.host.clone(),
            url: u.clone(),
            header,
            secret_header: vec![],
            body: Body::None,
        };
        let mut resp = match self.client.send(req, deadline).await {
            Ok(r) => r,
            Err(ClientError::Deadline) => {
                return Err(text(goclient::url_error(
                    "GET",
                    &u,
                    b"context deadline exceeded",
                )))
            }
            Err(ClientError::Text(t)) => return Err(text(t)),
        };
        let status = resp.status;
        if status != 200 {
            return Ok(Answer {
                status,
                body: Ok(Vec::new()),
            });
        }
        let mut body = Vec::new();
        while body.len() < limit {
            match resp.body.next_chunk(deadline).await {
                Ok(Some(c)) => {
                    let room = limit.saturating_sub(body.len());
                    body.extend_from_slice(c.get(..room.min(c.len())).unwrap_or_default());
                }
                Ok(None) => break,
                Err(e) => {
                    return Ok(Answer {
                        status,
                        body: Err(text(e.text())),
                    })
                }
            }
        }
        Ok(Answer {
            status,
            body: Ok(body),
        })
    }
}

impl Fetch for HttpFetch {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, String>> + Send + 'a>> {
        Box::pin(self.fetch(url, accept, limit))
    }
}

/// A refusal of `VerifySignature` (never a token or key in it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyError(String);

impl VerifyError {
    /// Go's `err.Error()`.
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;
type Log = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Default)]
struct State {
    keys: Arc<jose::KeySet>,
    /// A fetch succeeded once.
    fetched: bool,
    /// The last fetch attempt.
    last: Option<Instant>,
    /// The last successful fetch.
    ok: Option<Instant>,
    /// The fetch in flight: true once it ended.
    flight: Option<watch::Receiver<bool>>,
}

struct Inner {
    url: String,
    fetch: Arc<dyn Fetch>,
    clock: Clock,
    log: Log,
    state: Mutex<State>,
}

/// The gate's JWKS key set.
#[derive(Clone)]
pub struct KeySet {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for KeySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeySet")
            .field("url", &self.inner.url)
            .finish_non_exhaustive()
    }
}

enum Slot {
    Mine(watch::Receiver<bool>),
    Wait(watch::Receiver<bool>),
    Throttled,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A poisoned lock still holds a consistent State (every write is
        // a plain assignment).
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn since(&self, t: Option<Instant>) -> Option<Duration> {
        t.map(|t| (self.clock)().saturating_duration_since(t))
    }

    /// `find` and `stale` together: the key's verdict when found fresh.
    fn try_known(&self, jws: &jose::Jws, fresh_only: bool) -> Option<Result<Vec<u8>, String>> {
        let st = self.lock();
        let key = st.keys.find(jws.kid(), jws.alg())?;
        if fresh_only && st.fetched && self.since(st.ok).is_some_and(|d| d >= KEY_MAX_AGE) {
            return None;
        }
        Some(jose::verify_key(jws, key))
    }
}

impl KeySet {
    /// The key set of the JWKS at `url`, fetched with `fetch`, throttled
    /// on `clock`.
    pub fn new(url: &str, fetch: Arc<dyn Fetch>, clock: Clock) -> KeySet {
        KeySet {
            inner: Arc::new(Inner {
                url: url.to_string(),
                fetch,
                clock,
                log: Arc::new(gocompat::log::printf),
                state: Mutex::new(State::default()),
            }),
        }
    }

    /// The log line sink (default: the standard logger).
    #[must_use]
    pub fn with_log(self, log: Log) -> KeySet {
        let i = &self.inner;
        KeySet {
            inner: Arc::new(Inner {
                url: i.url.clone(),
                fetch: i.fetch.clone(),
                clock: i.clock.clone(),
                log,
                state: Mutex::new(State::default()),
            }),
        }
    }

    /// `refresh`: the fetch, then the state; runs on its own task so a
    /// cancelled request never cancels the fetch others wait on.
    fn start_refresh(&self, tx: watch::Sender<bool>) {
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let res = match inner
                .fetch
                .get(
                    &inner.url,
                    "application/json",
                    JWKS_MAX_BYTES.saturating_add(1),
                )
                .await
            {
                Ok(a) => match a.body {
                    Ok(b) => answer_to_keys(a.status, &b),
                    // A body error comes after the status check.
                    Err(e) if a.status == 200 => Err(e),
                    Err(_) => answer_to_keys(a.status, &[]),
                },
                Err(e) => Err(e),
            };
            let err = {
                let mut st = inner.lock();
                let err = match res {
                    Ok(keys) => {
                        st.keys = Arc::new(keys);
                        st.fetched = true;
                        st.ok = Some((inner.clock)());
                        None
                    }
                    Err(e) => Some(e),
                };
                st.flight = None;
                err
            };
            // send_replace: no receiver left is fine.
            tx.send_replace(true);
            if let Some(e) = err {
                // Never a token in here: only the JWKS endpoint's answer.
                (inner.log)(&format!("mcp-gate: JWKS fetch failed: {e}"));
            }
        });
    }

    /// `VerifySignature`: the payload of a token signed by a published
    /// key, or the refusal.
    pub async fn verify(&self, token: &str) -> Result<Vec<u8>, VerifyError> {
        let jws = jose::parse_compact(token.as_bytes())
            .map_err(|_| VerifyError("malformed or disallowed signature".into()))?;
        if jws.kid().is_empty() {
            return Err(VerifyError("no kid".into()));
        }
        if let Some(r) = self.inner.try_known(&jws, true) {
            return r.map_err(VerifyError);
        }
        let wait = match self.slot() {
            Slot::Mine(rx) | Slot::Wait(rx) => Some(rx),
            Slot::Throttled => None,
        };
        if let Some(mut rx) = wait {
            // A dropped sender also means the fetch ended.
            let _ = rx.wait_for(|done| *done).await;
        }
        match self.inner.try_known(&jws, false) {
            Some(r) => r.map_err(VerifyError),
            None => Err(VerifyError(jose::ERR_UNKNOWN_KID.into())),
        }
    }

    /// `refreshSlot`, starting the fetch when the slot is ours.
    fn slot(&self) -> Slot {
        let inner = &self.inner;
        let mut st = inner.lock();
        if let Some(rx) = &st.flight {
            return Slot::Wait(rx.clone());
        }
        let every = if st.fetched {
            REFRESH_EVERY
        } else {
            REFRESH_EMPTY
        };
        if inner.since(st.last).is_some_and(|d| d < every) {
            return Slot::Throttled;
        }
        st.last = Some((inner.clock)());
        let (tx, rx) = watch::channel(false);
        st.flight = Some(rx.clone());
        drop(st);
        self.start_refresh(tx);
        Slot::Mine(rx)
    }
}
