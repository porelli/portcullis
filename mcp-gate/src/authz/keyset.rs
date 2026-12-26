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
    /// Unit tests: the verifies that found the lock free just before the
    /// signature check.
    #[cfg(test)]
    unlocked_verifies: std::sync::atomic::AtomicUsize,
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

    /// `find` and `stale` under the lock: the set held now (an `Arc`, so
    /// the verify runs without the lock, as Go's `find` returns before
    /// `jws.Verify`) and whether it is stale.
    fn snapshot(&self) -> (Arc<jose::KeySet>, bool) {
        let st = self.lock();
        let stale = st.fetched && self.since(st.ok).is_some_and(|d| d >= KEY_MAX_AGE);
        (st.keys.clone(), stale)
    }

    /// The key's verdict when the set holds one for the token (and, with
    /// `fresh_only`, the set isn't stale).
    fn try_known(&self, jws: &jose::Jws, fresh_only: bool) -> Option<Result<Vec<u8>, String>> {
        let (keys, stale) = self.snapshot();
        let key = keys.find(jws.kid(), jws.alg())?;
        if fresh_only && stale {
            return None;
        }
        #[cfg(test)]
        if self.state.try_lock().is_ok() {
            self.unlocked_verifies
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Some(jose::verify_key(jws, key))
    }
}

/// The fetch task's end, on every exit (a panic or an abort included):
/// the result applied (none = the fetch never finished: a failed fetch),
/// the flight cleared, its waiters woken, a failure logged. Without it a
/// panicking fetch would leave `flight` set for ever: no fetch again and
/// a stale set verifying (fail open).
struct Flight {
    inner: Arc<Inner>,
    tx: watch::Sender<bool>,
    res: Option<Result<jose::KeySet, String>>,
}

/// The failure text of a fetch that never returned.
const ERR_FETCH_ABORTED: &str = "the JWKS fetch did not finish (panicked or cancelled)";

impl Drop for Flight {
    fn drop(&mut self) {
        let res = self
            .res
            .take()
            .unwrap_or_else(|| Err(ERR_FETCH_ABORTED.to_string()));
        let err = {
            let mut st = self.inner.lock();
            let err = match res {
                Ok(keys) => {
                    // The fetched set replaces the old one: keys no longer
                    // published are dropped.
                    st.keys = Arc::new(keys);
                    st.fetched = true;
                    st.ok = Some((self.inner.clock)());
                    None
                }
                Err(e) => Some(e),
            };
            st.flight = None;
            err
        };
        // send_replace: no receiver left is fine.
        self.tx.send_replace(true);
        if let Some(e) = err {
            // Never a token in here: only the JWKS endpoint's answer.
            (self.inner.log)(&format!("mcp-gate: JWKS fetch failed: {e}"));
        }
    }
}

impl KeySet {
    /// The key set of the JWKS at `url`, fetched with `fetch`, throttled
    /// on `clock`, its fetch failures logged to `log` (the gate passes
    /// the standard logger, `gocompat::log::printf`).
    pub fn new(url: &str, fetch: Arc<dyn Fetch>, clock: Clock, log: Log) -> KeySet {
        KeySet {
            inner: Arc::new(Inner {
                url: url.to_string(),
                fetch,
                clock,
                log,
                state: Mutex::new(State::default()),
                #[cfg(test)]
                unlocked_verifies: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }

    /// `refresh`: the fetch, then the state; runs on its own task so a
    /// cancelled request never cancels the fetch others wait on.
    fn start_refresh(&self, tx: watch::Sender<bool>) {
        let mut flight = Flight {
            inner: self.inner.clone(),
            tx,
            res: None,
        };
        tokio::spawn(async move {
            let inner = flight.inner.clone();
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
            flight.res = Some(res);
            drop(flight);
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
            // Backstop: `Flight::drop` clears `flight` before it signals,
            // so a flight whose sender is gone without that means its end
            // never ran (a panic inside it). Treat it as a failed fetch
            // that cleared the flight (the throttle still applies), never
            // as a fetch to wait on for ever.
            if rx.has_changed().is_ok() {
                return Slot::Wait(rx.clone());
            }
            st.flight = None;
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

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    struct Fixed(Vec<u8>);

    impl Fetch for Fixed {
        fn get<'a>(
            &'a self,
            _url: &'a str,
            _accept: &'a str,
            _limit: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Answer, String>> + Send + 'a>> {
            Box::pin(async move {
                Ok(Answer {
                    status: 200,
                    body: Ok(self.0.clone()),
                })
            })
        }
    }

    /// jws.json's set and its `rs256_r1` / `es256_e1`-style tokens.
    fn fixture() -> (Vec<u8>, Vec<String>) {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/oracle/jws.json");
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let jwks = v["jwks"][0]["text"].as_str().unwrap().as_bytes().to_vec();
        let toks = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["verify"].get("payload").is_some())
            .map(|c| c["token"].as_str().unwrap().to_string())
            .collect();
        (jwks, toks)
    }

    /// The signature check runs with the key set's lock free (Go's `find`
    /// unlocks before `jws.Verify`): every verify, from many tasks at
    /// once, found the lock free just before it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn verify_runs_without_the_lock() {
        let (jwks, toks) = fixture();
        assert!(toks.len() > 10);
        let ks = KeySet::new(
            "http://jwks.test/certs",
            Arc::new(Fixed(jwks)),
            Arc::new(Instant::now),
            Arc::new(|_: &str| {}),
        );
        // The first verify loads the set.
        assert!(ks.verify(&toks[0]).await.is_ok());
        let before = ks
            .inner
            .unlocked_verifies
            .load(std::sync::atomic::Ordering::SeqCst);
        assert!(before >= 1);
        let mut tasks = Vec::new();
        for t in toks.iter().take(8) {
            let (ks, t) = (ks.clone(), t.clone());
            tasks.push(tokio::spawn(async move {
                for _ in 0..4 {
                    assert!(ks.verify(&t).await.is_ok());
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        // try_lock can lose to another task's snapshot: most, never none,
        // and a held lock would make it 0.
        let after = ks
            .inner
            .unlocked_verifies
            .load(std::sync::atomic::Ordering::SeqCst);
        assert!(after > before, "{before} → {after}");
        // Single-threaded, every verify found it free.
        let one = ks
            .inner
            .unlocked_verifies
            .load(std::sync::atomic::Ordering::SeqCst);
        assert!(ks.verify(&toks[1]).await.is_ok());
        assert_eq!(
            ks.inner
                .unlocked_verifies
                .load(std::sync::atomic::Ordering::SeqCst),
            one + 1
        );
    }

    /// A flight left behind with its sender gone (a fetch end that never
    /// ran) is cleared by the next caller, which fetches: the set never
    /// freezes waiting on a dead channel.
    #[tokio::test]
    async fn closed_flight_is_cleared() {
        let (jwks, toks) = fixture();
        let ks = KeySet::new(
            "http://jwks.test/certs",
            Arc::new(Fixed(jwks)),
            Arc::new(Instant::now),
            Arc::new(|_: &str| {}),
        );
        {
            let (tx, rx) = watch::channel(false);
            drop(tx);
            ks.inner.lock().flight = Some(rx);
        }
        assert!(ks.verify(&toks[0]).await.is_ok());
        assert!(ks.inner.lock().flight.is_none());
        assert!(ks.inner.lock().fetched);
    }
}
