//! Vault's CRLs (group-gate.py ~3092–3530): `parse_crl` (src/x509.rs),
//! `CrlRefused`, `verify_crl`, `CrlSource`, `CrlCache` (with its order
//! state file), `crl_coverage_problems`, `warn_crl_coverage`, and the CRL /
//! revoked-file gauges of `/metrics`.
//!
//! Every function that reads the clock takes `now` (unix seconds). The
//! fetch runs on its own task: a request only ever reads the last applied
//! state (a short read lock), never waits on the network.
//!
//! **A fetched CRL counts** (PR #165) only when it came without a redirect,
//! a configured CA issued AND signed it, it is its list's kind, it isn't
//! older than the last one its list accepted from that CA (also across
//! restarts: the order state file) and no other list of its kind is bound
//! to that CA. Readiness is per CA (`ready_for`).
//!
//! **Fetch (recorded in PORTING.md):** like Python's
//! `_CRL_OPENER.open(url, timeout=5)` (no redirect is ever followed: a 3xx
//! is a failed fetch) this times out each socket operation after 5 s and,
//! like `resp.read(16 MiB)`, parses at most 16 MiB. A failure urllib shares
//! keeps the last good list, as Python; a failure only this gate has
//! (`FetchError::RustOnly`: an answer hyper refuses and http.client accepts,
//! the 60 s cap, a signature algorithm ring lacks, …) makes every CA not
//! ready until that list is read again — Python would hold a newer list by
//! then. Config refuses proxy variables. Every answer hyper reads is re-read
//! by `pyhttp` (http.client's `begin()` / `read()` over the same bytes): one
//! urllib refuses never loads, one it reads differently is Rust-only
//! (`agree`).

use crate::certs::{CaFiles, CaPaths, RevokedFile};
use crate::metrics::{CrlGauges, Gauges, Metrics};
use crate::paths::{py_unquote, DecodeErrors};
use crate::policy::{py_os_error, py_os_error_name};
use crate::pyfmt::{py_float_repr, py_repr_opt, py_repr_str};
pub use crate::pyhttp::{http_client_read, PyRead};
use crate::pyhttp::{py_body, py_head, PyHead, PyStep};
use crate::pyjson::{
    py_decode_utf8, py_json_loads_with_constants, JsonError, PyMap, PyValue,
    DEPTH_INVALID_UNSUPPORTED, DEPTH_UNSUPPORTED, INT_MAX_STR_DIGITS,
};
use crate::pynum::{py_int, PyInt};
use crate::x509::{crl_key_id, parse_crl, Cert, CrlInfo, CrlSignature, PyExc, PyName, Serial};
use num_bigint::BigUint;
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

/// `CRL_STALE_GRACE`: a list counts until an hour past its nextUpdate.
pub const CRL_STALE_GRACE: f64 = 3600.0;
/// `urlopen(..., timeout=5)`.
pub const CRL_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// `resp.read(16 * 1024 * 1024)`.
pub const CRL_BODY_MAX: usize = 16 * 1024 * 1024;
/// `CRL_STATE_FILE`'s default (`GATE_CRL_STATE_FILE`).
pub const CRL_STATE_FILE_DEFAULT: &str = "/data/crl-order.json";
/// `_load_state` reads at most this much of the state file.
const STATE_READ_MAX: u64 = 1024 * 1024;

/// A CA key id: sha256 of the CA's SubjectPublicKeyInfo (`_key_id`).
pub type KeyId = [u8; 32];

/// One CRL URL's last good state (`CrlSource`'s attributes).
#[derive(Debug, Clone)]
pub struct SourceState {
    /// The last good CRL's issuer (`self.issuer`; never from the state file).
    pub issuer: Option<PyName>,
    /// Its `rfc4514_string()`, for messages (also from the state file); "?".
    pub issuer_text: String,
    pub serials: Arc<HashSet<Serial>>,
    pub last_error: Option<String>,
    /// The last good fetch (0 = never).
    pub last_success: f64,
    /// The CRL's own nextUpdate.
    pub next_update: Option<f64>,
    /// The last good CRL's CRL Number.
    pub number: Option<BigUint>,
    /// ... and thisUpdate.
    pub this_update: Option<f64>,
    /// `_key_id` of the CA that verified it.
    pub ca_key: Option<KeyId>,
    /// A fetch failed where Python would have read the list
    /// (`FetchError::RustOnly`) since the last good one: no CA is ready
    /// until this list is read again (Rust-only state).
    pub rust_only_failure: bool,
}

impl Default for SourceState {
    fn default() -> SourceState {
        SourceState {
            issuer: None,
            issuer_text: "?".to_string(),
            serials: Arc::default(),
            last_error: None,
            last_success: 0.0,
            next_update: None,
            number: None,
            this_update: None,
            ca_key: None,
            rust_only_failure: false,
        }
    }
}

impl SourceState {
    /// `_fresh(src, now)`: read, and not past its nextUpdate plus
    /// CRL_STALE_GRACE; a list without nextUpdate never is.
    fn fresh(&self, now: f64) -> bool {
        self.last_success > 0.0 && self.next_update.is_some_and(|n| now <= n + CRL_STALE_GRACE)
    }
}

/// A CRL URL and whether it is a GATE_DELTA_CRL_URLS entry.
#[derive(Debug, Clone)]
pub struct Source {
    pub url: String,
    pub delta: bool,
}

impl Source {
    /// `state_key`: `"delta <url>"` / `"full <url>"`.
    pub fn state_key(&self) -> String {
        format!("{} {}", if self.delta { "delta" } else { "full" }, self.url)
    }

    fn kind(&self) -> &'static str {
        if self.delta {
            "delta"
        } else {
            "full"
        }
    }
}

/// The order state file (`state_file`, `_saved`, `_save_error`).
#[derive(Debug, Default)]
struct OrderFile {
    path: Option<String>,
    saved: String,
    save_error: Option<String>,
}

/// `CrlCache`: every delta CRL first, then every full CRL (a full rebuild
/// between the two fetches can only move a serial from the delta into the
/// full list, never out of both).
#[derive(Debug)]
pub struct CrlCache {
    sources: Vec<Source>,
    interval: f64,
    state: RwLock<Vec<SourceState>>,
    order: Mutex<OrderFile>,
    /// Per socket operation, whole fetch.
    limits: (Duration, Duration),
    resolver: Resolver,
}

/// The future a `Resolver` returns.
pub type ResolveFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = std::io::Result<Vec<std::net::SocketAddr>>> + Send>,
>;

/// getaddrinfo(host, port, 0, SOCK_STREAM): the addresses in its order.
/// `Resolver::system()` in the gate; tests inject their own.
#[derive(Clone)]
pub struct Resolver(std::sync::Arc<dyn Fn(String, u16) -> ResolveFuture + Send + Sync>);

impl Resolver {
    /// The system's getaddrinfo (tokio's `lookup_host`, on a blocking thread).
    pub fn system() -> Resolver {
        Resolver::new(|host, port| {
            Box::pin(async move {
                Ok(tokio::net::lookup_host((host.as_str(), port))
                    .await?
                    .collect())
            })
        })
    }

    pub fn new(f: impl Fn(String, u16) -> ResolveFuture + Send + Sync + 'static) -> Resolver {
        Resolver(std::sync::Arc::new(f))
    }

    fn resolve(&self, host: &str, port: u16) -> ResolveFuture {
        (self.0)(host.to_string(), port)
    }
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Resolver")
    }
}

/// The CA files a refresh checks CRLs against (`ca_certificate` of
/// GATE_YUBIKEY_CA_FILE / GATE_BROWSER_CA_FILE).
#[derive(Clone, Copy)]
pub struct Cas<'a> {
    pub cas: &'a CaFiles,
    pub paths: &'a CaPaths,
}

impl Cas<'_> {
    /// `ca_certificate(path)` for both files, in that order.
    fn both(&self, log: &mut dyn FnMut(String)) -> [Option<Arc<Cert>>; 2] {
        [
            self.cas.ca_certificate(&self.paths.yubikey, log),
            self.cas.ca_certificate(&self.paths.browser, log),
        ]
    }
}

/// What a fetched CRL that passed every check gives its list.
struct Accepted {
    serials: HashSet<Serial>,
    next_update: Option<f64>,
    issuer: PyName,
    issuer_text: String,
    number: Option<BigUint>,
    this_update: f64,
    ca_key: KeyId,
}

/// A refusal (`CrlRefused`): urllib's fetch went through, Python refuses
/// the list the same way (shared).
fn refused(msg: String) -> FetchError {
    FetchError::Shared(format!("CrlRefused: {msg}"))
}

/// An exception of the CRL's parse: shared, unless it is this port's own
/// refusal of what Python reads (`Unsupported`).
fn exc(e: PyExc) -> FetchError {
    if e.kind == "Unsupported" {
        FetchError::RustOnly(e.to_string())
    } else {
        FetchError::Shared(e.to_string())
    }
}

/// `str(int)` raises past 4300 digits (Python's limit); such a number is
/// never one this port keeps (Python would fail on it later).
fn number_text(n: &BigUint) -> Result<String, FetchError> {
    let text = n.to_string();
    if text.len() > INT_MAX_STR_DIGITS {
        return Err(FetchError::RustOnly(format!(
            "ValueError: a CRL number of more than {INT_MAX_STR_DIGITS} digits"
        )));
    }
    Ok(text)
}

/// `verify_crl(crl, delta)`: the configured CA certificate whose subject
/// is the CRL's issuer AND whose key verifies its signature; the list's
/// kind must match. Returns the CA and the CRL's extensions.
fn verify_crl(
    info: &CrlInfo,
    delta: bool,
    cas: Cas<'_>,
    log: &mut dyn FnMut(String),
) -> Result<(Arc<Cert>, crate::x509::CrlExts, PyName), FetchError> {
    let exts = info.extensions().map_err(exc)?;
    if delta && exts.delta_base.is_none() {
        return Err(refused(
            "not a delta CRL (no Delta CRL Indicator)".to_string(),
        ));
    }
    if !delta && exts.delta_base.is_some() {
        return Err(refused(
            "a delta CRL where a full CRL is expected".to_string(),
        ));
    }
    let issuer = info.issuer.clone().map_err(exc)?;
    let mut named = false;
    for ca in cas.both(log).into_iter().flatten() {
        match ca.subject() {
            Ok(subject) if *subject == issuer => {}
            _ => continue,
        }
        named = true;
        match info.signature_by(&ca) {
            CrlSignature::Valid => return Ok((ca, exts, issuer)),
            CrlSignature::Invalid => {}
            // Python may verify it with this CA: unknown here.
            CrlSignature::Unsupported => {
                return Err(FetchError::RustOnly(format!(
                    "CrlRefused: this gate can't verify a signature of the CA {} (its key or algorithm)",
                    py_repr_str(&issuer.rfc4514_string())
                )))
            }
        }
    }
    let text = py_repr_str(&issuer.rfc4514_string());
    if named {
        return Err(refused(format!(
            "signature doesn't verify with the CA {text}"
        )));
    }
    Err(refused(format!("issuer {text} is not a configured CA")))
}

impl CrlCache {
    /// `CrlCache(urls, interval, delta_urls)` (no state file: the order is
    /// kept in memory only); the interval is at least 1 s.
    pub fn new(urls: &[String], interval: f64, delta_urls: &[String]) -> CrlCache {
        let sources: Vec<Source> = delta_urls
            .iter()
            .map(|u| Source {
                url: u.clone(),
                delta: true,
            })
            .chain(urls.iter().map(|u| Source {
                url: u.clone(),
                delta: false,
            }))
            .collect();
        let state = vec![SourceState::default(); sources.len()];
        let cache = CrlCache {
            sources,
            interval: interval.max(1.0),
            state: RwLock::new(state),
            order: Mutex::new(OrderFile::default()),
            limits: (CRL_FETCH_TIMEOUT, CRL_FETCH_TOTAL),
            resolver: Resolver::system(),
        };
        let doc = cache.state_doc();
        cache.order_file().saved = doc;
        cache
    }

    /// `CrlCache(urls, interval, delta_urls, state_file=...)`: "" = in
    /// memory only. The state is loaded now (`_load_state`; its WARNING
    /// logged). Err: Python dies at import (an exception `_load_state`
    /// doesn't catch) or the document is one Python reads and this gate
    /// can't hold — the gate refuses to start (fail closed).
    pub fn with_state_file(
        urls: &[String],
        interval: f64,
        delta_urls: &[String],
        state_file: &str,
        log: &mut dyn FnMut(String),
    ) -> Result<CrlCache, String> {
        let cache = CrlCache::new(urls, interval, delta_urls);
        if !state_file.is_empty() {
            cache.order_file().path = Some(state_file.to_string());
            cache.load_state(state_file, log)?;
        }
        Ok(cache)
    }

    /// The same cache with every list's state replaced by `states` (in
    /// source order; extra entries are ignored). For the request replay,
    /// which rebuilds a recorded cache: never called by the gate. Only with
    /// the `test-hooks` feature (the tests' own dev-dependency; a release
    /// build refuses it, see lib.rs).
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn with_states(self, states: Vec<SourceState>) -> CrlCache {
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            for (slot, s) in state.iter_mut().zip(states) {
                *slot = s;
            }
        }
        self
    }

    /// The same cache with other fetch limits (tests).
    pub fn with_fetch_limits(mut self, per_op: Duration, total: Duration) -> CrlCache {
        self.limits = (per_op, total);
        self
    }

    /// The same cache with another resolver (tests).
    pub fn with_resolver(mut self, resolver: Resolver) -> CrlCache {
        self.resolver = resolver;
        self
    }

    /// `CRL_CACHE`: None when no list is configured.
    pub fn from_config(
        urls: &[String],
        interval: f64,
        delta_urls: &[String],
        state_file: &str,
        log: &mut dyn FnMut(String),
    ) -> Result<Option<CrlCache>, String> {
        if urls.is_empty() && delta_urls.is_empty() {
            Ok(None)
        } else {
            CrlCache::with_state_file(urls, interval, delta_urls, state_file, log).map(Some)
        }
    }

    fn order_file(&self) -> std::sync::MutexGuard<'_, OrderFile> {
        self.order.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn interval(&self) -> f64 {
        self.interval
    }

    pub fn sources(&self) -> &[Source] {
        &self.sources
    }

    /// A copy of every source's state, in source order.
    pub fn states(&self) -> Vec<SourceState> {
        self.state.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// `ready`: every list read and none stale (diagnostic; the decision is
    /// `ready_for`); Rust-only: and no list's last fetch failed where
    /// Python would have read it.
    pub fn ready(&self, now: f64) -> bool {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        !state.is_empty() && state.iter().all(|s| !s.rust_only_failure && s.fresh(now))
    }

    /// `ready_for(ca)`: the certificates CA `ca` issued may count — a full
    /// list AND a delta list issued and signed by this CA (its current
    /// key) are accepted, and every accepted list of it is fresh. No CA:
    /// false. Rust-only: a CA whose key this gate doesn't read for CRLs is
    /// never ready, and no CA is while any list's last fetch failed where
    /// Python would have read it.
    pub fn ready_for(&self, ca: Option<&Cert>, now: f64) -> bool {
        let Some(ca) = ca else {
            return false;
        };
        let (Some(key), Ok(subject)) = (crl_key_id(ca), ca.subject()) else {
            return false;
        };
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if state.iter().any(|s| s.rust_only_failure) {
            return false;
        }
        let own: Vec<(&Source, &SourceState)> = self
            .sources
            .iter()
            .zip(state.iter())
            .filter(|(_, s)| {
                s.last_success > 0.0 && s.ca_key == Some(key) && s.issuer.as_ref() == Some(subject)
            })
            .collect();
        own.iter().any(|(src, _)| !src.delta)
            && own.iter().any(|(src, _)| src.delta)
            && own.iter().all(|(_, s)| s.fresh(now))
    }

    /// `serials`: the union of every list.
    pub fn serials(&self) -> HashSet<Serial> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut out = HashSet::new();
        for s in state.iter() {
            out.extend(s.serials.iter().cloned());
        }
        out
    }

    /// `last_success`: the oldest good fetch.
    pub fn last_success(&self) -> f64 {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state
            .iter()
            .map(|s| s.last_success)
            .reduce(f64::min)
            .unwrap_or_default()
    }

    /// `next_update`: the earliest nextUpdate (a 0 one is ignored, as
    /// Python's truthiness test does), or None.
    pub fn next_update(&self) -> Option<f64> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state
            .iter()
            .filter_map(|s| s.next_update)
            .filter(|n| *n != 0.0)
            .reduce(f64::min)
    }

    /// Every list has been read at least once.
    pub fn all_read(&self) -> bool {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state.iter().all(|s| s.last_success > 0.0)
    }

    /// `CrlSource.refresh(cache)`'s checks after the fetch, on `data`.
    fn accept(
        &self,
        index: usize,
        data: &[u8],
        state: &[SourceState],
        cas: Cas<'_>,
        log: &mut dyn FnMut(String),
    ) -> Result<Accepted, FetchError> {
        let (Some(source), Some(me)) = (self.sources.get(index), state.get(index)) else {
            return Err(FetchError::RustOnly("ValueError: no such list".to_string()));
        };
        let info = parse_crl(data).map_err(exc)?;
        let (ca, exts, issuer) = verify_crl(&info, source.delta, cas, log)?;
        let Some(ca_key) = crl_key_id(&ca) else {
            return Err(FetchError::RustOnly(
                "ValueError: the CA's key id can't be computed here".to_string(),
            ));
        };
        if let Some(n) = &exts.number {
            number_text(n)?;
        }
        let this_update = info.this_update.clone().map_err(exc)?;
        let issuer_text = issuer.rfc4514_string();
        self.check_order(
            me,
            ca_key,
            &issuer_text,
            exts.number.as_ref(),
            this_update,
            cas,
            log,
        )?;
        // One list of each kind per CA (one per mount).
        if me.ca_key != Some(ca_key)
            && self
                .sources
                .iter()
                .zip(state.iter())
                .enumerate()
                .any(|(i, (o, st))| {
                    i != index
                        && o.delta == source.delta
                        && st.last_success > 0.0
                        && st.ca_key == Some(ca_key)
                })
        {
            return Err(refused(format!(
                "the CA {} already has a {} list at another URL",
                py_repr_str(&issuer_text),
                source.kind()
            )));
        }
        let mut serials = info.serials;
        if source.delta && me.ca_key == Some(ca_key) {
            // A delta whose base is newer than every full list of this CA
            // accepted so far keeps the previous delta's serials.
            let have = self.full_number(state, ca_key);
            let newer = match (&exts.delta_base, have) {
                (_, None) => true,
                (Some(base), Some(have)) => *base > have,
                (None, Some(_)) => false,
            };
            if newer {
                serials.extend(me.serials.iter().cloned());
            }
        }
        Ok(Accepted {
            serials,
            next_update: info.next_update,
            issuer,
            issuer_text,
            number: exts.number,
            this_update,
            ca_key,
        })
    }

    /// `CrlSource._check_order`.
    #[allow(clippy::too_many_arguments)]
    fn check_order(
        &self,
        me: &SourceState,
        ca_key: KeyId,
        issuer_text: &str,
        number: Option<&BigUint>,
        this_update: f64,
        cas: Cas<'_>,
        log: &mut dyn FnMut(String),
    ) -> Result<(), FetchError> {
        let Some(mine) = me.ca_key else {
            return Ok(());
        };
        if ca_key != mine {
            let mut configured = Vec::new();
            let mut unknown = false;
            for ca in cas.both(log).into_iter().flatten() {
                match crl_key_id(&ca) {
                    Some(k) => configured.push(k),
                    None => unknown = true,
                }
            }
            if configured.contains(&mine) {
                return Err(refused(format!(
                    "issuer {} is not this list's CA {}",
                    py_repr_str(issuer_text),
                    py_repr_str(&me.issuer_text)
                )));
            }
            if unknown {
                // Python computes that CA's key id (or raises): unknown here.
                return Err(FetchError::RustOnly(
                    "CrlRefused: a configured CA's key isn't one this gate reads; the list's CA can't be told"
                        .to_string(),
                ));
            }
            return Ok(()); // that CA is gone (new CA files): a new baseline
        }
        match (&me.number, number) {
            (Some(had), None) => Err(refused(format!("no CRL number after CRL number {had}"))),
            (Some(had), Some(n)) => {
                if n < had {
                    Err(refused(format!("older CRL number {n} < {had}")))
                } else {
                    Ok(())
                }
            }
            _ => match me.this_update {
                Some(t) if this_update < t => Err(refused(
                    "older thisUpdate than the last accepted CRL".to_string(),
                )),
                _ => Ok(()),
            },
        }
    }

    /// `full_number(ca_key)`: the newest CRL number among the full lists
    /// accepted (since this start) from the CA with key `ca_key`.
    fn full_number(&self, state: &[SourceState], ca_key: KeyId) -> Option<BigUint> {
        self.sources
            .iter()
            .zip(state.iter())
            .filter(|(src, st)| !src.delta && st.last_success > 0.0 && st.ca_key == Some(ca_key))
            .filter_map(|(_, st)| st.number.clone())
            .max()
    }

    /// The end of `CrlSource.refresh(cache)` for source `index`: `fetched`
    /// is the body read, or why the fetch failed. The CRL is parsed and
    /// checked (signature, kind, order, one list per CA) as in Python.
    pub fn apply(
        &self,
        index: usize,
        fetched: Result<Vec<u8>, FetchError>,
        now: f64,
        cas: Cas<'_>,
        metrics: &Metrics,
        log: &mut dyn FnMut(String),
    ) -> bool {
        let Some(source) = self.sources.get(index) else {
            return false;
        };
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let accepted = fetched.and_then(|data| self.accept(index, &data, &state, cas, log));
        let Some(src) = state.get_mut(index) else {
            return false;
        };
        match accepted {
            Err(FetchError::Shared(err)) => {
                metrics.inc("group_gate_crl_fetch_failures_total", &[]);
                if src.last_error.as_deref() != Some(err.as_str()) {
                    log(format!(
                        "group-gate: CRL fetch from {} failed ({err}); keeping last good list ({} serials)",
                        source.url,
                        src.serials.len()
                    ));
                }
                src.last_error = Some(err);
                false
            }
            Err(FetchError::RustOnly(err)) => {
                // Python would hold a newer list now: no certificate counts
                // until this one is read again (its serials still revoke).
                metrics.inc("group_gate_crl_fetch_failures_total", &[]);
                if src.last_error.as_deref() != Some(err.as_str()) || !src.rust_only_failure {
                    log(format!(
                        "group-gate: CRL fetch from {} failed ({err}) where Python's urllib would have read it; no certificate counts until it is read again ({} serials kept)",
                        source.url,
                        src.serials.len()
                    ));
                }
                src.last_error = Some(err);
                src.rust_only_failure = true;
                false
            }
            Ok(a) => {
                if *src.serials != a.serials
                    || src.last_error.as_deref().is_some_and(|e| !e.is_empty())
                {
                    log(format!(
                        "group-gate: CRL loaded from {}: {} revoked serial(s)",
                        source.url,
                        a.serials.len()
                    ));
                }
                *src = SourceState {
                    issuer: Some(a.issuer),
                    issuer_text: a.issuer_text,
                    serials: Arc::new(a.serials),
                    last_error: None,
                    last_success: now,
                    next_update: a.next_update,
                    number: a.number,
                    this_update: Some(a.this_update),
                    ca_key: Some(a.ca_key),
                    rust_only_failure: false,
                };
                true
            }
        }
    }

    /// `refresh()`: every list fetched in order (each applied as it
    /// arrives), then the order state saved; true when all succeeded.
    pub async fn refresh(
        &self,
        metrics: &Metrics,
        now: &(dyn Fn() -> f64 + Sync),
        cas: Cas<'_>,
        log: &(dyn Fn(String) + Sync),
    ) -> bool {
        let mut all = true;
        for (index, source) in self.sources.iter().enumerate() {
            let fetched =
                fetch_using(&source.url, self.limits.0, self.limits.1, &self.resolver).await;
            let ok = self.apply(index, fetched, now(), cas, metrics, &mut |s| log(s));
            all = all && ok;
        }
        self.save_state(&mut |s| log(s));
        all
    }

    /// `run_forever(on_first_read)`: refresh every `interval`;
    /// `on_first_read` runs once, after the first pass in which every list
    /// had been read; its failure (`Type: message`) is logged and never
    /// ends the loop.
    pub async fn run_forever(
        &self,
        metrics: &Metrics,
        now: &(dyn Fn() -> f64 + Sync),
        cas: Cas<'_>,
        log: &(dyn Fn(String) + Sync),
        mut on_first_read: Option<Box<dyn FnOnce() -> Result<(), String> + Send>>,
    ) {
        loop {
            self.refresh(metrics, now, cas, log).await;
            if on_first_read.is_some() && self.all_read() {
                if let Some(hook) = on_first_read.take() {
                    if let Err(e) = hook() {
                        log(format!(
                            "group-gate: the first-read check failed ({e}); the revocation lists keep refreshing"
                        ));
                    }
                }
            }
            // Python: time.sleep(NaN / inf) raises and ends the thread
            // (Config refuses such values; this is the backstop).
            let Ok(pause) = Duration::try_from_secs_f64(self.interval) else {
                log(format!(
                    "group-gate: the CRL refresh interval {} can't be slept; the revocation lists stop refreshing",
                    self.interval
                ));
                return;
            };
            tokio::time::sleep(pause).await;
        }
    }

    // ── The order state file ─────────────────────────────────────────

    /// `_state_doc()`: `json.dumps({"version": 1, "lists": …},
    /// sort_keys=True)` of every list with an order (`order_state`).
    pub fn state_doc(&self) -> String {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut lists: BTreeMap<String, String> = BTreeMap::new();
        for (src, st) in self.sources.iter().zip(state.iter()) {
            let Some(key) = st.ca_key else { continue };
            let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
            let number = st
                .number
                .as_ref()
                .map_or_else(|| "null".to_string(), ToString::to_string);
            let this_update = st
                .this_update
                .map_or_else(|| "null".to_string(), py_float_repr);
            lists.insert(
                src.state_key(),
                format!(
                    "{{\"ca_key\": {}, \"issuer\": {}, \"number\": {number}, \"this_update\": {this_update}}}",
                    json_ascii(&hex),
                    json_ascii(&st.issuer_text)
                ),
            );
        }
        let entries: Vec<String> = lists
            .iter()
            .map(|(k, v)| format!("{}: {v}", json_ascii(k)))
            .collect();
        format!("{{\"lists\": {{{}}}, \"version\": 1}}", entries.join(", "))
    }

    /// `_load_state()`: each list's order from the state file. Missing = a
    /// fresh start; unreadable or malformed = a fresh start with one
    /// WARNING. Err = the gate refuses to start (see `with_state_file`).
    fn load_state(&self, path: &str, log: &mut dyn FnMut(String)) -> Result<(), String> {
        let loaded = match read_state(path) {
            Ok(Some(entries)) => entries,
            Ok(None) => return Ok(()),
            Err(StateError::Warn(why)) => {
                log(format!(
                    "group-gate: WARNING the CRL order state {path} is unreadable or corrupt ({why}); starting fresh"
                ));
                return Ok(());
            }
            Err(StateError::Crash(why)) => return Err(why),
        };
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            for (src, st) in self.sources.iter().zip(state.iter_mut()) {
                let Some(ent) = loaded.get(&src.state_key()) else {
                    continue;
                };
                let PyValue::Object(ent) = ent else { continue };
                let ca_key = ent.get("ca_key").and_then(PyValue::as_str).and_then(hex32);
                let issuer = ent.get("issuer").and_then(PyValue::as_str);
                let (Some(ca_key), Some(issuer)) = (ca_key, issuer) else {
                    return Err("an entry checked valid can't be read".to_string());
                };
                // `ent["number"]`: a missing key raises KeyError at import.
                let number = match ent.get("number") {
                    None => return Err("KeyError: 'number'".to_string()),
                    Some(PyValue::Null) => None,
                    Some(PyValue::Int(text)) => Some(
                        text.parse::<BigUint>()
                            .map_err(|_| format!("a CRL number {text} that can't be read"))?,
                    ),
                    Some(_) => return Err("an entry checked valid can't be read".to_string()),
                };
                let this_update = match ent.get("this_update") {
                    Some(PyValue::Float(f)) => *f,
                    Some(PyValue::Int(text)) => int_to_float(text).ok_or_else(|| {
                        "OverflowError: int too large to convert to float".to_string()
                    })?,
                    _ => return Err("an entry checked valid can't be read".to_string()),
                };
                st.ca_key = Some(ca_key);
                st.issuer_text = issuer.to_string();
                st.number = number;
                st.this_update = Some(this_update);
            }
        }
        let doc = self.state_doc();
        self.order_file().saved = doc;
        Ok(())
    }

    /// `_save_state()`: writes the state when an accepted list changed it,
    /// atomically (a temp file, then rename), mode 0640. A failure is
    /// logged once (until it works again) and never stops a list counting.
    pub fn save_state(&self, log: &mut dyn FnMut(String)) {
        let doc = self.state_doc();
        let mut order = self.order_file();
        let Some(path) = order.path.clone() else {
            return;
        };
        if doc == order.saved {
            return;
        }
        let tmp = format!("{path}.tmp");
        match write_state(&path, &tmp, &doc) {
            Ok(()) => {
                order.saved = doc;
                order.save_error = None;
            }
            Err(err) => {
                let _ = std::fs::remove_file(&tmp);
                if order.save_error.as_deref() != Some(err.as_str()) {
                    log(format!(
                        "group-gate: WARNING cannot save the CRL order state {path} ({err}); a restart won't know the lists' order"
                    ));
                }
                order.save_error = Some(err);
            }
        }
    }
}

/// Why `_load_state` didn't load.
enum StateError {
    /// One WARNING, a fresh start (`except (OSError, ValueError, KeyError,
    /// TypeError)`).
    Warn(String),
    /// Python's import dies (an exception it doesn't catch), or the
    /// document is one this gate can't hold: refuse to start.
    Crash(String),
}

/// `f"{type(e).__name__}: {e}"` of an OSError (filename = Python's).
fn os_text(e: &std::io::Error, filename: Option<&str>) -> String {
    format!("{}: {}", py_os_error_name(e), py_os_error(e, filename))
}

/// `float(int)` for a Python int's repr: None = OverflowError.
fn int_to_float(text: &str) -> Option<f64> {
    let f: f64 = text.parse().ok()?;
    f.is_finite().then_some(f)
}

/// `bytes.fromhex` of 64 lowercase hex digits.
fn hex32(s: &str) -> Option<KeyId> {
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = s.get(i.checked_mul(2)?..i.checked_mul(2)?.checked_add(2)?)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// `re.fullmatch(r"[0-9a-f]{64}", s)`.
fn is_key_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The state file's validated entries (`loaded`), None when it is
/// missing, or why it isn't used.
fn read_state(path: &str) -> Result<Option<PyMap>, StateError> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read;
    // O_NOFOLLOW: a symlink in its place is refused; O_NONBLOCK: a FIFO
    // there doesn't block the start (and isn't a regular file).
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(errno) => {
            let e = std::io::Error::from(errno);
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(StateError::Warn(os_text(&e, Some(path))));
        }
    };
    let file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| StateError::Warn(os_text(&e, None)))?;
    if meta.file_type().is_dir() {
        // `os.fdopen(fd, "rb")` refuses a directory, naming the fd.
        use std::os::fd::AsRawFd;
        let e = std::io::Error::from(rustix::io::Errno::ISDIR);
        return Err(StateError::Warn(format!(
            "{}: {}: {}",
            py_os_error_name(&e),
            py_os_error(&e, None),
            file.as_raw_fd()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(StateError::Warn(
            "ValueError: not a regular file".to_string(),
        ));
    }
    let mut data = Vec::new();
    file.take(STATE_READ_MAX)
        .read_to_end(&mut data)
        .map_err(|e| StateError::Warn(os_text(&e, None)))?;
    let text =
        py_decode_utf8(&data).map_err(|e| StateError::Warn(format!("UnicodeDecodeError: {e}")))?;
    let doc = match py_json_loads_with_constants(&text) {
        Ok(doc) => doc,
        Err(JsonError::Python(msg)) => {
            let kind = if msg.starts_with("Exceeds the limit") {
                "ValueError"
            } else {
                "JSONDecodeError"
            };
            return Err(StateError::Warn(format!("{kind}: {msg}")));
        }
        // Nesting past pyjson's depth (the gate's own state file): Python
        // reads it (or refuses it) on a stack this gate doesn't have;
        // refusing to start would take every sign-in down over a file a
        // restore drops anyway, so it is Python's one WARNING and a fresh
        // order (integration review M5; PORTING.md start-up difference 6).
        Err(JsonError::Unsupported(what))
            if what == DEPTH_UNSUPPORTED || what == DEPTH_INVALID_UNSUPPORTED =>
        {
            return Err(StateError::Warn(what.to_string()));
        }
        Err(JsonError::Unsupported(what)) => {
            return Err(StateError::Crash(format!(
                "json.loads reads it and this gate can't hold it: {what}"
            )))
        }
    };
    let version_one = |v: Option<&PyValue>| match v {
        Some(PyValue::Int(t)) => t == "1",
        Some(PyValue::Float(f)) => *f == 1.0,
        Some(PyValue::Bool(b)) => *b,
        _ => false,
    };
    let lists = match &doc {
        PyValue::Object(m) if version_one(m.get("version")) => match m.get("lists") {
            Some(l) => Some(l),
            None => return Err(StateError::Warn("KeyError: 'lists'".to_string())),
        },
        _ => None,
    };
    let Some(PyValue::Object(lists)) = lists else {
        return Err(StateError::Warn(
            "ValueError: not a version 1 document with a lists object".to_string(),
        ));
    };
    for (key, ent) in lists {
        let ok = match ent {
            PyValue::Object(e) => {
                let key_ok = e
                    .get("ca_key")
                    .and_then(PyValue::as_str)
                    .is_some_and(is_key_hex);
                let issuer_ok = matches!(e.get("issuer"), Some(PyValue::String(_)));
                let number_ok = match e.get("number") {
                    None | Some(PyValue::Null) => true,
                    Some(PyValue::Int(t)) => !t.starts_with('-'),
                    _ => false,
                };
                key_ok
                    && issuer_ok
                    && number_ok
                    && match e.get("this_update") {
                        Some(PyValue::Float(f)) => f.is_finite(),
                        // math.isfinite(int) converts: OverflowError (uncaught).
                        Some(PyValue::Int(t)) => {
                            if int_to_float(t).is_none() {
                                return Err(StateError::Crash(
                                    "OverflowError: int too large to convert to float".to_string(),
                                ));
                            }
                            true
                        }
                        _ => false,
                    }
            }
            _ => false,
        };
        if !ok {
            return Err(StateError::Warn(format!(
                "ValueError: malformed entry {}",
                py_repr_str(key)
            )));
        }
    }
    Ok(Some(lists.clone()))
}

/// `_save_state`'s write: `tmp` created 0640 (O_NOFOLLOW), fchmod 0640,
/// the document, fsync, then renamed onto `path`. Err = the OSError text.
fn write_state(path: &str, tmp: &str, doc: &str) -> Result<(), String> {
    use rustix::fs::{Mode, OFlags};
    use std::io::Write;
    let fd = rustix::fs::open(
        tmp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o640),
    )
    .map_err(|e| os_text(&std::io::Error::from(e), Some(tmp)))?;
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o640))
        .map_err(|e| os_text(&std::io::Error::from(e), None))?;
    let mut file = std::fs::File::from(fd);
    file.write_all(doc.as_bytes())
        .map_err(|e| os_text(&e, None))?;
    rustix::fs::fsync(&file).map_err(|e| os_text(&std::io::Error::from(e), None))?;
    drop(file);
    std::fs::rename(tmp, path).map_err(|e| {
        let text = py_os_error(&e, None);
        format!(
            "{}: {text}: {} -> {}",
            py_os_error_name(&e),
            py_repr_str(tmp),
            py_repr_str(path)
        )
    })
}

/// `json.dumps(s)` (ensure_ascii): `"` and `\` escaped, `\n` `\r` `\t`
/// `\b` `\f` by name, every other character outside ' '..'~' as `\uXXXX`
/// (lowercase hex; astral ones as a surrogate pair).
pub fn json_ascii(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

// ── The fetch ────────────────────────────────────────────────────────

/// Why a fetch failed, by what Python would have done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// Python fails too (connection refused, an HTTP error status — a 3xx
    /// included —, a socket operation over 5 s, a refused CRL): the last
    /// good list is kept, as Python keeps it.
    Shared(String),
    /// Only this gate fails — Python would have read a list (an answer
    /// http.client accepts and hyper refuses, the 60 s cap, a signature it
    /// can't check, anything not classified): the source is marked and no
    /// certificate counts until it is read again (deny side).
    RustOnly(String),
}

impl FetchError {
    /// The `Type: message` text logged.
    pub fn text(&self) -> &str {
        match self {
            FetchError::Shared(t) | FetchError::RustOnly(t) => t,
        }
    }
}

/// The overall cap of one fetch (Rust-only; urllib has none).
pub const CRL_FETCH_TOTAL: Duration = Duration::from_secs(60);

/// `_CRL_OPENER.open(url, timeout=5).read(16 MiB)` (http:// only): the
/// first `CRL_BODY_MAX` bytes of a 2xx answer. 5 s per socket operation
/// (connect, each read, each write) as urllib, 60 s for the whole fetch.
pub async fn fetch(url: &str) -> Result<Vec<u8>, FetchError> {
    fetch_with(url, CRL_FETCH_TIMEOUT, CRL_FETCH_TOTAL).await
}

/// `fetch` with other limits (tests).
pub async fn fetch_with(
    url: &str,
    per_op: Duration,
    total: Duration,
) -> Result<Vec<u8>, FetchError> {
    fetch_using(url, per_op, total, &Resolver::system()).await
}

/// `fetch` with other limits and resolver (tests).
pub async fn fetch_using(
    url: &str,
    per_op: Duration,
    total: Duration,
    resolver: &Resolver,
) -> Result<Vec<u8>, FetchError> {
    match tokio::time::timeout(total, get_once(url, per_op, resolver)).await {
        Ok(r) => r,
        Err(_) => Err(FetchError::RustOnly(format!(
            "TimeoutError: the whole fetch took over {} s",
            total.as_secs_f64()
        ))),
    }
}

/// The bytes read from the server, kept for `pyhttp`'s re-read.
#[derive(Default)]
struct Capture {
    bytes: Vec<u8>,
    /// The server's stream ended (a read gave 0 bytes).
    eof: bool,
    /// More was read than `CAPTURE_MAX`.
    overflow: bool,
}

impl Capture {
    fn complete(&self) -> bool {
        self.eof && !self.overflow
    }
}

/// A socket whose every read / write fails with `TimedOut` after `per_op`
/// without progress (urllib's `timeout=5` is the socket's timeout: each
/// operation, not the whole fetch).
struct TimeoutIo {
    inner: tokio::net::TcpStream,
    per_op: Duration,
    read: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    write: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    /// Everything read, up to `CAPTURE_MAX`: http.client's reading of the
    /// same bytes is checked against hyper's (`pyhttp`).
    capture: Arc<Mutex<Capture>>,
}

/// The body read plus 4 MiB of heads and chunk framing; an answer that
/// needs more to be judged is Rust-only.
const CAPTURE_MAX: usize = CRL_BODY_MAX + 4 * 1024 * 1024;

/// What http.client makes of the raw answer's final head: whether it
/// decodes chunks (`headers.get("transfer-encoding").lower() ==
/// "chunked"`) and how many Transfer-Encoding headers email parsed; None
/// when the head's end isn't in `raw` or http.client refuses the head.
pub fn http_client_chunked(raw: &[u8]) -> Option<(bool, usize)> {
    match py_head(raw, false) {
        PyStep::Done(h) => Some((
            h.chunked,
            h.headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding"))
                .count(),
        )),
        PyStep::Fails(_) | PyStep::Unknown => None,
    }
}

fn timed_out() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out")
}

/// `ready` of an operation, or its timeout once `per_op` passed pending.
fn with_timeout<T>(
    ready: std::task::Poll<std::io::Result<T>>,
    timer: &mut Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    per_op: Duration,
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<std::io::Result<T>> {
    use std::future::Future;
    use std::task::Poll;
    match ready {
        Poll::Ready(r) => {
            *timer = None;
            Poll::Ready(r)
        }
        Poll::Pending => {
            let sleep = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(per_op)));
            match sleep.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    *timer = None;
                    Poll::Ready(Err(timed_out()))
                }
                Poll::Pending => Poll::Pending,
            }
        }
    }
}

impl tokio::io::AsyncRead for TimeoutIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let ready = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = ready {
            let mut cap = this.capture.lock().unwrap_or_else(|e| e.into_inner());
            let new = buf.filled().get(before..).unwrap_or_default();
            if new.is_empty() && buf.remaining() > 0 {
                cap.eof = true;
            }
            let room = CAPTURE_MAX.saturating_sub(cap.bytes.len());
            if new.len() > room {
                cap.overflow = true;
            }
            cap.bytes
                .extend_from_slice(new.get(..room.min(new.len())).unwrap_or_default());
        }
        with_timeout(ready, &mut this.read, this.per_op, cx)
    }
}

impl tokio::io::AsyncWrite for TimeoutIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let ready = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        with_timeout(ready, &mut this.write, this.per_op, cx)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let ready = std::pin::Pin::new(&mut this.inner).poll_flush(cx);
        with_timeout(ready, &mut this.write, this.per_op, cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// A socket error: the kinds urllib meets the same way are shared (the
/// socket timeout, a refused / reset / aborted connection); anything else
/// is Rust-only.
fn io_failure(e: &std::io::Error) -> FetchError {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::TimedOut => FetchError::Shared("TimeoutError: timed out".to_string()),
        ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::NotConnected => FetchError::Shared(format!("URLError: <urlopen error {e}>")),
        _ => FetchError::RustOnly(format!("OSError: {e}")),
    }
}

/// A hyper error: a socket error under it is classified as one; every
/// other (a parse or incomplete-message error: obs-fold headers, header
/// names with a space, a body shorter than its Content-Length, …, which
/// http.client accepts or answers differently) is Rust-only.
fn hyper_failure(e: &hyper::Error) -> FetchError {
    use std::error::Error;
    let mut source = e.source();
    while let Some(s) = source {
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            return io_failure(io);
        }
        source = s.source();
    }
    FetchError::RustOnly(format!(
        "HTTPError: hyper refused the answer ({e}); http.client may accept it"
    ))
}

/// urllib's `User-Agent` (`OpenerDirector.addheaders`, Python 3.15).
pub const URLLIB_USER_AGENT: &str = "Python-urllib/3.15";
/// http.client's `_MAXINTERIMRESPONSES`.
const MAX_INTERIM_RESPONSES: usize = 100;

/// `socket.create_connection((host, port), 5)`: getaddrinfo (no timeout
/// of its own; the 60 s cap bounds it), then every address in order, each
/// with its own `per_op` timeout; when all fail, the last error. All of it
/// urllib's `URLError` (shared).
async fn create_connection(
    host: &str,
    port: u16,
    per_op: Duration,
    resolver: &Resolver,
) -> Result<tokio::net::TcpStream, FetchError> {
    let url_error =
        |e: &dyn std::fmt::Display| FetchError::Shared(format!("URLError: <urlopen error {e}>"));
    let addrs = resolver
        .resolve(host, port)
        .await
        .map_err(|e| url_error(&e))?;
    let mut last: Option<String> = None;
    for addr in addrs {
        match tokio::time::timeout(per_op, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last = Some(e.to_string()),
            Err(_) => last = Some("timed out".to_string()),
        }
    }
    Err(url_error(&last.unwrap_or_else(|| {
        "getaddrinfo returns an empty list".to_string()
    })))
}

/// A netloc with userinfo, as urllib meets it: `unquote`, then
/// HTTPConnection's `_get_hostport` (the port after the last `:` past any
/// `]`, `int()`ed; the userinfo stays in the host), then getaddrinfo of
/// that host — which fails on every resolver seen (`[Errno 8] nodename
/// nor servname provided, or not known` on macOS, `[Errno -2] …` on
/// Linux; the text is the platform's): shared, the list is never read.
/// Should a resolver answer such a name, Python would connect with a
/// `Host: user@host` header this fetch doesn't send: Rust-only.
async fn userinfo_failure(netloc: &str, resolver: &Resolver) -> FetchError {
    let host = py_unquote(netloc, DecodeErrors::Replace)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    let colon = host.rfind(':');
    let bracket = host.rfind(']');
    let (mut name, port) = match colon {
        Some(i) if bracket.is_none_or(|j| i > j) => {
            let (name, tail) = (
                host.get(..i).unwrap_or_default(),
                host.get(i.saturating_add(1)..).unwrap_or_default(),
            );
            let port = match py_int(tail) {
                Some(PyInt::Small(p)) => u16::try_from(p).ok(),
                Some(PyInt::Big) => None,
                None if tail.is_empty() => Some(80),
                None => {
                    return FetchError::Shared(format!("InvalidURL: nonnumeric port: '{tail}'"))
                }
            };
            (name.to_string(), port)
        }
        _ => (host.clone(), Some(80)),
    };
    if name.starts_with('[') && name.ends_with(']') && name.len() >= 2 {
        name = name
            .get(1..name.len().saturating_sub(1))
            .unwrap_or_default()
            .to_string();
    }
    let Some(port) = port else {
        // A port outside 0–65535 reaches getaddrinfo too, which refuses
        // the userinfo name first; should it resolve, the port fails.
        return match resolver.resolve(&name, 0).await {
            Err(e) => FetchError::Shared(format!("URLError: <urlopen error {e}>")),
            Ok(_) => FetchError::Shared(
                "URLError: <urlopen error the port is outside 0-65535>".to_string(),
            ),
        };
    };
    match resolver.resolve(&name, port).await {
        Err(e) => FetchError::Shared(format!("URLError: <urlopen error {e}>")),
        Ok(addrs) if addrs.is_empty() => FetchError::Shared(
            "URLError: <urlopen error getaddrinfo returns an empty list>".to_string(),
        ),
        Ok(_) => FetchError::RustOnly(
            "ValueError: a host with userinfo resolved; urllib would send it as the Host"
                .to_string(),
        ),
    }
}

/// One GET: the 2xx body, or why urllib (with `_NoRedirect`: every
/// non-2xx answer, a 3xx included, is its HTTPError) or this fetch fails.
async fn get_once(url: &str, per_op: Duration, resolver: &Resolver) -> Result<Vec<u8>, FetchError> {
    let rust_only = |what: &str| FetchError::RustOnly(format!("ValueError: {what}"));
    // Request.full_url drops the fragment.
    let url = url.split('#').next().unwrap_or_default();
    // Request's host: `_splithost` (`//` up to the first / ? #), then
    // `unquote`. With userinfo it reaches HTTPConnection as `user@host`.
    let netloc = url
        .split_once("//")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default())
        .unwrap_or_default();
    if netloc.contains('@') {
        return Err(userinfo_failure(netloc, resolver).await);
    }
    if netloc.contains('%') {
        // urllib connects to the unquoted name; this fetch doesn't.
        return Err(rust_only("a percent-encoded host"));
    }
    let uri: hyper::Uri = url
        .parse()
        .map_err(|e| rust_only(&format!("hyper can't use this URL ({e})")))?;
    if uri.scheme_str() != Some("http") {
        return Err(rust_only("not an http:// URL"));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| rust_only("no host in the URL"))?
        .clone();
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = authority.port_u16().unwrap_or(80);
    // urllib's Host header: host[:port], never the userinfo.
    let host_header = match authority.port() {
        Some(p) => format!("{}:{}", authority.host(), p.as_str()),
        None => authority.host().to_string(),
    };
    let path = uri
        .path_and_query()
        .map_or("/".to_string(), |p| p.as_str().to_string());
    let stream = create_connection(&host, port, per_op, resolver).await?;
    let capture = Arc::new(Mutex::new(Capture::default()));
    let io = hyper_util::rt::TokioIo::new(TimeoutIo {
        inner: stream,
        per_op,
        read: None,
        write: None,
        capture: capture.clone(),
    });
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| hyper_failure(&e))?;
    let driver = tokio::spawn(conn).abort_handle();
    let result = async {
        // urllib's request headers.
        let mut req = hyper::Request::get(path)
            .header(hyper::header::ACCEPT_ENCODING, "identity")
            .header(hyper::header::HOST, host_header)
            .header(hyper::header::USER_AGENT, URLLIB_USER_AGENT)
            .header(hyper::header::CONNECTION, "close")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|e| rust_only(&format!("hyper can't send this request ({e})")))?;
        // http.client skips only 100 Continue (at most 100 of them); any
        // other 1xx is its final status. hyper skips them all.
        let interim = std::sync::Arc::new(Mutex::new((0usize, false)));
        let seen = interim.clone();
        hyper::ext::on_informational(&mut req, move |res| {
            let mut s = seen.lock().unwrap_or_else(|e| e.into_inner());
            s.0 = s.0.saturating_add(1);
            if res.status().as_u16() != 100 {
                s.1 = true;
            }
        });
        let sent = sender.send_request(req).await;
        let (count, other_than_100) = *interim.lock().unwrap_or_else(|e| e.into_inner());
        // hyper's own verdict on the head: its errors, an interim answer
        // http.client takes as final (or its 100th), a status urllib fails
        // on. Each is Rust-only unless http.client fails too (`agree`).
        let rust = match sent {
            Err(e) => Err(hyper_failure(&e)),
            Ok(_) if other_than_100 || count >= MAX_INTERIM_RESPONSES => Err(FetchError::RustOnly(
                "HTTPError: an informational answer http.client takes as the final status"
                    .to_string(),
            )),
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    Ok(resp)
                } else {
                    Err(FetchError::RustOnly(format!(
                        "HTTPError: HTTP Error {}: {}",
                        status.as_u16(),
                        status.canonical_reason().unwrap_or_default()
                    )))
                }
            }
        };
        // http.client's reading of the same bytes, its status verdict
        // included (urllib fails on all but 2xx: no redirect is followed).
        let python = {
            let cap = capture.lock().unwrap_or_else(|e| e.into_inner());
            match py_head(&cap.bytes, cap.complete()) {
                PyStep::Done(head) if (200..300).contains(&head.status) => PyStep::Done(head),
                PyStep::Done(head) => PyStep::Fails(format!(
                    "HTTPError: HTTP Error {}: {}",
                    head.status, head.reason
                )),
                other => other,
            }
        };
        let (head, resp): (PyHead, _) = agree(python, rust, |head, resp| {
            head.status == resp.status().as_u16()
        })?;
        let mut body = resp.into_body();
        let read = read_frames(&mut body).await;
        let python = {
            let cap = capture.lock().unwrap_or_else(|e| e.into_inner());
            py_body(&cap.bytes, cap.complete(), &head, Some(CRL_BODY_MAX))
        };
        let (_, out) = agree(python, read, |py, out| py == out)?;
        Ok(out)
    }
    .await;
    driver.abort();
    result
}

/// The body's frames: the first `CRL_BODY_MAX` bytes.
async fn read_frames(body: &mut hyper::body::Incoming) -> Result<Vec<u8>, FetchError> {
    use http_body_util::BodyExt;
    let mut out: Vec<u8> = Vec::new();
    while out.len() < CRL_BODY_MAX {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(|e| hyper_failure(&e))?;
        if let Ok(data) = frame.into_data() {
            let room = CRL_BODY_MAX.saturating_sub(out.len());
            out.extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
        }
    }
    Ok(out)
}

/// http.client's outcome (`python`, from the bytes read) against hyper's
/// (`rust`):
/// - both fail: Shared, with http.client's text (urllib fails the same);
/// - http.client fails, hyper read it: Rust-only (the answer never loads);
/// - the bytes don't decide it: hyper's error, else Rust-only;
/// - http.client reads it: hyper's answer when `same` says the two read it
///   alike, else Rust-only — a hyper error included, whatever its kind
///   (fix round 4: urllib went on there).
fn agree<P, R>(
    python: PyStep<P>,
    rust: Result<R, FetchError>,
    same: impl FnOnce(&P, &R) -> bool,
) -> Result<(P, R), FetchError> {
    match (python, rust) {
        (PyStep::Fails(t), Err(_)) => Err(FetchError::Shared(t)),
        (PyStep::Fails(t), Ok(_)) => Err(FetchError::RustOnly(format!(
            "{t} (http.client refuses this answer; hyper read it)"
        ))),
        (PyStep::Unknown, Err(e)) => Err(e),
        // http.client got through this step, so urllib went on (and, at a
        // body, loaded the list): whatever hyper's error — a socket
        // timeout while it frames the body otherwise and waits on a
        // kept-open connection, a reset — it is never the keep-last-good
        // kind.
        (PyStep::Done(_), Err(e)) => Err(FetchError::RustOnly(format!(
            "{} (http.client read this; hyper failed)",
            e.text()
        ))),
        (PyStep::Unknown, Ok(_)) => Err(FetchError::RustOnly(
            "ValueError: the bytes read don't show how http.client reads this answer".to_string(),
        )),
        (PyStep::Done(p), Ok(r)) => {
            if same(&p, &r) {
                Ok((p, r))
            } else {
                Err(FetchError::RustOnly(
                    "ValueError: http.client reads this answer differently".to_string(),
                ))
            }
        }
    }
}

// ── Coverage and gauges ──────────────────────────────────────────────

/// `crl_coverage_problems(cache)`: for each CA file whose certificate
/// loads, the configured list kinds none of whose last good CRLs that CA
/// issued (by issuer name). Readiness is per CA, so such a CA's
/// certificates don't count: a start-up warning, never a refusal.
pub fn crl_coverage_problems(
    cache: Option<&CrlCache>,
    cas: &CaFiles,
    paths: &CaPaths,
    log: &mut dyn FnMut(String),
) -> Vec<String> {
    let Some(cache) = cache else {
        return Vec::new();
    };
    let states = cache.states();
    let mut out = Vec::new();
    for (label, path) in [("YubiKey", &paths.yubikey), ("browser", &paths.browser)] {
        let Some(ca) = cas.ca_certificate(path, log) else {
            continue;
        };
        let subject = ca.subject().ok();
        let missing: Vec<&str> = [("GATE_CRL_URLS", false), ("GATE_DELTA_CRL_URLS", true)]
            .into_iter()
            .filter(|(_, delta)| {
                !cache.sources.iter().zip(states.iter()).any(|(src, st)| {
                    src.delta == *delta
                        && match (&st.issuer, subject) {
                            (Some(i), Some(s)) => i == s,
                            _ => false,
                        }
                })
            })
            .map(|(var, _)| var)
            .collect();
        if missing.is_empty() {
            continue;
        }
        let cn = cas.ca_subject_cn(path, log);
        out.push(format!(
            "no list in {} is a CRL of the {label} CA {} ({path}): its certificates don't count until one is",
            missing.join(" / "),
            py_repr_opt(cn.as_deref())
        ));
    }
    out
}

/// `warn_crl_coverage()`.
pub fn warn_crl_coverage(
    cache: Option<&CrlCache>,
    cas: &CaFiles,
    paths: &CaPaths,
    log: &mut dyn FnMut(String),
) {
    for problem in crl_coverage_problems(cache, cas, paths, log) {
        log(format!("group-gate: WARNING {problem}"));
    }
}

/// The CRL and revoked-file gauges `/metrics` renders.
pub fn gauges(cache: Option<&CrlCache>, revoked_file: &RevokedFile) -> Gauges {
    Gauges {
        crl: cache.map(|c| CrlGauges {
            last_success: c.last_success(),
            next_update: c.next_update().unwrap_or(0.0),
            revoked_serials: c.serials().len(),
        }),
        revoked_file_serials: revoked_file.load().ok().map(|s| s.len()),
    }
}
