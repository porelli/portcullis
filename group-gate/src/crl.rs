//! Vault's CRLs (group-gate.py ~3028–3216): `parse_crl` (src/x509.rs),
//! `CrlSource`, `CrlCache`, `crl_coverage_problems`,
//! `warn_crl_coverage`, and the CRL / revoked-file gauges of `/metrics`.
//!
//! Every function that reads the clock takes `now` (unix seconds). The
//! fetch runs on its own task: a request only ever reads the last applied
//! state (a short read lock), never waits on the network.
//!
//! **Fetch (recorded in PORTING.md):** like Python's
//! `urlopen(url, timeout=5)` this follows http:// redirects (urllib's
//! targets, repeat and count limits), times out each socket operation
//! after 5 s and, like `resp.read(16 MiB)`, parses at most 16 MiB. A
//! failure urllib shares keeps the last good list, as Python; a failure
//! only this fetch has (`FetchError::RustOnly`: a redirect to https /
//! ftp, an answer hyper refuses and http.client accepts, the 60 s cap)
//! makes the cache not ready until that list is read again — Python
//! would hold a newer list by then. Config refuses proxy variables.

use crate::certs::{CaFiles, CaPaths, RevokedFile};
use crate::metrics::{CrlGauges, Gauges, Metrics};
use crate::paths::{py_unquote, DecodeErrors};
use crate::pyfmt::py_repr_opt;
use crate::pynum::{py_int, PyInt};
use crate::x509::{parse_crl, PyName, Serial};
use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// `CRL_STALE_GRACE`: a list counts until an hour past its nextUpdate.
pub const CRL_STALE_GRACE: f64 = 3600.0;
/// `urlopen(..., timeout=5)`.
pub const CRL_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// `resp.read(16 * 1024 * 1024)`.
pub const CRL_BODY_MAX: usize = 16 * 1024 * 1024;

/// One CRL URL's last good state (`CrlSource`'s attributes).
#[derive(Debug, Clone, Default)]
pub struct SourceState {
    /// The last good CRL's issuer.
    pub issuer: Option<PyName>,
    pub serials: Arc<HashSet<Serial>>,
    pub last_error: Option<String>,
    /// The last good fetch (0 = never).
    pub last_success: f64,
    /// The CRL's own nextUpdate.
    pub next_update: Option<f64>,
    /// A fetch failed where Python's urllib would have read the list
    /// (`FetchError::RustOnly`) since the last good one: the cache isn't
    /// ready until this list is read again (Rust-only state).
    pub rust_only_failure: bool,
}

/// A CRL URL and whether it is a GATE_DELTA_CRL_URLS entry.
#[derive(Debug, Clone)]
pub struct Source {
    pub url: String,
    pub delta: bool,
}

/// `CrlCache`: every delta CRL first, then every full CRL (a full rebuild
/// between the two fetches can only move a serial from the delta into the
/// full list, never out of both).
#[derive(Debug)]
pub struct CrlCache {
    sources: Vec<Source>,
    interval: f64,
    state: RwLock<Vec<SourceState>>,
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

impl CrlCache {
    /// `CrlCache(urls, interval, delta_urls)`; the interval is at least 1 s.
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
        CrlCache {
            sources,
            interval: interval.max(1.0),
            state: RwLock::new(state),
            limits: (CRL_FETCH_TIMEOUT, CRL_FETCH_TOTAL),
            resolver: Resolver::system(),
        }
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
    pub fn from_config(urls: &[String], interval: f64, delta_urls: &[String]) -> Option<CrlCache> {
        if urls.is_empty() && delta_urls.is_empty() {
            None
        } else {
            Some(CrlCache::new(urls, interval, delta_urls))
        }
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

    /// `ready`: every list read, none past nextUpdate + CRL_STALE_GRACE (a
    /// list without nextUpdate is never ready); Rust-only: and no list's
    /// last fetch failed where Python would have read it.
    pub fn ready(&self, now: f64) -> bool {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        !state.is_empty()
            && state.iter().all(|s| {
                s.last_success > 0.0
                    && !s.rust_only_failure
                    && s.next_update.is_some_and(|n| now <= n + CRL_STALE_GRACE)
            })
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

    /// The end of `CrlSource.refresh` for source `index`: `fetched` is the
    /// body read, or why the fetch failed. A CRL that doesn't parse fails
    /// as in Python (the same bytes, the same parser).
    pub fn apply(
        &self,
        index: usize,
        fetched: Result<Vec<u8>, FetchError>,
        now: f64,
        metrics: &Metrics,
        log: &mut dyn FnMut(String),
    ) -> bool {
        let Some(source) = self.sources.get(index) else {
            return false;
        };
        let parsed = fetched.and_then(|data| {
            let info = parse_crl(&data).map_err(|e| FetchError::Shared(e.to_string()))?;
            let issuer = info.issuer.map_err(|e| FetchError::Shared(e.to_string()))?;
            Ok((info.serials, info.next_update, issuer))
        });
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let Some(src) = state.get_mut(index) else {
            return false;
        };
        match parsed {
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
            Ok((serials, next_update, issuer)) => {
                if *src.serials != serials
                    || src.last_error.as_deref().is_some_and(|e| !e.is_empty())
                {
                    log(format!(
                        "group-gate: CRL loaded from {}: {} revoked serial(s)",
                        source.url,
                        serials.len()
                    ));
                }
                *src = SourceState {
                    issuer: Some(issuer),
                    serials: Arc::new(serials),
                    last_error: None,
                    last_success: now,
                    next_update,
                    rust_only_failure: false,
                };
                true
            }
        }
    }

    /// `refresh()`: every list fetched in order (each applied as it
    /// arrives); true when all succeeded.
    pub async fn refresh(
        &self,
        metrics: &Metrics,
        now: &(dyn Fn() -> f64 + Sync),
        log: &(dyn Fn(String) + Sync),
    ) -> bool {
        let mut all = true;
        for (index, source) in self.sources.iter().enumerate() {
            let fetched =
                fetch_using(&source.url, self.limits.0, self.limits.1, &self.resolver).await;
            let ok = self.apply(index, fetched, now(), metrics, &mut |s| log(s));
            all = all && ok;
        }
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
        log: &(dyn Fn(String) + Sync),
        mut on_first_read: Option<Box<dyn FnOnce() -> Result<(), String> + Send>>,
    ) {
        loop {
            self.refresh(metrics, now, log).await;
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
}

// ── The fetch ────────────────────────────────────────────────────────

/// Why a fetch failed, by what Python's urllib would have done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// urllib fails too (connection refused, HTTP error status, a socket
    /// operation over 5 s, a redirect loop, a refused redirect scheme):
    /// the last good list is kept, as Python keeps it.
    Shared(String),
    /// Only this fetch fails — urllib would have read a list (a redirect
    /// to https / ftp, an answer http.client accepts and hyper refuses, the
    /// 60 s cap, anything not classified): the source is marked and no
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

/// `urlopen(url, timeout=5).read(16 MiB)` (http:// only): the first
/// `CRL_BODY_MAX` bytes of a 2xx answer. 5 s per socket operation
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
    match tokio::time::timeout(total, fetch_following(url, per_op, resolver)).await {
        Ok(r) => r,
        Err(_) => Err(FetchError::RustOnly(format!(
            "TimeoutError: the whole fetch took over {} s",
            total.as_secs_f64()
        ))),
    }
}

/// `HTTPRedirectHandler.max_repeats` / `max_redirections`.
const MAX_REPEATS: usize = 4;
const MAX_REDIRECTIONS: usize = 10;

/// urllib's redirect handling: 301 / 302 / 303 / 307 / 308 with a
/// `Location` (else `URI`) header are followed, the target joined to the
/// current URL; a URL already visited 4 times or a 10th distinct one ends
/// it. A target urllib would fetch over https / ftp is Rust-only (no TLS
/// client; ruling (b): not ready).
async fn fetch_following(
    url: &str,
    per_op: Duration,
    resolver: &Resolver,
) -> Result<Vec<u8>, FetchError> {
    let mut visited: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut current = url.to_string();
    loop {
        match get_once(&current, per_op, resolver).await? {
            Answer::Body(body) => return Ok(body),
            Answer::Redirect(code, reason, location) => {
                let redirect_error = || format!("HTTPError: HTTP Error {code}: {reason}");
                let location = location.ok_or_else(|| FetchError::Shared(redirect_error()))?;
                let next = match join_redirect(&current, &location) {
                    RedirectTarget::Http(next) => next,
                    RedirectTarget::Refused => return Err(FetchError::Shared(redirect_error())),
                    RedirectTarget::Unsupported => {
                        return Err(FetchError::RustOnly(format!(
                            "{}: urllib would follow this redirect, this fetch can't",
                            redirect_error()
                        )))
                    }
                };
                let seen = visited.get(&next).copied().unwrap_or(0);
                if seen >= MAX_REPEATS || visited.len() >= MAX_REDIRECTIONS {
                    return Err(FetchError::Shared(format!(
                        "HTTPError: HTTP Error {code}: The HTTP server returned a redirect error that would lead to an infinite loop."
                    )));
                }
                visited.insert(next.clone(), seen.saturating_add(1));
                current = next;
            }
        }
    }
}

/// Where a redirect leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectTarget {
    /// An http:// URL, both follow it.
    Http(String),
    /// urllib refuses it too (a scheme other than http / https / ftp).
    Refused,
    /// urllib would follow it (https, ftp), this fetch can't.
    Unsupported,
}

/// `urljoin(current, location)` as `HTTPRedirectHandler.http_error_302`
/// computes it.
pub fn join_redirect(current: &str, location: &str) -> RedirectTarget {
    match join_http(current, location) {
        Ok(Some(url)) => RedirectTarget::Http(url),
        Ok(None) => RedirectTarget::Refused,
        Err(()) => RedirectTarget::Unsupported,
    }
}

/// Ok(Some) = an http target, Ok(None) = urllib refuses, Err = urllib
/// follows and this fetch can't.
#[allow(clippy::result_unit_err)]
fn join_http(current: &str, location: &str) -> Result<Option<String>, ()> {
    // urlsplit's clean-up, then http_error_302's quote(…, iso-8859-1,
    // safe=punctuation) (the header text is latin-1).
    let location: String = location
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let mut quoted = String::new();
    for c in location.chars() {
        if c.is_ascii_alphanumeric() || c.is_ascii_punctuation() {
            quoted.push(c);
        } else {
            let b = u8::try_from(u32::from(c)).map_err(|_| ())?;
            quoted.push_str(&format!("%{b:02X}"));
        }
    }
    let (scheme, rest) = split_scheme(&quoted);
    let base = split_url(current).ok_or(())?;
    let target = match scheme.as_deref() {
        // https / ftp: urllib would follow, this fetch can't (no TLS).
        Some("https") | Some("ftp") => return Err(()),
        Some("http") | None => {
            if let Some(after) = rest.strip_prefix("//") {
                let mut t = split_url(&format!("http://{after}")).ok_or(())?;
                if t.path.is_empty() {
                    t.path = "/".to_string();
                }
                t
            } else {
                // A relative reference (also `http:path`: same scheme,
                // no netloc).
                resolve(&base, rest)
            }
        }
        Some(_) => return Ok(None),
    };
    Ok(Some(target.unsplit()))
}

/// urlsplit's scheme: up to the first `:` when it is a letter followed by
/// letters, digits, `+`, `-`, `.`; lowercased.
fn split_scheme(url: &str) -> (Option<String>, &str) {
    if let Some(i) = url.find(':') {
        let s = url.get(..i).unwrap_or_default();
        let ok = s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if ok {
            return (
                Some(s.to_ascii_lowercase()),
                url.get(i.saturating_add(1)..).unwrap_or_default(),
            );
        }
    }
    (None, url)
}

struct SplitUrl {
    netloc: String,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

impl SplitUrl {
    fn unsplit(&self) -> String {
        let mut out = format!("http://{}", self.netloc);
        if !self.path.is_empty() && !self.path.starts_with('/') {
            out.push('/');
        }
        out.push_str(&self.path);
        if let Some(q) = &self.query {
            out.push('?');
            out.push_str(q);
        }
        if let Some(f) = &self.fragment {
            out.push('#');
            out.push_str(f);
        }
        out
    }
}

/// Splits `rest` (no scheme) into path, query, fragment.
fn split_tail(rest: &str) -> (String, Option<String>, Option<String>) {
    let (rest, fragment) = match rest.split_once('#') {
        Some((a, f)) => (a, Some(f.to_string())),
        None => (rest, None),
    };
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (rest, None),
    };
    (path.to_string(), query, fragment)
}

/// An http:// URL split as urlsplit does.
fn split_url(url: &str) -> Option<SplitUrl> {
    let (scheme, rest) = split_scheme(url);
    if scheme.as_deref() != Some("http") {
        return None;
    }
    let rest = rest.strip_prefix("//")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let netloc = rest.get(..end)?.to_string();
    let (path, query, fragment) = split_tail(rest.get(end..)?);
    Some(SplitUrl {
        netloc,
        path,
        query,
        fragment,
    })
}

/// `urljoin(base, relative)` for a relative reference (no netloc).
fn resolve(base: &SplitUrl, relative: &str) -> SplitUrl {
    let (path, query, fragment) = split_tail(relative);
    let netloc = base.netloc.clone();
    if path.is_empty() && query.is_none() {
        return SplitUrl {
            netloc,
            path: base.path.clone(),
            query: base.query.clone(),
            fragment: fragment.or_else(|| {
                if relative.is_empty() {
                    base.fragment.clone()
                } else {
                    None
                }
            }),
        };
    }
    if path.is_empty() {
        return SplitUrl {
            netloc,
            path: base.path.clone(),
            query,
            fragment,
        };
    }
    let mut base_parts: Vec<&str> = base.path.split('/').collect();
    if base_parts.last() != Some(&"") {
        base_parts.pop();
    }
    let segments: Vec<&str> = if path.starts_with('/') {
        path.split('/').collect()
    } else {
        let mut s = base_parts;
        s.extend(path.split('/'));
        // segments[1:-1] = filter(None, segments[1:-1])
        let n = s.len();
        s.iter()
            .enumerate()
            .filter(|(i, seg)| *i == 0 || *i == n.saturating_sub(1) || !seg.is_empty())
            .map(|(_, seg)| *seg)
            .collect()
    };
    let mut resolved: Vec<&str> = Vec::new();
    for seg in &segments {
        match *seg {
            ".." => {
                resolved.pop();
            }
            "." => {}
            s => resolved.push(s),
        }
    }
    if matches!(segments.last(), Some(&".") | Some(&"..")) {
        resolved.push("");
    }
    let joined = resolved.join("/");
    SplitUrl {
        netloc,
        path: if joined.is_empty() {
            "/".to_string()
        } else {
            joined
        },
        query,
        fragment,
    }
}

enum Answer {
    Body(Vec<u8>),
    /// A 30x urllib follows: code, reason, `Location` / `URI`.
    Redirect(u16, &'static str, Option<String>),
}

/// A socket whose every read / write fails with `TimedOut` after `per_op`
/// without progress (urllib's `timeout=5` is the socket's timeout: each
/// operation, not the whole fetch).
struct TimeoutIo {
    inner: tokio::net::TcpStream,
    per_op: Duration,
    read: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    write: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    /// The first `HEAD_CAPTURE` bytes read: the answer's head as sent
    /// (hyper's parsed headers are trimmed).
    capture: Arc<std::sync::Mutex<Vec<u8>>>,
}

/// More than any head hyper accepts (its read buffer stops at ~400 KiB).
const HEAD_CAPTURE: usize = 1024 * 1024;

/// What http.client makes of the raw answer's final head: whether it
/// decodes chunks (`headers.get("transfer-encoding").lower() ==
/// "chunked"`) and how many Transfer-Encoding headers it parsed; None when
/// the head's end isn't in `raw`. Lines split at `\n` (`readline`); 100
/// Continue heads skipped; header values as email's compat32 policy gives
/// them (whitespace after the colon stripped, the trailing one kept,
/// continuation lines joined in); a line that is neither a header nor a
/// continuation ends the headers (as email's parser does).
pub fn http_client_chunked(raw: &[u8]) -> Option<(bool, usize)> {
    let mut lines = raw.split_inclusive(|&b| b == b'\n');
    let blank = |l: &[u8]| l == b"\r\n" || l == b"\n";
    // The status lines: skip 100 Continue heads.
    loop {
        let status = lines.next()?;
        if !status.ends_with(b"\n") {
            return None;
        }
        let code = status
            .split(|b| b.is_ascii_whitespace())
            .filter(|p| !p.is_empty())
            .nth(1)
            .unwrap_or_default();
        if code != b"100" {
            break;
        }
        loop {
            let l = lines.next()?;
            if blank(l) {
                break;
            }
        }
    }
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    loop {
        let line = lines.next()?;
        if !line.ends_with(b"\n") {
            return None;
        }
        if blank(line) {
            break;
        }
        if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            if let Some(last) = headers.last_mut() {
                last.1.extend_from_slice(line);
                continue;
            }
        }
        match line.iter().position(|&b| b == b':') {
            Some(i) => {
                let name = line.get(..i).unwrap_or_default().to_ascii_lowercase();
                let value = line.get(i.saturating_add(1)..).unwrap_or_default();
                let start = value
                    .iter()
                    .position(|&b| b != b' ' && b != b'\t')
                    .unwrap_or(value.len());
                headers.push((name, value.get(start..).unwrap_or_default().to_vec()));
            }
            // Not a header line: the headers end here (the rest is body).
            None => break,
        }
    }
    let te: Vec<&Vec<u8>> = headers
        .iter()
        .filter(|(n, _)| n.as_slice() == b"transfer-encoding")
        .map(|(_, v)| v)
        .collect();
    let chunked = te.first().is_some_and(|v| {
        let mut v = v.as_slice();
        while let Some(rest) = v.strip_suffix(b"\n").or_else(|| v.strip_suffix(b"\r")) {
            v = rest;
        }
        v.eq_ignore_ascii_case(b"chunked")
    });
    Some((chunked, te.len()))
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
            let room = HEAD_CAPTURE.saturating_sub(cap.len());
            let new = buf.filled().get(before..).unwrap_or_default();
            cap.extend_from_slice(new.get(..room.min(new.len())).unwrap_or_default());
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
    let Some(port) = port else {
        return FetchError::Shared("OverflowError: port must be 0-65535.".to_string());
    };
    if name.starts_with('[') && name.ends_with(']') && name.len() >= 2 {
        name = name
            .get(1..name.len().saturating_sub(1))
            .unwrap_or_default()
            .to_string();
    }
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

async fn get_once(url: &str, per_op: Duration, resolver: &Resolver) -> Result<Answer, FetchError> {
    use http_body_util::BodyExt;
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
    let capture = Arc::new(std::sync::Mutex::new(Vec::new()));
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
    let driver = tokio::spawn(conn);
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
        let interim = std::sync::Arc::new(std::sync::Mutex::new((0usize, false)));
        let seen = interim.clone();
        hyper::ext::on_informational(&mut req, move |res| {
            let mut s = seen.lock().unwrap_or_else(|e| e.into_inner());
            s.0 = s.0.saturating_add(1);
            if res.status().as_u16() != 100 {
                s.1 = true;
            }
        });
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| hyper_failure(&e))?;
        let (count, other_than_100) = *interim.lock().unwrap_or_else(|e| e.into_inner());
        if other_than_100 || count >= MAX_INTERIM_RESPONSES {
            return Err(FetchError::RustOnly(
                "HTTPError: an informational answer http.client takes as the final status"
                    .to_string(),
            ));
        }
        // http.client decodes chunks only when the first Transfer-Encoding
        // `.lower()`s to exactly "chunked"; hyper decodes `…, chunked` and
        // several headers too. Anything but none or one exact `chunked`:
        // Rust-only.
        // hyper trims header values; the raw head says what http.client
        // sees ("chunked " is not chunked there).
        let te: Vec<&[u8]> = resp
            .headers()
            .get_all(hyper::header::TRANSFER_ENCODING)
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        let raw = http_client_chunked(&capture.lock().unwrap_or_else(|e| e.into_inner()));
        let agree = match (te.as_slice(), raw) {
            ([], Some((false, 0))) => true,
            ([one], Some((true, 1))) => one.eq_ignore_ascii_case(b"chunked"),
            _ => false,
        };
        if !agree {
            return Err(FetchError::RustOnly(
                "HTTPError: a Transfer-Encoding http.client reads differently".to_string(),
            ));
        }
        let status = resp.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let header = |name: &str| {
                resp.headers().get(name).map(|v| {
                    v.as_bytes()
                        .iter()
                        .map(|&b| char::from(b))
                        .collect::<String>()
                })
            };
            let location = header("location").or_else(|| header("uri"));
            return Ok(Answer::Redirect(
                status.as_u16(),
                status.canonical_reason().unwrap_or_default(),
                location,
            ));
        }
        if !status.is_success() {
            return Err(FetchError::Shared(format!(
                "HTTPError: HTTP Error {}: {}",
                status.as_u16(),
                status.canonical_reason().unwrap_or_default()
            )));
        }
        let mut body = resp.into_body();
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
        Ok(Answer::Body(out))
    }
    .await;
    driver.abort();
    result
}

// ── Coverage and gauges ──────────────────────────────────────────────

/// `crl_coverage_problems(cache)`: for each CA file whose certificate
/// loads, the configured list kinds none of whose last good CRLs that CA
/// issued (by issuer name). A start-up warning, never a refusal.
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
        let left = if missing.len() == 2 {
            "GATE_REVOKED_FILE alone"
        } else if missing.contains(&"GATE_CRL_URLS") {
            "its delta CRL and GATE_REVOKED_FILE only"
        } else {
            "its full CRL and GATE_REVOKED_FILE only (until a full rebuild)"
        };
        let cn = cas.ca_subject_cn(path, log);
        out.push(format!(
            "no list in {} is a CRL of the {label} CA {} ({path}): its certificates count with revocations from {left}",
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
