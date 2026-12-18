//! Vault's CRLs (group-gate.py ~3028–3216): `parse_crl` (src/x509.rs),
//! `CrlSource`, `CrlCache`, `crl_coverage_problems`,
//! `warn_crl_coverage`, and the CRL / revoked-file gauges of `/metrics`.
//!
//! Every function that reads the clock takes `now` (unix seconds). The
//! fetch runs on its own task: a request only ever reads the last applied
//! state (a short read lock), never waits on the network.
//!
//! **Fetch differences (recorded in PORTING.md):** like Python's
//! `urlopen(url, timeout=5)` this follows http:// redirects (urllib's
//! targets, repeat and count limits) and, like `resp.read(16 MiB)`, reads
//! at most 16 MiB and parses that prefix. Unlike it, a redirect to https
//! / ftp fails (no TLS client), `http_proxy` / `no_proxy` are ignored,
//! and 5 s bounds the whole fetch (Python: each socket operation). A
//! failure keeps the last good list, which stops counting an hour past
//! its nextUpdate.

use crate::certs::{CaFiles, CaPaths, RevokedFile};
use crate::metrics::{CrlGauges, Gauges, Metrics};
use crate::pyfmt::py_repr_opt;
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
        }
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
    /// list without nextUpdate is never ready).
    pub fn ready(&self, now: f64) -> bool {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        !state.is_empty()
            && state.iter().all(|s| {
                s.last_success > 0.0 && s.next_update.is_some_and(|n| now <= n + CRL_STALE_GRACE)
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
    /// body read (or the fetch's error text `Type: message`).
    pub fn apply(
        &self,
        index: usize,
        fetched: Result<Vec<u8>, String>,
        now: f64,
        metrics: &Metrics,
        log: &mut dyn FnMut(String),
    ) -> bool {
        let Some(source) = self.sources.get(index) else {
            return false;
        };
        let parsed = fetched.and_then(|data| {
            let info = parse_crl(&data).map_err(|e| e.to_string())?;
            let issuer = info.issuer.map_err(|e| e.to_string())?;
            Ok((info.serials, info.next_update, issuer))
        });
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let Some(src) = state.get_mut(index) else {
            return false;
        };
        match parsed {
            Err(err) => {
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
            let fetched = fetch(&source.url).await;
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
            tokio::time::sleep(Duration::from_secs_f64(self.interval)).await;
        }
    }
}

// ── The fetch ────────────────────────────────────────────────────────

/// `urlopen(url, timeout=5).read(16 MiB)` (http:// only): the first
/// `CRL_BODY_MAX` bytes of a 2xx answer, or the error's `Type: message`,
/// within `CRL_FETCH_TIMEOUT` in all.
pub async fn fetch(url: &str) -> Result<Vec<u8>, String> {
    match tokio::time::timeout(CRL_FETCH_TIMEOUT, fetch_following(url)).await {
        Ok(r) => r,
        Err(_) => Err("TimeoutError: timed out".to_string()),
    }
}

/// `HTTPRedirectHandler.max_repeats` / `max_redirections`.
const MAX_REPEATS: usize = 4;
const MAX_REDIRECTIONS: usize = 10;

/// urllib's redirect handling: 301 / 302 / 303 / 307 / 308 with a
/// `Location` (else `URI`) header are followed, the target joined to the
/// current URL; a URL already visited 4 times or a 10th distinct one ends
/// it. A target urllib would fetch over https / ftp fails here (no TLS
/// client: deny side, the last good list is kept).
async fn fetch_following(url: &str) -> Result<Vec<u8>, String> {
    let mut visited: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut current = url.to_string();
    loop {
        match get_once(&current).await? {
            Answer::Body(body) => return Ok(body),
            Answer::Redirect(code, reason, location) => {
                let redirect_error = || format!("HTTPError: HTTP Error {code}: {reason}");
                let location = location.ok_or_else(redirect_error)?;
                let next = join_redirect(&current, &location).ok_or_else(redirect_error)?;
                let seen = visited.get(&next).copied().unwrap_or(0);
                if seen >= MAX_REPEATS || visited.len() >= MAX_REDIRECTIONS {
                    return Err(format!(
                        "HTTPError: HTTP Error {code}: The HTTP server returned a redirect error that would lead to an infinite loop."
                    ));
                }
                visited.insert(next.clone(), seen.saturating_add(1));
                current = next;
            }
        }
    }
}

/// `urljoin(current, location)` for the targets this fetch can follow
/// (http only); None for every other scheme.
pub fn join_redirect(current: &str, location: &str) -> Option<String> {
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
            let b = u8::try_from(u32::from(c)).ok()?;
            quoted.push_str(&format!("%{b:02X}"));
        }
    }
    let (scheme, rest) = split_scheme(&quoted);
    let base = split_url(current)?;
    let target = match scheme.as_deref() {
        // https / ftp: urllib would follow, this fetch can't (no TLS).
        Some("https") | Some("ftp") => return None,
        Some("http") | None => {
            if let Some(after) = rest.strip_prefix("//") {
                let mut t = split_url(&format!("http://{after}"))?;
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
        Some(_) => return None,
    };
    Some(target.unsplit())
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

async fn get_once(url: &str) -> Result<Answer, String> {
    use http_body_util::BodyExt;
    let url_error = |e: &dyn std::fmt::Display| format!("URLError: <urlopen error {e}>");
    // Request.full_url drops the fragment.
    let url = url.split('#').next().unwrap_or_default();
    let uri: hyper::Uri = url
        .parse()
        .map_err(|e| format!("ValueError: unknown url ({e})"))?;
    if uri.scheme_str() != Some("http") {
        return Err("URLError: <urlopen error unknown url type>".to_string());
    }
    let authority = uri
        .authority()
        .ok_or_else(|| "URLError: <urlopen error no host given>".to_string())?
        .clone();
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = authority.port_u16().unwrap_or(80);
    let path = uri
        .path_and_query()
        .map_or("/".to_string(), |p| p.as_str().to_string());
    let stream = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| url_error(&e))?;
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| url_error(&e))?;
    let driver = tokio::spawn(conn);
    let result = async {
        let req = hyper::Request::get(path)
            .header(hyper::header::HOST, authority.as_str())
            .header(hyper::header::USER_AGENT, "group-gate")
            .header(hyper::header::CONNECTION, "close")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|e| url_error(&e))?;
        let resp = sender.send_request(req).await.map_err(|e| url_error(&e))?;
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
            return Err(format!(
                "HTTPError: HTTP Error {}: {}",
                status.as_u16(),
                status.canonical_reason().unwrap_or_default()
            ));
        }
        let mut body = resp.into_body();
        let mut out: Vec<u8> = Vec::new();
        while out.len() < CRL_BODY_MAX {
            let Some(frame) = body.frame().await else {
                break;
            };
            let frame = frame.map_err(|e| format!("IncompleteRead: {e}"))?;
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
