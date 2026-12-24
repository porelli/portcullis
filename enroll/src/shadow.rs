//! Shadow mode (Task 21; branch `shadow/enroll-rust` only, never merged):
//! the test server's tee in front of the Go enroll.
//!
//! With `ENROLL_SHADOW_UPSTREAM=<host>` (the Go enroll's service name,
//! `enroll-go`) Rust runs as `enroll` on the ports Go would: the public
//! invite listener (`LISTEN_ADDR`, :8443), the internal API (:8444) and
//! Keycloak's back channel (`INVITE_OIDC_ADDR`, :8445). The loopback CLI
//! listener (127.0.0.1:8446) is not served at all: `./portcullis invite`
//! runs against `enroll-go` during the shadow. Unset = the normal server;
//! set but not a bare host name = no start (exit 1).
//!
//! - **Go answers.** Every connection is proxied byte for byte to the same
//!   port on the upstream ([`tee`]): the client gets exactly Go's bytes.
//!   Go unreachable = a 502 to the client and one `shadow: upstream
//!   unreachable` line, no diff line.
//! - **Rust computes its own answer alongside**, one request at a time in
//!   the order Go answered, on its own server stack (the listeners'
//!   handlers on loopback-only ports, the same mux, cross-origin protection
//!   and panic guard): read-only routes for real; mutating ones validate
//!   only behind the `ShadowBackend` guard ([`backend`]), which refuses
//!   every mutating Vault / Keycloak call before any network I/O; Go's
//!   random values and outcomes adopted so the invite state machine stays
//!   comparable (the token of Go's 201 `url`, the cookie of `Set-Cookie`,
//!   the code of `Location`, the access token, Go's invite expiry, Go's
//!   Keycloak outcome).
//! - **Rust writes no state anywhere** (its invites, redemptions, codes and
//!   rate counters live in memory, as Go's). It logs only `SHADOW-DIFF
//!   {json}` lines ([`compare`]) and lines prefixed `shadow: ` (its own
//!   log lines, verbatim after the prefix).

pub mod backend;
pub mod compare;
pub mod http1;
pub mod tee;

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};
use zeroize::Zeroizing;

use crate::config::{Config, StartupError};
use crate::invite::crypto::RustCrypto;
use crate::server::{self, Listener, Overrides, State, Tuning};

use compare::{Answer, Facts, Kind, TagKey};
use http1::Parse;

/// The environment variable that turns shadow mode on.
pub const ENV: &str = "ENROLL_SHADOW_UPSTREAM";

/// Where shadow lines go (stderr in the binary): one line, no newline.
pub type Sink = Arc<dyn Fn(&str) + Send + Sync>;

/// How long the comparison waits for a request's body Go answered early.
const BODY_WAIT: Duration = Duration::from_secs(5);
/// How long Rust gets for its own answer (above the 15 s operations).
const RUST_WAIT: Duration = Duration::from_secs(40);
/// Requests waiting for the comparison.
const QUEUE: usize = 1024;
/// Connections per listener (D12's cap).
const MAX_CONNS: usize = 1024;
/// Go's accept retry backoff (server.go Serve: 5 ms doubling to 1 s).
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(5);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// `ENROLL_SHADOW_UPSTREAM`'s value: a bare host name or IPv4 address (no
/// scheme, port or path) that isn't the shadow itself, or the refusal
/// text.
pub fn parse_upstream(v: &[u8]) -> Result<String, String> {
    let mut own = Vec::new();
    if let Ok(h) = std::env::var("HOSTNAME") {
        own.push(h);
    }
    if let Ok(h) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        own.push(h.trim().to_string());
    }
    parse_upstream_with(v, &own)
}

/// [`parse_upstream`] with this container's own names given. Refused:
/// `localhost` (and `*.localhost`), `enroll` (the shadow's own service
/// name), a loopback or unspecified address, and `own` (the container's
/// host name): each would send the shadow's bytes back to itself. A name
/// that resolves to this host is refused by the tee as well
/// ([`tee::is_local`]).
pub fn parse_upstream_with(v: &[u8], own: &[String]) -> Result<String, String> {
    let bad = || {
        format!(
            "{ENV} must be the Go enroll's host name (e.g. enroll-go), without scheme, port or path"
        )
    };
    let s = std::str::from_utf8(v).map_err(|_| bad())?;
    let ok = !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !ok {
        return Err(bad());
    }
    let lower = s.to_ascii_lowercase();
    let local_ip = lower
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "enroll"
        || local_ip
        || own
            .iter()
            .any(|o| !o.is_empty() && o.eq_ignore_ascii_case(&lower))
    {
        return Err(format!(
            "{ENV} names the shadow itself ({s}): it must be the Go enroll's host name (e.g. enroll-go)"
        ));
    }
    Ok(s.to_string())
}

/// The three listeners shadow mode serves (never [`Listener::Local`]).
pub const LISTENERS: [Listener; 3] = [Listener::Public, Listener::Oidc, Listener::Api];

/// Shadow mode's settings.
pub struct Options {
    /// Where each listener listens (production: the config's addresses).
    pub listen: Vec<(Listener, String)>,
    /// Go's `host:port` per listener.
    pub upstream: Vec<(Listener, String)>,
    /// SHADOW-DIFF and `shadow:` lines.
    pub sink: Sink,
    /// Rust's own log lines (prefixed `shadow: `); None = leave the log
    /// output as it is (tests).
    pub rust_log: Option<Box<dyn Write + Send>>,
    pub tuning: Tuning,
    /// The bytes observation may hold ([`tee::DEFAULT_BUDGET`]).
    pub budget: usize,
    /// Whether Go may be at one of this host's own addresses (tests; in
    /// production that address would be the shadow itself: refused).
    pub upstream_local_ok: bool,
}

/// A running shadow.
pub struct Running {
    /// Each listener's bound address.
    pub addrs: Vec<(Listener, std::net::SocketAddr)>,
    /// Never ends (shadow mode runs until the process is stopped).
    pub done: tokio::task::JoinHandle<String>,
    /// Rust's services (tests look at the adopted state).
    pub state: State,
    /// Requests compared so far.
    pub compared: Arc<AtomicU64>,
    /// The observation's memory budget and "not compared" counters.
    pub budget: Arc<tee::Budget>,
}

/// A writer that puts `shadow: ` before every line.
struct Prefixed(Box<dyn Write + Send>);

impl Write for Prefixed {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let mut out = Vec::with_capacity(b.len().saturating_add(16));
        for line in b.split_inclusive(|&c| c == b'\n') {
            out.extend_from_slice(b"shadow: ");
            out.extend_from_slice(line);
        }
        self.0.write_all(&out)?;
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// What the comparison needs.
struct Eval {
    budget: Arc<tee::Budget>,
    state: State,
    crypto: Arc<backend::ShadowCrypto>,
    keycloak: Arc<backend::ShadowKeycloak>,
    /// Rust's own loopback listener per listener.
    internal: Vec<(&'static str, std::net::SocketAddr)>,
    key: TagKey,
    sink: Sink,
    compared: Arc<AtomicU64>,
}

/// Starts shadow mode on the running runtime: the guard, Rust's services
/// with the shadow's crypto and Keycloak actions, Rust's loopback
/// listeners, the comparison and the tee listeners.
pub async fn start(cfg: Config, opts: Options) -> Result<Running, String> {
    backend::install(&cfg.vault_approle_mount);
    if let Some(w) = opts.rust_log {
        gocompat::log::set_output(Some(Box::new(Prefixed(w))));
    }
    let key = TagKey::generate().ok_or("shadow: the OS RNG failed")?;
    let inner = RustCrypto::generate().map_err(|_| StartupError::InviteService.log_line())?;
    let crypto = Arc::new(backend::ShadowCrypto::new(inner));
    let keycloak = Arc::new(backend::ShadowKeycloak::default());
    let state = server::start_state_with(
        cfg,
        opts.tuning,
        Some(Overrides {
            crypto: crypto.clone(),
            actions: keycloak.clone(),
        }),
    )
    .map_err(|e| e.log_line())?;
    // main.go:711-716's start-up login line (prefixed like every line).
    gocompat::log::printf_bytes(&state.vault().startup_line().await);
    let mut internal = Vec::new();
    let opts_sink = opts.sink.clone();
    for l in LISTENERS {
        let tcp = server::bind("127.0.0.1:0")?;
        let addr = tcp.local_addr().map_err(|e| e.to_string())?;
        let h: Arc<dyn gocompat::http::server::Handler> =
            Arc::new(server::listener_handler(&state, l)?);
        let opts = state.serve_opts().clone();
        let sink = opts_sink.clone();
        tokio::spawn(async move {
            let e = server::serve(tcp, h, &opts).await;
            // Never an exit: the tee keeps forwarding to Go; the
            // comparisons for this listener count as "Rust unreachable".
            sink(&format!(
                "shadow: Rust's {} listener stopped: {e}; still forwarding, its requests are not compared",
                l.name()
            ));
        });
        internal.push((l.name(), addr));
    }
    let (items_tx, items_rx) = mpsc::channel::<tee::Item>(QUEUE);
    let compared = Arc::new(AtomicU64::new(0));
    let budget = tee::Budget::new(opts.budget);
    let eval = Arc::new(Eval {
        budget: budget.clone(),
        state: state.clone(),
        crypto,
        keycloak,
        internal,
        key,
        sink: opts.sink.clone(),
        compared: compared.clone(),
    });
    tokio::spawn(worker(items_rx, eval));
    let mut addrs = Vec::new();
    for l in LISTENERS {
        let listen = opts
            .listen
            .iter()
            .find(|(x, _)| *x == l)
            .map(|(_, a)| a.clone())
            .ok_or("shadow: a listener without an address")?;
        let upstream = opts
            .upstream
            .iter()
            .find(|(x, _)| *x == l)
            .map(|(_, a)| a.clone())
            .ok_or("shadow: a listener without an upstream")?;
        let tcp = server::bind(&listen)?;
        let addr = tcp.local_addr().map_err(|e| e.to_string())?;
        let t = Arc::new(tee::Tee::new(
            l.name(),
            addr.port(),
            upstream,
            items_tx.clone(),
            opts.sink.clone(),
            budget.clone(),
            opts.upstream_local_ok,
        ));
        let sink = opts.sink.clone();
        tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(MAX_CONNS));
            let errors = tee::Every::new();
            let mut backoff = ACCEPT_BACKOFF_MIN;
            loop {
                let Ok(permit) = sem.clone().acquire_owned().await else {
                    return;
                };
                match tcp.accept().await {
                    Ok((c, _)) => {
                        backoff = ACCEPT_BACKOFF_MIN;
                        let t = t.clone();
                        tokio::spawn(async move {
                            tee::serve(c, t).await;
                            drop(permit);
                        });
                    }
                    // Go's Serve retries a temporary accept error with a
                    // backoff; the shadow retries every error the same way
                    // and never exits for one (logged at most every 10 s).
                    Err(e) => {
                        drop(permit);
                        if let Some(n) = errors.due() {
                            sink(&format!(
                                "shadow: accept tcp {addr}: {e}; retrying ({n} error(s) since the last line)"
                            ));
                        }
                        tokio::time::sleep(backoff).await;
                        backoff = backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                    }
                }
            }
        });
        addrs.push((l, addr));
    }
    // Nothing ends shadow mode but the process: a stopped Rust listener or
    // comparison only stops the comparing (logged), never the forwarding.
    let done = tokio::spawn(std::future::pending::<String>());
    Ok(Running {
        addrs,
        done,
        state,
        compared,
        budget,
    })
}

/// main's shadow mode: `upstream` is `ENROLL_SHADOW_UPSTREAM`'s raw value.
/// The exit code.
pub fn main(cfg: Config, lines: &[String], upstream: &[u8]) -> i32 {
    let host = match parse_upstream(upstream) {
        Ok(h) => h,
        Err(t) => {
            gocompat::log::printf(&t);
            return 1;
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            gocompat::log::printf(&format!("enroll: runtime: {e}"));
            return 1;
        }
    };
    let stderr_sink: Sink = Arc::new(|l: &str| {
        let mut e = std::io::stderr().lock();
        let _ = e.write_all(l.as_bytes());
        let _ = e.write_all(b"\n");
    });
    let ready = cfg.ready_lines();
    let port_of = |a: &str| -> Option<u16> {
        let (_, p) = gocompat::net::split_host_port(a).ok()?;
        p.parse().ok()
    };
    let mut listen = Vec::new();
    let mut up = Vec::new();
    for l in LISTENERS {
        let a = match l {
            Listener::Public => cfg.listen_addr.clone(),
            Listener::Oidc => cfg.invite_oidc_addr.clone(),
            _ => crate::invite::INVITE_API_ADDR.to_string(),
        };
        let Some(port) = port_of(&a) else {
            gocompat::log::printf(&format!("shadow: {} has no numeric port", l.name()));
            return 1;
        };
        up.push((l, format!("{host}:{port}")));
        listen.push((l, a));
    }
    let opts = Options {
        listen,
        upstream: up,
        sink: stderr_sink,
        rust_log: Some(Box::new(std::io::stderr())),
        tuning: Tuning::go(),
        budget: tee::DEFAULT_BUDGET,
        upstream_local_ok: false,
    };
    let code = rt.block_on(async move {
        let running = match start(cfg, opts).await {
            Ok(r) => r,
            Err(t) => {
                gocompat::log::printf(&t);
                return 1;
            }
        };
        for l in lines {
            gocompat::log::printf(l);
        }
        for l in &ready {
            gocompat::log::printf(l);
        }
        gocompat::log::printf(&format!("shadow mode: every answer is {host}'s"));
        let t = running.done.await.unwrap_or_default();
        gocompat::log::printf(&t);
        1
    });
    rt.shutdown_background();
    code
}

/// The comparison, one item at a time. Each runs in its own task, so a
/// panic in Rust's code ends that comparison only (counted, logged at most
/// every 10 s), never the worker.
async fn worker(mut rx: mpsc::Receiver<tee::Item>, eval: Arc<Eval>) {
    while let Some(item) = rx.recv().await {
        let e = eval.clone();
        let failed = tokio::spawn(async move { e.compare(item).await })
            .await
            .is_err();
        // Belt and braces next to compare's own guard.
        drop(eval.guard());
        if failed {
            eval.budget.note(tee::Why::Failed, &eval.sink);
        }
        eval.compared.fetch_add(1, Ordering::SeqCst);
    }
}

/// The 32 random bytes of a base64url (no padding) value Go drew with
/// `randomToken(32)`.
fn drawn(v: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let b = compare::raw_url_decode_z(v)?;
    (b.len() == 32).then_some(b)
}

/// The invite token of a 201's `url`.
fn create_token(go: &Answer) -> Option<Zeroizing<Vec<u8>>> {
    let url = compare::json_str(&go.body, "url")?;
    let at = url.windows(8).rposition(|w| w == b"/invite/")?;
    Some(Zeroizing::new(url.get(at.checked_add(8)?..)?.to_vec()))
}

fn cookie_value(go: &Answer) -> Option<Zeroizing<Vec<u8>>> {
    go.headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(b"Set-Cookie"))
        .find_map(|(_, v)| {
            let rest = v.strip_prefix(b"portcullis_invite=")?;
            let end = rest.iter().position(|&b| b == b';').unwrap_or(rest.len());
            Some(Zeroizing::new(rest.get(..end)?.to_vec()))
        })
}

fn location_code(go: &Answer) -> Option<Zeroizing<Vec<u8>>> {
    let loc = go.header(b"Location")?;
    let q = loc.splitn(2, |&b| b == b'?').nth(1)?;
    q.split(|&b| b == b'&').find_map(|kv| {
        let v = kv.strip_prefix(b"code=")?;
        compare::query_unescape_z(v)
    })
}

/// Clears the adopted values and Go's Keycloak outcome when dropped: at
/// the end of every comparison, also one that panics or is cancelled, so
/// no later comparison can take them.
struct AdoptGuard {
    crypto: Arc<backend::ShadowCrypto>,
    keycloak: Arc<backend::ShadowKeycloak>,
}

impl Drop for AdoptGuard {
    fn drop(&mut self) {
        self.crypto.clear();
        self.keycloak.set_outcome(None);
    }
}

impl Eval {
    fn guard(&self) -> AdoptGuard {
        AdoptGuard {
            crypto: self.crypto.clone(),
            keycloak: self.keycloak.clone(),
        }
    }

    fn internal(&self, listener: &str) -> Option<std::net::SocketAddr> {
        self.internal
            .iter()
            .find(|(n, _)| *n == listener)
            .map(|(_, a)| *a)
    }

    /// Adopts what Go drew for this request (module doc).
    fn adopt(&self, kind: Kind, go: Option<&Answer>) {
        let take = |v: Option<Zeroizing<Vec<u8>>>| {
            if let Some(b) = v.as_deref().and_then(|x| drawn(x)) {
                self.crypto.adopt(b);
            }
        };
        match (kind, go) {
            (Kind::Create, Some(g)) if g.status == 201 => take(create_token(g)),
            (Kind::Redeem, g) => {
                let ok = g.is_some_and(|g| g.status == 303);
                self.keycloak.set_outcome(Some(ok));
                if let Some(g) = g.filter(|_| ok) {
                    take(cookie_value(g));
                }
            }
            (Kind::Authorize, Some(g)) if g.status == 302 => take(location_code(g)),
            (Kind::Token, Some(g)) if g.status == 200 => {
                take(compare::json_str(&g.body, "access_token").map(|v| Zeroizing::new(v.to_vec())))
            }
            _ => {}
        }
    }

    /// Go's invite expiry into Rust's copy of the invite.
    fn adopt_expiry(&self, go: &Answer) {
        let (Some(token), Some(exp)) =
            (create_token(go), compare::json_str(&go.body, "expires_at"))
        else {
            return;
        };
        let Some(t) = gocompat::gotime::parse_rfc3339(exp)
            .ok()
            .and_then(|t| u64::try_from(t.unix).ok())
            .and_then(|s| std::time::UNIX_EPOCH.checked_add(Duration::from_secs(s)))
        else {
            return;
        };
        let inv = self.state.invite_service();
        let k = inv.hash_key(&token);
        inv.with_state(|st| {
            if let Some(i) = st.invites.get_mut(&k) {
                i.expires = t;
            }
        });
    }

    async fn compare(&self, item: tee::Item) {
        let req = match item.req.complete(BODY_WAIT).await {
            Ok(r) => r,
            // Dropped by the observer: counted there.
            Err(tee::Missing::Abandoned) => return,
            Err(tee::Missing::Timeout) => {
                (self.sink)("shadow: not compared: the request never arrived whole");
                return;
            }
        };
        let route = compare::route(item.listener, &req.method, &req.target);
        let Some(addr) = self.internal(item.listener) else {
            return;
        };
        let reset = self.guard();
        self.adopt(route.kind, item.go.as_ref());
        let before = backend::reached();
        let rust = match ask(addr, req.raw.bytes(), &req.method, &self.budget).await {
            Ok(r) => r,
            Err(why) => {
                self.budget.note(why, &self.sink);
                return;
            }
        };
        // Measured once Rust's answer is whole: an upper bound on when
        // Rust's handler read its clock.
        let replay_lag = item.go_done.elapsed();
        let reached = backend::reached() != before;
        drop(reset);
        if route.kind == Kind::Create {
            if let (Some(g), Some(r)) = (item.go.as_ref(), rust.as_ref()) {
                if g.status == 201 && r.status == 201 {
                    self.adopt_expiry(g);
                }
            }
        }
        if let Some(line) = compare::diff(
            &self.key,
            &route,
            item.listener,
            item.port,
            item.go.as_ref(),
            rust.as_ref(),
            Facts {
                rust_reached: reached,
                replay_lag,
            },
        ) {
            (self.sink)(&format!("SHADOW-DIFF {line}"));
        }
    }
}

/// Rust's answer to `raw` from its own loopback listener (None: it closed
/// without one, or not within [`RUST_WAIT`]); held within the budget and
/// [`tee::RESP_CAP`] like Go's, framed as it arrives like Go's (Err: not
/// compared, why: over a cap or the budget, or the listener is gone).
async fn ask(
    addr: std::net::SocketAddr,
    raw: &[u8],
    method: &[u8],
    budget: &Arc<tee::Budget>,
) -> Result<Option<Answer>, tee::Why> {
    let run = async {
        let Ok(c) = TcpStream::connect(addr).await else {
            return Err(tee::Why::RustDown);
        };
        let (mut rd, wr) = c.into_split();
        // The request is written while the answer is read: an answer Rust
        // sends before taking the whole request (a 413 in the middle of a
        // body) is kept and compared, also when the write then fails. The
        // write half is kept open (never a FIN: Go-style servers cancel a
        // request whose client went away).
        let write = async move {
            let mut wr = wr;
            let _ = wr.write_all(raw).await;
            wr
        };
        tokio::pin!(write);
        let mut writing = true;
        let mut _kept = None;
        let mut buf = tee::ZBuf::new(budget, tee::RESP_CAP);
        let mut framer = tee::Framer::default();
        let mut chunk = Zeroizing::new(vec![0u8; 16 * 1024]);
        let mut eof = false;
        loop {
            if !buf.is_empty() || eof {
                if framer.ready(buf.as_slice(), method, eof)? {
                    match http1::response(buf.as_slice(), method, eof) {
                        Parse::Done(r) if r.interim => {
                            buf.drop_front(r.len);
                            framer.reset();
                            continue;
                        }
                        Parse::Done(r) => return Ok(Some(Answer::from_resp(r))),
                        Parse::Broken => return Ok(None),
                        Parse::Need if eof => return Ok(None),
                        Parse::Need => {}
                    }
                } else if eof {
                    return Ok(None);
                }
            }
            let r = tokio::select! {
                w = &mut write, if writing => {
                    writing = false;
                    _kept = Some(w);
                    continue;
                }
                r = rd.read(&mut chunk[..]) => r,
            };
            match r {
                Ok(0) | Err(_) => eof = true,
                Ok(n) => buf.extend(chunk.get(..n).unwrap_or_default())?,
            }
        }
    };
    tokio::time::timeout(RUST_WAIT, run)
        .await
        .unwrap_or(Ok(None))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]
    use super::*;

    /// A comparison that panics after adopting, or is cancelled (a
    /// timeout), leaves nothing for the next one: it draws its own random
    /// bytes and sees no Keycloak outcome.
    #[test]
    fn adopted_values_never_outlive_their_comparison() {
        use crate::invite::crypto::InviteCrypto;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let crypto = Arc::new(backend::ShadowCrypto::new(RustCrypto::generate().unwrap()));
        let keycloak = Arc::new(backend::ShadowKeycloak::default());
        let adopted = [7u8; 32];
        let guard = || AdoptGuard {
            crypto: crypto.clone(),
            keycloak: keycloak.clone(),
        };
        let (c, k) = (crypto.clone(), keycloak.clone());
        let g = guard();
        let panicked = rt.block_on(async move {
            tokio::spawn(async move {
                let _g = g;
                c.adopt(Zeroizing::new(adopted.to_vec()));
                k.set_outcome(Some(true));
                panic!("a comparison that fails after adopting");
            })
            .await
        });
        assert!(panicked.is_err());
        assert_eq!((crypto.queued(), keycloak.outcome()), (0, None));
        let mut next = [0u8; 32];
        crypto.fill_random(&mut next).unwrap();
        assert_ne!(next, adopted);
        let (c, k) = (crypto.clone(), keycloak.clone());
        let g = guard();
        let timed_out = rt.block_on(async move {
            tokio::time::timeout(Duration::from_millis(20), async move {
                let _g = g;
                c.adopt(Zeroizing::new(adopted.to_vec()));
                k.set_outcome(Some(true));
                tokio::time::sleep(Duration::from_secs(30)).await;
            })
            .await
        });
        assert!(timed_out.is_err());
        assert_eq!((crypto.queued(), keycloak.outcome()), (0, None));
        crypto.fill_random(&mut next).unwrap();
        assert_ne!(next, adopted);
    }

    /// Rust answering before taking the whole request (a 413 in the middle
    /// of a 1 MiB body) and closing: the answer is kept, though the write
    /// fails.
    #[test]
    fn ask_keeps_an_early_answer() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut c, _) = l.accept().await.unwrap();
                let mut got = 0usize;
                let mut b = [0u8; 4096];
                while got < 10 << 10 {
                    match c.read(&mut b).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got += n,
                    }
                }
                let _ = c
                    .write_all(b"HTTP/1.1 413 Request Entity Too Large\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno")
                    .await;
                // Closed with the rest unread: a reset to the writer.
            });
            let mut raw = b"PUT /x HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n".to_vec();
            raw.resize(raw.len() + (1 << 20), b'x');
            let budget = tee::Budget::new(tee::DEFAULT_BUDGET);
            let a = ask(addr, &raw, b"PUT", &budget).await.unwrap().unwrap();
            assert_eq!(a.status, 413);
            assert_eq!(a.body.as_slice(), b"no");
        });
    }

    #[test]
    fn upstream_values() {
        assert_eq!(parse_upstream(b"enroll-go").as_deref(), Ok("enroll-go"));
        assert!(parse_upstream(b"172.31.0.5").is_ok());
        for bad in [
            &b""[..],
            b"http://enroll-go",
            b"enroll-go:8443",
            b"enroll-go/",
            b"-x",
            b"a..b",
            b"\xff",
            b"enroll go",
            b"localhost",
            b"LocalHost",
            b"a.localhost",
            b"enroll",
            b"127.0.0.1",
            b"127.1.2.3",
            b"0.0.0.0",
            b"shadowbox",
        ] {
            let own = ["shadowbox".to_string()];
            assert!(parse_upstream_with(bad, &own).is_err(), "{bad:?}");
        }
        assert!(parse_upstream_with(b"enroll-go", &["shadowbox".to_string()]).is_ok());
        assert!(tee::is_local("127.0.0.1".parse().unwrap()));
        assert!(tee::is_local("0.0.0.0".parse().unwrap()));
        assert!(!tee::is_local("192.0.2.1".parse().unwrap()));
    }
}
