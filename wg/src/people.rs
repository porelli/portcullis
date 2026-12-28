//! internal/people: the people VPN role. The stack's peers follow
//! `vpn.json`'s built-in peers and the clock; the role serves the edge on
//! 443, the redirect to https on 80 and the built-in resolver on 53.
//!
//! Pinned by tests/people.rs (people_test.go's tests, people_apply.json,
//! people_redirect.json) and tests/people_serve.rs (people_serve.json),
//! the vectors of wg/internal/people/oracle_test.go.
//!
//! Go's behaviour kept as is:
//! - A built-in server key is compared as a STRING with the stack's own
//!   (one with a CR / LF inside is refused although it decodes to the
//!   same key); the subnet as a parsed prefix.
//! - Every built-in peer goes to `sync_peers`: two peers whose key strings
//!   differ only by CR / LF (vpndoc accepts them; they are the same 32
//!   bytes) are "tunnel: duplicate peer key or address" and every peer is
//!   removed, as Go does.
//! - The server's peers carry no endpoint and no keepalive (Go passes
//!   neither): a client's handshake sets the endpoint.
//! - `serve`: gVisor's accept on a closed stack never matches
//!   `net.ErrClosed`, so Go's 443 loop keeps retrying every 50 ms and
//!   returns nil only once ctx ends; the :80 and :53 servers end with the
//!   log lines Go writes then (`people: http: accept tcp <addr>:80:
//!   endpoint is in invalid state`, the same for `dns/tcp` on :53, and
//!   `people: dns/udp: EOF`), only while ctx isn't done.
//!
//! D24: the :80 handler runs under `catch_unwind`: a panic answers 500
//! `internal error\n`, logs `wg: ERROR: request handler panicked (people
//! :80)` and counts `task="people_http"` when a registry is given.

use std::fs::File;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use gocompat::http::server::{
    self, Body, Config, Ctx, Handler, HandlerFuture, Reply, Request, ServerOptions,
};
use gocompat::http::{self as gohttp, Answer, Header};
use gocompat::log;
use gocompat::netip::Prefix;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::edge::{Clock, Edge};
use crate::metrics::Metrics;
use crate::resolver::dns_server;
use crate::status;
use crate::supervise;
use crate::tunnel::{PeerConfig, Stack};
use crate::vpndoc::{self, Doc};

/// Go `http.Server{ReadHeaderTimeout: 10 * time.Second}`.
pub const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Go `http.Server{IdleTimeout: 30 * time.Second}`.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Go's 443 accept loop's wait after an accept error.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

const UNREADABLE: &str = "people: the key file is unreadable";
const NO_KEY: &str = "people: the key file holds no WireGuard key";

/// Go `LoadKey`: the file's base64 private key (Go's `TrimSpace`, then
/// vpndoc's strict standard base64 of exactly 32 bytes). An empty (or
/// all-space) file is the role off: `Ok(None)`. The file's bytes and the
/// decoded key live only in zeroed buffers.
pub fn load_key(path: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    let b = read_secret(path).map_err(|()| UNREADABLE.to_string())?;
    let s = gocompat::strings::trim_space(&b);
    if s.is_empty() {
        return Ok(None);
    }
    decode_secret_key(s)
        .map(Some)
        .ok_or_else(|| NO_KEY.to_string())
}

/// vpndoc's strict standard base64 of exactly 32 bytes (Go `ParseKey`),
/// decoded into a zeroed buffer and copied straight into a zeroed key.
pub(crate) fn decode_secret_key(s: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let d = Zeroizing::new(
        gocompat::base64::Encoding::STD
            .strict()
            .decode_string(s)
            .ok()?,
    );
    let mut k = Zeroizing::new([0u8; 32]);
    if d.len() != k.len() {
        return None;
    }
    k.copy_from_slice(&d);
    Some(k)
}

/// The whole file in a zeroed buffer that grows by copying (the old one
/// zeroed on drop), never by `Vec`'s own reallocation.
pub(crate) fn read_secret(path: &Path) -> Result<Zeroizing<Vec<u8>>, ()> {
    let mut f = File::open(path).map_err(|_| ())?;
    let mut buf = Zeroizing::new(vec![0u8; 256]);
    let mut n = 0usize;
    loop {
        if n == buf.len() {
            let mut bigger = Zeroizing::new(vec![0u8; buf.len().saturating_mul(2)]);
            if let (Some(dst), Some(src)) = (bigger.get_mut(..n), buf.get(..n)) {
                dst.copy_from_slice(src);
            }
            buf = bigger;
        }
        let Some(rest) = buf.get_mut(n..) else {
            return Err(());
        };
        match f.read(rest) {
            Ok(0) => break,
            Ok(m) => n = n.saturating_add(m),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(()),
        }
    }
    buf.truncate(n);
    Ok(buf)
}

struct State {
    doc: Option<Arc<Doc>>,
    doc_err: Option<String>,
    ok: bool,
    err: String,
}

/// Go `Role`: keeps the stack's peers in line with the document and the
/// clock.
pub struct Role {
    stack: Arc<Stack>,
    subnet: Prefix,
    now: Clock,
    state: Mutex<State>,
}

impl Role {
    /// Go `NewRole`: a running stack whose address is `subnet`'s .1.
    pub fn new(stack: Arc<Stack>, subnet: Prefix, now: Clock) -> Role {
        Role {
            stack,
            subnet,
            now,
            state: Mutex::new(State {
                doc: None,
                doc_err: None,
                ok: false,
                err: "vpn.json: not read yet".to_string(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Go `SetDoc`: a new document (None + its error when it is missing or
    /// invalid: every peer is removed).
    pub fn set_doc(&self, d: Option<Arc<Doc>>, err: Option<String>) {
        let mut st = self.lock();
        st.doc = d;
        st.doc_err = err;
        self.apply(&mut st);
    }

    /// Go `Tick`: the current document again at the current time.
    pub fn tick(&self) {
        let mut st = self.lock();
        self.apply(&mut st);
    }

    fn fail(&self, st: &mut State, msg: &str) {
        let mut msg = msg.to_string();
        if self.stack.sync_peers(&[]).is_err() {
            msg.push_str("; removing the peers failed");
        }
        st.ok = false;
        st.err = msg;
    }

    /// Go `applyLocked`, its checks in its order.
    fn apply(&self, st: &mut State) {
        let Some(d) = st.doc.clone() else {
            let msg = st
                .doc_err
                .clone()
                .unwrap_or_else(|| "vpn.json: unavailable".to_string());
            self.fail(st, &msg);
            return;
        };
        let now = (self.now)();
        if !d.valid(now) {
            // The Hub stopped publishing (valid_until passed): no peer.
            self.fail(
                st,
                "vpn.json: past valid_until (the Hub hasn't republished it)",
            );
            return;
        }
        let Some(b) = d.builtin.as_ref() else {
            // The built-in provider is off: no peers.
            match self.stack.sync_peers(&[]) {
                Ok(()) => {
                    st.ok = true;
                    st.err.clear();
                }
                Err(e) => self.fail(st, &e),
            }
            return;
        };
        let k = &b.server_public_key;
        if !k.is_empty() && *k != self.stack.public_key() {
            self.fail(
                st,
                "vpn.json: builtin.server_public_key isn't this server's key",
            );
            return;
        }
        if b.subnet_prefix() != Some(&self.subnet) {
            self.fail(st, "vpn.json: builtin.subnet isn't this server's subnet");
            return;
        }
        match self.peer_configs(&d.builtin_peers(now)) {
            Ok(peers) => match self.stack.sync_peers(&peers) {
                Ok(()) => {
                    st.ok = true;
                    st.err.clear();
                }
                Err(e) => self.fail(st, &e),
            },
            Err(e) => self.fail(st, &e),
        }
    }

    /// The tunnel's peer list (no endpoint, no keepalive). Go's SyncPeers
    /// refuses a non-IPv4 address in the same per-peer pass as the
    /// duplicate and own-key checks, so that pass is replayed here for the
    /// address (vpndoc admits only IPv4, so it never fires); the other
    /// refusals are `sync_peers`' own.
    fn peer_configs(&self, peers: &[vpndoc::BuiltinPeer]) -> Result<Vec<PeerConfig>, String> {
        let own = vpndoc::parse_key(&self.stack.public_key()).ok();
        let mut out: Vec<PeerConfig> = Vec::with_capacity(peers.len());
        let mut first_err: Option<String> = None;
        for p in peers {
            let Some(ip) = p.ip.as4().map(std::net::Ipv4Addr::from) else {
                return Err(
                    first_err.unwrap_or_else(|| "tunnel: peer address must be IPv4".to_string())
                );
            };
            if first_err.is_none() {
                if out
                    .iter()
                    .any(|q| q.public_key == p.public_key || q.ip == ip)
                {
                    first_err = Some("tunnel: duplicate peer key or address".to_string());
                } else if own == Some(p.public_key) {
                    first_err = Some("tunnel: a peer has the stack's own key".to_string());
                }
            }
            out.push(PeerConfig {
                public_key: p.public_key,
                ip,
                endpoint: None,
                keepalive: 0,
            });
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(out),
        }
    }

    /// Go `Run`: a tick every `every` (1 s in production), the first one
    /// `every` from now (Go's NewTicker); runs until dropped.
    pub async fn run(&self, every: Duration) {
        let Some(start) = tokio::time::Instant::now().checked_add(every) else {
            return std::future::pending().await;
        };
        let mut t = tokio::time::interval_at(start, every);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            self.tick();
        }
    }

    /// Go `Status`: the role's health.
    pub fn status(&self) -> (bool, String) {
        let st = self.lock();
        (st.ok, st.err.clone())
    }

    /// Go `Peers`: the configured peers, sorted by key (D18), with their
    /// last handshakes (UTC, truncated to the second).
    pub fn peers(&self) -> Vec<status::Peer> {
        self.stack
            .handshakes()
            .into_iter()
            .map(|(public_key, t)| status::Peer {
                public_key,
                last_handshake: t.map(gocompat::gotime::Time::from_system_time),
            })
            .collect()
    }

    /// Go `Count`: the number of configured peers.
    pub fn count(&self) -> usize {
        self.stack.handshakes().len()
    }

    /// Go `Serve`: opens 443 (the edge), 80 (the redirect) and 53 TCP /
    /// UDP (`dns`) on the stack and serves until ctx ends (Ok then). A
    /// listener that can't be opened returns Go's text, the ones opened
    /// before it closed. Generic over the DNS handler (the resolver's
    /// trait isn't object-safe) where Go takes a `dns.Handler`.
    pub async fn serve<H: dns_server::Handler>(
        &self,
        ctx: Ctx,
        edge: Arc<Edge>,
        dns: Arc<H>,
    ) -> Result<(), String> {
        self.serve_with(ctx, edge, dns, None).await
    }

    /// [`Role::serve`] with the registry that counts a :80 handler panic.
    pub async fn serve_with<H: dns_server::Handler>(
        &self,
        ctx: Ctx,
        edge: Arc<Edge>,
        dns: Arc<H>,
        metrics: Option<Arc<Metrics>>,
    ) -> Result<(), String> {
        let s = &self.stack;
        let l443 = s
            .listen_tcp(443)
            .map_err(|_| "people: listening on 443 failed".to_string())?;
        let l80 = s
            .listen_tcp(80)
            .map_err(|_| "people: listening on 80 failed".to_string())?;
        let l53 = s
            .listen_tcp(53)
            .map_err(|_| "people: listening on 53/tcp failed".to_string())?;
        let p53 = s
            .listen_udp(53)
            .map_err(|_| "people: listening on 53/udp failed".to_string())?;

        // D24: each sub-server runs under catch; a panic there is logged
        // and counted with its name (`Err(task)` below), and the serve
        // unwinds with `Counted` so its supervisor restarts it (and so
        // every listener).
        let dns = Arc::new(GuardedDns {
            inner: dns,
            metrics: metrics.clone(),
        });
        let mut tasks: JoinSet<Result<(), &'static str>> = JoinSet::new();
        let (c, h, m) = (
            ctx.clone(),
            redirect_handler(metrics.clone()),
            metrics.clone(),
        );
        tasks.spawn(caught("people_http_accept", async move {
            let local = l80.local_addr();
            let opts = http_options();
            let mut conns = JoinSet::new();
            loop {
                while conns.try_join_next().is_some() {}
                match l80.accept().await {
                    Ok(st) => {
                        let (remote, h, o) = (st.peer_addr(), h.clone(), opts.clone());
                        conns.spawn(supervise::guard(
                            "people_http_conn",
                            m.clone(),
                            async move {
                                server::serve_conn(
                                    st,
                                    remote.into(),
                                    local.into(),
                                    h,
                                    &o,
                                    Ctx::new(),
                                )
                                .await;
                            },
                        ));
                    }
                    Err(_) => break,
                }
            }
            if !c.is_done() {
                log::printf(&format!(
                    "people: http: accept tcp {local}: endpoint is in invalid state"
                ));
            }
            // Go's Serve returned; its connections live until hs.Close.
            c.done().await;
        }));
        let (c, d) = (ctx.clone(), dns.clone());
        tasks.spawn(caught("people_dns_tcp", async move {
            let local = l53.local_addr();
            let _ = dns_server::serve_tcp(l53, d).await;
            if !c.is_done() {
                log::printf(&format!(
                    "people: dns/tcp: accept tcp {local}: endpoint is in invalid state"
                ));
            }
        }));
        let c = ctx.clone();
        tasks.spawn(caught("people_dns_udp", async move {
            let _ = dns_server::serve_udp(p53, dns).await;
            if !c.is_done() {
                log::printf("people: dns/udp: EOF");
            }
        }));

        loop {
            tokio::select! {
                () = ctx.done() => break,
                Some(r) = tasks.join_next() => {
                    // A sub-server ended: normally only once ctx is done
                    // (Go's goroutine returns); a panic is counted here
                    // and the serve restarts.
                    let task = match r {
                        Ok(Ok(())) => continue,
                        Ok(Err(task)) => task,
                        Err(_) => "people_serve",
                    };
                    supervise::note(task, metrics.as_deref());
                    drop(l443);
                    tasks.shutdown().await;
                    supervise::rethrow_counted();
                }
                got = l443.accept() => match got {
                    Ok(st) => {
                        let (e, client) = (edge.clone(), *st.peer_addr().ip());
                        tokio::spawn(supervise::guard("people_edge", metrics.clone(), async move {
                            e.handle(st, vpndoc::BUILTIN_ID, client).await;
                        }));
                    }
                    Err(_) => {
                        // gVisor's error is never net.ErrClosed: Go waits
                        // and accepts again until ctx ends.
                        tokio::select! {
                            () = ctx.done() => break,
                            () = tokio::time::sleep(ACCEPT_RETRY) => {}
                        }
                    }
                },
            }
        }
        drop(l443);
        tasks.shutdown().await;
        Ok(())
    }
}

/// `fut` under catch: Err(`task`) when it panicked (a [`supervise::Counted`]
/// panic is reported the same way: the serve restarts either way).
async fn caught<F: std::future::Future<Output = ()>>(
    task: &'static str,
    fut: F,
) -> Result<(), &'static str> {
    supervise::catch(fut).await.map_err(|_| task)
}

/// The resolver with each query under catch (D24): a panicking query is
/// logged and counted once (`people_dns`) and gets no answer; the
/// servers go on.
struct GuardedDns<H> {
    inner: Arc<H>,
    metrics: Option<Arc<Metrics>>,
}

impl<H: dns_server::Handler> dns_server::Handler for GuardedDns<H> {
    async fn serve_dns(&self, req: crate::goport::dns::Msg, udp: bool) -> crate::goport::dns::Msg {
        match supervise::catch(self.inner.serve_dns(req, udp)).await {
            Ok(m) => m,
            Err(p) => {
                if !supervise::is_counted(&*p) {
                    supervise::note("people_dns", self.metrics.as_deref());
                }
                supervise::rethrow_counted()
            }
        }
    }
}

/// The :80 server's settings (Go's people `http.Server`).
pub fn http_options() -> ServerOptions {
    ServerOptions::from(Config {
        read_header_timeout: Some(READ_HEADER_TIMEOUT),
        idle_timeout: Some(IDLE_TIMEOUT),
        max_conns: None,
    })
}

/// Go `net.SplitHostPort` on bytes (net/ipsock.go): the host when it
/// succeeds.
fn split_host(hostport: &[u8]) -> Option<&[u8]> {
    let i = hostport.iter().rposition(|&b| b == b':')?;
    let (host, j, k) = if hostport.first() == Some(&b'[') {
        let end = hostport.iter().position(|&b| b == b']')?;
        if end.checked_add(1)? != i {
            return None;
        }
        (hostport.get(1..end)?, 1usize, end.checked_add(1)?)
    } else {
        let host = hostport.get(..i)?;
        if host.contains(&b':') {
            return None;
        }
        (host, 0usize, 0usize)
    };
    if hostport.get(j..)?.contains(&b'[') || hostport.get(k..)?.contains(&b']') {
        return None;
    }
    Some(host)
}

/// Go `RedirectHandler`'s answer: 308 to `https://<host><RequestURI>`
/// (the Host's port dropped when it splits), or 400 `no host` when the
/// host is empty or holds `/`, `\`, `@` or a space. Deny-side class
/// `people-redirect-target` (PORTING.md): also 400 `no host` unless the
/// RequestURI starts with exactly one `/` (Go's opaque, `*` and `//`
/// targets put request-target bytes into the Location's authority).
pub fn redirect_answer(req: &Request) -> Answer {
    let host = split_host(&req.host).unwrap_or(&req.host);
    if host.is_empty() || host.iter().any(|b| b"/\\@ ".contains(b)) {
        return gohttp::error(Header::new(), b"no host", 400);
    }
    let uri = req.url.request_uri();
    if !origin_path(&uri) {
        return gohttp::error(Header::new(), b"no host", 400);
    }
    let mut loc = b"https://".to_vec();
    loc.extend_from_slice(host);
    loc.extend_from_slice(&uri);
    let mut header = Header::new();
    header.set(b"Location", &loc);
    Answer {
        status: 308,
        header,
        body: gohttp::Body::Plain(Vec::new()),
    }
}

/// Whether `uri` starts with exactly one `/` (then the end, `?` or any
/// byte but `/`): appended to `https://<host>` it can only be a path.
fn origin_path(uri: &[u8]) -> bool {
    uri.first() == Some(&b'/') && uri.get(1) != Some(&b'/')
}

/// test-hooks: a request for this Host makes the handler panic (the D24
/// path; tests/people_serve.rs).
#[cfg(feature = "test-hooks")]
pub const PANIC_HOST: &str = "wg-test-hook-panic.invalid";

/// test-hooks: the payload of `PANIC_HOST`'s panic (a `&'static str`),
/// so the fuzz harness can keep libFuzzer's abort-on-panic hook off this
/// one expected, caught panic (fuzz/src/harness.rs `people_http`).
#[cfg(feature = "test-hooks")]
pub const PANIC_MESSAGE: &str = "people test hook";

#[cfg(feature = "test-hooks")]
#[allow(clippy::panic)]
fn test_hook_panic(req: &Request) {
    if req.host == PANIC_HOST.as_bytes() {
        std::panic::panic_any(PANIC_MESSAGE);
    }
}

#[cfg(not(feature = "test-hooks"))]
fn test_hook_panic(_req: &Request) {}

struct RedirectHandler {
    metrics: Option<Arc<Metrics>>,
}

impl Handler for RedirectHandler {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, _body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            match catch_unwind(AssertUnwindSafe(|| {
                test_hook_panic(req);
                redirect_answer(req)
            })) {
                Ok(a) => a.into(),
                Err(_) => self.panicked(),
            }
        })
    }
}

impl RedirectHandler {
    /// D24: a panic's answer, line and count.
    fn panicked(&self) -> Reply {
        log::printf("wg: ERROR: request handler panicked (people :80)");
        if let Some(m) = &self.metrics {
            m.panicked("people_http");
        }
        gohttp::error(Header::new(), b"internal error", 500).into()
    }
}

/// Go `RedirectHandler()` (`metrics`: where a panic is counted).
pub fn redirect_handler(metrics: Option<Arc<Metrics>>) -> Arc<dyn Handler> {
    Arc::new(RedirectHandler { metrics })
}
