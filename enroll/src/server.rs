//! server — the listeners (main.go `main` :697-727, invite.go `register` /
//! `internalHandler` / `apiHandler`, ssh.go `registerSSH`, main.go
//! `publicMux` / `handleHealthz`): the bind, each listener's handler
//! (cross-origin protection before the mux on the public listener only,
//! main.go:723; the listener's mux; the route), the server settings, the
//! panic guard around every route, and main's wiring of the services
//! ([`start_state`]) and the four listeners ([`run`], [`serve_with`]).
//!
//! The four muxes are Go's, pattern for pattern ([`Listener::patterns`]):
//!
//! | listener | address | patterns | CrossOriginProtection |
//! |---|---|---|---|
//! | public | `LISTEN_ADDR` (:8443) | `GET /healthz`, `GET /invite/authorize`, `GET /invite/{token}`, `POST /invite/{token}` | yes |
//! | oidc (Keycloak's back channel) | `INVITE_OIDC_ADDR` (:8445) | `POST /oidc/token`, `GET /oidc/jwks` | no |
//! | api (the Hub, bearer) | :8444 | `POST /internal/invites` and the 13 certificate / SSH / node routes | no |
//! | local (`enroll invite`) | 127.0.0.1:8446 | `POST /internal/invites` (no bearer) | no |
//!
//! Start-up order is main.go's: the services ([`start_state`]; Go's
//! `newInviteService` failing is `log.Fatalf("invite service: %v")`), the
//! three goroutine listeners (oidc, api, local), the Vault login line,
//! the two ready lines, the public listener. Any listener's bind or
//! final Accept error is `log.Fatal(err)`: Go's text, exit 1. Go's
//! goroutines bind while main goes on to the Vault login, so Go may print
//! a goroutine's bind failure before or after the Vault line; Rust binds
//! them before it (one of Go's orders) and serves them at once, so a
//! slow Vault never holds them up (as in Go).
//!
//! The settings ([`ServeOpts::go`]): `ReadHeaderTimeout` 10 s as Go's
//! servers (main.go:566, :587), and ruling D12's two limits Go's servers
//! don't have, recorded and never compared with Go: at most 1024
//! connections open per listener (x/net `netutil.LimitListener`'s
//! semaphore) and a 60 s idle keep-alive (Go: `IdleTimeout` 0 = none).
//!
//! The panic guard: a route that panics answers 500 `internal error\n`
//! (`http.Error`'s shape) with `Connection: close`, logs
//! `ERROR: request handler panicked (<route>)` — never the panic's
//! message, which could carry request data — and the server keeps
//! serving. Go's server instead logs `http: panic serving <addr>: <msg>`
//! with the stack and closes the connection with no answer: a recorded
//! deny-side difference (Rust answers a refusal and closes; it never
//! serves more than Go).

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::{Arc, Once, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use gocompat::http::mux::{Matched, Mux, Routed};
use gocompat::http::server::{self, Body, Config, Handler, HandlerFuture, Reply, Request};
use gocompat::http::Answer;
use gocompat::http::{cop, Header};
use gocompat::net::{
    listen_error_text, listen_op_error_text, parse_ip, parse_port, split_host_port,
    tcp_addr_string, Port,
};
use gocompat::syscall::errno_text;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::certapi::{self, CertApi, CertConfig, CertOps};
use crate::config::{Config as EnrollConfig, SecretBytes, StartupError};
use crate::invite::crypto::RustCrypto;
use crate::invite::{self, InviteDeps, InviteService};
use crate::keycloak::Keycloak;
use crate::ldap::Directory;
use crate::nodes::{self, NodeApi, NodeOps};
use crate::ssh::{self, SshApi, SshOps};
use crate::vault_auth::{system_clock, VaultAuth};

/// The servers' settings (module doc).
#[derive(Debug, Clone)]
pub struct ServeOpts {
    max_conns: usize,
    idle: Duration,
    read_header_timeout: Duration,
}

impl ServeOpts {
    /// enroll's settings: 1024 connections, 60 s idle (D12), 10 s
    /// `ReadHeaderTimeout` (main.go:566, :587).
    pub fn go() -> Self {
        ServeOpts {
            max_conns: 1024,
            idle: Duration::from_secs(60),
            read_header_timeout: Duration::from_secs(10),
        }
    }

    pub fn max_conns(&self) -> usize {
        self.max_conns
    }

    pub fn idle_timeout(&self) -> Duration {
        self.idle
    }

    pub fn read_header_timeout(&self) -> Duration {
        self.read_header_timeout
    }

    /// Test hook: another connection cap.
    #[cfg(feature = "test-hooks")]
    pub fn with_cap(mut self, n: usize) -> Self {
        self.max_conns = n;
        self
    }

    /// Test hook: both timeouts divided by `div` (so the tests wait
    /// milliseconds for Go's seconds).
    #[cfg(feature = "test-hooks")]
    pub fn with_time_scale(mut self, div: u32) -> Self {
        self.idle = self.idle.checked_div(div).unwrap_or(self.idle);
        self.read_header_timeout = self
            .read_header_timeout
            .checked_div(div)
            .unwrap_or(self.read_header_timeout);
        self
    }

    fn config(&self) -> Config {
        Config {
            read_header_timeout: Some(self.read_header_timeout),
            idle_timeout: Some(self.idle),
            max_conns: Some(self.max_conns),
        }
    }
}

/// Serves `handler` on `listener` until Accept fails for good (Go's
/// `srv.Serve(ln)`); that error.
pub async fn serve(
    listener: tokio::net::TcpListener,
    handler: Arc<dyn Handler>,
    opts: &ServeOpts,
) -> std::io::Error {
    install_panic_hook();
    server::serve(listener, handler, opts.config()).await
}

// ---------------------------------------------------------------- routes

/// A listener's route table: `call` runs the route registered as
/// `route` (its index in the listener's patterns).
pub trait Routes: Send + Sync + 'static {
    fn call<'a, 'c: 'a>(
        &'a self,
        m: &'a Matched<'a, usize>,
        req: &'a Request,
        body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a>;
}

/// One listener's handler: cross-origin protection first when `cop`
/// (the public listener, main.go:583: `CrossOriginProtection.Handler(mux)`
/// refuses before the mux routes, so a cross-origin POST /healthz is 403,
/// not 405), then the mux, then the route under the panic guard.
pub struct ListenerHandler<R> {
    mux: Mux<usize>,
    patterns: Vec<&'static str>,
    cop: bool,
    routes: R,
}

impl<R: Routes> ListenerHandler<R> {
    /// The mux over `patterns` (route i = patterns\[i\]); a pattern Go's
    /// mux refuses (`ServeMux.Handle` panics) is the error.
    pub fn new(patterns: &[&'static str], cop: bool, routes: R) -> Result<Self, String> {
        let mut mux = Mux::new();
        for (i, p) in patterns.iter().enumerate() {
            mux.handle(p, i)?;
        }
        Ok(ListenerHandler {
            mux,
            patterns: patterns.to_vec(),
            cop,
            routes,
        })
    }

    /// Test hook: the mux (route i = `patterns()[i]`).
    #[cfg(feature = "test-hooks")]
    pub fn mux(&self) -> &Mux<usize> {
        &self.mux
    }

    /// The patterns, in registration order.
    pub fn patterns(&self) -> &[&'static str] {
        &self.patterns
    }

    /// Whether cross-origin protection runs before the mux.
    pub fn cop(&self) -> bool {
        self.cop
    }
}

impl<R: Routes> Handler for ListenerHandler<R> {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            if self.cop {
                if let Err(e) = cop::check(&req.method, &req.header, &req.host) {
                    return cop::refusal(e).into();
                }
            }
            match self.mux.route(
                &req.method,
                &req.request_uri,
                &req.url,
                &req.host,
                req.proto_at_least(1, 1),
            ) {
                Routed::Answer(a) => a.into(),
                Routed::Match(m) => {
                    let pattern = self.patterns.get(m.route).copied().unwrap_or("");
                    Guard {
                        fut: self.routes.call(&m, req, body),
                        route: pattern,
                    }
                    .await
                }
            }
        })
    }
}

// ---------------------------------------------------------------- panics

thread_local! {
    /// The route whose future is being polled under the guard: the panic
    /// hook stays silent there (the panic's message never reaches
    /// stderr).
    static IN_GUARD: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    /// Set by the hook for a guarded panic until the guard caught it: a
    /// second panic meanwhile (a Drop panicking while the first unwinds)
    /// cannot unwind and aborts the process.
    static UNWINDING: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// Installs, once, a panic hook that is silent inside a guarded route
/// and Rust's default hook everywhere else. Inside the guard, a panic
/// raised while an earlier one still unwinds is about to abort: the hook
/// then writes one fixed line (the route, never the message) straight to
/// stderr, without the log's lock (the first panic may hold it).
fn install_panic_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(route) = IN_GUARD.with(std::cell::Cell::get) {
                // Once per abort: the escaping Drop panic and the
                // runtime's own "panic in a destructor during cleanup".
                if UNWINDING.with(|u| u.replace(u.get().saturating_add(1))) == 1 {
                    let msg = format!(
                        "ERROR: request handler panicked while unwinding a panic ({route}): aborting"
                    );
                    let line = gocompat::log::line(std::time::SystemTime::now(), &msg);
                    let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
                }
                return;
            }
            prev(info);
        }));
    });
}

/// The answer of a route whose Go code panics where the Rust port returns
/// an error instead (a Keycloak `[null]` user list, a failed
/// `crypto/rand` read in `randomToken`): the same log line and answer as
/// a caught panic (the recorded deny-side class above), without
/// unwinding. `route` is the route's pattern.
pub fn recovered_panic(route: &str) -> Reply {
    gocompat::log::printf(&format!("ERROR: request handler panicked ({route})"));
    panic_answer()
}

/// The answer to a route that panicked.
fn panic_answer() -> Reply {
    let mut a = gocompat::http::error(Header::new(), b"internal error", 500);
    a.header.set(b"Connection", b"close");
    a.into()
}

/// A route's future polled under `catch_unwind`.
struct Guard<'a> {
    fut: HandlerFuture<'a>,
    route: &'static str,
}

impl Future for Guard<'_> {
    type Output = Reply;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Reply> {
        let was = IN_GUARD.with(|g| g.replace(Some(self.route)));
        let r = std::panic::catch_unwind(AssertUnwindSafe(|| self.fut.as_mut().poll(cx)));
        IN_GUARD.with(|g| g.set(was));
        UNWINDING.with(|u| u.set(0));
        match r {
            Ok(p) => p,
            Err(_) => {
                gocompat::log::printf(&format!("ERROR: request handler panicked ({})", self.route));
                Poll::Ready(panic_answer())
            }
        }
    }
}

/// `fut` polled under `catch_unwind` like a route (the panic hook stays
/// silent, the message never shown): None when it panicked. For work a
/// handler runs on its own task (certapi's operations), whose panic the
/// handler answers with [`recovered_panic`] for `route`.
pub async fn caught<F: Future>(route: &'static str, fut: F) -> Option<F::Output> {
    install_panic_hook();
    Caught {
        fut: Box::pin(fut),
        route,
    }
    .await
}

struct Caught<F: Future> {
    fut: Pin<Box<F>>,
    route: &'static str,
}

impl<F: Future> Future for Caught<F> {
    type Output = Option<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let route = self.route;
        let was = IN_GUARD.with(|g| g.replace(Some(route)));
        let r = std::panic::catch_unwind(AssertUnwindSafe(|| self.fut.as_mut().poll(cx)));
        IN_GUARD.with(|g| g.set(was));
        UNWINDING.with(|u| u.set(0));
        match r {
            Ok(Poll::Ready(v)) => Poll::Ready(Some(v)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(_) => Poll::Ready(None),
        }
    }
}

// ---------------------------------------------------------------- bind

/// Go's `net.Listen("tcp", addr)` (what `ListenAndServe` does,
/// server.go:3487; "" is ":http"), returning the listener registered with
/// the running tokio runtime, or the error text `log.Fatal` prints
/// (`listen tcp <addr>: bind: address already in use`).
///
/// The socket is made as Go makes it on Linux (forwarder/src/listen.rs,
/// rulings F1 / F4: MPTCP first, the favourite family, IPV6_V6ONLY 0,
/// SO_REUSEADDR, somaxconn's backlog). A host that is not empty and not
/// an IP literal, and a named service port, are refused (fail closed:
/// Go would resolve them; enroll's addresses are `:port` or an IP).
pub fn bind(addr: &str) -> Result<tokio::net::TcpListener, String> {
    let addr = if addr.is_empty() { ":http" } else { addr };
    let (host, port) = split_host_port(addr).map_err(|e| listen_op_error_text(None, &e))?;
    let port = match parse_port(&port) {
        Port::Number(n) => n,
        Port::Invalid => {
            return Err(listen_op_error_text(
                None,
                &format!("address {port}: invalid port"),
            ))
        }
        Port::Service if port == "http" => 80,
        Port::Service => {
            return Err(listen_op_error_text(
                None,
                &format!("address {addr}: named ports are not resolved (refused)"),
            ))
        }
    };
    let ip = if host.is_empty() {
        None
    } else {
        match parse_ip(&host) {
            // `::` listens as 0.0.0.0 (ipsock.go:293-299).
            Some(IpAddr::V6(v6)) if v6 == Ipv6Addr::UNSPECIFIED => {
                Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            }
            Some(ip) => Some(ip),
            None => {
                return Err(listen_op_error_text(
                    None,
                    &format!("address {addr}: host names are not resolved (refused)"),
                ))
            }
        }
    };
    let shown = tcp_addr_string(ip, port);
    let fail = |name: &'static str, e: std::io::Error| match e.raw_os_error() {
        Some(errno) => listen_error_text(&shown, name, errno),
        None => listen_op_error_text(Some(&shown), &format!("{name}: {e}")),
    };
    let family = favorite_family(ip, caps());
    let sa = sockaddr(family, ip, port).map_err(|e| listen_op_error_text(Some(&shown), &e))?;
    let std = (|| {
        if supports_mptcp() {
            if let Ok(ln) = listen_proto(family, sa, Some(Protocol::from(IPPROTO_MPTCP))) {
                return Ok(ln);
            }
        }
        listen_proto(family, sa, None)
    })()
    .map_err(|(name, e)| fail(name, e))?;
    tokio::net::TcpListener::from_std(std).map_err(|e| {
        listen_op_error_text(
            Some(&shown),
            &match e.raw_os_error() {
                Some(errno) => errno_text(errno),
                None => e.to_string(),
            },
        )
    })
}

/// IPPROTO_MPTCP (mptcpsock_linux.go:24).
const IPPROTO_MPTCP: i32 = 0x106;

/// Linux `syscall.SOMAXCONN`.
const SOMAXCONN: i32 = 0x80;

fn listen_proto(
    family: Domain,
    addr: SocketAddr,
    proto: Option<Protocol>,
) -> Result<std::net::TcpListener, (&'static str, std::io::Error)> {
    let s = Socket::new(family, Type::STREAM, proto).map_err(|e| ("socket", e))?;
    if family == Domain::IPV6 {
        let _ = s.set_only_v6(false);
    }
    s.set_reuse_address(true).map_err(|e| ("setsockopt", e))?;
    s.bind(&addr.into()).map_err(|e| ("bind", e))?;
    s.listen(backlog()).map_err(|e| ("listen", e))?;
    s.set_nonblocking(true).map_err(|e| ("setsockopt", e))?;
    Ok(s.into())
}

#[derive(Debug, Clone, Copy)]
struct Caps {
    ipv4: bool,
    ipv4_mapped_ipv6: bool,
}

fn caps() -> Caps {
    static CAPS: OnceLock<Caps> = OnceLock::new();
    *CAPS.get_or_init(|| {
        let ipv4 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).is_ok();
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 0);
        let ipv4_mapped_ipv6 = match Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) {
            Err(_) => false,
            Ok(s) => {
                let _ = s.set_only_v6(false);
                match s.bind(&mapped.into()) {
                    Ok(()) => true,
                    Err(e) => matches!(e.raw_os_error(), Some(1) | Some(13)),
                }
            }
        };
        Caps {
            ipv4,
            ipv4_mapped_ipv6,
        }
    })
}

fn supports_mptcp() -> bool {
    static MPTCP: OnceLock<bool> = OnceLock::new();
    *MPTCP.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return false;
        }
        let family = if caps().ipv4 {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        match Socket::new(family, Type::STREAM, Some(Protocol::from(IPPROTO_MPTCP))) {
            Ok(_) => true,
            Err(e) => !matches!(e.raw_os_error(), Some(93) | Some(22)),
        }
    })
}

fn favorite_family(ip: Option<IpAddr>, caps: Caps) -> Domain {
    let wildcard = ip.is_none_or(|ip| ip.is_unspecified());
    if wildcard && (caps.ipv4_mapped_ipv6 || !caps.ipv4) {
        return Domain::IPV6;
    }
    match ip {
        Some(IpAddr::V6(_)) => Domain::IPV6,
        _ => Domain::IPV4,
    }
}

fn sockaddr(family: Domain, ip: Option<IpAddr>, port: u16) -> Result<SocketAddr, String> {
    if family == Domain::IPV6 {
        let v6 = match ip {
            None => Ipv6Addr::UNSPECIFIED,
            Some(IpAddr::V4(v4)) if v4.is_unspecified() => Ipv6Addr::UNSPECIFIED,
            Some(IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
            Some(IpAddr::V6(v6)) => v6,
        };
        return Ok(SocketAddr::new(IpAddr::V6(v6), port));
    }
    match ip {
        None => Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)),
        Some(IpAddr::V4(v4)) => Ok(SocketAddr::new(IpAddr::V4(v4), port)),
        Some(ip) => Err(format!(
            "address {}: non-IPv4 address",
            gocompat::netip::Addr { ip, zone: None }
        )),
    }
}

fn backlog() -> i32 {
    let Ok(text) = std::fs::read_to_string("/proc/sys/net/core/somaxconn") else {
        return SOMAXCONN;
    };
    let line = text.split('\n').next().unwrap_or("");
    let Some(field) = line.split([' ', '\r', '\t']).find(|f| !f.is_empty()) else {
        return SOMAXCONN;
    };
    let mut n: i32 = 0;
    let mut digits = 0usize;
    for b in field.bytes().take_while(u8::is_ascii_digit) {
        n = match n
            .checked_mul(10)
            .and_then(|n| n.checked_add(i32::from(b.wrapping_sub(b'0'))))
        {
            Some(n) if n < 0xFF_FFFF => n,
            _ => return SOMAXCONN,
        };
        digits = digits.saturating_add(1);
    }
    if digits == 0 || n == 0 {
        return SOMAXCONN;
    }
    n
}

// ---------------------------------------------------------------- the four listeners

/// main.go `publicMux`'s own route (`srv.handleHealthz`).
pub const ROUTE_HEALTHZ: &str = "GET /healthz";

/// main.go `publicMux`: /healthz, then `inv.register` (invite.go:870).
pub const PUBLIC_ROUTES: [&str; 4] = [
    ROUTE_HEALTHZ,
    invite::ROUTE_AUTHORIZE,
    invite::ROUTE_SHOW,
    invite::ROUTE_REDEEM,
];

/// invite.go `internalHandler` (:876).
pub const OIDC_ROUTES: [&str; 2] = [invite::ROUTE_TOKEN, invite::ROUTE_JWKS];

/// invite.go `apiHandler(false)` (:883), in Go's registration order (ssh.go
/// `registerSSH` between the revoke and the node routes).
pub const API_ROUTES: [&str; 14] = [
    invite::ROUTE_API_CREATE,
    certapi::ROUTE_CERTIFICATES,
    certapi::ROUTE_BROWSER_CERT,
    certapi::ROUTE_YUBIKEY_ISSUE,
    certapi::ROUTE_YUBIKEY_RENEW,
    certapi::ROUTE_REVOKE,
    ssh::ROUTE_SSH_PUT_ROLE,
    ssh::ROUTE_SSH_DELETE_ROLE,
    ssh::ROUTE_SSH_LIST_ROLES,
    ssh::ROUTE_SSH_SIGN_USER,
    ssh::ROUTE_SSH_SIGN_HOST,
    ssh::ROUTE_SSH_CA,
    nodes::ROUTE_NODE_SIGN,
    nodes::ROUTE_NODE_REVOKE,
];

/// invite.go `apiHandler(true)`: the loopback listener takes no secret
/// and serves nothing else.
pub const LOCAL_ROUTES: [&str; 1] = [invite::ROUTE_API_CREATE];

/// One of enroll's four listeners.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// `LISTEN_ADDR`: the setup links (Traefik routes /invite/* here).
    Public,
    /// `INVITE_OIDC_ADDR`: Keycloak's token and JWKS requests.
    Oidc,
    /// :8444: the Hub's bearer API.
    Api,
    /// 127.0.0.1:8446: `enroll invite`.
    Local,
}

impl Listener {
    pub const ALL: [Listener; 4] = [
        Listener::Public,
        Listener::Oidc,
        Listener::Api,
        Listener::Local,
    ];

    /// The patterns Go's mux for this listener registers, in Go's order.
    pub fn patterns(self) -> &'static [&'static str] {
        match self {
            Listener::Public => &PUBLIC_ROUTES,
            Listener::Oidc => &OIDC_ROUTES,
            Listener::Api => &API_ROUTES,
            Listener::Local => &LOCAL_ROUTES,
        }
    }

    /// Whether Go wraps this listener's mux in CrossOriginProtection
    /// (main.go:723: the public one only).
    pub fn cop(self) -> bool {
        self == Listener::Public
    }

    /// The mux's name in the Go oracle's vectors (`enrollMuxPatterns`).
    pub fn name(self) -> &'static str {
        match self {
            Listener::Public => "public",
            Listener::Oidc => "oidc",
            Listener::Api => "api",
            Listener::Local => "local",
        }
    }
}

/// Settings the tests shorten (feature `test-hooks`); production is
/// [`Tuning::go`].
#[derive(Debug, Clone)]
pub struct Tuning {
    op_timeout: Duration,
    list_timeout: Duration,
    serve: ServeOpts,
}

impl Tuning {
    /// Go's: `certOpTimeout` / `certListTimeout` 15 s, [`ServeOpts::go`].
    pub fn go() -> Tuning {
        Tuning {
            op_timeout: certapi::CERT_OP_TIMEOUT,
            list_timeout: certapi::CERT_LIST_TIMEOUT,
            serve: ServeOpts::go(),
        }
    }

    /// Test hook: the certificate operations' deadlines.
    #[cfg(feature = "test-hooks")]
    pub fn with_timeouts(mut self, op: Duration, list: Duration) -> Tuning {
        self.op_timeout = op;
        self.list_timeout = list;
        self
    }

    /// Test hook: the servers' settings.
    #[cfg(feature = "test-hooks")]
    pub fn with_serve(mut self, opts: ServeOpts) -> Tuning {
        self.serve = opts;
        self
    }
}

/// The services every listener routes to (Go's `inviteService` with its
/// injected operations, and the `Config` they share).
#[derive(Clone)]
pub struct State(Arc<Inner>);

struct Inner {
    invite: InviteService,
    certs: CertApi,
    nodes: NodeApi,
    ssh: SshApi,
    vault: Arc<VaultAuth>,
    /// Kept only for `clock_readings` (the wired invite service and
    /// operations hold their own clones).
    #[cfg(feature = "test-hooks")]
    keycloak: Arc<Keycloak>,
    #[cfg(feature = "test-hooks")]
    cert_cfg: Arc<CertConfig>,
    listen_addr: String,
    oidc_addr: String,
    serve: ServeOpts,
}

/// main.go `main` from `newKeycloakClient` to `publicMux` (:672-696):
/// the services with the production crypto (`RustCrypto::generate`, Go's
/// `ecdsa.GenerateKey(P256, rand.Reader)`) and clocks
/// (`vault_auth::system_clock`, `Keycloak::with_system_clock`), and every
/// operation Go injects. Nothing here talks to Vault, LDAP or Keycloak.
pub fn start_state(cfg: EnrollConfig) -> Result<State, StartupError> {
    start_state_tuned(cfg, Tuning::go())
}

/// [`start_state`] with `tuning` (production passes [`Tuning::go`]; only
/// the `test-hooks` build can make another).
pub fn start_state_tuned(cfg: EnrollConfig, tuning: Tuning) -> Result<State, StartupError> {
    start_state_with(cfg, tuning, None)
}

/// What shadow mode (shadow branch only) puts in place of the production
/// invite crypto and Keycloak actions.
pub struct Overrides {
    pub crypto: Arc<dyn crate::invite::InviteCrypto>,
    pub actions: Arc<dyn crate::keycloak::RequireActions>,
}

/// [`start_state_tuned`] with the shadow's overrides.
pub fn start_state_with(
    cfg: EnrollConfig,
    tuning: Tuning,
    overrides: Option<Overrides>,
) -> Result<State, StartupError> {
    let secret = |s: &Option<SecretBytes>| {
        Zeroizing::new(s.as_ref().map(|s| s.expose().to_vec()).unwrap_or_default())
    };
    let api_secret = secret(&cfg.invite_api_secret);
    let keycloak = Arc::new(Keycloak::with_system_clock(
        cfg.keycloak_url.as_bytes(),
        b"portcullis",
        b"portcullis-enroll",
        cfg.keycloak_secret_file.clone(),
    ));
    let directory = Arc::new(Directory::new(
        &cfg.ldap_url,
        cfg.ldap_base_dn.as_bytes(),
        cfg.ldap_bind_dn.as_bytes(),
        cfg.ldap_bind_password.clone(),
    ));
    let (crypto, actions): (
        Arc<dyn crate::invite::InviteCrypto>,
        Arc<dyn crate::keycloak::RequireActions>,
    ) = match overrides {
        Some(o) => (o.crypto, o.actions),
        None => (
            Arc::new(RustCrypto::generate().map_err(|_| StartupError::InviteService)?),
            keycloak.clone(),
        ),
    };
    let invite = InviteService::new(InviteDeps {
        domain: cfg.domain.as_bytes().to_vec(),
        client_secret: secret(&cfg.invite_client_secret),
        api_secret: api_secret.clone(),
        directory: directory.clone(),
        protected: cfg.protected_groups.clone(),
        keycloak: actions,
        crypto,
        clock: system_clock(),
    })
    .map_err(|_| StartupError::InviteService)?;
    let vault = Arc::new(VaultAuth::from_config(&cfg));
    let cert_cfg = Arc::new(CertConfig {
        vault: vault.clone(),
        users: directory,
        cert_ttl: cfg.cert_ttl.clone(),
        pki_role: cfg.pki_role.clone(),
        clock: system_clock(),
    });
    // main.go:681-695: every operation is wired (none answers 503).
    let mut ops = CertOps {
        list_certificates: Some(certapi::list_op(vault.clone())),
        ..CertOps::default()
    };
    crate::browsercert::wire_browser(&cert_cfg, &mut ops);
    certapi::wire_yubikey(&cert_cfg, &mut ops);
    let mut ssh_ops = SshOps::default();
    ssh::wire_ssh(&cert_cfg, &mut ssh_ops);
    let mut node_ops = NodeOps::default();
    nodes::wire_nodes(&cert_cfg, &mut node_ops);
    let certs = CertApi::new(api_secret.clone(), ops);
    let ssh_api = SshApi::new(api_secret.clone(), ssh_ops);
    let node_api = NodeApi::new(api_secret, secret(&cfg.nodeadm_api_secret), node_ops);
    #[cfg(feature = "test-hooks")]
    let (certs, ssh_api, node_api) = (
        certs.with_timeouts(tuning.op_timeout, tuning.list_timeout),
        ssh_api.with_timeout(tuning.op_timeout),
        node_api.with_timeout(tuning.op_timeout),
    );
    #[cfg(not(feature = "test-hooks"))]
    let _ = (tuning.op_timeout, tuning.list_timeout);
    let state = State(Arc::new(Inner {
        invite,
        certs,
        nodes: node_api,
        ssh: ssh_api,
        vault,
        #[cfg(feature = "test-hooks")]
        keycloak,
        #[cfg(feature = "test-hooks")]
        cert_cfg,
        listen_addr: cfg.listen_addr.clone(),
        oidc_addr: cfg.invite_oidc_addr.clone(),
        serve: tuning.serve,
    }));
    // Go's ServeMux.Handle panics on a pattern it refuses: fail at start.
    for l in Listener::ALL {
        listener_handler(&state, l).map_err(StartupError::Routes)?;
    }
    Ok(state)
}

impl State {
    /// main.go's `cfg.vault` (the start-up login line uses it; the token
    /// it caches is the requests').
    pub fn vault(&self) -> &Arc<VaultAuth> {
        &self.0.vault
    }

    /// The address `l` listens on (`LISTEN_ADDR`, `INVITE_OIDC_ADDR`,
    /// `inviteAPIAddr`, `inviteLocalAddr`).
    pub fn addr(&self, l: Listener) -> &str {
        match l {
            Listener::Public => &self.0.listen_addr,
            Listener::Oidc => &self.0.oidc_addr,
            Listener::Api => invite::INVITE_API_ADDR,
            Listener::Local => invite::INVITE_LOCAL_ADDR,
        }
    }

    /// The invite service (the shadow adopts Go's expiries into it).
    pub(crate) fn invite_service(&self) -> &InviteService {
        &self.0.invite
    }

    /// The servers' settings.
    pub fn serve_opts(&self) -> &ServeOpts {
        &self.0.serve
    }

    /// Test hook: each wired clock's reading now (the invite service, the
    /// certificate operations, Vault's token cache, Keycloak's).
    #[cfg(feature = "test-hooks")]
    pub fn clock_readings(&self) -> Vec<(&'static str, std::time::SystemTime)> {
        vec![
            ("invite", self.0.invite.clock_now()),
            ("certificates", (self.0.cert_cfg.clock)()),
            ("vault", self.0.vault.clock_now()),
            ("keycloak", self.0.keycloak.clock_now()),
        ]
    }

    /// Test hook: the invite service.
    #[cfg(feature = "test-hooks")]
    pub fn invite(&self) -> &InviteService {
        &self.0.invite
    }

    /// The route `m` (a pattern of `l`'s mux) of listener `l`.
    async fn route(
        &self,
        l: Listener,
        m: &Matched<'_, usize>,
        req: &Request,
        body: &mut Body<'_>,
    ) -> Reply {
        let s = &*self.0;
        let p = m.pattern;
        let r = match l {
            Listener::Public if p == ROUTE_HEALTHZ => Some(healthz()),
            Listener::Public | Listener::Oidc => {
                s.invite
                    .dispatch(p, m.path_value("token"), req, body, false)
                    .await
            }
            Listener::Local => s.invite.dispatch(p, b"", req, body, true).await,
            Listener::Api if p == invite::ROUTE_API_CREATE => {
                s.invite.dispatch(p, b"", req, body, false).await
            }
            Listener::Api if certapi::ROUTES.contains(&p) => s.certs.dispatch(p, req, body).await,
            Listener::Api if ssh::ROUTES.contains(&p) => {
                s.ssh.dispatch(p, m.path_value("hg"), req, body).await
            }
            Listener::Api => s.nodes.dispatch(p, req, body).await,
        };
        // A registered pattern without a handler can't happen (every one
        // is proven to dispatch, tests/routes.rs): fail closed.
        r.unwrap_or_else(|| recovered_panic(p))
    }
}

/// main.go `handleHealthz`: `w.Write([]byte("ok\n"))` (the type sniffed).
fn healthz() -> Reply {
    Answer {
        status: 0,
        header: Header::new(),
        body: gocompat::http::Body::Plain(b"ok\n".to_vec()),
    }
    .into()
}

/// A listener's route table over the [`State`].
pub struct ListenerRoutes {
    state: State,
    listener: Listener,
}

impl Routes for ListenerRoutes {
    fn call<'a, 'c: 'a>(
        &'a self,
        m: &'a Matched<'a, usize>,
        req: &'a Request,
        body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        Box::pin(async move { self.state.route(self.listener, m, req, body).await })
    }
}

/// Listener `l`'s handler: its mux (Go's patterns) behind
/// CrossOriginProtection where Go wraps it.
pub fn listener_handler(
    state: &State,
    l: Listener,
) -> Result<ListenerHandler<ListenerRoutes>, String> {
    ListenerHandler::new(
        l.patterns(),
        l.cop(),
        ListenerRoutes {
            state: state.clone(),
            listener: l,
        },
    )
}

/// The text `log.Fatal(srv.Serve(ln))` prints when Accept fails for good
/// (`*net.OpError` "accept", the listener's address, the syscall).
fn accept_error_text(laddr: &str, e: &std::io::Error) -> String {
    let call = if cfg!(target_os = "linux") {
        "accept4"
    } else {
        "accept"
    };
    match e.raw_os_error() {
        Some(n) => format!("accept tcp {laddr}: {call}: {}", errno_text(n)),
        None => format!("accept tcp {laddr}: {e}"),
    }
}

/// Serves listener `l` on `tcp` on its own task; when it stops for good
/// the `log.Fatal` text goes to `fatal`.
fn spawn_listener(
    state: &State,
    l: Listener,
    tcp: tokio::net::TcpListener,
    fatal: mpsc::UnboundedSender<String>,
) {
    let state = state.clone();
    tokio::spawn(async move {
        let inner = tokio::spawn(async move {
            let laddr = match tcp.local_addr() {
                Ok(a) => tcp_addr_string(Some(a.ip()), a.port()),
                Err(_) => String::new(),
            };
            let h: Arc<dyn Handler> = match listener_handler(&state, l) {
                Ok(h) => Arc::new(h),
                Err(e) => return e,
            };
            let e = serve(tcp, h, state.serve_opts()).await;
            accept_error_text(&laddr, &e)
        });
        let text = match inner.await {
            Ok(t) => t,
            Err(_) => format!("enroll: the {} listener stopped", l.name()),
        };
        let _ = fatal.send(text);
    });
}

/// The four listeners, bound.
pub struct Listeners {
    pub public: tokio::net::TcpListener,
    pub oidc: tokio::net::TcpListener,
    pub api: tokio::net::TcpListener,
    pub local: tokio::net::TcpListener,
}

/// Serves `state` on the four bound listeners (on the running tokio
/// runtime). The handle ends when one of them stops for good, after
/// logging Go's `log.Fatal` text (main exits 1 there; the tests and the
/// replay keep running).
pub fn serve_with(state: State, listeners: Listeners) -> tokio::task::JoinHandle<()> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let Listeners {
        public,
        oidc,
        api,
        local,
    } = listeners;
    spawn_listener(&state, Listener::Oidc, oidc, tx.clone());
    spawn_listener(&state, Listener::Api, api, tx.clone());
    spawn_listener(&state, Listener::Local, local, tx.clone());
    spawn_listener(&state, Listener::Public, public, tx);
    tokio::spawn(async move {
        if let Some(t) = rx.recv().await {
            gocompat::log::printf(&t);
        }
    })
}

/// main.go `template.ParseFS(webFS, "web/*.html")`: the page renders
/// (`log.Fatalf("Failed to parse templates: %v", err)` otherwise).
pub fn check_templates() -> Result<(), StartupError> {
    match crate::pages::render_invite(&crate::pages::PageData::default()) {
        Some(_) => Ok(()),
        None => Err(StartupError::Templates),
    }
}

/// main.go `main` after `loadConfig` and its start-up lines: the
/// services, the listeners in Go's order with the Vault and ready lines
/// between them, then serving until a listener fails (`log.Fatal`).
/// The exit code (1: Go's `log.Fatal`).
pub async fn run(cfg: EnrollConfig) -> i32 {
    let ready = cfg.ready_lines();
    let state = match start_state(cfg) {
        Ok(s) => s,
        Err(e) => {
            gocompat::log::printf(&e.log_line());
            return 1;
        }
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    for l in [Listener::Oidc, Listener::Api, Listener::Local] {
        match bind(state.addr(l)) {
            Ok(tcp) => spawn_listener(&state, l, tcp, tx.clone()),
            Err(t) => {
                gocompat::log::printf(&t);
                return 1;
            }
        }
    }
    // Surface Vault credential problems at start-up (non-fatal: every
    // request retries the login; main.go:711-716).
    gocompat::log::printf_bytes(&state.vault().startup_line().await);
    for l in &ready {
        gocompat::log::printf(l);
    }
    match bind(state.addr(Listener::Public)) {
        Ok(tcp) => spawn_listener(&state, Listener::Public, tcp, tx),
        Err(t) => {
            gocompat::log::printf(&t);
            return 1;
        }
    }
    if let Some(t) = rx.recv().await {
        gocompat::log::printf(&t);
    }
    1
}
