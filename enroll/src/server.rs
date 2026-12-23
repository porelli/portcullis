//! server — the listeners' shell (main.go `main` :556-589): the bind,
//! each listener's handler (cross-origin protection before the mux on the
//! public listener, main.go:583; the listener's mux; the route), the
//! server settings, and the panic guard around every route. The routes
//! themselves and main's wiring are Task 18.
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
use gocompat::http::{cop, Header};
use gocompat::net::{
    listen_error_text, listen_op_error_text, parse_ip, parse_port, split_host_port,
    tcp_addr_string, Port,
};
use gocompat::syscall::errno_text;
use socket2::{Domain, Protocol, Socket, Type};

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
