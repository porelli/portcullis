//! Supervised long-lived tasks and guarded handlers (design E1).
//!
//! Go's `net/http` recovers a handler panic and aborts the connection;
//! a panic on any other goroutine kills the process. Rust catches both:
//! a handler's panic answers `500 internal error` ([`guard`],
//! [`Guarded`]) and a long-lived task's panic restarts it ([`spawn`]),
//! each logging one fixed line (`ERROR: request handler panicked
//! (<route>)`, `ERROR: task panicked (<task>)`), never the panic's
//! message: a panic text can quote request or secret bytes. The panic
//! hook is silent inside a guard and Rust's default hook everywhere
//! else (enroll's server.rs pattern).

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Once;
use std::task::{Context, Poll};
use std::time::Duration;

use gocompat::http::server::{Body, Handler, HandlerFuture, Reply, Request};
use gocompat::http::Header;

thread_local! {
    /// The route or task whose future is being polled under a guard:
    /// the panic hook stays silent there.
    static IN_GUARD: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    /// Set by the hook for a guarded panic until the guard caught it: a
    /// second panic meanwhile (a Drop panicking while the first unwinds)
    /// cannot unwind and aborts the process.
    static UNWINDING: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// Installs, once, the panic hook: silent inside a guard, Rust's default
/// hook elsewhere. A panic raised inside a guard while an earlier one
/// still unwinds is about to abort: the hook then writes one fixed line
/// (the route, never the message) straight to stderr.
pub fn install_panic_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if let Some(route) = IN_GUARD.with(std::cell::Cell::get) {
                if UNWINDING.with(|u| u.replace(u.get().saturating_add(1))) == 1 {
                    let msg =
                        format!("ERROR: panicked while unwinding a panic ({route}): aborting");
                    let line = gocompat::log::line(std::time::SystemTime::now(), &msg);
                    let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
                }
                return;
            }
            prev(info);
        }));
    });
}

/// `fut` polled under `catch_unwind` (the hook silent, the message never
/// shown): None when it panicked. The future is dropped after the catch,
/// outside the unwind.
///
/// A plain fn, not an `async fn`: `fut` goes into its box here, so a
/// caller awaiting it holds the box's pointer only. An `async fn` would
/// keep `fut` inline in its unresumed state, and so in every caller's
/// future (the gate's `serve_guarded`: one whole handler future per
/// request, dead after the first poll).
pub fn caught<F: Future>(name: &'static str, fut: F) -> Caught<F> {
    install_panic_hook();
    Caught {
        fut: Box::pin(fut),
        name,
    }
}

/// [`caught`]'s future.
pub struct Caught<F: Future> {
    fut: Pin<Box<F>>,
    name: &'static str,
}

impl<F: Future> Future for Caught<F> {
    type Output = Option<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let name = self.name;
        let was = IN_GUARD.with(|g| g.replace(Some(name)));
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

/// The line a caught handler panic logs.
pub fn log_handler_panic(route: &str) {
    gocompat::log::printf(&format!("ERROR: request handler panicked ({route})"));
}

/// E1's answer to a handler that panicked: `500 internal error`, the
/// connection closed after it.
pub fn panic_answer() -> Reply {
    let mut a = gocompat::http::error(Header::new(), b"internal error", 500);
    a.header.set(b"Connection", b"close");
    a.into()
}

/// A handler's future under the guard: a panic logs
/// [`log_handler_panic`] and answers [`panic_answer`] (whatever the
/// handler had already written stays written).
pub async fn guard(route: &'static str, fut: HandlerFuture<'_>) -> Reply {
    match caught(route, fut).await {
        Some(r) => r,
        None => {
            log_handler_panic(route);
            panic_answer()
        }
    }
}

/// A [`Handler`] whose every request runs under [`guard`] (the log
/// port's).
pub struct Guarded<H> {
    pub inner: H,
    pub route: &'static str,
}

impl<H: Handler> Handler for Guarded<H> {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(guard(self.route, self.inner.serve(req, body)))
    }
}

/// The first wait before a panicked task is restarted; it doubles up to
/// [`RESTART_MAX`] while the task keeps panicking within a minute.
pub const RESTART_FIRST: Duration = Duration::from_millis(100);
/// The longest wait between restarts.
pub const RESTART_MAX: Duration = Duration::from_secs(5);

/// Runs `f()` on its own tokio task under the guard; when it panics,
/// logs `ERROR: task panicked (<task>)` and runs `f()` again after a
/// backoff. A task that returns is done (not restarted).
pub fn spawn<F, Fut>(task: &'static str, f: F) -> tokio::task::JoinHandle<()>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    install_panic_hook();
    tokio::spawn(async move {
        let mut wait = RESTART_FIRST;
        loop {
            let started = tokio::time::Instant::now();
            if caught(task, f()).await.is_some() {
                return;
            }
            gocompat::log::printf(&format!("ERROR: task panicked ({task})"));
            if started.elapsed() > Duration::from_secs(60) {
                wait = RESTART_FIRST;
            }
            tokio::time::sleep(wait).await;
            wait = wait.saturating_mul(2).min(RESTART_MAX);
        }
    })
}
