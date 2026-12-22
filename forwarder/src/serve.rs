//! serve — main.go `serve`: accept until the stop signal, one task per
//! connection. Accept errors (F6): ECONNABORTED and EINTR are retried at
//! once, as Go's `poll.FD.Accept` does (fd_unix.go:613-627); any other
//! error sleeps 50 ms and continues. The stop closes the listener (it is
//! dropped when `serve` returns); open connections go on (Go's
//! `os.Exit` doesn't wait for them either).
//!
//! D12 (recorded, Go has none): at most `MAX_CONNECTIONS` at once; one
//! over the cap is accepted and closed at once, never dialled.

use std::future::Future;
use std::io;
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::forward::{forward_from, tune};

/// D12: the cap on concurrent connections.
pub const MAX_CONNECTIONS: usize = 4096;

/// main.go: `time.Sleep(50 * time.Millisecond)` after an accept error.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

pub use crate::forward::DIAL_TIMEOUT;

/// main.go `serve(ctx, ln, edge)`; `shutdown` is the context's end.
pub async fn serve(ln: TcpListener, edge: SocketAddrV4, shutdown: impl Future<Output = ()>) {
    let mut shutdown = std::pin::pin!(shutdown);
    let slots = Arc::new(Semaphore::new(
        max_connections().min(Semaphore::MAX_PERMITS),
    ));
    loop {
        // After the stop, Go's Accept fails on the closed listener: the
        // stop wins over a ready connection.
        let accepted = tokio::select! {
            biased;
            () = &mut shutdown => return,
            r = ln.accept() => r,
        };
        let (c, peer) = match accepted {
            Ok(a) => a,
            Err(e) if retried_at_once(&e) => continue,
            Err(_) => {
                tokio::select! {
                    biased;
                    () = &mut shutdown => return,
                    () = tokio::time::sleep(ACCEPT_BACKOFF) => continue,
                }
            }
        };
        // Go's `netFD.accept` reads the local address at accept
        // (fd_unix.go:162) and `TCPListener.accept` sets the options.
        let local = c.local_addr().ok();
        tune(&c);
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(c);
            continue;
        };
        let slot = Slot::new(permit);
        tokio::spawn(async move {
            forward_from(c, peer, local, edge).await;
            drop(slot);
        });
    }
}

/// ECONNABORTED and EINTR: Go's poller retries them inside Accept.
fn retried_at_once(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
    )
}

/// One connection's place under the cap, held for the task's life.
struct Slot {
    _permit: OwnedSemaphorePermit,
    #[cfg(feature = "test-hooks")]
    _open: hooks::Open,
}

impl Slot {
    fn new(permit: OwnedSemaphorePermit) -> Self {
        Slot {
            _permit: permit,
            #[cfg(feature = "test-hooks")]
            _open: hooks::Open::new(),
        }
    }
}

#[cfg(not(feature = "test-hooks"))]
fn max_connections() -> usize {
    MAX_CONNECTIONS
}

#[cfg(feature = "test-hooks")]
fn max_connections() -> usize {
    hooks::MAX.load(std::sync::atomic::Ordering::SeqCst)
}

/// Test-only: the cap a `serve` started afterwards uses.
#[cfg(feature = "test-hooks")]
pub fn set_max_connections(n: usize) {
    hooks::MAX.store(n, std::sync::atomic::Ordering::SeqCst);
}

/// Test-only: connection tasks alive now, in every `serve`.
#[cfg(feature = "test-hooks")]
pub fn open_connections() -> usize {
    hooks::OPEN.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(feature = "test-hooks")]
mod hooks {
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub static MAX: AtomicUsize = AtomicUsize::new(super::MAX_CONNECTIONS);
    pub static OPEN: AtomicUsize = AtomicUsize::new(0);

    pub struct Open;

    impl Open {
        pub fn new() -> Self {
            OPEN.fetch_add(1, Ordering::SeqCst);
            Open
        }
    }

    impl Drop for Open {
        fn drop(&mut self) {
            OPEN.fetch_sub(1, Ordering::SeqCst);
        }
    }
}
