//! main.go `edgeListeners`: one listener per wired provider on
//! `<vpn addr>:<edge_port>`, re-bound when the document changes, and the
//! error `err()` reports.
//!
//! Go's `err()` returns any one of its errors (a map range); this returns
//! the smallest provider id's (D3: Rust's order is sorted). A listener's
//! accept loop is a task; closing it (Go's context cancel) aborts the task,
//! which drops the listener. Connections already accepted go on, as in Go.
//!
//! D24: an accept loop that panics is logged and counted
//! (`edge_provider_listen`); its provider leaves `open` with the bind
//! error's text, so the next sync (`build`'s retry) binds it again.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use gocompat::log;
use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinHandle;

use crate::edge::Edge;
use crate::supervise;
use crate::vpndoc::{Doc, BUILTIN_ID};

#[derive(Debug)]
struct Open {
    port: i64,
    /// Which bind this is (a panicked loop removes only its own entry).
    seq: u64,
    task: JoinHandle<()>,
}

#[derive(Debug, Default)]
struct Inner {
    open: BTreeMap<String, Open>,
    errors: BTreeMap<String, String>,
    seq: u64,
}

/// Go's `edgeListeners`.
#[derive(Debug)]
pub struct EdgeListeners {
    edge: Arc<Edge>,
    addr: Ipv4Addr,
    inner: Arc<Mutex<Inner>>,
}

/// Go's `net.Listen("tcp4", addr)`: SO_REUSEADDR, the kernel's backlog
/// cap.
fn listen(addr: SocketAddrV4) -> io::Result<TcpListener> {
    let s = TcpSocket::new_v4()?;
    s.set_reuseaddr(true)?;
    s.bind(SocketAddr::V4(addr))?;
    s.listen(65535)
}

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Go's bind error text (a panicked accept loop reports it too).
fn bind_error(port: i64, id: &str) -> String {
    format!("edge: listening on port {port} for {id} failed")
}

impl EdgeListeners {
    /// Go `newEdgeListeners(ctx, e, addr)`.
    pub fn new(edge: Arc<Edge>, addr: Ipv4Addr) -> EdgeListeners {
        EdgeListeners {
            edge,
            addr,
            inner: Arc::new(Mutex::new(Inner::default())),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        lock(&self.inner)
    }

    /// Go `sync(d)`: with no document the listeners stay (they refuse with
    /// no_doc); otherwise every non-built-in provider has a listener on
    /// its edge port: a gone provider's or a moved port's is closed, a
    /// missing one is bound (a failure is recorded and logged, and retried
    /// on the next sync). Must run inside a tokio runtime.
    pub fn sync(&self, d: Option<&Doc>) {
        let Some(d) = d else {
            return;
        };
        let want: BTreeMap<String, i64> = d
            .providers
            .iter()
            .filter(|p| p.id != BUILTIN_ID)
            .map(|p| (p.id.clone(), p.edge_port))
            .collect();
        let mut g = self.lock();
        let inner = &mut *g;
        inner.open.retain(|id, ol| {
            let keep = want.get(id) == Some(&ol.port);
            if !keep {
                ol.task.abort();
            }
            keep
        });
        inner.errors.retain(|id, _| want.contains_key(id));
        for (id, port) in &want {
            if inner.open.contains_key(id) {
                continue;
            }
            let ln = u16::try_from(*port)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
                .and_then(|p| listen(SocketAddrV4::new(self.addr, p)));
            match ln {
                Err(_) => {
                    let msg = bind_error(*port, id);
                    log::printf(&format!("wg: {msg}"));
                    inner.errors.insert(id.clone(), msg);
                }
                Ok(ln) => {
                    inner.errors.remove(id);
                    inner.seq = inner.seq.wrapping_add(1);
                    let seq = inner.seq;
                    let task = tokio::spawn(accept_loop(
                        self.edge.clone(),
                        self.inner.clone(),
                        ln,
                        id.clone(),
                        *port,
                        seq,
                    ));
                    inner.open.insert(
                        id.clone(),
                        Open {
                            port: *port,
                            seq,
                            task,
                        },
                    );
                }
            }
        }
    }

    /// Go `err()`: a listener error, "" for none (the smallest provider
    /// id's, D3).
    pub fn err(&self) -> String {
        self.lock()
            .errors
            .values()
            .next()
            .cloned()
            .unwrap_or_default()
    }

    /// The providers with a listener and their ports (status, tests).
    pub fn open(&self) -> Vec<(String, i64)> {
        self.lock()
            .open
            .iter()
            .map(|(id, o)| (id.clone(), o.port))
            .collect()
    }

    /// Go's context ending: every listener closes (none is bound again);
    /// done once every accept loop has ended (its listener dropped).
    pub async fn close(&self) {
        let open = std::mem::take(&mut self.lock().open);
        for o in open.values() {
            o.task.abort();
        }
        for (_, o) in open {
            let _ = o.task.await;
        }
    }
}

/// A provider's accept loop (D24): a panic is logged and counted once,
/// and the provider is left without a listener, with the bind error's
/// text, unless a newer bind replaced it meanwhile.
async fn accept_loop(
    edge: Arc<Edge>,
    inner: Arc<Mutex<Inner>>,
    ln: TcpListener,
    id: String,
    port: i64,
    seq: u64,
) {
    let m = edge.panic_metrics();
    let r = supervise::catch(edge.serve_provider(ln, id.clone())).await;
    let Err(p) = r else {
        return;
    };
    if !supervise::is_counted(&*p) {
        supervise::note("edge_provider_listen", m.as_deref());
    }
    let mut g = lock(&inner);
    if g.open.get(&id).is_some_and(|o| o.seq == seq) {
        g.open.remove(&id);
        g.errors.insert(id.clone(), bind_error(port, &id));
    }
}

impl Drop for EdgeListeners {
    /// Go's context ending: every listener closes.
    fn drop(&mut self) {
        for o in self.lock().open.values() {
            o.task.abort();
        }
    }
}
