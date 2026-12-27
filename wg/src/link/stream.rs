//! internal/link link.go `stream`: one open CONNECT tunnel, its two
//! connections (the dial into the tunnel and the hijacked client
//! connection) and `allowedBy`.
//!
//! The connections sit in the stream's slots, not in the splice's
//! future: Go's `close` closes them from Reload's goroutine, and so does
//! [`Stream::close`] here, synchronously (the slots are emptied and the
//! connections dropped before it returns), so a revoking reload leaves no
//! connection of a stream it closed open. The splice polls them through
//! the slots ([`Stream::with_conns`]).

use std::sync::{Mutex, MutexGuard, PoisonError};

use gocompat::http::server::{Ctx, Io};
use gocompat::netip::Addr;

use crate::linkdoc::{self, Doc, Peer};

use super::UpStream;

/// A stream's kind: the `path` label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Path {
    Control,
    Data,
}

impl Path {
    pub fn as_str(self) -> &'static str {
        match self {
            Path::Control => "control",
            Path::Data => "data",
        }
    }
}

/// A stream's connections.
#[derive(Default)]
pub(crate) struct Conns {
    pub closed: bool,
    /// The dial into the tunnel.
    pub up: Option<Box<dyn UpStream>>,
    /// The hijacked client connection.
    pub down: Option<Box<dyn Io>>,
}

/// Go `stream`.
pub(crate) struct Stream {
    pub id: u64,
    pub path: Path,
    pub peer_id: String,
    pub peer_key: [u8; 32],
    pub peer_ip: Option<Addr>,
    /// data: the token's sha256 hex.
    pub token: String,
    /// data
    pub instance: String,
    /// `WithCancel(WithoutCancel(r.Context()))`: only `close` cancels it.
    pub ctx: Ctx,
    conns: Mutex<Conns>,
}

impl Stream {
    pub fn new(id: u64, path: Path, p: &Peer, token: String, instance: String) -> Stream {
        Stream {
            id,
            path,
            peer_id: p.id.clone(),
            peer_key: p.key(),
            peer_ip: p.addr().cloned(),
            token,
            instance,
            ctx: Ctx::new(),
            conns: Mutex::new(Conns::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Conns> {
        self.conns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Go `allowedBy`: `d` still allows the stream — the same peer (id,
    /// key, address) and, for control, ready or enrolling; for data,
    /// ready and the same token for the same instance on it.
    pub fn allowed_by(&self, d: Option<&Doc>) -> bool {
        let Some(d) = d else {
            return false;
        };
        let Some(p) = d.peer_by_id(&self.peer_id) else {
            return false;
        };
        if p.key() != self.peer_key || p.addr() != self.peer_ip.as_ref() {
            return false;
        }
        match self.path {
            Path::Control => p.state == linkdoc::STATE_READY || p.state == linkdoc::STATE_ENROLLING,
            Path::Data => {
                if p.state != linkdoc::STATE_READY {
                    return false;
                }
                d.relay_by_token(&self.token)
                    .is_some_and(|r| r.instance == self.instance && r.server == self.peer_id)
            }
        }
    }

    /// Go `attach(up)`: false (and `up` closed) when the stream was
    /// closed meanwhile.
    pub fn attach_up(&self, up: Box<dyn UpStream>) -> bool {
        let mut g = self.lock();
        if g.closed {
            drop(g);
            drop(up);
            return false;
        }
        g.up = Some(up);
        true
    }

    /// Go `attach(conn)` for the hijacked connection.
    pub fn attach_down(&self, down: Box<dyn Io>) -> bool {
        let mut g = self.lock();
        if g.closed {
            drop(g);
            drop(down);
            return false;
        }
        g.down = Some(down);
        true
    }

    /// Runs `f` on the connections (under the stream's lock; the closed
    /// stream has none).
    pub fn with_conns<R>(&self, f: impl FnOnce(&mut Conns) -> R) -> R {
        f(&mut self.lock())
    }

    /// Go `close`: once; the context cancelled and both connections
    /// closed (dropped) before it returns.
    pub fn close(&self) {
        let (up, down) = {
            let mut g = self.lock();
            if g.closed {
                return;
            }
            g.closed = true;
            (g.up.take(), g.down.take())
        };
        self.ctx.cancel();
        drop(up);
        drop(down);
    }
}
