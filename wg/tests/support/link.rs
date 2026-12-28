//! The link tests' fakes: a [`LinkStack`] without WireGuard (its dials go
//! to a closure), an agent on an in-memory pipe, a swappable live
//! document.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wg::link::{BufferedUp, DocSource, LinkStack, UpDial, UpStream};
use wg::linkdoc::Doc;
use wg::netstack::DialError;
use wg::tunnel::{PeerConfig, PeerStat};

pub type DialFn = Box<dyn Fn(SocketAddrV4, Duration) -> UpDial + Send + Sync>;

/// A stack that refuses its own key as Go's SyncPeers does and dials with
/// `dial`.
pub struct FakeStack {
    pub own: [u8; 32],
    pub peers: Mutex<Vec<PeerConfig>>,
    pub dials: Mutex<Vec<SocketAddrV4>>,
    pub dial: DialFn,
}

impl FakeStack {
    pub fn new(dial: DialFn) -> Arc<FakeStack> {
        Arc::new(FakeStack {
            own: [0xEE; 32],
            peers: Mutex::new(Vec::new()),
            dials: Mutex::new(Vec::new()),
            dial,
        })
    }
}

impl LinkStack for FakeStack {
    fn sync_peers(&self, peers: &[PeerConfig]) -> Result<(), String> {
        if peers.iter().any(|p| p.public_key == self.own) {
            return Err("peer has the stack's own key".into());
        }
        *self.peers.lock().unwrap() = peers.to_vec();
        Ok(())
    }
    fn peer_stats(&self) -> BTreeMap<String, PeerStat> {
        BTreeMap::new()
    }
    fn dial(self: Arc<Self>, to: SocketAddrV4, timeout: Duration) -> UpDial {
        self.dials.lock().unwrap().push(to);
        (self.dial)(to, timeout)
    }
}

/// What a fake agent got and how many of its connections are open.
#[derive(Default)]
pub struct AgentLog {
    pub got: Mutex<Vec<Vec<u8>>>,
    pub open: AtomicUsize,
}

/// A dial answered by an echo agent on an in-memory pipe: it records
/// every byte it gets (one entry per connection, at its end).
pub fn echo_dial(log: Arc<AgentLog>) -> DialFn {
    Box::new(move |_, _| {
        let log = log.clone();
        Box::pin(async move {
            let (a, mut b) = tokio::io::duplex(64 * 1024);
            log.open.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match b.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            got.extend_from_slice(&buf[..n]);
                            if b.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                log.got.lock().unwrap().push(got);
                log.open.fetch_sub(1, Ordering::SeqCst);
            });
            let up: Box<dyn UpStream> = Box::new(BufferedUp::new(a, 4096));
            Ok(up)
        })
    })
}

/// A dial that always fails with `e`.
pub fn failing_dial(e: DialError) -> DialFn {
    Box::new(move |_, _| Box::pin(async move { Err(e) }))
}

/// The live document a test swaps.
#[derive(Clone, Default)]
pub struct LiveDoc(pub Arc<Mutex<Option<Arc<Doc>>>>);

impl LiveDoc {
    pub fn store(&self, d: Option<Arc<Doc>>) {
        *self.0.lock().unwrap() = d;
    }
    pub fn source(&self) -> DocSource {
        let me = self.clone();
        Arc::new(move || me.0.lock().unwrap().clone())
    }
}

pub fn sha(tok: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(tok.as_bytes()))
}

/// A link.json with `peers` (id, key, ip, state) and `relays` (token,
/// instance, server).
pub fn doc_json(peers: &[(&str, [u8; 32], &str, &str)], relays: &[(&str, &str, &str)]) -> String {
    let ps: Vec<String> = peers
        .iter()
        .map(|(id, k, ip, st)| {
            format!(
                r#"{{"id":"{id}","public_key":"{}","ip":"{ip}","state":"{st}"}}"#,
                wg::gocompat::base64::std_encode(k)
            )
        })
        .collect();
    let rs: Vec<String> = relays
        .iter()
        .map(|(t, i, s)| {
            format!(
                r#"{{"token_sha256":"{}","instance":"{i}","server":"{s}"}}"#,
                sha(t)
            )
        })
        .collect();
    format!(
        r#"{{"version":1,"written_at":"2026-11-15T10:00:00Z","subnet":"10.214.0.0/24","peers":[{}],"relays":[{}]}}"#,
        ps.join(","),
        rs.join(",")
    )
}

pub fn parse(s: &str) -> Arc<Doc> {
    Arc::new(wg::linkdoc::parse(s.as_bytes()).unwrap())
}
