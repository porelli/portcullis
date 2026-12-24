//! `ServerAddrs` (resolver.go): the apex's addresses, looked up through
//! the upstreams every 300 s (every 10 s while none is known). A failed
//! lookup keeps the last answer.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Duration;

use super::client::{self, Net};
use crate::goport::dns::{fqdn, Msg};

/// `Every`'s default.
pub const EVERY: Duration = Duration::from_secs(300);
/// The retry while no address is known.
pub const RETRY: Duration = Duration::from_secs(10);
/// Each lookup's exchange timeout.
const TIMEOUT: Duration = Duration::from_secs(3);

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// Go `ServerAddrs`.
#[derive(Debug)]
pub struct ServerAddrs {
    pub apex: String,
    pub upstreams: Vec<String>,
    /// Zero = [`EVERY`].
    pub every: Duration,
    addrs: Mutex<Vec<IpAddr>>,
}

fn addr_from_slice(b: &[u8]) -> Option<IpAddr> {
    if let Ok(v) = <[u8; 4]>::try_from(b) {
        return Some(IpAddr::V4(Ipv4Addr::from(v)));
    }
    <[u8; 16]>::try_from(b)
        .ok()
        .map(|v| IpAddr::V6(Ipv6Addr::from(v)))
}

impl ServerAddrs {
    pub fn new(apex: &str, upstreams: Vec<String>) -> ServerAddrs {
        ServerAddrs {
            apex: apex.to_string(),
            upstreams,
            every: Duration::ZERO,
            addrs: Mutex::new(Vec::new()),
        }
    }

    /// Go `Get`: the last known set.
    pub fn get(&self) -> Vec<IpAddr> {
        match self.addrs.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    fn set(&self, v: Vec<IpAddr>) {
        match self.addrs.lock() {
            Ok(mut g) => *g = v,
            Err(p) => *p.into_inner() = v,
        }
    }

    /// Go `Refresh`: A then AAAA, each from the first upstream that answers
    /// NOERROR; nothing answering either is an error and keeps the set.
    pub async fn refresh(&self) -> Result<(), String> {
        let mut got = Vec::new();
        let mut ok = false;
        for qt in [TYPE_A, TYPE_AAAA] {
            let mut q = Msg::default();
            q.set_question(&fqdn(&self.apex), qt)?;
            for u in &self.upstreams {
                let Ok(r) = client::exchange(&mut q, u, Net::Udp, TIMEOUT, None).await else {
                    continue;
                };
                if r.hdr.rcode != 0 {
                    continue;
                }
                ok = true;
                for a in &r.answer {
                    if let Some(ip) = a.a().and_then(addr_from_slice) {
                        got.push(ip.to_canonical());
                    } else if let Some(ip) = a.aaaa().and_then(addr_from_slice) {
                        got.push(ip);
                    }
                }
                break;
            }
        }
        if !ok {
            return Err("resolver: the main domain's addresses couldn't be looked up".to_string());
        }
        self.set(got);
        Ok(())
    }

    /// Go `Run`: refreshes for ever (the caller drops the task to stop);
    /// `on_err` gets each failure.
    pub async fn run(&self, mut on_err: impl FnMut(String) + Send) {
        let every = if self.every.is_zero() {
            EVERY
        } else {
            self.every
        };
        loop {
            let mut wait = every;
            if let Err(e) = self.refresh().await {
                on_err(e);
                if self.get().is_empty() {
                    wait = RETRY;
                }
            }
            tokio::time::sleep(wait).await;
        }
    }
}
