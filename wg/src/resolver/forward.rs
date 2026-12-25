//! `Forwarder` (resolver.go): every query goes to the first upstream that
//! answers (over TCP when the UDP answer is truncated); SERVFAIL and
//! REFUSED move on to the next one; none answering is SERVFAIL. Its
//! `ServeDNS` gives each query 10 s and truncates UDP answers to
//! max(512, the query's EDNS size).

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::client::{self, Net};
use super::rewrite::Rewriter;
use super::server::Handler;
use crate::goport::dns::Msg;

/// `Forwarder.Timeout`'s default (each exchange).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);
/// `ServeDNS`'s context: the whole answer, every upstream included.
pub const BUDGET: Duration = Duration::from_secs(10);
/// `dns.MinMsgSize`.
const MIN_MSG_SIZE: u16 = 512;

const FORMERR: u16 = 1;
const SERVFAIL: u16 = 2;
const REFUSED: u16 = 5;

/// The current Rewriter (the domains follow vpn.json, the server
/// addresses `ServerAddrs`).
pub type RewriterFn = Arc<dyn Fn() -> Rewriter + Send + Sync>;

/// Go `Forwarder`.
#[derive(Clone)]
pub struct Forwarder {
    /// `host:port` (resolver::upstreams).
    pub upstreams: Vec<String>,
    pub rewriter: RewriterFn,
    /// Each exchange's; zero = [`DEFAULT_TIMEOUT`].
    pub timeout: Duration,
}

impl std::fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarder")
            .field("upstreams", &self.upstreams)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// `ServeDNS`'s UDP size: max(512, the query's EDNS size).
pub fn udp_size(q: &Msg) -> usize {
    let mut size = MIN_MSG_SIZE;
    if let Some(o) = q.is_edns0() {
        if o.udp_size() > size {
            size = o.udp_size();
        }
    }
    usize::from(size)
}

fn rcode_name(rc: u16) -> &'static str {
    if rc == SERVFAIL {
        "SERVFAIL"
    } else {
        "REFUSED"
    }
}

impl Forwarder {
    /// Go `Exchange` with a context without deadline.
    pub async fn exchange(&self, q: &Msg) -> (Msg, Option<String>) {
        let mut q = q.clone();
        self.exchange_until(&mut q, None).await
    }

    /// Go `Exchange(ctx, q)`: `ctx` = the context's deadline. `q` is
    /// changed as Go's client changes it (a trailing TSIG taken off).
    pub async fn exchange_until(&self, q: &mut Msg, ctx: Option<Instant>) -> (Msg, Option<String>) {
        let rw = (self.rewriter)();
        if q.question.len() != 1 {
            return (Msg::default().set_rcode(q, FORMERR), None);
        }
        let timeout = if self.timeout.is_zero() {
            DEFAULT_TIMEOUT
        } else {
            self.timeout
        };
        let mut last = "no upstream".to_string();
        for u in &self.upstreams {
            let mut r = client::exchange(q, u, Net::Udp, timeout, ctx).await;
            let over_cap = matches!(&r, Err(e) if e == client::UDP_OVER_CAP);
            if over_cap || matches!(&r, Ok(m) if m.hdr.truncated) {
                r = client::exchange(q, u, Net::Tcp, timeout, ctx).await;
            }
            match r {
                Err(e) => last = e,
                Ok(m) if m.hdr.rcode == SERVFAIL || m.hdr.rcode == REFUSED => {
                    last = rcode_name(m.hdr.rcode).to_string();
                }
                Ok(m) => return (rw.rewrite(q, Some(&m)), None),
            }
        }
        (rw.rewrite(q, None), Some(last))
    }

    /// Go `ServeDNS`: the answer to write (`udp`: the request came over
    /// UDP, so the answer is truncated).
    pub async fn serve(&self, mut q: Msg, udp: bool) -> Msg {
        let ctx = Instant::now().checked_add(BUDGET);
        let (mut m, _) = self.exchange_until(&mut q, ctx).await;
        if udp {
            m.truncate(udp_size(&q));
        }
        m
    }
}

impl Handler for Forwarder {
    async fn serve_dns(&self, req: Msg, udp: bool) -> Msg {
        self.serve(req, udp).await
    }
}
