//! The harnesses' fake DNS upstream (tests/wg_diff/fake_dns.py, deleted
//! with the Go wg), shared by tests/diff_fixed.rs and
//! tests/replay_tunnel.rs: UDP and TCP on one address, every query
//! recorded (`take`: the id masked, as run.py records them), and
//! fake_dns.py's zone answered (`answer`) for the domain portcullis.test.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects
)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

/// The harnesses' WG_DOMAIN.
pub const DOMAIN: &str = "portcullis.test";

type DnsRecs = Mutex<Vec<(&'static str, Vec<u8>)>>;

#[derive(Clone, Default)]
pub struct Dns {
    recs: Arc<DnsRecs>,
}

impl Dns {
    /// The fake on `addr` (UDP and TCP); None when either can't bind.
    pub fn start(addr: &str) -> Option<Dns> {
        let udp = UdpSocket::bind(addr).ok()?;
        let tcp = TcpListener::bind(addr).ok()?;
        let d = Dns::default();
        let r = d.recs.clone();
        thread::spawn(move || {
            let mut b = vec![0u8; 65535];
            while let Ok((n, peer)) = udp.recv_from(&mut b) {
                let q = b[..n].to_vec();
                r.lock().unwrap().push(("udp", q.clone()));
                if let Some(a) = answer(&q, true) {
                    let _ = udp.send_to(&a, peer);
                }
            }
        });
        let r = d.recs.clone();
        thread::spawn(move || {
            for c in tcp.incoming() {
                let Ok(c) = c else { return };
                let r = r.clone();
                thread::spawn(move || dns_tcp(c, &r));
            }
        });
        Some(d)
    }

    /// The queries since the last take: `{"proto", "query"}`, the id as
    /// "xxxx" (run.py's records).
    pub fn take(&self) -> Value {
        let v = std::mem::take(&mut *self.recs.lock().unwrap());
        Value::Array(
            v.iter()
                .map(|(proto, q)| {
                    let h = hex::encode(q);
                    json!({"proto": proto, "query": format!("xxxx{}", h.get(4..).unwrap_or(""))})
                })
                .collect(),
        )
    }
}

fn dns_tcp(mut c: TcpStream, recs: &DnsRecs) {
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = Vec::new();
    let mut b = vec![0u8; 65535];
    loop {
        let n = match c.read(&mut b) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        buf.extend_from_slice(&b[..n]);
        while buf.len() >= 2 {
            let n = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if buf.len() < 2 + n {
                break;
            }
            let q: Vec<u8> = buf[2..2 + n].to_vec();
            buf.drain(..2 + n);
            recs.lock().unwrap().push(("tcp", q.clone()));
            if let Some(a) = answer(&q, false) {
                let mut out = (a.len() as u16).to_be_bytes().to_vec();
                out.extend_from_slice(&a);
                if c.write_all(&out).is_err() {
                    return;
                }
            }
        }
    }
}

/// fake_dns._name: a (lowercased, dot-terminated) name and the offset
/// past it.
fn dns_name(msg: &[u8], off: usize, depth: u32) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut off = off;
    loop {
        if off >= msg.len() || depth > 20 {
            return None;
        }
        let n = msg[off] as usize;
        if n == 0 {
            return Some((labels.join(".").to_lowercase() + ".", off + 1));
        }
        if n & 0xC0 == 0xC0 {
            let ptr = (u16::from_be_bytes([msg[off], *msg.get(off + 1)?]) & 0x3FFF) as usize;
            let (rest, _) = dns_name(msg, ptr, depth + 1)?;
            labels.push(rest.trim_end_matches('.').to_string());
            let joined: Vec<&str> = labels
                .iter()
                .map(String::as_str)
                .filter(|x| !x.is_empty())
                .collect();
            return Some((joined.join(".").to_lowercase() + ".", off + 2));
        }
        let end = (off + 1 + n).min(msg.len());
        labels.push(msg[off + 1..end].iter().map(|&b| char::from(b)).collect());
        off += 1 + n;
    }
}

pub fn dns_encode(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if !label.is_empty() {
            out.push(label.chars().count() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out
}

fn rr(name: &str, rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut out = dns_encode(name);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

/// fake_dns.Zone.answer for the domain portcullis.test (None: no answer).
pub fn answer(q: &[u8], udp: bool) -> Option<Vec<u8>> {
    if q.len() < 12 {
        return None;
    }
    let qid = u16::from_be_bytes([q[0], q[1]]);
    let flags = u16::from_be_bytes([q[2], q[3]]);
    let qd = u16::from_be_bytes([q[4], q[5]]);
    if flags & 0x8000 != 0 || qd != 1 {
        return None;
    }
    let (name, off) = dns_name(q, 12, 0)?;
    let tail = q.get(off..off + 4)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let mut edns = 512usize;
    let ar = u16::from_be_bytes([q[10], q[11]]);
    if ar != 0 {
        let p = off + 4;
        if q.get(p..p + 3) == Some(&b"\0\0\x29"[..]) {
            let s = q.get(p + 3..p + 5)?;
            edns = edns.max(u16::from_be_bytes([s[0], s[1]]) as usize);
        }
    }
    let domain = format!("{DOMAIN}.");
    let apex = name == domain || name.ends_with(&format!(".{domain}"));
    let (mut rcode, mut ans) = (0u16, Vec::<Vec<u8>>::new());
    if name == "nx.example.org." {
        rcode = 3;
    } else if name == "alias.example.org." {
        ans.push(rr(&name, 5, &dns_encode("www.example.org.")));
        if qtype == 1 || qtype == 255 {
            ans.push(rr("www.example.org.", 1, &[192, 0, 2, 1]));
        }
    } else if name == "big.example.org." && qtype == 16 {
        for i in 0..40 {
            let mut t = format!("record-{i:02}-{}", "x".repeat(190)).into_bytes();
            t.truncate(200);
            let mut rd = vec![t.len() as u8];
            rd.extend_from_slice(&t);
            ans.push(rr(&name, 16, &rd));
        }
    } else if qtype == 1 || qtype == 255 {
        let a: &[u8] = if apex {
            &[203, 0, 113, 10]
        } else {
            &[192, 0, 2, 1]
        };
        ans.push(rr(&name, 1, a));
    } else if qtype == 28 {
        let a = hex::decode(if apex {
            "20010db8000000000000000000000010"
        } else {
            "20010db8000000000000000000000001"
        })
        .unwrap();
        ans.push(rr(&name, 28, &a));
    } else if qtype == 15 {
        let mut rd = 10u16.to_be_bytes().to_vec();
        rd.extend_from_slice(&dns_encode("mail.example.org."));
        ans.push(rr(&name, 15, &rd));
    } else if qtype == 16 {
        ans.push(rr(&name, 16, b"\x06v=test"));
    } else if qtype == 12 {
        ans.push(rr(&name, 12, &dns_encode("host.example.org.")));
    } else if qtype == 2 {
        ans.push(rr(&name, 2, &dns_encode("a.root-servers.example.")));
    }
    let question = &q[12..off + 4];
    let mut body: Vec<u8> = ans.concat();
    let mut tc = 0u16;
    if udp && 12 + question.len() + body.len() > edns {
        body.clear();
        ans.clear();
        tc = 0x0200;
    }
    let mut out = Vec::new();
    for v in [
        qid,
        0x8180 | (flags & 0x0100) | tc | rcode,
        1,
        ans.len() as u16,
        0,
        0,
    ] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(question);
    out.extend_from_slice(&body);
    Some(out)
}
