//! gocompat::proxyproto_read (G-W5), pinned by go-proxyproto v0.16.0's
//! `Read` over Go's 4096-byte bufio.Reader (wg/gocompat_proxyproto_oracle_test.go,
//! vectors/proxyproto_read.json). Every case replays the same scripted
//! connection (segments, at most `chunk` bytes per read, then EOF or a read
//! timeout) under a tokio `BufReader` of 4096 bytes, as the edge uses it,
//! and must give Go's answer: ok / timeout / other, Go's error text for
//! "other", the header fields, the bytes pulled from the connection and the
//! bytes consumed from the buffered reader.
//!
//! The one consumption difference (module docs): when the signature
//! arrives split, Go's `Peek` keeps it in bufio while the Rust reader has
//! to take it out of the `AsyncBufRead`; so after a signature-stage error
//! (Go consumed 0) the Rust reader may have consumed up to 12 bytes, never
//! more than it pulled. The edge closes the connection on every error.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use common::{load_obj, unhex, Mismatches};
use gocompat::proxyproto_read::{read, ReadError};
use tokio::io::{AsyncRead, BufReader, ReadBuf};

/// The oracle's ppStream.
struct Script {
    data: Vec<u8>,
    cuts: Vec<usize>,
    chunk: usize,
    timeout: bool,
    off: usize,
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = &mut *self;
        if s.off >= s.data.len() {
            if s.timeout {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")));
            }
            return Poll::Ready(Ok(()));
        }
        let seg_end = s
            .cuts
            .iter()
            .copied()
            .find(|&c| c > s.off)
            .unwrap_or(s.data.len());
        let mut n = seg_end - s.off;
        if s.chunk > 0 && n > s.chunk {
            n = s.chunk;
        }
        n = n.min(buf.remaining());
        buf.put_slice(&s.data[s.off..s.off + n]);
        s.off += n;
        Poll::Ready(Ok(()))
    }
}

fn addr(a: Option<SocketAddr>) -> String {
    match a {
        None => String::new(),
        Some(a) => gocompat::netip::AddrPort {
            addr: a.ip(),
            zone: None,
            port: a.port(),
        }
        .to_string(),
    }
}

#[test]
fn proxyproto_read_vectors() {
    let obj = load_obj("proxyproto_read.json");
    assert_eq!(obj["proxyproto"], "github.com/pires/go-proxyproto@v0.16.0");
    let cases = obj["cases"].as_array().expect("cases");
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut m = Mismatches::default();
    let mut peek_consumed = 0usize;
    for c in cases {
        m.checked();
        let name = c["name"].as_str().unwrap();
        let script = Script {
            data: unhex(c["in"].as_str().unwrap()),
            cuts: c["cuts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap() as usize)
                .collect(),
            chunk: c["chunk"].as_u64().unwrap() as usize,
            timeout: c["end"] == "timeout",
            off: 0,
        };
        let mut br = BufReader::with_capacity(4096, script);
        let got = rt.block_on(read(&mut br));
        let pulled = br.get_ref().off;
        let consumed = pulled - br.buffer().len();

        let want_ok = c["ok"].as_bool().unwrap();
        let want_err = c["err"].as_str().unwrap();
        let mut diffs = Vec::new();
        match (&got, want_ok) {
            (Ok(h), true) => {
                let want = (
                    c["version"].as_u64().unwrap() as u8,
                    c["command"].as_u64().unwrap() as u8,
                    c["transport"].as_u64().unwrap() as u8,
                    c["src"].as_str().unwrap().to_string(),
                    c["dst"].as_str().unwrap().to_string(),
                );
                let have = (
                    h.version,
                    h.command.byte(),
                    h.transport.byte(),
                    addr(h.src),
                    addr(h.dst),
                );
                if have != want {
                    diffs.push(format!("header {have:?}, Go {want:?}"));
                }
                let tcp = c["addr_net"] == "tcp";
                if h.tcp_addrs().is_some() != tcp {
                    diffs.push(format!(
                        "tcp_addrs {:?}, Go addr_net {}",
                        h.tcp_addrs(),
                        c["addr_net"]
                    ));
                }
            }
            (Err(ReadError::Timeout), false) if want_err == "timeout" => {}
            (Err(ReadError::Other(t)), false) if want_err == "other" => {
                if t != c["err_text"].as_str().unwrap() {
                    diffs.push(format!("error {t:?}, Go {:?}", c["err_text"]));
                }
            }
            _ => diffs.push(format!(
                "{got:?}, Go ok={want_ok} err={want_err} {:?}",
                c["err_text"]
            )),
        }
        let want_pulled = c["pulled"].as_u64().unwrap() as usize;
        if pulled != want_pulled {
            diffs.push(format!("pulled {pulled}, Go {want_pulled}"));
        }
        let want_consumed = c["consumed"].as_u64().unwrap() as usize;
        if consumed != want_consumed {
            if want_consumed == 0
                && !want_ok
                && got.is_err()
                && consumed <= 12
                && consumed <= pulled
            {
                peek_consumed += 1;
            } else {
                diffs.push(format!("consumed {consumed}, Go {want_consumed}"));
            }
        }
        if !diffs.is_empty() {
            m.add(format!("{name}: {}", diffs.join("; ")));
        }
    }
    println!(
        "proxyproto_read: {peek_consumed} signature-stage errors consumed the split signature"
    );
    m.finish("proxyproto_read");
}

/// `read`'s future is `Send` for a `Send` reader, so a header can be read
/// in a spawned task (the wg edge does).
#[test]
fn read_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let mut r = BufReader::new(&b""[..]);
    let f = read(&mut r);
    assert_send(&f);
}
