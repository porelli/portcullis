//! The fuzz harness: one function per remote-input path of wg
//! (wg/PORTING.md "Fuzzing"). Each takes raw bytes, reads them as a small
//! program of operations (formats below; `fuzz/make_seeds.py` writes the
//! same encoding) and checks, after every step, the invariants the code
//! claims; a panic, overflow (the fuzz build has debug assertions), stack
//! overflow or timeout inside wg is the finding too.
//!
//! Shared by the cargo-fuzz targets (`fuzz/fuzz_targets/*.rs`, nightly) and
//! the stable regression test `tests/fuzz_regressions.rs`, which replays
//! every file of `fuzz/seeds/<target>/` and `fuzz/regressions/<target>/`
//! through these same functions on every `cargo test`.
//!
//! Numbers are big-endian. A program ends where its bytes do (a cut
//! operation is dropped).
//!
//! **netstack_inbound**: `role` (bit 0: link, else people), then
//! operations `op % 16`:
//!
//! | op | name | fields |
//! |---|---|---|
//! | 0 | raw packet | len u16 (≤ 4096), bytes |
//! | 1 | IPv4 packet (header checksum made) | src u8, proto u8, id u16, frag u16, dst u8, len u16 (≤ 2048), payload |
//! | 2 | fragments of one datagram (UDP, or an ICMP echo for an odd proto) | src u8, proto u8, id u16, sport u16, dport u16, dlen u16, fill u8, n u8 (≤ 15), n × (off u16 in 8-byte units, len u16, more u8) |
//! | 3 | TCP segment (checksums made) | src u8, sport u16, dport u16, flags u8, auto u8 (bit 0: seq/ack from the tracked connection; bit 1: from the remote end of the last SYN the stack sent, instead of src / sport / dport), seq u32, ack u32, win u16, len u8, payload |
//! | 4 | ICMP message | src u8, type u8, code u8, quote u8 (bit 0: quote the last SYN the stack sent), len u8, rest |
//! | 5 | advance the clock, then step | ms u16 (× 8 ms) |
//! | 6 | step (the poll round with the queued packets) | — |
//! | 7 | accept | listener u8 |
//! | 8 | read | stream u8, n u16 |
//! | 9 | write | stream u8, n u16 |
//! | 10 | close | stream u8 |
//! | 11 | close_write | stream u8 |
//! | 12 | dial | dst u8, port u16 |
//! | 13 | UDP: read every port, echo the last datagram | — |
//! | 14 | close a listener | listener u8 |
//! | 15 | listen | port u16 |
//!
//! `src` / `dst` pick an address: 0–3 the role subnet's .2–.5 (dst 0 is the
//! stack's own address), 4 the stack's own, 5 0.0.0.0, 6 224.0.0.1, 7
//! 192.0.2.7. Checked: the reassembly bounds of `netstack/reasm.rs`
//! (smoltcp's 4 slots, one incomplete datagram per source, 256 tombstones
//! and 16 per source, 1024 exact blocks, 1024 buckets or none), the socket
//! cap and buffer budget (D12), every packet reaching smoltcp is IPv4
//! without options to the stack's own address, never a TCP fragment, never
//! IGMP / ICMPv6, and never a datagram past 65515 bytes of payload (the
//! F6 bound: smoltcp panics answering a larger one); every packet sent is
//! from the stack's address, and an RST from the egress poll only for a
//! connection the stack aborted (one each); a UDP datagram read is never
//! past that bound.
//!
//! **tunnel_inbound**: `mtu` (bit 0: 1380, else 1280), then operations
//! `op % 10` on a device with a fixed key and two peers (the client's key
//! at 10.213.0.2, another at 10.213.0.3), and a gotatun client holding the
//! first peer's key:
//!
//! | op | name | fields |
//! |---|---|---|
//! | 0 | raw datagram | from u8, len u16 (≤ 2048), bytes |
//! | 1 | client handshake initiation | from u8, patches |
//! | 2 | client data message | from u8, kind u8, len u16 (≤ 1400), bytes, patches |
//! | 3 | a netstack packet out | dst u8, len u16 (≤ 1400), bytes |
//! | 4 | timers (device and client) | — |
//! | 5 | replay the last datagram | from u8 |
//! | 6 | age the device's sessions | secs u8 (× 2 s) |
//! | 7 | sync peers | mode u8 |
//! | 8 | a message of a valid type and size | from u8, type u8, bytes (the size's) |
//! | 9 | flood (puts the device under load) | n u8 |
//!
//! `patches` = n u8 (≤ 7), n × (pos u16, xor u8) on the datagram. Data
//! `kind`: 0 an IPv4 packet from the peer's address, 1 from the other
//! peer's (spoofed), 2 the bytes as they are, 3 an IPv6 header. The
//! client answers what the device sends it (to the address it was sent
//! to). Checked: the device answers a datagram only toward its sender and
//! only with well-formed WireGuard messages (type and size); a datagram
//! that isn't one (receive.go's shape check) gets nothing, delivers
//! nothing and moves no endpoint; only the client's peer ever has its
//! endpoint moved, by an initiation, a response or a transport message;
//! every delivered packet is IPv4, cut to its total length, from the
//! client peer's own address (cryptokey routing); a netstack packet goes
//! only to the endpoint of the peer whose address is its destination.
//!
//! **dns_codec**: `flags` u8, `size` u16, then a DNS message (the rest)
//! through the miekg/dns port (`wg::goport::dns`, Task 12). `flags` bit 0:
//! pack compressed; the truncation size is `size` (the resolver's
//! `max(512, UDPSize)` is one of these). Checked: unpack never panics and
//! every record prints (`String`); a message that unpacks packs without
//! panicking into at most its `Len()` + 1 bytes (Go's buffer); unless a
//! record ended early (`is_partial`: Go packs its zero fields, which can
//! read back differently) or holds an octet string with a backslash
//! (`packOctetString` decodes escapes the raw unpack kept, so each round
//! shortens it, in Go too), the packed message unpacks again and packs to
//! the same bytes; `Truncate(size)` keeps records only by dropping (never
//! adds or reorders one, OPT moved last), sets TC when it drops one, and
//! the packed result fits `max(size, 512)` unless only the question and
//! OPT are left or the message is TSIG-signed (left alone). hickory-proto
//! parsing every emitted message is checked by `tests/fuzz_regressions.rs`
//! on the seeds and regressions ([`dns_codec_outputs`]; the fuzz lock has
//! no hickory).
//!
//! **resolver_inbound**: `flags` u8, `qlen` u16, a request of `qlen`
//! bytes, then the upstream's reply (the rest, only with `flags` bit 1;
//! else no upstream answered) through the people resolver's request path
//! (`resolver::dns_server::request`, Task 13) and the Rewriter (domains
//! example.org and team-b.test, server 203.0.113.10 / 2001:db8::10).
//! `flags` bit 0: over TCP (no truncation). The accept rules, the scope
//! match and the UDP size are written in the harness from Go's code, not
//! called from the port. Checked: only a message without a header or
//! with QR set gets no answer; an opcode other than QUERY / NOTIFY gets
//! NOTIMP, counts other than qd = 1, an ≤ 1, ns ≤ 1, ar ≤ 2 get FORMERR
//! (both built from the header alone: no question, no records), and only
//! an accepted header is served or, when the rest doesn't unpack, gets
//! FORMERR; every refusal carries the request's id; the answer carries
//! the request's id, is SERVFAIL without
//! an upstream, is the upstream's unchanged for a name outside the
//! domains, and inside them has no AD, no RRSIG, no answer record at the
//! server's addresses and no duplicate in any section; over UDP it fits
//! `max(512, EDNS size)` unless only the question and OPT are left or it
//! is TSIG-signed.
//!
//! **agent_body**: `flags` u8, then the raw bytes an agent answers after
//! the scrape's request (status line, headers, body: identity, chunked or
//! close-delimited; a Content-Encoding is refused) through the link
//! role's read and merge (`link::agent::gather::{read_agent, merge}`,
//! Task 16: Go's `http.ReadResponse` + `expfmt`'s text parser within the
//! caps). `flags` bits 0–5: the source's read size (0 =
//! 4096); bit 6: a second agent `b` reads the same response (merging,
//! type conflicts); bit 7: a third agent `c` failed. Checked: a read
//! that succeeds holds ≤ 2000 families, ≤ 20000 series and ≤ 128 labels
//! a series; the merge
//! starts with `wg_link_agent_scrape_ok`, one series per agent in order,
//! 1 exactly for the agents read; every other family is named
//! `portcullis_agent_*` or `portcullis_host_*`, not empty, sorted and
//! unique by name; every series carries exactly one `server` label, an
//! agent that was read, and its labels sorted by name; and no agent has
//! more series in a family than it gave there without a `server` label
//! naming another agent (in a `portcullis_host_*` family: without any
//! `server` label; a forged series never passes); every series' other labels are exactly
//! those of a series its agent gave in that family; a family's type is
//! the first agent's (in order) that gave it an exposable series.
//!
//! **edge_inbound**: `sel` u8, then the bytes a gateway sends on its edge
//! connection (the stream ends after them), through `serve_gateway`'s
//! checks in its order (`wg::edge::hooks::gateway_bytes`: the port and
//! gateway, the PROXY header through the same 4096-byte reader, the
//! document read again, `admit`). `sel`: bits 0–1 the provider the
//! listener serves (hs, tm, builtin, an unknown id), bit 2 the wrong local
//! port, bit 3 the wrong gateway address, bits 4–5 the clock (10:01; 10:02:30,
//! after carol's device expired; 10:04, both hook providers stale; 11:30,
//! past the document's valid_until), bit 6 no document at all, bit 7 a
//! `swap` u8 follows: the second read's document, `swap % 5` = 0 none, 1
//! hs re-slotted (9005), 2 hs's gateway moved, 3 hs gone (its range and
//! devices provider hx's), 4 the same document (also without bit 7).
//! Fixed document: hs (100.64.0.0/10, gateway
//! 172.31.254.16, port 9001; alice 100.64.0.7, carol 100.64.0.9 until
//! 10:02) and tm (198.51.100.0/24, gateway 172.31.254.17, port 9002; dave
//! 198.51.100.5). Checked, independently of the edge's code: an admitted
//! client is exactly one of those devices of the listener's own provider,
//! at a clock where the document is valid, the provider fresh and the
//! device unexpired, with that device's id and user, the listener's port
//! and gateway as its ingress, and never on a swapped document that no
//! longer gives that provider the same port and gateway (the deny-side
//! class edge-stale-ingress), while a swap that leaves it alone never
//! refuses it as wrong_port / wrong_gateway; every reject is a reason of its stage; the
//! reader took at most 4096 bytes, and what it buffered past the header
//! is the input's next bytes.
//!
//! **link_connect**: `sel` u8, then the bytes a client sends on one
//! connection to link's CONNECT server (at most 4096 of them, so the
//! 16 KiB header cap's 431 path, which sleeps, is never reached; the
//! client's write side ends after them), served by `serve_conn` with the
//! real handler (`Link::handler`) over a fake stack whose dials reach an
//! in-memory agent that records what it gets. `sel`: bit 0 the data path
//! (else control), bits 1–2 the documents: 0 live = applied, 1 no live
//! document, 2 the live document without w3 (and its relay), 3 nothing
//! applied (the reload of none). Fixed document: w1 10.214.0.10 ready,
//! w2 .11 enrolling, w3 .12 ready; relays tok-a → gitea@w1, tok-b →
//! gitea-b@w1, tok-d → app@w3. Checked, independently of link's code: a
//! 200 only for an input that starts `CONNECT `, under both documents,
//! with exactly one dial; a control dial only to a listed peer's
//! 10.214.0.x:7443 (w3 not in variant 2), a data dial only to the relay
//! server's :7000, the agent's first line exactly
//! `{"instance":I,"service":S,"port":P}` with `I.S.relay:P` and
//! `Bearer <I's token>` in the input; every byte the agent got past that
//! line is a suffix of the input (the hijack's buffered bytes and the
//! rest, in order), and nothing past the preamble without a 200; no
//! stream is left once the connection is done.
//!
//! **people_http**: `sel` u8 (bits 0–5 the read size, 0 = 4096), then
//! the bytes a client sends to the people role's :80 (the stream ends
//! after them), through G-W1 `serve_conn` with the role's options and
//! redirect handler (Task 11). Checked: every answer's status is one the
//! server may give (500 only for the test-hooks panic Host); a 308 has
//! one `Location` = `https://` + a non-empty host the client sent (its
//! port dropped), then the end, `?` or one `/` (never `//`), no body and
//! `Content-Length: 0`; the handler's 400 is `no host\n` as text/plain
//! with nosniff; nothing follows an answer with `Connection: close`; no
//! header line holds a CR.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519::{PublicKey, StaticSecret};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wg::netstack::hooks::StepLog;
use wg::netstack::{DialError, Net, NetConfig, TunnelListener, TunnelStream, TunnelUdp};
use wg::tunnel::{message_type, DeviceProbe, PeerConfig};

/// The targets, by name (= `fuzz_targets/<name>.rs`, `seeds/<name>/`).
/// A target: its name and the function that takes one input.
pub type Target = (&'static str, fn(&[u8]));

pub const TARGETS: &[Target] = &[
    ("netstack_inbound", netstack_inbound),
    ("tunnel_inbound", tunnel_inbound),
    ("dns_codec", dns_codec),
    ("resolver_inbound", resolver_inbound),
    ("agent_body", agent_body),
    ("edge_inbound", edge_inbound),
    ("link_connect", link_connect),
    ("people_http", people_http),
];

/// The bounds the netstack claims (netstack/reasm.rs, mod.rs), written
/// here independently of the code's own constants.
pub const REASM_SLOTS: usize = 4;
pub const REASM_SLOTS_PER_SOURCE: usize = 1;
pub const TOMBSTONES: usize = 256;
pub const TOMBSTONES_PER_SOURCE: usize = 16;
pub const BLOCKED_SOURCES: usize = 1024;
pub const BLOCK_BUCKETS: usize = 1024;
/// The largest IP payload smoltcp may reassemble (F6).
pub const MAX_DATAGRAM: usize = 65515;

const PEOPLE: Ipv4Addr = Ipv4Addr::new(10, 213, 0, 1);
const LINK: Ipv4Addr = Ipv4Addr::new(10, 214, 0, 1);
/// Fixed, so a regression input replays the same sequence numbers.
const SEED: u64 = 0x5eed_f022;
/// Operations per input.
const MAX_OPS: usize = 512;
/// Streams and dials kept at once.
const MAX_STREAMS: usize = 64;

/// How far the inputs got (per thread): `tests/fuzz_regressions.rs`
/// requires the seeds together to reach every one, so the seed corpus
/// can't silently stop at the first checks.
#[derive(Debug, Default, Clone, Copy)]
pub struct Reached {
    /// Fragments that reached smoltcp.
    pub fragments_fed: usize,
    /// UDP datagrams read from a tunnel port.
    pub udp_read: usize,
    /// Connections accepted.
    pub accepted: usize,
    /// Dials that connected.
    pub dialled: usize,
    /// RSTs of aborted connections from the egress poll.
    pub abort_rsts: usize,
    /// Handshake responses the device sent.
    pub responses: usize,
    /// Cookie replies the device sent (under load).
    pub cookies: usize,
    /// Packets the device delivered toward the netstack.
    pub delivered: usize,
    /// Transport messages the device sent (a netstack packet out).
    pub sent_data: usize,
    /// DNS messages packed, unpacked again and packed to the same bytes.
    pub dns_repacked: usize,
    /// DNS truncations that dropped a record.
    pub dns_truncated: usize,
    /// Resolver requests refused (FORMERR / NOTIMP).
    pub resolver_refused: usize,
    /// Resolver requests answered.
    pub resolver_served: usize,
    /// Answers with an A record rewritten to the tunnel's address.
    pub resolver_rewritten: usize,
    /// Agent responses read and parsed within the caps.
    pub agent_read: usize,
    /// Agent series that reached the merged output.
    pub agent_merged: usize,
    /// Edge streams whose PROXY header was read and named a client.
    pub edge_headers: usize,
    /// Edge streams admitted.
    pub edge_admitted: usize,
    /// Edge streams refused on a swapped document's port or gateway.
    pub edge_swap_refused: usize,
    /// CONNECT-path requests answered (any HTTP status line).
    pub link_requests: usize,
    /// CONNECT-path requests refused (not 200).
    pub link_rejected: usize,
    /// CONNECTs spliced to an agent (200).
    pub link_spliced: usize,
    /// Data CONNECTs whose agent got link's preamble.
    pub link_preambles: usize,
    /// People :80 answers redirected (308).
    pub people_redirects: usize,
    /// People :80 answers that are the handler's `no host`.
    pub people_no_host: usize,
    /// People :80 requests Go's server refuses before the handler.
    pub people_refused: usize,
}

thread_local! {
    static REACHED: std::cell::Cell<Reached> = std::cell::Cell::new(Reached::default());
}

/// This thread's counts since the last call (and resets them).
pub fn reached() -> Reached {
    REACHED.with(|c| c.take())
}

fn reach(f: impl FnOnce(&mut Reached)) {
    REACHED.with(|c| {
        let mut r = c.get();
        f(&mut r);
        c.set(r);
    });
}

/// The input, read front to back.
struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes([
            self.u8()?,
            self.u8()?,
            self.u8()?,
            self.u8()?,
        ]))
    }

    /// Exactly `n` bytes, or None.
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
}

fn poll_once<F: Future + ?Sized>(f: Pin<&mut F>) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(Waker::noop()))
}

/// The runtime the dials' timers register with (never driven: a dial in
/// the harness ends by an answer, never by its timeout).
static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
});

// ------------------------------------------------------------ people_http

/// The client's bytes in, the server's out (a stream in memory: reads
/// give at most `chunk` bytes, then EOF; writes are kept).
struct Mem {
    input: Vec<u8>,
    pos: usize,
    chunk: usize,
    out: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl AsyncRead for Mem {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = (self.input.len() - self.pos)
            .min(self.chunk)
            .min(buf.remaining());
        let start = self.pos;
        buf.put_slice(&self.input[start..start + n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Mem {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.out.lock().unwrap().extend_from_slice(b);
        Poll::Ready(Ok(b.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The statuses the :80 server may answer: the handler's 308 / 400 (and
/// the test-hooks panic's 500), Go's server's own refusals, 100 Continue
/// and the server's own 200 to `OPTIONS *` (no handler).
const PEOPLE_STATUSES: &[u16] = &[100, 200, 308, 400, 417, 431, 500, 501, 505];

/// One parsed response: status, headers, body.
type Response = (u16, Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>);

/// The responses in `out`, in order. A body is `Content-Length` bytes,
/// none when the next bytes start a status line (a HEAD answer), else the
/// rest (Go's `Connection: close` refusals).
fn people_responses(mut out: &[u8]) -> Vec<Response> {
    let mut rs = Vec::new();
    while !out.is_empty() {
        let end = out
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or_else(|| panic!("a response without its head's end: {out:?}"));
        let head = &out[..end];
        out = &out[end + 4..];
        let mut lines = head
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
        let sl = lines.next().unwrap();
        assert!(
            sl.starts_with(b"HTTP/1.1 ") || sl.starts_with(b"HTTP/1.0 "),
            "status line {sl:?}"
        );
        let code: u16 = std::str::from_utf8(&sl[9..12]).unwrap().parse().unwrap();
        let mut hs = Vec::new();
        for l in lines {
            assert!(!l.contains(&b'\r'), "a CR inside a header line: {l:?}");
            let i = l.iter().position(|&b| b == b':').expect("header name");
            let v = &l[i + 1..];
            hs.push((l[..i].to_vec(), v.strip_prefix(b" ").unwrap_or(v).to_vec()));
        }
        let len = hs
            .iter()
            .find(|(k, _)| k == b"Content-Length")
            .map(|(_, v)| std::str::from_utf8(v).unwrap().parse::<usize>().unwrap());
        let body = if code == 100 || out.starts_with(b"HTTP/1.") {
            Vec::new()
        } else {
            match len {
                Some(n) => {
                    let b = out[..n.min(out.len())].to_vec();
                    out = &out[n.min(out.len())..];
                    b
                }
                None => {
                    let rest = std::mem::take(&mut out).to_vec();
                    // A closing answer without a length runs to the end:
                    // nothing in it may be a second response. Go's closing
                    // bodies are fixed texts without a trailing CRLF and
                    // none holds `HTTP/1.`, so it may appear nowhere.
                    let closes = hs
                        .iter()
                        .any(|(k, v)| k == b"Connection" && v.as_slice() == b"close");
                    if closes {
                        assert!(
                            !rest.windows(7).any(|w| w == b"HTTP/1."),
                            "a response inside a closing answer's body: {rest:?}"
                        );
                    }
                    rest
                }
            }
        };
        rs.push((code, hs, body));
    }
    rs
}

/// Every host the client's bytes could name: each line's `Host:` value
/// (any case, SP / HT trimmed), unfolded as Go's textproto does (obs-fold:
/// each following line that starts with SP / HT adds one space and itself
/// SP / HT trimmed; every prefix of the fold, as joined and trimmed), and
/// each request line's target host (the target parsed as Go's server
/// does, and with `http://` before it, as for CONNECT). More than the
/// server reads, never less.
fn sent_hosts(input: &[u8]) -> Vec<Vec<u8>> {
    fn trim(v: &[u8]) -> &[u8] {
        let ws = |c: &u8| *c == b' ' || *c == b'\t';
        let a = v.iter().position(|c| !ws(c)).unwrap_or(v.len());
        let b = v.iter().rposition(|c| !ws(c)).map_or(a, |b| b + 1);
        &v[a..b.max(a)]
    }
    let mut out = Vec::new();
    let lines: Vec<&[u8]> = input
        .split(|&c| c == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .collect();
    for (i, &line) in lines.iter().enumerate() {
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let mut v = trim(&line[5..]).to_vec();
            out.push(v.clone());
            for &cont in &lines[i + 1..] {
                if !cont.starts_with(b" ") && !cont.starts_with(b"\t") {
                    break;
                }
                v.push(b' ');
                v.extend_from_slice(trim(cont));
                out.push(v.clone());
                out.push(trim(&v).to_vec());
            }
        }
        let parts: Vec<&[u8]> = line.split(|&c| c == b' ').collect();
        if parts.len() >= 3 {
            let t = parts[1];
            let mut http = b"http://".to_vec();
            http.extend_from_slice(t);
            for raw in [t, &http[..]] {
                if let Ok(u) = wg::gocompat::url::parse_request_uri(raw) {
                    if !u.host.is_empty() {
                        out.push(u.host.clone());
                    }
                }
            }
        }
    }
    out
}

/// Whether `auth` is the host `h` names: `h` itself, or `h` with its
/// port dropped (`auth:port`, `[auth]:port`).
fn host_of(h: &[u8], auth: &[u8]) -> bool {
    if h == auth {
        return true;
    }
    if let Some(after) = h.strip_prefix(auth) {
        return after.first() == Some(&b':');
    }
    let mut b = b"[".to_vec();
    b.extend_from_slice(auth);
    b.extend_from_slice(b"]:");
    h.starts_with(&b)
}

/// libfuzzer-sys's panic hook (installed in `LLVMFuzzerInitialize`,
/// before any input) aborts the process on every panic, a caught one
/// too, so the test-hooks Host's panic — caught by the redirect handler
/// and answered 500, which people_http checks — would be a "deadly
/// signal". Wrapped once, on the first input, by a hook that ignores
/// exactly that panic (its `&'static str` payload, raised in
/// `src/people.rs`) and hands every other panic to the hook it replaced,
/// so a real bug still aborts. Installed once, never swapped per input:
/// the hook is process-wide, and a take / set / restore around each call
/// could interleave with another thread's (cargo test runs targets in
/// parallel) and leave the wrong hook behind; each fuzzing process
/// (`-fork`, `-jobs`) installs its own.
static QUIET_TEST_HOOK_PANIC: LazyLock<()> = LazyLock::new(|| {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let expected = info.payload().downcast_ref::<&str>() == Some(&wg::people::PANIC_MESSAGE)
            && info
                .location()
                .is_some_and(|l| l.file().ends_with("people.rs"));
        if !expected {
            prev(info);
        }
    }));
});

/// **people_http**: `sel` u8, then the bytes a client sends to the people
/// role's :80 (the stream ends after them), through the role's server:
/// G-W1 `serve_conn` with Go's people timeouts and the redirect handler
/// (`wg::people::{http_options, redirect_handler}`). `sel` bits 0–5: the
/// read size (0 = 4096). Checked: every answer is a status the server may
/// give (500 only for the test-hooks panic Host); a 308 has exactly one
/// `Location`, `https://` then a host that is neither empty nor starts a
/// path (`/`, `?`), an authority (up to the first `/` or `?`) equal to a
/// host the client sent (a Host value or a target's host, its port
/// dropped) without `@`, `\`, space or a control byte, then the end, `?`
/// or a path that doesn't start with `//`, no body and `Content-Length: 0`;
/// the handler's 400 says `no host\n` as text/plain with nosniff; no
/// answer follows one that closes the connection, and a closing answer
/// without a length holds no `HTTP/1.` anywhere in its body.
pub fn people_http(data: &[u8]) {
    LazyLock::force(&QUIET_TEST_HOOK_PANIC);
    let mut r = In(data);
    let Some(sel) = r.u8() else {
        return;
    };
    let chunk = match usize::from(sel & 0x3f) {
        0 => 4096,
        n => n,
    };
    let out = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mem = Mem {
        input: r.0.to_vec(),
        pos: 0,
        chunk,
        out: out.clone(),
    };
    let remote = SocketAddr::from((Ipv4Addr::new(10, 213, 0, 5), 40000));
    let local = SocketAddr::from((PEOPLE, 80));
    let opts = wg::people::http_options();
    let h = wg::people::redirect_handler(None);
    RT.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(5),
            wg::gocompat::http::server::serve_conn(
                mem,
                remote,
                local,
                h,
                &opts,
                wg::gocompat::http::server::Ctx::new(),
            ),
        )
        .await
        .expect("an in-memory connection that ended never waits")
    });
    let out = out.lock().unwrap().clone();
    let hook = data
        .windows(wg::people::PANIC_HOST.len())
        .any(|w| w == wg::people::PANIC_HOST.as_bytes());
    let rs = people_responses(&out);
    let n = rs.len();
    for (i, (code, hs, body)) in rs.into_iter().enumerate() {
        assert!(PEOPLE_STATUSES.contains(&code), "status {code}");
        assert!(code != 500 || hook, "500 without the test-hooks Host");
        let get = |k: &[u8]| -> Vec<&Vec<u8>> {
            hs.iter().filter(|(n, _)| n == k).map(|(_, v)| v).collect()
        };
        let closes = get(b"Connection").iter().any(|v| v.as_slice() == b"close");
        assert!(!closes || i + 1 == n, "an answer after Connection: close");
        match code {
            308 => {
                let loc = get(b"Location");
                assert_eq!(loc.len(), 1, "Location {loc:?}");
                let rest = loc[0]
                    .strip_prefix(b"https://")
                    .unwrap_or_else(|| panic!("Location {:?}", loc[0]));
                // The authority (up to the first `/` or `?`) is a host the
                // client sent (a Host value or a request target's host),
                // its port dropped, exactly; then the end, `?` or one `/`
                // not followed by another (deny-side class
                // `people-redirect-target`: never request-target bytes in
                // the authority, never a `//` path).
                let i = rest
                    .iter()
                    .position(|&c| c == b'/' || c == b'?')
                    .unwrap_or(rest.len());
                let (auth, path) = rest.split_at(i);
                assert!(!auth.is_empty(), "a redirect without a host: {:?}", loc[0]);
                assert!(
                    sent_hosts(r.0).iter().any(|h| host_of(h, auth)),
                    "a redirect to a bad authority: {:?}",
                    loc[0]
                );
                assert!(
                    !auth
                        .iter()
                        .any(|&c| matches!(c, b'@' | b'\\' | b' ') || c < 0x20 || c == 0x7f),
                    "a redirect to a bad authority: {:?}",
                    loc[0]
                );
                assert!(
                    !path.starts_with(b"//"),
                    "a redirect to a `//` path: {:?}",
                    loc[0]
                );
                assert!(body.is_empty(), "a 308 with a body");
                // None for a HEAD (Go sets no length when nothing was
                // written to a HEAD answer).
                assert!(
                    get(b"Content-Length").iter().all(|v| v.as_slice() == b"0"),
                    "a 308 with a length"
                );
                reach(|r| r.people_redirects += 1);
            }
            400 if body == b"no host\n" => {
                assert_eq!(
                    get(b"Content-Type"),
                    [&b"text/plain; charset=utf-8".to_vec()]
                );
                assert_eq!(get(b"X-Content-Type-Options"), [&b"nosniff".to_vec()]);
                reach(|r| r.people_no_host += 1);
            }
            200 => {
                assert!(body.is_empty(), "a 200 with a body");
                assert_eq!(get(b"Content-Length"), [&b"0".to_vec()]);
                assert!(get(b"Location").is_empty(), "a 200 with a Location");
            }
            400 | 417 | 431 | 501 | 505 => reach(|r| r.people_refused += 1),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- packets

/// The internet checksum of `data`, starting from `sum`.
fn csum(data: &[u8], mut sum: u32) -> u16 {
    for w in data.chunks(2) {
        let hi = w[0];
        let lo = w.get(1).copied().unwrap_or(0);
        sum += u32::from(u16::from_be_bytes([hi, lo]));
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
    }
    !(sum as u16)
}

fn pseudo(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: usize) -> u32 {
    let s = src.octets();
    let d = dst.octets();
    let mut sum = 0u32;
    for w in [[s[0], s[1]], [s[2], s[3]], [d[0], d[1]], [d[2], d[3]]] {
        sum += u32::from(u16::from_be_bytes(w));
    }
    sum + u32::from(proto) + (len as u32 & 0xffff) + ((len as u32) >> 16)
}

/// An IPv4 packet (IHL 5, TTL 64, the header checksum made).
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, id: u16, frag: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total.min(0xffff) as u16).to_be_bytes());
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6..8].copy_from_slice(&frag.to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let c = csum(&p, 0);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// A transport segment / datagram with its checksum at `at` made.
fn with_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, mut seg: Vec<u8>, at: usize) -> Vec<u8> {
    let c = csum(&seg, pseudo(src, dst, proto, seg.len()));
    let c = if proto == 17 && c == 0 { 0xffff } else { c };
    seg[at..at + 2].copy_from_slice(&c.to_be_bytes());
    seg
}

fn tcp_seg(
    (src, sport): (Ipv4Addr, u16),
    (dst, dport): (Ipv4Addr, u16),
    flags: u8,
    seq: u32,
    ack: u32,
    win: u16,
    data: &[u8],
) -> Vec<u8> {
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t[14..16].copy_from_slice(&win.to_be_bytes());
    t.extend_from_slice(data);
    with_checksum(src, dst, 6, t, 16)
}

fn be16(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}

fn be32(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

fn addr_at(p: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3])
}

/// A sent packet's TCP header fields.
struct TcpView {
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    flags: u8,
    seq: u32,
    len: usize,
}

/// The TCP view of an unfragmented IPv4 TCP packet.
fn tcp_view(p: &[u8]) -> Option<TcpView> {
    if p.len() < 20 || p[0] >> 4 != 4 || p[9] != 6 || be16(p, 6) & 0x3fff != 0 {
        return None;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    let total = usize::from(be16(p, 2)).min(p.len());
    let t = p.get(ihl..total)?;
    if t.len() < 20 {
        return None;
    }
    let off = usize::from(t[12] >> 4) * 4;
    let len = t.len().saturating_sub(off);
    Some(TcpView {
        dst: addr_at(p, 16),
        sport: be16(t, 0),
        dport: be16(t, 2),
        flags: t[13],
        seq: be32(t, 4),
        len,
    })
}

// --------------------------------------------------------------- netstack

/// A connection as the harness (the remote side) tracks it, by (remote
/// address, remote port, stack port).
#[derive(Default, Clone, Copy)]
struct Conn {
    /// The remote's next sequence number (None until it sent a SYN or
    /// answered one).
    ours: Option<u32>,
    /// The stack's next sequence number, as last seen.
    theirs: Option<u32>,
}

type Dial<'a> = Pin<Box<dyn Future<Output = Result<TunnelStream, DialError>> + 'a>>;

struct Netstack<'a> {
    net: &'a Net,
    own: Ipv4Addr,
    batch: Vec<Vec<u8>>,
    conns: BTreeMap<(Ipv4Addr, u16, u16), Conn>,
    /// RSTs the egress poll may still send, per aborted connection.
    credit: BTreeMap<(u16, Ipv4Addr, u16), usize>,
    last_syn: Option<Vec<u8>>,
    listeners: Vec<TunnelListener>,
    udp: Vec<TunnelUdp>,
    streams: Vec<TunnelStream>,
    dials: Vec<Dial<'a>>,
}

impl<'a> Netstack<'a> {
    fn addr(&self, b: u8) -> Ipv4Addr {
        let o = self.own.octets();
        match b % 8 {
            i @ 0..=3 => Ipv4Addr::new(o[0], o[1], o[2], 2 + i),
            4 => self.own,
            5 => Ipv4Addr::UNSPECIFIED,
            6 => Ipv4Addr::new(224, 0, 0, 1),
            _ => Ipv4Addr::new(192, 0, 2, 7),
        }
    }

    fn dst(&self, b: u8) -> Ipv4Addr {
        if b == 0 {
            self.own
        } else {
            self.addr(b)
        }
    }

    fn push(&mut self, p: Vec<u8>) {
        self.batch.push(p);
        if self.batch.len() >= 64 {
            self.step();
        }
    }

    fn step(&mut self) {
        let batch = std::mem::take(&mut self.batch);
        let log = self.net.manual_step(batch);
        self.check(&log);
        self.poll_dials();
    }

    fn check(&mut self, log: &StepLog) {
        let c = self.net.manual_counts();
        assert!(c.reasm_slots <= REASM_SLOTS, "{c:?}");
        assert!(c.reasm_slots_per_source <= REASM_SLOTS_PER_SOURCE, "{c:?}");
        assert!(c.tombstones <= TOMBSTONES, "{c:?}");
        assert!(c.tombstones_per_source <= TOMBSTONES_PER_SOURCE, "{c:?}");
        assert!(c.blocked_sources <= BLOCKED_SOURCES, "{c:?}");
        assert!(
            c.block_buckets == 0 || c.block_buckets == BLOCK_BUCKETS,
            "{c:?}"
        );
        assert!(c.tcp_sockets <= c.tcp_cap, "{c:?}");
        assert!(c.buffer_bytes <= c.buffer_budget, "{c:?}");
        for p in &log.fed {
            assert!(
                p.len() >= 20 && p[0] == 0x45,
                "fed without a plain IPv4 header"
            );
            assert_eq!(addr_at(p, 16), self.own, "fed to another address");
            assert!(!matches!(p[9], 2 | 58), "fed IGMP / ICMPv6");
            let frag = be16(p, 6);
            assert!(p[9] != 6 || frag & 0x3fff == 0, "fed a TCP fragment");
            let total = usize::from(be16(p, 2));
            let end = usize::from(frag & 0x1fff) * 8 + total.saturating_sub(20);
            assert!(end <= MAX_DATAGRAM, "fed a fragment ending at {end}");
            if frag & 0x3fff != 0 {
                reach(|r| r.fragments_fed += 1);
            }
        }
        for k in &log.aborted {
            *self.credit.entry(*k).or_insert(0) += 1;
        }
        for s in &log.sent {
            let p = &s.packet;
            assert!(p.len() >= 20 && p[0] >> 4 == 4, "sent a non-IPv4 packet");
            assert_eq!(addr_at(p, 12), self.own, "sent from another address");
            let Some(TcpView {
                dst,
                sport,
                dport,
                flags,
                seq,
                len,
            }) = tcp_view(p)
            else {
                continue;
            };
            if s.egress && flags & 0x04 != 0 {
                let n = self.credit.get_mut(&(sport, dst, dport));
                match n {
                    Some(n) if *n > 0 => {
                        *n -= 1;
                        reach(|r| r.abort_rsts += 1);
                    }
                    _ => panic!("egress RST for {sport} -> {dst}:{dport}, never aborted"),
                }
            }
            let syn = u32::from(flags & 0x02 != 0);
            let fin = u32::from(flags & 0x01 != 0);
            let next = seq
                .wrapping_add(len as u32)
                .wrapping_add(syn)
                .wrapping_add(fin);
            let e = self.conns.entry((dst, dport, sport)).or_default();
            if e.theirs.is_none_or(|t| next.wrapping_sub(t) < 1 << 31) {
                e.theirs = Some(next);
            }
            if flags & 0x12 == 0x02 {
                self.last_syn = Some(p.clone());
            }
        }
    }

    fn poll_dials(&mut self) {
        let _rt = RT.enter();
        let mut keep = Vec::new();
        for mut d in std::mem::take(&mut self.dials) {
            match poll_once(d.as_mut()) {
                Poll::Pending => keep.push(d),
                Poll::Ready(Ok(s)) => {
                    reach(|r| r.dialled += 1);
                    if self.streams.len() < MAX_STREAMS {
                        self.streams.push(s);
                    }
                }
                Poll::Ready(Err(_)) => {}
            }
        }
        self.dials = keep;
    }

    fn stream(&mut self, i: u8) -> Option<&mut TunnelStream> {
        let n = self.streams.len();
        if n == 0 {
            return None;
        }
        self.streams.get_mut(usize::from(i) % n)
    }

    fn op(&mut self, r: &mut In<'_>) -> Option<()> {
        match r.u8()? % 16 {
            0 => {
                let n = usize::from(r.u16()?).min(4096);
                let b = r.take(n)?.to_vec();
                self.push(b);
            }
            1 => {
                let (src, proto, id, frag, dst) = (r.u8()?, r.u8()?, r.u16()?, r.u16()?, r.u8()?);
                let n = usize::from(r.u16()?).min(2048);
                let payload = r.take(n)?;
                let p = ipv4(self.addr(src), self.dst(dst), proto, id, frag, payload);
                self.push(p);
            }
            2 => self.frags(r)?,
            3 => self.tcp(r)?,
            4 => {
                let (src, ty, code, quote) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
                let n = usize::from(r.u8()?);
                let rest = r.take(n)?;
                let mut m = vec![ty, code, 0, 0];
                match (&self.last_syn, quote & 1 == 1) {
                    (Some(syn), true) => {
                        m.extend_from_slice(&[0; 4]);
                        m.extend_from_slice(&syn[..syn.len().min(28)]);
                    }
                    _ => m.extend_from_slice(rest),
                }
                let c = csum(&m, 0);
                m[2..4].copy_from_slice(&c.to_be_bytes());
                let src = match (&self.last_syn, quote & 1 == 1) {
                    (Some(syn), true) => addr_at(syn, 16),
                    _ => self.addr(src),
                };
                let p = ipv4(src, self.own, 1, 0, 0, &m);
                self.push(p);
            }
            5 => {
                let ms = u64::from(r.u16()?) * 8;
                self.net.manual_advance(Duration::from_millis(ms));
                self.step();
            }
            6 => self.step(),
            7 => {
                let i = usize::from(r.u8()?);
                if self.streams.len() < MAX_STREAMS && !self.listeners.is_empty() {
                    let l = &self.listeners[i % self.listeners.len()];
                    let mut f = std::pin::pin!(l.accept());
                    if let Poll::Ready(Ok(s)) = poll_once(f.as_mut()) {
                        reach(|r| r.accepted += 1);
                        self.streams.push(s);
                    }
                }
            }
            8 => {
                let (i, n) = (r.u8()?, usize::from(r.u16()?).min(8192));
                if let Some(s) = self.stream(i) {
                    let mut buf = vec![0u8; n];
                    let mut rb = ReadBuf::new(&mut buf);
                    let mut cx = Context::from_waker(Waker::noop());
                    let _ = Pin::new(s).poll_read(&mut cx, &mut rb);
                }
            }
            9 => {
                let (i, n) = (r.u8()?, usize::from(r.u16()?).min(8192));
                if let Some(s) = self.stream(i) {
                    let data = vec![0x5a; n];
                    let mut cx = Context::from_waker(Waker::noop());
                    let _ = Pin::new(s).poll_write(&mut cx, &data);
                }
            }
            10 => {
                let i = usize::from(r.u8()?);
                if !self.streams.is_empty() {
                    let n = self.streams.len();
                    drop(self.streams.remove(i % n));
                }
            }
            11 => {
                let i = r.u8()?;
                if let Some(s) = self.stream(i) {
                    s.close_write();
                }
            }
            12 => {
                let (dst, port) = (r.u8()?, r.u16()?);
                if self.dials.len() < MAX_STREAMS {
                    let to = std::net::SocketAddrV4::new(self.addr(dst), port);
                    let _rt = RT.enter();
                    let net = self.net;
                    self.dials
                        .push(Box::pin(net.dial_tcp(to, Duration::from_secs(3600))));
                    self.poll_dials();
                }
            }
            13 => self.udp_read(),
            14 => {
                let i = usize::from(r.u8()?);
                if !self.listeners.is_empty() {
                    let n = self.listeners.len();
                    drop(self.listeners.remove(i % n));
                }
            }
            _ => {
                let port = r.u16()?;
                if self.listeners.len() < 8 {
                    if let Ok(l) = self.net.listen_tcp(port) {
                        self.listeners.push(l);
                    }
                }
            }
        }
        Some(())
    }

    fn frags(&mut self, r: &mut In<'_>) -> Option<()> {
        let (src, proto, id) = (r.u8()?, r.u8()?, r.u16()?);
        let (sport, dport, dlen, fill) = (r.u16()?, r.u16()?, usize::from(r.u16()?), r.u8()?);
        let n = usize::from(r.u8()? % 16);
        let src = self.addr(src);
        let (proto, dgram) = if proto % 2 == 0 {
            let len = (dlen + 8).min(0xffff);
            let mut u = vec![0u8; 8];
            u[0..2].copy_from_slice(&sport.to_be_bytes());
            u[2..4].copy_from_slice(&dport.to_be_bytes());
            u[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            u.resize(len, fill);
            (17, with_checksum(src, self.own, 17, u, 6))
        } else {
            let mut m = vec![8, 0, 0, 0];
            m.extend_from_slice(&sport.to_be_bytes());
            m.extend_from_slice(&dport.to_be_bytes());
            m.resize((dlen + 8).min(0xffff), fill);
            let c = csum(&m, 0);
            m[2..4].copy_from_slice(&c.to_be_bytes());
            (1, m)
        };
        for _ in 0..n {
            let (off, len, more) = (r.u16()? & 0x1fff, usize::from(r.u16()?), r.u8()?);
            let start = usize::from(off) * 8;
            let len = len.min(0xffff - 20);
            let mut part: Vec<u8> = dgram.iter().skip(start).take(len).copied().collect();
            part.resize(len, 0);
            let word = off | if more & 1 == 1 { 0x2000 } else { 0 };
            let p = ipv4(src, self.own, proto, id, word, &part);
            self.push(p);
        }
        Some(())
    }

    fn tcp(&mut self, r: &mut In<'_>) -> Option<()> {
        let (src, sport, dport, flags, auto) = (r.u8()?, r.u16()?, r.u16()?, r.u8()?, r.u8()?);
        let (seq, ack, win) = (r.u32()?, r.u32()?, r.u16()?);
        let n = usize::from(r.u8()?);
        let data = r.take(n)?;
        let (src, sport, dport) = match self.last_syn.as_deref().and_then(tcp_view) {
            // The remote of the last SYN the stack sent (a dial's).
            Some(v) if auto & 2 == 2 => (v.dst, v.dport, v.sport),
            _ => (self.addr(src), sport, dport),
        };
        let key = (src, sport, dport);
        let c = self.conns.get(&key).copied().unwrap_or_default();
        let (seq, ack) = if auto & 1 == 1 {
            (c.ours.unwrap_or(seq), c.theirs.unwrap_or(ack))
        } else {
            (seq, ack)
        };
        let seg = tcp_seg((src, sport), (self.own, dport), flags, seq, ack, win, data);
        let syn = u32::from(flags & 0x02 != 0);
        let fin = u32::from(flags & 0x01 != 0);
        let next = seq
            .wrapping_add(n as u32)
            .wrapping_add(syn)
            .wrapping_add(fin);
        self.conns.entry(key).or_default().ours = Some(next);
        let p = ipv4(src, self.own, 6, 0, 0x4000, &seg);
        self.push(p);
        Some(())
    }

    fn udp_read(&mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        for u in &self.udp {
            let mut last = None;
            for _ in 0..64 {
                let mut buf = vec![0u8; 0x10000];
                let got = {
                    let mut f = std::pin::pin!(u.recv_from(&mut buf));
                    f.as_mut().poll(&mut cx)
                };
                let Poll::Ready(Ok((n, from))) = got else {
                    break;
                };
                assert!(n + 8 <= MAX_DATAGRAM, "a {n}-byte UDP datagram delivered");
                reach(|r| r.udp_read += 1);
                buf.truncate(n);
                last = Some((buf, from));
            }
            if let Some((d, from)) = last {
                let d = &d[..d.len().min(wg::netstack::UDP_MAX_PAYLOAD)];
                let mut f = std::pin::pin!(u.send_to(d, from));
                let _ = f.as_mut().poll(&mut cx);
            }
        }
    }
}

/// Packets from the tunnel through the role's netstack (iface admit →
/// reassembly → smoltcp), the clock moved by the input.
pub fn netstack_inbound(data: &[u8]) {
    let mut r = In(data);
    let role = r.u8().unwrap_or(0);
    let (own, mtu, cfg) = if role & 1 == 1 {
        (LINK, 1380, NetConfig::link(16, 16))
    } else {
        (PEOPLE, 1280, NetConfig::people(64))
    };
    let net = Net::manual(own, mtu, cfg, SEED);
    let mut s = Netstack {
        net: &net,
        own,
        batch: Vec::new(),
        conns: BTreeMap::new(),
        credit: BTreeMap::new(),
        last_syn: None,
        listeners: [80u16, 443]
            .iter()
            .filter_map(|p| net.listen_tcp(*p).ok())
            .collect(),
        udp: [53u16]
            .iter()
            .filter_map(|p| net.listen_udp(*p).ok())
            .collect(),
        streams: Vec::new(),
        dials: Vec::new(),
    };
    for _ in 0..MAX_OPS {
        if s.op(&mut r).is_none() {
            break;
        }
    }
    s.step();
    s.udp_read();
    // Past the reassembly timeout and the tombstones' 30 s.
    for _ in 0..2 {
        net.manual_advance(Duration::from_secs(31));
        s.step();
    }
    drop(s);
    net.close();
}

// ----------------------------------------------------------------- tunnel

/// The device's key, the client peer's and another peer's (clamped by
/// x25519 on use).
const DEVICE_KEY: [u8; 32] = [0x11; 32];
const CLIENT_KEY: [u8; 32] = [0x22; 32];
const OTHER_KEY: [u8; 32] = [0x33; 32];
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 213, 0, 2);
const OTHER_IP: Ipv4Addr = Ipv4Addr::new(10, 213, 0, 3);

fn from_addr(b: u8) -> SocketAddr {
    match b % 4 {
        0 => "198.51.100.7:51820".parse().unwrap(),
        1 => "198.51.100.8:4444".parse().unwrap(),
        2 => "[2001:db8::7]:51820".parse().unwrap(),
        _ => "203.0.113.9:1".parse().unwrap(),
    }
}

fn wire(k: WgKind) -> Vec<u8> {
    let p: Packet = k.into();
    p.as_ref().to_vec()
}

fn public(k: [u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(k)).to_bytes()
}

struct Tunnel {
    dev: DeviceProbe,
    client: Tunn,
    mtu: u16,
    last: Option<Vec<u8>>,
}

impl Tunnel {
    fn endpoints(&self) -> BTreeMap<Ipv4Addr, Option<SocketAddr>> {
        self.dev
            .peers()
            .into_iter()
            .map(|p| (p.ip, p.endpoint))
            .collect()
    }

    /// One datagram into the device, its answers checked and handed to
    /// the client (`depth` bounds the exchange).
    fn feed(&mut self, data: &[u8], from: SocketAddr, depth: u8) {
        self.last = Some(data.to_vec());
        let before = self.endpoints();
        let outs = self.dev.incoming(data, from);
        let after = self.endpoints();
        let delivered = self.dev.delivered();
        let t = message_type(data);
        if t.is_none() {
            assert!(outs.is_empty(), "an answer to a malformed datagram");
            assert!(delivered.is_empty(), "a malformed datagram delivered");
        }
        for (ip, ep) in &after {
            if before.get(ip) != Some(ep) {
                assert_eq!(*ip, CLIENT_IP, "{ip}'s endpoint moved without its key");
                assert!(
                    matches!(t, Some(1 | 2 | 4)),
                    "endpoint moved by a type {t:?} datagram"
                );
                assert_eq!(*ep, Some(from), "endpoint moved elsewhere");
            }
        }
        for p in &delivered {
            assert!(
                p.len() >= 20 && p[0] >> 4 == 4,
                "delivered a non-IPv4 packet"
            );
            assert_eq!(usize::from(be16(p, 2)), p.len(), "not cut to its length");
            assert_eq!(addr_at(p, 12), CLIENT_IP, "delivered from a spoofed source");
        }
        reach(|r| r.delivered += delivered.len());
        for (b, to) in &outs {
            assert_eq!(*to, from, "answered toward another address");
            match message_type(b) {
                Some(2) => reach(|r| r.responses += 1),
                Some(3) => reach(|r| r.cookies += 1),
                Some(_) => {}
                None => panic!("sent a malformed message"),
            }
        }
        self.answer_client(outs, depth);
    }

    /// The client takes what the device sent it and answers.
    fn answer_client(&mut self, outs: Vec<(Vec<u8>, SocketAddr)>, depth: u8) {
        if depth == 0 {
            return;
        }
        for (b, to) in outs {
            let Ok(k) = Packet::copy_from(&b[..]).try_into_wg() else {
                continue;
            };
            let mut answers = Vec::new();
            match self.client.handle_incoming_packet(k) {
                TunnResult::WriteToNetwork(k) => answers.push(wire(k)),
                TunnResult::Done | TunnResult::Err(_) | TunnResult::WriteToTunnel(_) => {}
            }
            let mtu = self.mtu;
            answers.extend(self.client.get_queued_packets(|| mtu).map(wire));
            for a in answers {
                self.feed(&a, to, depth - 1);
            }
        }
    }

    fn patched(r: &mut In<'_>, mut b: Vec<u8>) -> Option<Vec<u8>> {
        let n = r.u8()? % 8;
        for _ in 0..n {
            let (pos, x) = (usize::from(r.u16()?), r.u8()?);
            if !b.is_empty() {
                let i = pos % b.len();
                b[i] ^= x;
            }
        }
        Some(b)
    }

    fn ip_packet(kind: u8, src: Ipv4Addr, dst: Ipv4Addr, body: &[u8]) -> Vec<u8> {
        match kind % 4 {
            0 => ipv4(src, dst, 17, 1, 0, body),
            1 => ipv4(OTHER_IP, dst, 17, 1, 0, body),
            2 => body.to_vec(),
            _ => {
                let mut p = vec![0x60, 0, 0, 0];
                p.extend_from_slice(&(body.len() as u16).to_be_bytes());
                p.extend_from_slice(&[17, 64]);
                p.extend_from_slice(&[0; 32]);
                p.extend_from_slice(body);
                p
            }
        }
    }

    fn op(&mut self, r: &mut In<'_>) -> Option<()> {
        match r.u8()? % 10 {
            0 => {
                let from = from_addr(r.u8()?);
                let n = usize::from(r.u16()?).min(2048);
                let b = r.take(n)?.to_vec();
                self.feed(&b, from, 4);
            }
            1 => {
                let from = from_addr(r.u8()?);
                let init = self.client.format_handshake_initiation(true);
                let b = init.map(|p| wire(p.into())).unwrap_or_default();
                let b = Tunnel::patched(r, b)?;
                self.feed(&b, from, 4);
            }
            2 => {
                let (from, kind) = (from_addr(r.u8()?), r.u8()?);
                let n = usize::from(r.u16()?).min(1400);
                let body = r.take(n)?;
                let pkt = Tunnel::ip_packet(kind, CLIENT_IP, PEOPLE, body);
                let mtu = self.mtu;
                let b = self
                    .client
                    .handle_outgoing_packet(Packet::copy_from(&pkt[..]), || mtu)
                    .map(wire)
                    .unwrap_or_default();
                let b = Tunnel::patched(r, b)?;
                self.feed(&b, from, 4);
            }
            3 => {
                let dst = r.u8()?;
                let n = usize::from(r.u16()?).min(1400);
                let body = r.take(n)?;
                let to = match dst % 3 {
                    0 => CLIENT_IP,
                    1 => OTHER_IP,
                    _ => Ipv4Addr::new(10, 213, 0, 9),
                };
                let pkt = ipv4(PEOPLE, to, 17, 2, 0, body);
                let eps = self.endpoints();
                let outs = self.dev.outgoing(&pkt);
                for (b, at) in &outs {
                    assert_eq!(
                        eps.get(&to).copied().flatten(),
                        Some(*at),
                        "sent to another peer"
                    );
                    match message_type(b) {
                        Some(4) => reach(|r| r.sent_data += 1),
                        Some(_) => {}
                        None => panic!("sent a malformed message"),
                    }
                }
                self.answer_client(outs, 4);
            }
            4 => {
                let eps = self.endpoints();
                let outs = self.dev.timers();
                for (b, at) in &outs {
                    assert!(
                        eps.values().any(|e| *e == Some(*at)),
                        "a timer sent to no endpoint"
                    );
                    assert!(message_type(b).is_some(), "sent a malformed message");
                }
                self.answer_client(outs, 4);
                if let Ok(Some(k)) = self.client.update_timers() {
                    let b = wire(k);
                    self.feed(&b, from_addr(0), 4);
                }
            }
            5 => {
                let from = from_addr(r.u8()?);
                if let Some(b) = self.last.clone() {
                    self.feed(&b, from, 4);
                }
            }
            6 => self
                .dev
                .age_sessions(Duration::from_secs(u64::from(r.u8()?) * 2)),
            7 => {
                let mode = r.u8()?;
                let client = PeerConfig {
                    public_key: public(CLIENT_KEY),
                    ip: CLIENT_IP,
                    endpoint: None,
                    keepalive: 0,
                };
                let other = PeerConfig {
                    public_key: public(OTHER_KEY),
                    ip: OTHER_IP,
                    endpoint: Some(from_addr(3)),
                    keepalive: 25,
                };
                let peers = match mode % 5 {
                    0 => vec![client, other],
                    1 => vec![other],
                    2 => vec![PeerConfig {
                        endpoint: Some(from_addr(mode / 5)),
                        ..client
                    }],
                    3 => Vec::new(),
                    _ => vec![client, client],
                };
                let dup = mode % 5 == 4;
                assert_eq!(self.dev.sync_peers(&peers).is_err(), dup, "sync_peers");
            }
            8 => {
                let (from, ty) = (from_addr(r.u8()?), r.u8()? % 4 + 1);
                let size = match ty {
                    1 => 148,
                    2 => 92,
                    3 => 64,
                    _ => 32 + usize::from(r.u8()?),
                };
                let mut b = (u32::from(ty)).to_le_bytes().to_vec();
                b.extend_from_slice(r.take(size - 4)?);
                self.feed(&b, from, 4);
            }
            _ => {
                let n = r.u8()? % 160;
                let mut b = vec![0u8; 148];
                b[0] = 1;
                for i in 0..n {
                    b[4] = i;
                    self.feed(&b, from_addr(i), 1);
                }
            }
        }
        Some(())
    }
}

/// UDP datagrams at the WireGuard socket through the device's receive
/// path (shape check, mac checks and load, the noise state machine,
/// cryptokey routing, roaming), with a real client for the valid shapes.
pub fn tunnel_inbound(data: &[u8]) {
    let mut r = In(data);
    let mtu = if r.u8().unwrap_or(0) & 1 == 1 {
        1380
    } else {
        1280
    };
    let dev = DeviceProbe::new(DEVICE_KEY, mtu);
    let client_pub = PublicKey::from(&StaticSecret::from(CLIENT_KEY));
    dev.sync_peers(&[
        PeerConfig {
            public_key: client_pub.to_bytes(),
            ip: CLIENT_IP,
            endpoint: None,
            keepalive: 0,
        },
        PeerConfig {
            public_key: public(OTHER_KEY),
            ip: OTHER_IP,
            endpoint: None,
            keepalive: 0,
        },
    ])
    .unwrap();
    let client = Tunn::new(
        StaticSecret::from(CLIENT_KEY),
        PublicKey::from(public(DEVICE_KEY)),
        None,
        None,
        IndexTable::from_os_rng(),
        Arc::new(RateLimiter::new(&client_pub, u64::MAX)),
    );
    let mut t = Tunnel {
        dev,
        client,
        mtu,
        last: None,
    };
    for _ in 0..MAX_OPS {
        if t.op(&mut r).is_none() {
            break;
        }
    }
}

// ------------------------------------------------------------ dns_codec

use wg::goport::dns::{Kind, Msg, Rr, Val};

/// A record whose pack → unpack → pack Go doesn't keep stable: one that
/// ended early, or an octet string holding a backslash.
fn dns_unstable(r: &Rr) -> bool {
    if r.is_partial() {
        return true;
    }
    let Some(spec) = r.spec() else {
        return false;
    };
    spec.fields
        .iter()
        .zip(r.fields())
        .any(|((_, k), v)| *k == Kind::Octet && matches!(v, Val::B(b) if b.contains(&b'\\')))
}

fn dns_records(m: &Msg) -> impl Iterator<Item = &Rr> {
    m.answer.iter().chain(&m.ns).chain(&m.extra)
}

/// The input's parts: compress, truncation size, message.
fn dns_input(data: &[u8]) -> Option<(bool, usize, &[u8])> {
    let mut r = In(data);
    let flags = r.u8()?;
    let size = r.u16()?;
    Some((flags & 1 != 0, usize::from(size), r.0))
}

/// Every message the target packs from `data`, with the message it was
/// packed from (tests/fuzz_regressions.rs has hickory parse them).
pub fn dns_codec_outputs(data: &[u8]) -> Vec<(Msg, Vec<u8>)> {
    let Some((compress, size, wire)) = dns_input(data) else {
        return Vec::new();
    };
    let Ok(mut m) = Msg::unpack(wire) else {
        return Vec::new();
    };
    m.compress = compress;
    let mut out = Vec::new();
    if let Ok(p) = m.pack() {
        out.push((m.clone(), p));
    }
    let mut t = m.clone();
    t.truncate(size);
    if let Ok(p) = t.pack() {
        out.push((t, p));
    }
    out
}

pub fn dns_codec(data: &[u8]) {
    let Some((compress, size, wire)) = dns_input(data) else {
        return;
    };
    let (mut m, err) = Msg::unpack_partial(wire);
    for r in dns_records(&m) {
        let _ = r.string_bytes();
    }
    if let Some(e) = err {
        assert!(!e.is_empty());
        // What Go leaves in the message on an error still packs (or
        // refuses to) without panicking.
        let _ = m.pack();
        return;
    }
    m.compress = compress;
    let _ = m.is_edns0().map(|o| o.udp_size());
    assert_eq!(m.copy(), m);

    if let Ok(p) = m.pack() {
        let len = m.len();
        assert!(p.len() <= len + 1, "packed {} > Len {len} + 1", p.len());
        if !dns_records(&m).any(dns_unstable) {
            let mut m2 =
                Msg::unpack(&p).unwrap_or_else(|e| panic!("packed message doesn't unpack: {e}"));
            m2.compress = compress;
            let p2 = m2.pack().unwrap_or_else(|e| panic!("repack fails: {e}"));
            assert_eq!(p2, p, "pack → unpack → pack changed the bytes");
            reach(|r| r.dns_repacked += 1);
        }
    }

    let mut t = m.clone();
    t.truncate(size);
    if m.is_tsig() {
        assert_eq!(t, m, "a TSIG-signed message was truncated");
        return;
    }
    if !t.compress {
        // It fit uncompressed: left as it was, uncompressed.
        let mut same = m.clone();
        same.compress = false;
        assert_eq!(t, same, "a message that fits was changed");
    } else {
        // Only drops: each section a prefix of the original, the OPT
        // record (the last one) moved last.
        let mut extra = m.extra.clone();
        let opt = m.is_edns0_index().map(|i| extra.remove(i));
        let t_extra: &[Rr] = match &opt {
            Some(o) => {
                let (last, rest) = t.extra.split_last().expect("OPT dropped");
                assert_eq!(last, o, "OPT not kept last");
                rest
            }
            None => &t.extra,
        };
        let prefix = |a: &[Rr], b: &[Rr]| a.len() <= b.len() && a == &b[..a.len()];
        assert!(prefix(&t.answer, &m.answer), "answer not a prefix");
        assert!(prefix(&t.ns, &m.ns), "ns not a prefix");
        assert!(prefix(t_extra, &extra), "extra not a prefix");
    }
    let dropped =
        t.answer.len() < m.answer.len() || t.ns.len() < m.ns.len() || t.extra.len() < m.extra.len();
    if dropped {
        assert!(t.hdr.truncated, "records dropped without TC");
        reach(|r| r.dns_truncated += 1);
    }
    if let Ok(p) = t.pack() {
        let only_q =
            t.answer.is_empty() && t.ns.is_empty() && t.extra.iter().all(|r| r.rrtype() == 41);
        assert!(
            p.len() <= size.max(512) || only_q,
            "truncated to {} bytes, more than {}",
            p.len(),
            size.max(512)
        );
    }
}

// ------------------------------------------------------ resolver_inbound

use std::net::{IpAddr, Ipv6Addr};

use wg::resolver::{dns_server, Rewriter};

/// The resolver_inbound Rewriter's domains.
const RES_DOMAINS: [&str; 2] = ["example.org", "team-b.test"];

/// The Rewriter every resolver_inbound input runs with.
fn resolver_rewriter() -> Rewriter {
    Rewriter {
        domains: RES_DOMAINS.iter().map(|d| d.to_string()).collect(),
        server: vec![
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
        ],
        self_addr: Ipv4Addr::new(10, 213, 0, 1),
    }
}

/// What miekg's `defaultMsgAcceptFunc` decides for a header, read here
/// from the bytes (independently of `dns_server::accept`).
#[derive(Debug, PartialEq, Eq)]
enum Want {
    /// Under 12 bytes, or QR set: nothing written.
    Silent,
    /// Opcode not QUERY (0) / NOTIFY (4): NOTIMP.
    NotImp,
    /// qd ≠ 1, an > 1, ns > 1 or ar > 2: FORMERR.
    FormErr,
    /// Unpacked and served (or FORMERR if it doesn't unpack).
    Accept,
}

fn want_of(m: &[u8]) -> Want {
    if m.len() < 12 {
        return Want::Silent;
    }
    let w = |i: usize| u16::from_be_bytes([m[i], m[i + 1]]);
    let bits = w(2);
    if bits & 0x8000 != 0 {
        return Want::Silent;
    }
    let opcode = (bits >> 11) & 0xF;
    if opcode != 0 && opcode != 4 {
        return Want::NotImp;
    }
    if w(4) != 1 || w(6) > 1 || w(8) > 1 || w(10) > 2 {
        return Want::FormErr;
    }
    Want::Accept
}

/// Go's `InScope` for [`RES_DOMAINS`], written here: lower case (miekg's
/// names are ASCII: other bytes are escaped), one trailing dot dropped,
/// the domain itself or a name ending in "." + it.
fn res_in_scope(name: &str) -> bool {
    let fold = |s: &str| {
        let l = s.to_ascii_lowercase();
        l.strip_suffix('.').map(str::to_string).unwrap_or(l)
    };
    let n = fold(name);
    RES_DOMAINS.iter().any(|d| {
        let d = fold(d);
        n == d || n.ends_with(&format!(".{d}"))
    })
}

/// `ServeDNS`'s UDP size, written here: 512, or the last OPT record's
/// class (its UDP size) when larger (`IsEdns0` looks from the end).
fn res_udp_size(m: &Msg) -> usize {
    let opt = m.extra.iter().rev().find(|r| r.rrtype() == 41);
    usize::from(opt.map_or(512, |o| o.header().class.max(512)))
}

pub fn resolver_inbound(data: &[u8]) {
    let mut r = In(data);
    let Some(flags) = r.u8() else {
        return;
    };
    let Some(qlen) = r.u16() else {
        return;
    };
    let Some(query) = r.take(usize::from(qlen)) else {
        return;
    };
    let tcp = flags & 1 != 0;
    let want = want_of(query);
    let req = match dns_server::request(query) {
        dns_server::Request::Silent => {
            assert_eq!(want, Want::Silent, "a query left unanswered");
            return;
        }
        dns_server::Request::Reply(m) => {
            match want {
                Want::NotImp => assert_eq!(m.hdr.rcode, 4, "not NOTIMP"),
                Want::FormErr | Want::Accept => assert_eq!(m.hdr.rcode, 1, "not FORMERR"),
                Want::Silent => panic!("answered a message Go ignores"),
            }
            if want != Want::Accept {
                // Built from the header alone: no question either.
                assert!(m.question.is_empty(), "a header refusal with a question");
            }
            assert_eq!(
                m.hdr.id,
                u16::from_be_bytes([query[0], query[1]]),
                "refusal id"
            );
            assert!(m.hdr.response, "refusal not a response");
            assert!(!m.hdr.authoritative && !m.hdr.zero);
            assert!(m.answer.is_empty() && m.ns.is_empty() && m.extra.is_empty());
            let _ = dns_server::reply_bytes(&m, tcp);
            reach(|r| r.resolver_refused += 1);
            return;
        }
        dns_server::Request::Serve(req) => req,
    };
    assert_eq!(want, Want::Accept, "served a refused header");
    assert!(req.answer.len() <= 1 && req.ns.len() <= 1 && req.extra.len() <= 2);
    // A question that ends at the message's end is miekg's "Qdcount is a
    // lie": no question, no error. The Forwarder answers that FORMERR.
    assert!(
        req.question.len() <= 1,
        "served with {} questions",
        req.question.len()
    );
    if req.question.is_empty() {
        assert_eq!(query.len(), 12, "a question lost before the end");
        reach(|r| r.resolver_served += 1);
        return;
    }

    // The upstream's reply: the rest, when flags bit 1 says there is one
    // (else none answered: SERVFAIL).
    let upstream = if flags & 2 != 0 {
        match Msg::unpack(r.0) {
            Ok(m) => Some(m),
            Err(_) => return,
        }
    } else {
        None
    };
    let rw = resolver_rewriter();
    let mut m = rw.rewrite(&req, upstream.as_ref());
    assert_eq!(m.hdr.id, req.hdr.id, "answer id");
    match &upstream {
        None => assert_eq!(m.hdr.rcode, 2, "no upstream, not SERVFAIL"),
        Some(up) if !res_in_scope(&req.question[0].name) => {
            let mut want = up.copy();
            want.hdr.id = req.hdr.id;
            assert_eq!(m, want, "an out-of-scope answer changed");
        }
        Some(_) => {
            assert!(!m.hdr.authenticated_data, "AD kept");
            for x in dns_records(&m) {
                assert!(x.spec().is_none_or(|s| s.code != 46), "RRSIG kept");
            }
            for x in &m.answer {
                let ip = x.a().or_else(|| x.aaaa());
                let server = ip.and_then(|b| match b.len() {
                    4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).unwrap())),
                    16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).unwrap()).to_canonical()),
                    _ => None,
                });
                assert!(
                    server.is_none_or(|a| !rw.server.contains(&a)),
                    "an answer still points at the server"
                );
                if x.a() == Some(&[10, 213, 0, 1]) {
                    reach(|r| r.resolver_rewritten += 1);
                }
            }
            for s in [&m.answer, &m.ns, &m.extra] {
                let mut seen = std::collections::HashSet::new();
                assert!(
                    s.iter().all(|x| seen.insert(x.string_bytes())),
                    "a duplicate kept"
                );
            }
        }
    }
    if !tcp {
        let size = res_udp_size(&req);
        let tsig = m.is_tsig();
        m.truncate(size);
        if let Ok(p) = m.pack() {
            let only_q =
                m.answer.is_empty() && m.ns.is_empty() && m.extra.iter().all(|r| r.rrtype() == 41);
            assert!(
                p.len() <= size || only_q || tsig,
                "UDP answer of {} > {size}",
                p.len()
            );
        }
    }
    let _ = dns_server::reply_bytes(&m, tcp);
    reach(|r| r.resolver_served += 1);
}

// ------------------------------------------------------------ agent_body

use std::collections::BTreeSet;
use wg::goport::http1::{run_ready, BufReader, SliceSource};
use wg::goport::prom::{Family, MetricType};
use wg::link::agent::gather::{merge, read_agent};

/// The harness's own copies of the caps (link/agent/mod.rs).
const AGENT_FAMILIES: usize = 2000;
const AGENT_SERIES: usize = 20000;
const AGENT_LABELS: usize = 128;
const AGENT_PREFIX: &str = "portcullis_agent_";
/// Host care's families (ruling R19): exposed too, a series only without
/// any `server` label.
const HOST_PREFIX: &str = "portcullis_host_";

pub fn agent_body(data: &[u8]) {
    let mut r = In(data);
    let Some(flags) = r.u8() else {
        return;
    };
    let chunk = match usize::from(flags & 0x3f) {
        0 => 4096,
        n => n,
    };
    let read = |chunk: usize| {
        let mut br = BufReader::new(SliceSource::new(r.0.to_vec(), chunk));
        run_ready(read_agent(&mut br)).expect("an in-memory read never waits")
    };
    let a = read(chunk).ok();
    if let Some(f) = &a {
        let series: usize = f.values().map(|f| f.metric.len()).sum();
        assert!(f.len() <= AGENT_FAMILIES, "{} families", f.len());
        assert!(series <= AGENT_SERIES, "{series} series");
        for (name, fam) in f {
            assert_eq!(name, &fam.name);
        }
        reach(|r| r.agent_read += 1);
    }
    let mut scrapes = vec![("a".to_string(), a)];
    if flags & 0x40 != 0 {
        scrapes.push(("b".to_string(), read(4096).ok()));
    }
    if flags & 0x80 != 0 {
        scrapes.push(("c".to_string(), None));
    }
    let given: Vec<(String, bool)> = scrapes
        .iter()
        .map(|(id, f)| (id.clone(), f.is_some()))
        .collect();
    let mut offered = Offered::default();
    for (id, f) in &scrapes {
        for (name, fam) in f.iter().flatten() {
            let host = name.starts_with(HOST_PREFIX);
            let own: Vec<_> = fam
                .metric
                .iter()
                .filter(|m| {
                    m.label
                        .iter()
                        .all(|l| l.name != "server" || (!host && l.value == *id))
                })
                .collect();
            for m in &f_labels_check(name, &own) {
                offered
                    .labels
                    .entry((name.clone(), id.clone()))
                    .or_default()
                    .insert(m.clone());
            }
            *offered
                .counts
                .entry((name.clone(), id.clone()))
                .or_default() += own.len();
            if !own.is_empty() && (host || name.starts_with(AGENT_PREFIX)) {
                offered.first_type.entry(name.clone()).or_insert(fam.typ);
            }
        }
    }
    let out = merge(scrapes);
    agent_merge_invariants(&out, &given, &offered);
}

/// What the agents gave, per (family, agent): the series that may be
/// exposed (no `server` label, or the agent's own), their labels other
/// than `server`, and each family's type as the first agent (in order)
/// with such a series gave it.
/// One series' labels other than `server`, sorted.
type LabelSet = Vec<(String, String)>;

#[derive(Default)]
struct Offered {
    counts: BTreeMap<(String, String), usize>,
    labels: BTreeMap<(String, String), BTreeSet<LabelSet>>,
    first_type: BTreeMap<String, MetricType>,
}

/// The series' labels other than `server`, sorted, each read within the
/// label cap.
fn f_labels_check(name: &str, ms: &[&wg::goport::prom::Metric]) -> Vec<Vec<(String, String)>> {
    ms.iter()
        .map(|m| {
            assert!(
                m.label.len() <= AGENT_LABELS,
                "{name}: {} labels read",
                m.label.len()
            );
            other_labels(m)
        })
        .collect()
}

fn other_labels(m: &wg::goport::prom::Metric) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = m
        .label
        .iter()
        .filter(|l| l.name != "server")
        .map(|l| (l.name.clone(), l.value.clone()))
        .collect();
    v.sort();
    v
}

fn agent_merge_invariants(out: &[Family], given: &[(String, bool)], offered: &Offered) {
    let (ok, rest) = out.split_first().expect("the scrape_ok family");
    assert_eq!(ok.name, "wg_link_agent_scrape_ok");
    assert_eq!(ok.metric.len(), given.len());
    for (m, (id, read)) in ok.metric.iter().zip(given) {
        assert_eq!(m.label.len(), 1);
        assert_eq!(
            (m.label[0].name.as_str(), m.label[0].value.as_str()),
            ("server", id.as_str())
        );
        let want = if *read { 1.0 } else { 0.0 };
        assert!(
            matches!(m.value, wg::goport::prom::Value::Gauge { value: Some(v) } if v == want),
            "scrape_ok of {id}"
        );
    }
    let read_ids: Vec<&str> = given
        .iter()
        .filter(|(_, r)| *r)
        .map(|(id, _)| id.as_str())
        .collect();
    let mut last: Option<&str> = None;
    for f in rest {
        assert!(
            f.name.starts_with(AGENT_PREFIX) || f.name.starts_with(HOST_PREFIX),
            "{:?} exposed",
            f.name
        );
        assert!(
            last.is_none_or(|l| l < f.name.as_str()),
            "families out of order at {:?}",
            f.name
        );
        last = Some(&f.name);
        assert!(!f.metric.is_empty(), "{:?} empty", f.name);
        let mut per_agent: BTreeMap<&str, usize> = BTreeMap::new();
        for m in &f.metric {
            let servers: Vec<&str> = m
                .label
                .iter()
                .filter(|l| l.name == "server")
                .map(|l| l.value.as_str())
                .collect();
            assert_eq!(servers.len(), 1, "{:?}: server labels {servers:?}", f.name);
            assert!(
                read_ids.contains(&servers[0]),
                "{:?}: server {:?} not read",
                f.name,
                servers[0]
            );
            assert!(
                m.label.windows(2).all(|w| w[0].name <= w[1].name),
                "{:?}: labels unsorted",
                f.name
            );
            *per_agent.entry(servers[0]).or_default() += 1;
            // Labels other than `server` pass through unchanged.
            let given = offered
                .labels
                .get(&(f.name.clone(), servers[0].to_string()));
            assert!(
                given.is_some_and(|s| s.contains(&other_labels(m))),
                "{:?}: a series of {} with labels it never gave",
                f.name,
                servers[0]
            );
        }
        // The first agent's type wins a conflict.
        assert_eq!(
            offered.first_type.get(&f.name),
            Some(&f.typ),
            "{:?}: not the first agent's type",
            f.name
        );
        for (id, n) in per_agent {
            let may = offered
                .counts
                .get(&(f.name.clone(), id.to_string()))
                .copied()
                .unwrap_or(0);
            assert!(
                n <= may,
                "{:?}: {n} series of {id}, it gave {may} without another server label",
                f.name
            );
        }
        reach(|r| r.agent_merged += f.metric.len());
    }
}

/// edge_inbound's fixed document (the module docs' hs and tm).
const EDGE_DOC: &str = r#"{"version":2,"valid_until":"2026-11-13T11:00:00Z",
 "builtin":{"subnet":"10.213.0.0/22","server_public_key":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=","domains":[],
  "peers":[{"ip":"10.213.0.5","public_key":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","device_id":"d1","expires":null}]},
 "providers":[{"id":"builtin","source":"builtin","ranges":["10.213.0.0/22"],"edge_port":0,"gateway_ip":"","stale":false},
  {"id":"hs","source":"hook","label":"h","ranges":["100.64.0.0/10"],"edge_port":9001,"gateway_ip":"172.31.254.16",
   "refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:03:00Z","stale":false},
  {"id":"tm","source":"hook","label":"t","ranges":["198.51.100.0/24"],"edge_port":9002,"gateway_ip":"172.31.254.17",
   "refreshed_at":"2026-11-13T10:00:00Z","stale_after":"2026-11-13T10:03:00Z","stale":false}],
 "devices":[{"ip":"100.64.0.7","provider":"hs","user":"alice","device_id":"hs:1","name":"a","expires":null},
  {"ip":"100.64.0.9","provider":"hs","user":"carol","device_id":"hs:2","name":"c","expires":"2026-11-13T10:02:00Z"},
  {"ip":"198.51.100.5","provider":"tm","user":"dave","device_id":"tm:1","name":"d","expires":null},
  {"ip":"10.213.0.5","provider":"builtin","user":"bob","device_id":"d1","name":"p","expires":null}]}"#;

/// 2026-11-13T10:01:00Z.
const EDGE_T0: u64 = 1_794_564_060;

fn edge_time(secs_after_t0: u64) -> std::time::SystemTime {
    std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(EDGE_T0 + secs_after_t0)
}

fn edge_doc(text: &str) -> wg::vpndoc::Doc {
    wg::vpndoc::parse_at(
        text.as_bytes(),
        edge_time(0),
        &wg::vpndoc::Reserved::default(),
    )
    .expect("edge_inbound's document")
}

static EDGE_DOC_PARSED: LazyLock<wg::vpndoc::Doc> = LazyLock::new(|| edge_doc(EDGE_DOC));

/// The second reads of a swap (the module docs' `swap`): hs re-slotted,
/// hs's gateway moved, hs gone (its range and devices another provider's).
static EDGE_SWAPS: LazyLock<[wg::vpndoc::Doc; 3]> = LazyLock::new(|| {
    [
        edge_doc(&EDGE_DOC.replacen(r#""edge_port":9001"#, r#""edge_port":9005"#, 1)),
        edge_doc(&EDGE_DOC.replacen(r#""172.31.254.16""#, r#""172.31.254.30""#, 1)),
        edge_doc(
            &EDGE_DOC
                .replacen(r#""id":"hs""#, r#""id":"hx""#, 1)
                .replace(r#""provider":"hs""#, r#""provider":"hx""#),
        ),
    ]
});

/// A gateway's edge stream through `serve_gateway`'s checks (the module
/// docs: `sel`, then the stream).
pub fn edge_inbound(data: &[u8]) {
    use wg::edge::hooks::{gateway_bytes, Stage};
    use wg::edge::{Admission, Reason};

    let Some((&sel, mut bytes)) = data.split_first() else {
        return;
    };
    // Bit 7: a `swap` byte follows (the document of the second read).
    let mut swap = 4u8;
    if sel & 0x80 != 0 {
        let Some((&s, rest)) = bytes.split_first() else {
            return;
        };
        swap = s % 5;
        bytes = rest;
    }
    // (id, edge port, gateway)
    let providers: [(&str, u16, Ipv4Addr); 4] = [
        ("hs", 9001, Ipv4Addr::new(172, 31, 254, 16)),
        ("tm", 9002, Ipv4Addr::new(172, 31, 254, 17)),
        ("builtin", 0, Ipv4Addr::UNSPECIFIED),
        ("nope", 9003, Ipv4Addr::new(172, 31, 254, 18)),
    ];
    let (provider, port, gateway) = providers[usize::from(sel & 3)];
    let local_port = if sel & 4 != 0 {
        port.wrapping_add(1)
    } else {
        port
    };
    let peer = if sel & 8 != 0 {
        Ipv4Addr::new(172, 31, 254, 99)
    } else {
        gateway
    };
    // seconds after 10:01
    let clock = [0u64, 90, 180, 5340][usize::from((sel >> 4) & 3)];
    let now = edge_time(clock);
    let doc: &wg::vpndoc::Doc = &EDGE_DOC_PARSED;
    let first = (sel & 0x40 == 0).then_some(doc);
    let swaps: &[wg::vpndoc::Doc; 3] = &EDGE_SWAPS;
    let second = match swap {
        0 => None,
        1..=3 => Some(&swaps[usize::from(swap - 1)]),
        _ => Some(doc),
    };
    // Whether the second document still authorizes this listener's
    // provider at the same port and gateway (only hs changes in a swap).
    let still_authorized = match swap {
        0 => false,
        1..=3 => provider != "hs",
        _ => true,
    };

    let run = gateway_bytes(
        first,
        second,
        provider,
        Some(local_port),
        Some(peer),
        bytes,
        now,
    );
    // The header reader: at most its buffer, and what it holds past the
    // header is the stream's next bytes.
    assert!(
        run.consumed <= bytes.len() && run.consumed <= 4096,
        "{run:?}"
    );
    assert!(run.pending.len() <= run.consumed, "{run:?}");
    let header_len = run.consumed - run.pending.len();
    assert_eq!(
        &bytes[header_len..run.consumed],
        &run.pending[..],
        "pending isn't the next bytes"
    );

    match (run.stage, &run.outcome) {
        (Stage::Gateway, Admission::Reject(r)) => {
            assert!(
                matches!(r, Reason::NoDoc | Reason::WrongPort | Reason::WrongGateway),
                "{r:?}"
            );
            assert_eq!(run.consumed, 0, "read before the gateway checks");
            // Independently: what the port / gateway checks must refuse.
            let ok = first.is_some()
                && matches!(provider, "hs" | "tm")
                && local_port == port
                && peer == gateway;
            assert!(!ok, "a right port and gateway refused: {r:?}");
        }
        (Stage::Gateway, Admission::Admit(_)) => panic!("admitted at the gateway stage"),
        (_, _)
            if first.is_none()
                || !matches!(provider, "hs" | "tm")
                || local_port != port
                || peer != gateway =>
        {
            panic!("past the gateway checks with a wrong port / gateway / no doc: {run:?}")
        }
        (Stage::Header, Admission::Reject(r)) => {
            assert!(
                matches!(
                    r,
                    Reason::NoHeader | Reason::SlowHeader | Reason::OutsideRanges
                ),
                "{r:?}"
            );
            assert!(
                *r != Reason::SlowHeader,
                "a stream that never stalls timed out"
            );
        }
        (Stage::Header, Admission::Admit(_)) => panic!("admitted at the header stage"),
        (Stage::Admit, Admission::Reject(r)) => {
            reach(|r| r.edge_headers += 1);
            assert!(
                matches!(
                    r,
                    Reason::NoDoc
                        | Reason::Expired
                        | Reason::OutsideRanges
                        | Reason::Stale
                        | Reason::NotInMap
                        | Reason::WrongPort
                        | Reason::WrongGateway
                ),
                "{r:?}"
            );
            if matches!(r, Reason::WrongPort | Reason::WrongGateway) {
                reach(|r| r.edge_swap_refused += 1);
                assert!(!still_authorized, "an unchanged ingress refused: {r:?}");
            }
        }
        (Stage::Admit, Admission::Admit(f)) => {
            reach(|r| {
                r.edge_headers += 1;
                r.edge_admitted += 1;
            });
            assert!(second.is_some(), "admitted without a document");
            assert!(
                still_authorized,
                "admitted on a swapped document that no longer authorizes {provider} (swap {swap})"
            );
            // valid_until 11:00, stale_after 10:03 (both providers).
            assert!(
                clock < 120,
                "admitted at {clock} s after 10:01 (stale or expired)"
            );
            let (ip, user, id) = match (provider, f.client().ip().octets()) {
                ("hs", [100, 64, 0, 7]) => ([100, 64, 0, 7], "alice", "hs:1"),
                // carol's device expired at 10:02.
                ("hs", [100, 64, 0, 9]) if clock < 60 => ([100, 64, 0, 9], "carol", "hs:2"),
                ("tm", [198, 51, 100, 5]) => ([198, 51, 100, 5], "dave", "tm:1"),
                (p, a) => panic!("admitted {a:?} for {p} at +{clock} s"),
            };
            assert_eq!(f.client().ip().octets(), ip);
            assert_eq!(
                (f.user(), f.device_id(), f.provider()),
                (user, id, provider)
            );
            let ing = f.ingress().expect("a gateway session has its ingress");
            assert_eq!((ing.gateway, ing.port), (gateway, port));
            assert!(header_len >= 16, "a PROXY v2 header is at least 16 bytes");
        }
    }
}

// ---------------------------------------------------------- link_connect

use std::net::SocketAddrV4;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wg::link::{BufferedUp, Link, LinkStack, UpDial, UpStream};
use wg::tunnel::PeerStat;

/// The fixed peers (id, ip, state) and relays (token, its sha256,
/// instance, server) of the module docs.
const LINK_PEERS: [(&str, Ipv4Addr, &str); 3] = [
    ("w1", Ipv4Addr::new(10, 214, 0, 10), "ready"),
    ("w2", Ipv4Addr::new(10, 214, 0, 11), "enrolling"),
    ("w3", Ipv4Addr::new(10, 214, 0, 12), "ready"),
];
const LINK_RELAYS: [(&str, &str, &str, &str); 3] = [
    (
        "tok-a",
        "4f66a4283f8bc9768c3cb97fd06d267b79315aee941c9c1727b9354509242ffe",
        "gitea",
        "w1",
    ),
    (
        "tok-b",
        "efa1cd32d437a4dd30463a379503cadfb2b13481660f6345110f3bde01f2e773",
        "gitea-b",
        "w1",
    ),
    (
        "tok-d",
        "18f10d77c959985d15c7630ec6a41737f63576731d275363cb316beff8c95784",
        "app",
        "w3",
    ),
];

fn link_doc(with_w3: bool) -> Arc<wg::linkdoc::Doc> {
    let ps: Vec<String> = LINK_PEERS
        .iter()
        .enumerate()
        .filter(|(_, (id, _, _))| with_w3 || *id != "w3")
        .map(|(i, (id, ip, st))| {
            let key = wg::gocompat::base64::std_encode(&[i as u8 + 1; 32]);
            format!(r#"{{"id":"{id}","public_key":"{key}","ip":"{ip}","state":"{st}"}}"#)
        })
        .collect();
    let rs: Vec<String> = LINK_RELAYS
        .iter()
        .filter(|(_, _, _, s)| with_w3 || *s != "w3")
        .map(|(_, sha, i, s)| {
            format!(r#"{{"token_sha256":"{sha}","instance":"{i}","server":"{s}"}}"#)
        })
        .collect();
    let j = format!(
        r#"{{"version":1,"written_at":"2026-11-15T10:00:00Z","subnet":"10.214.0.0/24","peers":[{}],"relays":[{}]}}"#,
        ps.join(","),
        rs.join(",")
    );
    Arc::new(wg::linkdoc::parse(j.as_bytes()).unwrap())
}

static LINK_DOCS: LazyLock<(Arc<wg::linkdoc::Doc>, Arc<wg::linkdoc::Doc>)> =
    LazyLock::new(|| (link_doc(true), link_doc(false)));

/// One agent connection: where it was dialled and what it got.
type AgentRec = Arc<Mutex<Vec<(SocketAddrV4, Arc<Mutex<Vec<u8>>>)>>>;

struct LinkFake {
    dials: AgentRec,
    /// The agents' tasks, awaited before the checks (all they got read).
    agents: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl LinkStack for LinkFake {
    fn sync_peers(&self, _: &[PeerConfig]) -> Result<(), String> {
        Ok(())
    }
    fn peer_stats(&self) -> BTreeMap<String, PeerStat> {
        BTreeMap::new()
    }
    fn dial(self: Arc<Self>, to: SocketAddrV4, _: Duration) -> UpDial {
        let got = Arc::new(Mutex::new(Vec::new()));
        self.dials.lock().unwrap().push((to, got.clone()));
        let agents = self.agents.clone();
        Box::pin(async move {
            let (a, mut b) = tokio::io::duplex(16 * 1024);
            let t = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    match b.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.lock().unwrap().extend_from_slice(&buf[..n]),
                    }
                }
            });
            agents.lock().unwrap().push(t);
            let up: Box<dyn UpStream> = Box::new(BufferedUp::new(a, 4096));
            Ok(up)
        })
    }
}

/// One client connection to link's CONNECT server (the module docs).
pub fn link_connect(data: &[u8]) {
    let Some((&sel, input)) = data.split_first() else {
        return;
    };
    let input = &input[..input.len().min(4096)];
    let data_path = sel & 1 != 0;
    let variant = (sel >> 1) & 3;
    let (full, no_w3) = &*LINK_DOCS;
    let live = match variant {
        1 => None,
        2 => Some(no_w3.clone()),
        _ => Some(full.clone()),
    };
    let cur = (variant != 3).then(|| full.clone());

    let dials: AgentRec = Arc::default();
    let agents: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::default();
    let stack = Arc::new(LinkFake {
        dials: dials.clone(),
        agents: agents.clone(),
    });
    let l = Link::new(stack, Arc::new(move || live.clone()));
    l.reload(cur);
    let path = if data_path {
        wg::link::Path::Data
    } else {
        wg::link::Path::Control
    };
    let h = l.handler(path);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let out = rt.block_on(async {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let opts = wg::link::server_options();
        let srv = tokio::spawn(async move {
            wg::gocompat::http::server::serve_conn(
                server,
                SocketAddr::from(([172, 31, 254, 82], 40000)),
                SocketAddr::from(([172, 31, 254, 83], 3128)),
                h,
                &opts,
                wg::gocompat::http::server::Ctx::new(),
            )
            .await;
        });
        let run = async {
            client.write_all(input).await.unwrap();
            client.shutdown().await.unwrap();
            let mut out = Vec::new();
            let _ = client.read_to_end(&mut out).await;
            drop(client);
            let _ = srv.await;
            while l.open_streams() != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // The agents' reads end with their pipes (closed with the
            // streams).
            let ts: Vec<_> = agents.lock().unwrap().drain(..).collect();
            for t in ts {
                let _ = t.await;
            }
            out
        };
        tokio::time::timeout(Duration::from_secs(20), run)
            .await
            .expect("a CONNECT connection that never ends")
    });
    drop(rt);
    assert_eq!(l.open_streams(), 0, "a stream outlived its connection");

    let dials = dials.lock().unwrap().clone();
    let ok = out.starts_with(b"HTTP/1.1 200 ");
    if out.starts_with(b"HTTP/1.1 ") {
        reach(|r| r.link_requests += 1);
    }
    if !ok {
        if out.starts_with(b"HTTP/1.1 ") {
            reach(|r| r.link_rejected += 1);
        }
        // Nothing of the client's past link's own preamble.
        for (_, got) in &dials {
            let got = got.lock().unwrap();
            let line = got.split(|&b| b == b'\n').next().unwrap_or(&[]);
            assert!(
                got.len() <= line.len() + 1
                    && (got.is_empty() || got.starts_with(b"{\"instance\":")),
                "an agent got {:?} without a 200",
                String::from_utf8_lossy(&got)
            );
        }
        return;
    }
    reach(|r| r.link_spliced += 1);
    assert!(input.starts_with(b"CONNECT "), "a 200 for {input:?}");
    assert!(
        variant == 0 || variant == 2,
        "a 200 without both documents (variant {variant})"
    );
    assert_eq!(dials.len(), 1, "a 200 with {} dials", dials.len());
    let (to, got) = &dials[0];
    let got = got.lock().unwrap().clone();
    let allowed = |id: &str| variant == 0 || id != "w3";
    let payload: &[u8] = if !data_path {
        assert_eq!(to.port(), 7443, "a control dial to {to}");
        assert!(
            LINK_PEERS
                .iter()
                .any(|(id, ip, _)| ip == to.ip() && allowed(id)),
            "a control dial to {to} (variant {variant})"
        );
        &got
    } else {
        assert_eq!(to.port(), 7000, "a data dial to {to}");
        let nl = got
            .iter()
            .position(|&b| b == b'\n')
            .expect("no preamble line");
        let line = std::str::from_utf8(&got[..nl]).expect("a preamble that isn't text");
        let rel = LINK_RELAYS
            .iter()
            .find(|(_, _, i, _)| line.starts_with(&format!("{{\"instance\":\"{i}\",")))
            .unwrap_or_else(|| panic!("preamble {line:?}"));
        let (tok, _, inst, server) = *rel;
        let server_ip = LINK_PEERS
            .iter()
            .find(|(id, _, _)| *id == server)
            .unwrap()
            .1;
        assert!(
            allowed(server),
            "a relay of w3 without it (variant {variant})"
        );
        assert_eq!(*to.ip(), server_ip, "{inst}'s stream dialled {to}");
        let rest = line
            .strip_prefix(&format!("{{\"instance\":\"{inst}\",\"service\":\""))
            .expect(line);
        let (service, port) = rest.split_once("\",\"port\":").expect(line);
        let port = port.strip_suffix('}').expect(line);
        let p: u32 = port.parse().unwrap();
        assert!(
            (1..=65535).contains(&p) && p.to_string() == port,
            "{line:?}"
        );
        // Go's serviceRe, ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$, by hand.
        let sb = service.as_bytes();
        assert!(
            (1..=63).contains(&sb.len())
                && sb[0].is_ascii_alphanumeric()
                && sb
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
            "{line:?}"
        );
        let target = format!("{inst}.{service}.relay:{port}");
        let has = |needle: &[u8]| input.windows(needle.len()).any(|w| w == needle);
        assert!(has(target.as_bytes()), "{target} not in the input");
        assert!(
            has(format!("Bearer {tok}").as_bytes()),
            "{inst} spliced without its token"
        );
        reach(|r| r.link_preambles += 1);
        &got[nl + 1..]
    };
    assert!(
        input.ends_with(payload),
        "the agent got {:?}, not a suffix of the input",
        String::from_utf8_lossy(payload)
    );
}
