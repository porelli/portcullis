//! The differential harness's export replayed (plan 2026-12-23-rust-wg
//! Task 19; design "After Go is deleted: fixed-vector replay"). The
//! harness (`tests/wg_diff/run.py --export`, deleted with the Go wg) wrote
//! every scenario it ran (profile, env overrides, starting clock and
//! files) and every step's action with what the Rust binary did. This test
//! starts the Rust wg in-process per scenario (`serve::start_state` +
//! `serve::serve_with`, Hooks = the recorded clock for `clockNow` and for
//! vpn.json's parser, production intervals) on the harness's real
//! addresses (the deleted `tests/wg_diff/net.py up`'s: /32 addresses on
//! lo; CI wg-rust's `wg-rust.sh replay` adds them), drives the
//! recorded steps with its own fake Traefik and clients (run.py's step
//! language, ported here) and requires every recorded component back:
//! the outcome (bytes, how each connection ended, the close classes, HTTP
//! answers), the bytes the edge sent Traefik, the /metrics delta, the
//! status.json snapshots and the log lines (normalised as run.py does).
//! Secret scan: no secret (the marker, the keys, the bearers; raw, hex or
//! base64 at each alignment, run.py's forms) in the log, /metrics or
//! status.json. An export from a run with failures or a CRITICAL is
//! refused.
//!
//! Replayed: the profiles `edge` and `pod` (the edge, documents, caps,
//! pressure, rechecks, the status port) and `people` (the built-in VPN's
//! DNS over UDP and TCP, :80, the edge on :443, an expired and an unknown
//! peer): the harness's people peers (tests/wg_diff/peer, wireguard-go +
//! gVisor, deleted with the Go wg) are emulated on raw packets through
//! the Rust test client's tunnel (`tests/support/rawip.rs` over
//! `tests/support/client.rs`, their keys; the peer's gVisor reads: a read
//! deadline is "rst" there), its upstream is the harness's fake DNS
//! (`tests/support/fake_dns.rs`, every query recorded in `dns_bytes`).
//! The `link` profile needs the harness's worker peers and fake agents
//! (TLS listeners behind each worker's tunnel): counted and named
//! (`NOT_REPLAYED`), not replayed here; the tunnel's own replay is
//! tests/replay_tunnel.rs.
//!
//! The export: always the committed `tests/vectors/diff_fixed.json`
//! (Task 23: CI run 52069943079's, pinned here by run id, counts, sha256
//! and the scenarios not replayed; it must exist), a fixed expectation
//! never regenerated. It needs neither the Go wg nor the deleted harness.
//! The addresses (net.py's, on lo) are added by CI wg-rust's
//! `wg-rust.sh replay`, which sets
//! `WG_REPLAY_REQUIRE=1`: then a missing address fails; without it the
//! replay says so and only the export is checked.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

/// The committed export (Task 23).
const EXPORT: &str = "tests/vectors/diff_fixed.json";

/// The committed export's pins (Task 23): CI run 52069943079 (head 78b7004d, wg-diff / wg-replay / wg-rust
/// green), the counts `{scenarios, steps, allow, deny, pinned}`, the
/// sha256 of the file's bytes and the scenarios it holds but doesn't
/// replay (the link profile). Whatever the export, it must be a run with
/// no failure and no CRITICAL, and replay at least one scenario.
#[cfg_attr(not(unix), allow(dead_code))]
const EXPECTED_RUN_ID: Option<&str> = Some("52069943079");
#[cfg_attr(not(unix), allow(dead_code))]
const EXPECTED_COUNTS: Option<[(&str, u64); 5]> = Some([
    ("scenarios", 21),
    ("steps", 458),
    ("allow", 133),
    ("deny", 325),
    ("pinned", 8),
]);
#[cfg_attr(not(unix), allow(dead_code))]
const EXPECTED_SHA256: Option<&str> =
    Some("a02e48b9e479e202c3fae2c2a6127d76356c97e670d3b49f41a5fe3abdef9176");
/// 17 scenarios / 382 steps are replayed (people's 64: 36 DNS queries
/// over UDP, 16 over TCP, 7 :80 requests, 2 edge connections, start,
/// status, stop); these 4 (76 steps) are not.
#[cfg_attr(not(unix), allow(dead_code))]
const REPLAYED: (usize, usize) = (17, 382);
#[cfg_attr(not(unix), allow(dead_code))]
const NOT_REPLAYED: [&str; 4] = [
    "link (link: tunnel peers)",
    "link_agents (link: tunnel peers)",
    "link_agents_gzip (link: tunnel peers)",
    "link_agents_help_not_utf8 (link: tunnel peers)",
];

#[test]
fn replay_diff_fixed() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(EXPORT);
    assert!(
        path.exists(),
        "diff_fixed: {EXPORT} is missing (the committed export is a fixed expectation)"
    );
    #[cfg(unix)]
    linux::replay(&path, EXPORT);
    #[cfg(not(unix))]
    println!("diff_fixed: SKIP, the replay needs Unix ({EXPORT})");
}

#[cfg(unix)]
#[path = "support/fake_dns.rs"]
mod fake_dns;
#[cfg(unix)]
#[path = "support/rawip.rs"]
mod rawip;
#[cfg(unix)]
#[path = "support/client.rs"]
mod support;

/// The replay (Linux in CI; it compiles and checks the export on any
/// Unix, and replays where the harness addresses are local).
#[cfg(unix)]
mod linux {
    use std::collections::BTreeMap;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};

    use serde_json::{json, Map, Value};
    use socket2::{Domain, Socket, Type};
    use wg::serve::{self, Hooks, Listeners};

    use super::fake_dns::Dns;
    use super::rawip::{RawFail, RawIp, TcpStep};
    use super::support::Client;

    // --- net.py -------------------------------------------------------

    fn addr(name: &str) -> Ipv4Addr {
        let a = match name {
            "wg_vpn" => "172.31.254.3",
            "gw1" => "172.31.254.16",
            "gw2" => "172.31.254.17",
            "gw3" => "172.31.254.18",
            "nongw" => "172.31.254.40",
            "traefik" => "172.31.254.66",
            "wg_edge" => "172.31.254.67",
            "hub" => "172.31.254.82",
            "wg_link" => "172.31.254.83",
            "wg_data" => "172.31.254.130",
            "relay" => "172.31.254.161",
            "wg_egress" => "172.30.99.2",
            "dns" => "172.30.99.53",
            "wg_metrics" => "172.30.98.2",
            _ => panic!("unknown address {name}"),
        };
        a.parse().unwrap()
    }

    const ALL: [&str; 14] = [
        "wg_vpn",
        "gw1",
        "gw2",
        "gw3",
        "nongw",
        "traefik",
        "wg_edge",
        "hub",
        "wg_link",
        "wg_data",
        "relay",
        "wg_egress",
        "dns",
        "wg_metrics",
    ];
    const TRAEFIK_PORT: u16 = 8443;
    const METRICS_PORT: u16 = 9100;
    const STATUS_PORT: u16 = 9200;
    const CORE_SUBNETS: &str = "172.31.250.0/24 172.31.251.0/28 172.31.252.0/28 172.31.253.0/28 172.31.254.0/26 172.31.254.64/28 172.31.255.16/28 172.31.254.80/29 172.31.254.128/26";
    const WATCH_SETTLE: Duration = Duration::from_millis(2700);

    // --- the export -----------------------------------------------------

    fn load(path: &Path) -> Value {
        let raw = std::fs::read(path).unwrap();
        let text = if raw.starts_with(&[0x1f, 0x8b]) {
            let mut s = String::new();
            flate2::read::GzDecoder::new(&raw[..])
                .read_to_string(&mut s)
                .unwrap();
            s
        } else {
            String::from_utf8(raw).unwrap()
        };
        serde_json::from_str(&text).unwrap()
    }

    /// generators.secret(n, size): RDSECRET<n> padded with '-'.
    fn secret(n: usize, size: usize) -> Vec<u8> {
        let mut v = format!("RDSECRET{n}").into_bytes();
        v.resize(size.max(v.len()), b'-');
        v.truncate(size);
        v
    }

    /// run.py's Secrets.raw order: the seven keys, then the bearers 1-3
    /// and 9 (the data corpus's wrong token).
    fn secrets() -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = (1..=7).map(|n| secret(n, 32)).collect();
        for i in [1, 2, 3, 9] {
            v.push(secret(20 + i, 40));
        }
        v
    }

    /// An action field: `hex`, or `hex_tmpl` with ${SECRET<k>} put back.
    fn bytes_of(o: &Value, key: &str) -> Option<Vec<u8>> {
        if let Some(h) = o.get(key).and_then(Value::as_str) {
            return Some(hex::decode(h).unwrap());
        }
        let t = o.get(format!("{key}_tmpl"))?.as_str()?;
        let mut b: Vec<u8> = t.chars().map(|c| c as u32 as u8).collect();
        for (i, s) in secrets().iter().enumerate() {
            let pat = format!("${{SECRET{i}}}").into_bytes();
            b = replace(&b, &pat, s);
        }
        Some(b)
    }

    fn replace(b: &[u8], pat: &[u8], with: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i..].starts_with(pat) {
                out.extend_from_slice(with);
                i += pat.len();
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        out
    }

    /// A document in the export: {"raw": hex} (or raw_tmpl), the bytes
    /// run.py wrote; null: none.
    fn doc_bytes(spec: &Value) -> Option<Vec<u8>> {
        if spec.is_null() {
            return None;
        }
        Some(bytes_of(spec, "raw").expect("an exported document is raw bytes"))
    }

    fn at(s: &str) -> SystemTime {
        wg::clock::to_system_time(gocompat::gotime::parse_rfc3339_nano(s.as_bytes()).unwrap())
    }

    // --- the fake Traefik (fake_traefik.py) -----------------------------

    #[derive(Default)]
    struct Rec {
        source: String,
        header: String,
        payload: Vec<u8>,
        end: String,
    }

    struct Traefik {
        recs: Arc<Mutex<Vec<Arc<Mutex<Rec>>>>>,
    }

    impl Traefik {
        fn start() -> Traefik {
            let ln = bind_reuse(SocketAddrV4::new(addr("traefik"), TRAEFIK_PORT));
            let recs: Arc<Mutex<Vec<Arc<Mutex<Rec>>>>> = Arc::default();
            let r2 = recs.clone();
            thread::spawn(move || {
                for c in ln.incoming() {
                    let Ok(c) = c else { return };
                    let rec = Arc::new(Mutex::new(Rec::default()));
                    r2.lock().unwrap().push(rec.clone());
                    thread::spawn(move || serve_traefik(c, &rec));
                }
            });
            Traefik { recs }
        }

        fn take(&self, settle: Duration) -> Value {
            thread::sleep(settle);
            let v: Vec<_> = std::mem::take(&mut *self.recs.lock().unwrap());
            Value::Array(
                v.iter()
                    .map(|r| {
                        let r = r.lock().unwrap();
                        json!({"source": r.source, "header": r.header, "payload": hex::encode(&r.payload), "end": r.end})
                    })
                    .collect(),
            )
        }
    }

    fn bind_reuse(a: SocketAddrV4) -> TcpListener {
        let s = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        s.set_reuse_address(true).unwrap();
        s.bind(&SocketAddr::V4(a).into()).unwrap();
        s.listen(256).unwrap();
        s.into()
    }

    fn serve_traefik(mut c: TcpStream, rec: &Mutex<Rec>) {
        const SIG: &[u8] = b"\r\n\r\n\x00\r\nQUIT\n";
        rec.lock().unwrap().source = c.peer_addr().unwrap().ip().to_string();
        c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let mut buf = Vec::new();
        let mut header_done = false;
        let mut pending = Vec::new();
        let mut b = [0u8; 65536];
        loop {
            let n = match c.read(&mut b) {
                Ok(0) => {
                    rec.lock().unwrap().end = "fin".into();
                    break;
                }
                Ok(n) => n,
                Err(_) => {
                    rec.lock().unwrap().end = "rst".into();
                    break;
                }
            };
            buf.extend_from_slice(&b[..n]);
            if !header_done {
                if buf.len() < 16 {
                    continue;
                }
                if &buf[..12] != SIG {
                    header_done = true;
                    rec.lock().unwrap().header = "not-proxy-v2".into();
                } else {
                    let need = 16 + u16::from_be_bytes([buf[14], buf[15]]) as usize;
                    if buf.len() < need {
                        continue;
                    }
                    rec.lock().unwrap().header = hex::encode(&buf[..need]);
                    buf.drain(..need);
                    header_done = true;
                }
            }
            rec.lock().unwrap().payload.extend_from_slice(&buf);
            pending.append(&mut buf);
            while let Some(i) = pending.iter().position(|&x| x == b'\n') {
                let line: Vec<u8> = pending.drain(..=i).collect();
                let mut out = b"pong:".to_vec();
                out.extend_from_slice(&line);
                let _ = c.write_all(&out);
            }
        }
        let _ = c.shutdown(Shutdown::Write);
    }

    // --- clients (run.py) -----------------------------------------------

    /// A `tcp_from` dial: run.py's connect word, the socket once the
    /// handshake completed, and `reset` when the server had already reset
    /// that connection by the time connect_timeout looked.
    struct Dial {
        s: Option<TcpStream>,
        how: &'static str,
        reset: bool,
    }

    fn tcp_from(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Dial {
        // No SO_REUSEADDR (run.py tcp_from: no TIME_WAIT source port).
        let s = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        s.bind(&SocketAddr::V4(SocketAddrV4::new(src, 0)).into())
            .unwrap();
        let (s, how, reset) = match s.connect_timeout(
            &SocketAddr::V4(SocketAddrV4::new(dst, port)).into(),
            Duration::from_secs(3),
        ) {
            Ok(()) => (Some(s.into()), "connected", false),
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => (None, "refused", false),
            // connect_timeout is a non-blocking connect, then poll and
            // SO_ERROR. wg's accept-stage rejects (wrong_gateway, busy:
            // SO_LINGER 0 right after accept, before any read) can land
            // between the two when this thread is descheduled (CI load):
            // the poll then reports the RST as ECONNRESET. Linux gives
            // ECONNRESET only for an RST after the SYN-ACK (in SYN_SENT it
            // is ECONNREFUSED), so the connection was established and then
            // reset: run.py's "connected", then "rst".
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {
                println!(
                    "diff_fixed: {src} -> {dst}:{port} was reset before connect_timeout returned (connected, then rst)"
                );
                (Some(s.into()), "connected", true)
            }
            Err(_) => (None, "no_answer", false),
        };
        Dial { s, how, reset }
    }

    /// A reset-at-connect socket's end: the bytes the server sent before
    /// its RST (the error went to connect_timeout's SO_ERROR, so reads give
    /// the queued bytes, then 0), and "rst".
    fn reset_end(s: &mut TcpStream) -> (Vec<u8>, &'static str) {
        let mut got = Vec::new();
        s.set_nonblocking(true).unwrap();
        // Stops at 0 or an error; the bytes read so far stay in `got`.
        let _ = s.read_to_end(&mut got);
        s.set_nonblocking(false).unwrap();
        (got, "rst")
    }

    /// run.py read_until_end: (bytes, fin | rst | open).
    fn read_until_end(s: &mut TcpStream, wait: Duration) -> (Vec<u8>, &'static str) {
        let mut got = Vec::new();
        let deadline = Instant::now() + wait;
        let mut b = [0u8; 65536];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return (got, "open");
            }
            s.set_read_timeout(Some(left)).unwrap();
            match s.read(&mut b) {
                Ok(0) => return (got, "fin"),
                Ok(n) => got.extend_from_slice(&b[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return (got, "open")
                }
                Err(_) => return (got, "rst"),
            }
        }
    }

    struct Held {
        s: TcpStream,
        got: Vec<u8>,
        end: &'static str,
        closed_at: Option<Instant>,
        cls: Option<&'static str>,
    }

    impl Held {
        fn new(s: TcpStream, got: Vec<u8>, end: &'static str) -> Held {
            let closed_at = (end != "open").then(Instant::now);
            Held {
                s,
                got,
                end,
                closed_at,
                cls: None,
            }
        }

        fn poll(&mut self, wait: Duration) {
            if self.end != "open" {
                return;
            }
            let (got, end) = read_until_end(&mut self.s, wait);
            self.got.extend_from_slice(&got);
            if end != "open" {
                self.end = end;
                self.closed_at = Some(Instant::now());
            }
        }
    }

    fn http_status(b: &[u8]) -> Value {
        let s = String::from_utf8_lossy(b);
        for p in ["HTTP/1.1 ", "HTTP/1.0 "] {
            if let Some(rest) = s.strip_prefix(p) {
                if let Ok(n) = rest.get(..3).unwrap_or("").parse::<u16>() {
                    if rest.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
                        return json!(n);
                    }
                }
            }
        }
        Value::Null
    }

    /// run.py norm_http: the Date header's value as <date>.
    fn norm_http(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut line_start = true;
        let mut i = 0;
        while i < b.len() {
            if line_start && b[i..].len() >= 6 && b[i..i + 6].eq_ignore_ascii_case(b"Date: ") {
                out.extend_from_slice(&b[i..i + 6]);
                out.extend_from_slice(b"<date>");
                i += 6;
                while i < b.len() && b[i] != b'\r' && b[i] != b'\n' {
                    i += 1;
                }
                line_start = false;
                continue;
            }
            line_start = b[i] == b'\n';
            out.push(b[i]);
            i += 1;
        }
        out
    }

    // --- /metrics and status.json (run.py) ------------------------------

    /// run.py shape_metric: a histogram's `_count` / `_bucket` are numeric.
    /// status.json's per-peer `rx` / `tx` are byte counters (shape) too.
    fn shape_metric(name: &str) -> bool {
        if name == "rx" || name == "tx" {
            return true;
        }
        if name.ends_with("_count") || name.ends_with("_bucket") {
            return false;
        }
        [
            "handshake",
            "_seconds",
            "timestamp",
            "_bytes",
            "bytes_",
            "packets",
            "rx_",
            "tx_",
            "_age",
        ]
        .iter()
        .any(|p| name.contains(p))
    }

    fn metrics_get() -> Option<Vec<u8>> {
        let mut c = TcpStream::connect_timeout(
            &SocketAddr::V4(SocketAddrV4::new(addr("wg_metrics"), METRICS_PORT)),
            Duration::from_secs(5),
        )
        .ok()?;
        c.set_read_timeout(Some(Duration::from_secs(15))).ok()?;
        c.write_all(b"GET /metrics HTTP/1.1\r\nHost: wg\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
            .ok()?;
        let mut out = Vec::new();
        c.read_to_end(&mut out).ok()?;
        let i = out.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&out[..i]).to_lowercase();
        let body = out[i + 4..].to_vec();
        if head.contains("transfer-encoding: chunked") {
            return Some(dechunk(&body));
        }
        Some(body)
    }

    fn dechunk(mut b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(i) = b.windows(2).position(|w| w == b"\r\n") {
            let n =
                usize::from_str_radix(std::str::from_utf8(&b[..i]).unwrap().trim(), 16).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&b[i + 2..i + 2 + n]);
            b = &b[i + 2 + n + 2..];
        }
        out
    }

    /// run.py RUST_ONLY_FAMILIES: the governor's families (PORTING "Memory
    /// governor (Task M)") and the netstack's refusals
    /// (people-per-source-cap), exact names; Go's recorded run has none.
    const RUST_ONLY_FAMILIES: [&str; 4] = [
        "wg_governor_bytes",
        "wg_governor_shared_bytes",
        "wg_governor_refused_total",
        "wg_netstack_refused_total",
    ];

    fn parse_metrics(raw: Option<&[u8]>) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let Some(raw) = raw else {
            out.insert("(unreachable)".into(), "1".into());
            return out;
        };
        for line in String::from_utf8_lossy(raw).lines() {
            if line.starts_with("# HELP ") || line.starts_with("# TYPE ") {
                let parts: Vec<&str> = line.splitn(4, ' ').collect();
                if parts.len() == 4 && !RUST_ONLY_FAMILIES.contains(&parts[2]) {
                    out.insert(format!("#{} {}", parts[1], parts[2]), parts[3].to_string());
                }
                continue;
            }
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let Some(sp) = line.rfind(' ') else { continue };
            let (k, v) = (&line[..sp], &line[sp + 1..]);
            if v.contains(' ') || k.is_empty() {
                continue;
            }
            let name = k.split('{').next().unwrap();
            if RUST_ONLY_FAMILIES.contains(&name) {
                continue;
            }
            let v = if shape_metric(name) {
                "<n>".to_string()
            } else {
                v.to_string()
            };
            out.insert(k.to_string(), v);
        }
        out
    }

    /// run.py TICK_GAUGES: set by the status build (main.go `build`).
    fn is_tick_gauge(k: &str) -> bool {
        let name = k.split('{').next().unwrap_or("");
        ["wg_role_up", "wg_provider_stale", "wg_people_peers"].contains(&name)
    }

    fn ticks(m: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        m.iter()
            .filter(|(k, _)| is_tick_gauge(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// run.py metrics_delta: changes ("+1", "gone", "new"), no HELP / TYPE.
    fn metrics_delta(prev: &BTreeMap<String, String>, cur: &BTreeMap<String, String>) -> Value {
        let mut d = Map::new();
        for k in prev.keys().chain(cur.keys()) {
            if k.starts_with('#') {
                continue;
            }
            let (a, b) = (prev.get(k), cur.get(k));
            if a == b {
                continue;
            }
            let v = match b {
                None => "gone".to_string(),
                Some(b) if b == "<n>" => "new".to_string(),
                Some(b) => {
                    let base = a.filter(|a| *a != "<n>").map_or("0", String::as_str);
                    match (b.parse::<f64>(), base.parse::<f64>()) {
                        (Ok(x), Ok(y)) => go_g(x - y),
                        _ => b.clone(),
                    }
                }
            };
            d.insert(k.clone(), json!(v));
        }
        Value::Object(d)
    }

    /// run.py's change format: "%+d" when whole, else the float signed.
    fn go_g(x: f64) -> String {
        if x.fract() == 0.0 && x.abs() < 1e15 {
            format!("{:+}", x as i64)
        } else {
            format!("{x:+}")
        }
    }

    fn is_time(s: &str) -> bool {
        let b = s.as_bytes();
        b.len() >= 19
            && b[..4].iter().all(u8::is_ascii_digit)
            && b[4] == b'-'
            && b[7] == b'-'
            && b[10] == b'T'
            && b[13] == b':'
            && b[16] == b':'
    }

    /// run.py norm_status.
    fn norm_status(v: &Value, key: &str) -> Value {
        match v {
            Value::Object(m) => Value::Object(
                m.iter()
                    .map(|(k, x)| (k.clone(), norm_status(x, k)))
                    .collect(),
            ),
            Value::Array(a) => {
                let mut items: Vec<Value> = a.iter().map(|x| norm_status(x, "")).collect();
                if !items.is_empty() && items.iter().all(|x| x.get("public_key").is_some()) {
                    items.sort_by_key(|x| x["public_key"].to_string());
                }
                Value::Array(items)
            }
            Value::String(s) if is_time(s) && key != "written" => json!("<time>"),
            Value::Number(_) if shape_metric(key) => json!("<n>"),
            x => x.clone(),
        }
    }

    // --- the log --------------------------------------------------------

    #[derive(Clone, Default)]
    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn log() -> &'static LogBuf {
        static L: OnceLock<LogBuf> = OnceLock::new();
        L.get_or_init(|| {
            let l = LogBuf::default();
            wg::gocompat::log::set_output(Some(Box::new(l.clone())));
            l
        })
    }

    /// run.py norm_logs: Go's stamp off, the work dir as <work>.
    fn strip_stamp(l: &str) -> String {
        let b = l.as_bytes();
        let stamp = b.len() >= 20
            && b[4] == b'/'
            && b[7] == b'/'
            && b[10] == b' '
            && b[13] == b':'
            && b[16] == b':'
            && b[..4].iter().all(u8::is_ascii_digit);
        if !stamp {
            return l.to_string();
        }
        let mut i = 19;
        if b.get(i) == Some(&b'.') {
            i += 1;
            while b.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        if b.get(i) == Some(&b' ') {
            l[i + 1..].to_string()
        } else {
            l.to_string()
        }
    }

    // --- one scenario ---------------------------------------------------

    struct Side {
        work: PathBuf,
        clock: Arc<Mutex<SystemTime>>,
        held: BTreeMap<String, Held>,
        prev: BTreeMap<String, String>,
        ticked_base: BTreeMap<String, String>,
        log_seen: usize,
        traefik: Arc<Traefik>,
        dns: Dns,
        raw_scan: Vec<u8>,
        /// The people peers (run.py start_peer: the wg_diff peer, here on
        /// raw packets) and the runtime their sockets live on.
        peers: BTreeMap<String, RawIp>,
        /// The peers whose start handshake the record has answered
        /// (`raw_outcome`: these must keep a session, every other peer
        /// must be refused).
        shook: std::collections::BTreeSet<String>,
        rt: tokio::runtime::Handle,
    }

    /// generators.Keys' order: the private key secret(n) of a name.
    fn key_no(name: &str) -> usize {
        match name {
            "people" => 1,
            "link" => 2,
            "client1" => 3,
            "client2" => 4,
            "client3" => 5,
            "worker1" => 6,
            "worker2" => 7,
            _ => panic!("diff_fixed: no key for {name}"),
        }
    }

    fn key32(n: usize) -> [u8; 32] {
        secret(n, 32).try_into().unwrap()
    }

    /// The built-in VPN's address (run.py's 10.213.0.1 targets).
    const PEOPLE_IP: Ipv4Addr = Ipv4Addr::new(10, 213, 0, 1);

    impl Side {
        /// run.py start_peer for a client: its device (the peer's key,
        /// address, wg's people endpoint) and, unless `no_handshake`, a
        /// handshake within 10 s (the peer's waitHandshake): true / false,
        /// null when not tried.
        fn start_peer(&mut self, p: &Value) -> Value {
            let name = p["name"].as_str().unwrap().to_string();
            assert_eq!(p["kind"], "client", "diff_fixed: a people peer's kind");
            let server = SocketAddr::V4(SocketAddrV4::new(addr("wg_egress"), 51820));
            let server_pub = gotatun::x25519::PublicKey::from(
                &gotatun::x25519::StaticSecret::from(key32(key_no("people"))),
            )
            .to_bytes();
            let key = key32(key_no(&name));
            let cl = self
                .rt
                .block_on(async { Client::with_key(key, server_pub, server).await });
            let ip = p["ip"].as_str().unwrap().parse().unwrap();
            let mut raw = RawIp::new(cl, ip, None);
            let hs = if p["no_handshake"] == true {
                Value::Null
            } else {
                json!(self.rt.block_on(raw.handshake(Duration::from_secs(10))))
            };
            self.peers.insert(name, raw);
            hs
        }

        /// A raw step's result against what the record says of its peer
        /// (`shook`: the recorded start handshakes). A peer whose start
        /// handshake the record has answered must have a session for
        /// every later step (`Some`; a failure fails the replay: its
        /// packet was never sent). A peer the record has refused (expired)
        /// or never tried (unknown) must be refused again (`None`, the
        /// step's deny: the wg_diff peer's wireguard-go sent nothing past
        /// the initiation, and this step sent one): a session for it is
        /// Rust answering a peer Go refused, which fails the replay too.
        fn raw_outcome<T>(&self, st: &Value, got: Result<T, RawFail>) -> Option<T> {
            let peer = st["peer"].as_str().unwrap();
            let step = st["name"].as_str().unwrap_or("?");
            match (self.shook.contains(peer), got) {
                (true, Ok(v)) => Some(v),
                (true, Err(e)) => {
                    panic!("diff_fixed: people/{step}: {e} (peer {peer}, which handshook at start)")
                }
                (false, Err(RawFail::NoSession)) => None,
                (false, Err(e)) => panic!("diff_fixed: people/{step}: {e} (peer {peer})"),
                (false, Ok(_)) => panic!(
                    "diff_fixed: people/{step}: wg answered the handshake of {peer}, \
                     a peer the record has refused or never tried (an allow-side difference)"
                ),
            }
        }

        /// The wg_diff peer's doTCP to 10.213.0.1:<port> (one chunk, no
        /// pause): `{"connected", "recv", "end"}` with gVisor's end words.
        fn peer_tcp(
            &mut self,
            st: &Value,
            port: u16,
            close_write: bool,
            wait_ms: u64,
            idle_ms: u64,
            data: &[u8],
        ) -> (bool, Vec<u8>, &'static str) {
            let r = self.peers.get_mut(st["peer"].as_str().unwrap()).unwrap();
            let o = TcpStep {
                src: std::net::IpAddr::V4(r.ip),
                sport: None,
                dst: std::net::IpAddr::V4(PEOPLE_IP),
                dport: port,
                send: data,
                close_write,
                wait: Duration::from_millis(wait_ms),
                idle: Duration::from_millis(idle_ms),
                idle_from_last: true,
                connect_timeout: Duration::from_secs(3),
            };
            let got = self.rt.block_on(r.tcp(&o));
            match self.raw_outcome(st, got) {
                Some(t) if t.connect == "connected" => (true, t.recv, t.end.gvisor()),
                Some(t) => (false, Vec::new(), t.connect),
                // doTCP: the dial times out with no handshake.
                None => (false, Vec::new(), "no_answer"),
            }
        }

        fn new_lines(&mut self) -> Value {
            let all = log().0.lock().unwrap().clone();
            let text = String::from_utf8_lossy(&all[self.log_seen..]).into_owned();
            self.log_seen = all.len();
            self.raw_scan.extend_from_slice(text.as_bytes());
            let w = self.work.display().to_string();
            Value::Array(
                text.lines()
                    .map(|l| json!(strip_stamp(l).replace(&w, "<work>")))
                    .collect(),
            )
        }

        fn held_state(&mut self, wait: Duration) -> Value {
            let mut out = Map::new();
            for (n, h) in &mut self.held {
                let was = h.end;
                h.poll(wait);
                // run.py held_state: "open" while open, "immediate" when it
                // ended now, null when it ended before.
                let class = if h.end == "open" {
                    json!("open")
                } else if was == "open" {
                    h.cls = Some("immediate");
                    json!("immediate")
                } else {
                    Value::Null
                };
                out.insert(n.clone(), json!({"end": h.end, "class": class}));
            }
            Value::Object(out)
        }

        fn status_file(&self) -> PathBuf {
            self.work.join("data/status.json")
        }

        fn write_doc(&self, rel: &str, data: Option<Vec<u8>>) {
            let p = self.work.join(rel);
            match data {
                None => {
                    let _ = std::fs::remove_file(&p);
                }
                Some(b) => {
                    let tmp = p.with_file_name(format!(
                        ".{}.tmp",
                        p.file_name().unwrap().to_string_lossy()
                    ));
                    std::fs::write(&tmp, b).unwrap();
                    std::fs::rename(&tmp, &p).unwrap();
                }
            }
        }

        /// run.py Side.watch: the held connections' close classes, timed
        /// from now (tick: a re-check after a clock change, immediate
        /// counts as within_2s).
        fn watch(&mut self, names: &Value, max_s: f64, tick: bool) -> Value {
            let names: Vec<String> = names
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_str().unwrap().to_string())
                .collect();
            let mut out = Map::new();
            for n in &names {
                if !self.held.contains_key(n) {
                    out.insert(n.clone(), json!({"end": "missing", "class": "missing"}));
                }
            }
            let present: Vec<&String> = names
                .iter()
                .filter(|n| self.held.contains_key(*n))
                .collect();
            let t0 = Instant::now();
            let deadline = t0 + Duration::from_secs_f64(max_s);
            while Instant::now() < deadline && present.iter().any(|n| self.held[*n].end == "open") {
                for n in &present {
                    self.held
                        .get_mut(*n)
                        .unwrap()
                        .poll(Duration::from_millis(50));
                }
            }
            for n in present {
                let h = self.held.get_mut(n).unwrap();
                let cls = if h.end == "open" {
                    "open"
                } else if let Some(c) = h.cls {
                    c
                } else {
                    let since = h
                        .closed_at
                        .unwrap()
                        .saturating_duration_since(t0)
                        .as_secs_f64();
                    let mut c = if since < 0.1 {
                        "immediate"
                    } else if since < 3.2 {
                        "within_2s"
                    } else {
                        "at_5s"
                    };
                    if tick && c == "immediate" {
                        c = "within_2s";
                    }
                    h.cls = Some(c);
                    c
                };
                out.insert(
                    n.clone(),
                    json!({"end": h.end, "class": cls, "recv": hex::encode(&h.got)}),
                );
            }
            json!({"held": out})
        }

        fn act(&mut self, st: &Value) -> Value {
            let get = |k: &str| st.get(k).cloned().unwrap_or(Value::Null);
            match st["do"].as_str().unwrap() {
                "clock" => {
                    let mut out = json!({"clock": st_clock(st)});
                    if st.get("watch").is_some() {
                        let w = self.watch(&st["watch"], st["max_s"].as_f64().unwrap(), true);
                        out["held"] = w["held"].clone();
                    }
                    out
                }
                "vpn_doc" => {
                    let data = if get("doc_none") == json!(true) {
                        None
                    } else {
                        Some(bytes_of(st, "raw").expect("vpn_doc: raw bytes"))
                    };
                    self.write_doc("vpn-doc/vpn.json", data);
                    thread::sleep(WATCH_SETTLE);
                    json!({"held": self.held_state(Duration::from_millis(50))})
                }
                "edge" => {
                    let Dial { s, how, reset } = tcp_from(
                        addr(st["src"].as_str().unwrap()),
                        addr("wg_vpn"),
                        st["port"].as_u64().unwrap() as u16,
                    );
                    let Some(mut s) = s else {
                        return json!({"connect": how, "recv": "", "end": how});
                    };
                    let (got, end) = if reset {
                        reset_end(&mut s)
                    } else {
                        for ch in st["chunks"].as_array().unwrap() {
                            let pause = ch[1].as_u64().unwrap();
                            if pause > 0 {
                                thread::sleep(Duration::from_millis(pause));
                            }
                            let _ = s.write_all(&hex::decode(ch[0].as_str().unwrap()).unwrap());
                        }
                        if st["close_write"].as_bool() == Some(true) {
                            let _ = s.shutdown(Shutdown::Write);
                        }
                        read_until_end(
                            &mut s,
                            Duration::from_millis(st["wait_ms"].as_u64().unwrap()),
                        )
                    };
                    let out = json!({"connect": how, "recv": hex::encode(&got), "end": end});
                    if let Some(name) = st["hold"].as_str() {
                        self.held.insert(name.to_string(), Held::new(s, got, end));
                    }
                    out
                }
                "held_send" => {
                    let h = self.held.get_mut(st["hold"].as_str().unwrap()).unwrap();
                    if h.end == "open" {
                        let _ = h.s.write_all(&bytes_of(st, "hex").unwrap());
                    }
                    let before = h.got.len();
                    h.poll(Duration::from_millis(
                        st.get("wait_ms").and_then(Value::as_u64).unwrap_or(800),
                    ));
                    json!({"recv": hex::encode(&h.got[before..]), "end": h.end})
                }
                "held_watch" => self.watch(&st["names"], st["max_s"].as_f64().unwrap(), false),
                "held_close" => {
                    for n in st["names"].as_array().unwrap() {
                        self.held.remove(n.as_str().unwrap());
                    }
                    thread::sleep(Duration::from_millis(300));
                    json!({})
                }
                "status_port" => {
                    let Dial { s, how, reset } =
                        tcp_from(addr("nongw"), addr("wg_vpn"), STATUS_PORT);
                    let Some(mut s) = s else {
                        return json!({"connect": how});
                    };
                    let (got, end) = if reset {
                        reset_end(&mut s)
                    } else {
                        let req = bytes_of(st, "hex").unwrap();
                        if !req.is_empty() {
                            let _ = s.write_all(&req);
                        }
                        read_until_end(
                            &mut s,
                            Duration::from_millis(
                                st.get("wait_ms").and_then(Value::as_u64).unwrap_or(2000),
                            ),
                        )
                    };
                    let out = json!({"connect": how, "status": http_status(&got), "recv": hex::encode(norm_http(&got)), "end": end});
                    if let Some(name) = st["hold"].as_str() {
                        self.held.insert(name.to_string(), Held::new(s, got, end));
                    }
                    out
                }
                "sleep" => {
                    thread::sleep(Duration::from_secs_f64(st["s"].as_f64().unwrap()));
                    json!({})
                }
                "status" => {
                    let f = self.status_file();
                    let mtime = |f: &Path| std::fs::metadata(f).and_then(|m| m.modified()).ok();
                    let before = mtime(&f);
                    let deadline = Instant::now() + Duration::from_secs(12);
                    while Instant::now() < deadline && mtime(&f) == before {
                        thread::sleep(Duration::from_millis(100));
                    }
                    thread::sleep(Duration::from_millis(50));
                    json!({})
                }
                // run.py do_dns / do_people_http / do_people_edge.
                "dns" if st["proto"] == "udp" => {
                    let r = self.peers.get_mut(st["peer"].as_str().unwrap()).unwrap();
                    let q = bytes_of(st, "hex").unwrap();
                    let got = self.rt.block_on(r.udp(
                        std::net::IpAddr::V4(r.ip),
                        SocketAddr::V4(SocketAddrV4::new(PEOPLE_IP, 53)),
                        &q,
                        Duration::from_millis(1500),
                    ));
                    let replies = self.raw_outcome(st, got).map_or_else(Vec::new, |g| g.0);
                    let replies: Vec<String> = replies.iter().map(hex::encode).collect();
                    json!({"replies": replies, "error": null})
                }
                "dns" => {
                    let q = bytes_of(st, "hex").unwrap();
                    let mut data = (q.len() as u16).to_be_bytes().to_vec();
                    data.extend_from_slice(&q);
                    let (connected, got, end) = self.peer_tcp(st, 53, false, 1500, 250, &data);
                    json!({"connected": connected, "recv": hex::encode(got), "end": end})
                }
                "people_http" => {
                    let data = bytes_of(st, "hex").unwrap();
                    let (connected, got, end) = self.peer_tcp(st, 80, false, 1500, 300, &data);
                    json!({"connected": connected, "recv": hex::encode(norm_http(&got)), "end": end,
                           "status": http_status(&got)})
                }
                "people_edge" => {
                    let data = bytes_of(st, "hex").unwrap();
                    let (connected, got, end) = self.peer_tcp(st, 443, true, 2000, 0, &data);
                    json!({"connected": connected, "recv": hex::encode(got), "end": end})
                }
                other => panic!("diff_fixed: action {other} isn't replayed"),
            }
        }

        fn collect(&mut self, st: &Value, outcome: Value, families: bool) -> Value {
            let settle = match st["do"].as_str().unwrap() {
                "edge" | "people_edge" | "held_send" => Duration::from_millis(300),
                _ => Duration::from_millis(50),
            };
            let mut traefik = self.traefik.take(settle);
            if st["do"] == "people_edge" {
                // D3: the tunnel client's source port (its stack's
                // ephemeral one) by shape in the PROXY header.
                const SIG_HEX: &str = "0d0a0d0a000d0a515549540a";
                for t in traefik.as_array_mut().unwrap() {
                    let h = t["header"].as_str().unwrap().to_string();
                    if h.len() >= 56 && h.starts_with(SIG_HEX) {
                        t["header"] = json!(format!("{}xxxx{}", &h[..48], &h[52..]));
                    }
                }
            }
            let dns = self.dns.take();
            let raw = metrics_get();
            if let Some(r) = &raw {
                self.raw_scan.extend_from_slice(r);
            }
            let cur = parse_metrics(raw.as_deref());
            let is_status = st["do"] == "status";
            // run.py: the status build's gauges only on status steps,
            // against the last one (the start step leaves them out; the
            // first status step compares them from an empty base).
            let delta = if families {
                self.ticked_base = BTreeMap::new();
                Value::Object(
                    cur.iter()
                        .filter(|(k, _)| !is_tick_gauge(k))
                        .map(|(k, v)| (k.clone(), json!(v)))
                        .collect(),
                )
            } else {
                let mut d = metrics_delta(&self.prev, &cur);
                let m = d.as_object_mut().unwrap();
                m.retain(|k, _| !is_tick_gauge(k));
                if is_status {
                    let ticked = ticks(&cur);
                    if let Value::Object(t) = metrics_delta(&self.ticked_base, &ticked) {
                        m.extend(t);
                    }
                    self.ticked_base = ticked;
                }
                d
            };
            self.prev = cur;
            let mut logs = self.new_lines();
            if families {
                // run.py: the start lines compared as a set (D3).
                let mut v = logs.as_array().unwrap().clone();
                v.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                logs = Value::Array(v);
            }
            let status = if st["do"] == "status" {
                let b = std::fs::read(self.status_file()).unwrap_or_default();
                self.raw_scan.extend_from_slice(&b);
                match serde_json::from_slice::<Value>(&b) {
                    Ok(v) => norm_status(&v, ""),
                    Err(_) => json!({"unreadable": "JSONDecodeError"}),
                }
            } else {
                Value::Null
            };
            json!({"outcome": outcome, "traefik_bytes": traefik, "preamble": [], "agent": [], "dns_bytes": dns,
                   "metrics_delta": delta, "status_json": status, "logs": logs})
        }
    }

    fn st_clock(st: &Value) -> String {
        st["_clock"].as_str().unwrap().to_string()
    }

    fn env_for(profile: &str, work: &Path, extra: &Value) -> BTreeMap<String, String> {
        let p = |r: &str| work.join(r).display().to_string();
        let mut e: BTreeMap<String, String> = [
            ("WG_VPN_FILE", p("vpn-doc/vpn.json")),
            ("WG_STATUS_FILE", p("data/status.json")),
            ("WG_PEOPLE_KEY", p("keys/people.key")),
            ("WG_PEOPLE", "off".into()),
            ("WG_PORT", "51820".into()),
            ("WG_SUBNET", "10.213.0.0/22".into()),
            ("WG_VPN_ADDR", addr("wg_vpn").to_string()),
            ("WG_EDGE_ADDR", addr("wg_edge").to_string()),
            ("WG_TRAEFIK", format!("{}:{TRAEFIK_PORT}", addr("traefik"))),
            ("WG_DNS_UPSTREAM", addr("dns").to_string()),
            ("WG_DOMAIN", "portcullis.test".into()),
            ("WG_MODE", "apps".into()),
            (
                "WG_METRICS",
                format!("{}:{METRICS_PORT}", addr("wg_metrics")),
            ),
            ("WG_CORE_SUBNETS", CORE_SUBNETS.into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        if profile == "people" {
            e.insert("WG_PEOPLE".into(), "on".into());
        }
        if profile == "pod" {
            e.insert("WG_ADDR_MODE".into(), "pod".into());
            e.insert("WG_EDGE_ADDR".into(), addr("wg_vpn").to_string());
            e.insert(
                "WG_STATUS_LISTEN".into(),
                format!("{}:{STATUS_PORT}", addr("wg_vpn")),
            );
        }
        if let Some(m) = extra.as_object() {
            for (k, v) in m {
                e.insert(k.clone(), v.as_str().unwrap().to_string());
            }
        }
        e
    }

    fn compare(scen: &str, step: &str, want: &Value, got: &Value, fails: &mut Vec<String>) {
        for c in [
            "outcome",
            "traefik_bytes",
            "preamble",
            "agent",
            "dns_bytes",
            "metrics_delta",
            "status_json",
            "logs",
        ] {
            if want[c] != got[c] {
                fails.push(format!(
                    "{scen} / {step}: {c}: recorded {} replayed {}",
                    want[c], got[c]
                ));
            }
        }
    }

    fn replay_scenario(
        meta: &Value,
        steps: &[&Value],
        traefik: &Arc<Traefik>,
        dns: &Dns,
        fails: &mut Vec<String>,
    ) {
        let name = meta["name"].as_str().unwrap();
        let profile = meta["profile"].as_str().unwrap();
        let work =
            std::env::temp_dir().join(format!("wg-diff-fixed-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        for d in ["vpn-doc", "link-doc", "data", "keys"] {
            std::fs::create_dir_all(work.join(d)).unwrap();
        }
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(work.join("data"), std::fs::Permissions::from_mode(0o750))
                .unwrap();
        }
        std::fs::write(
            work.join("keys/people.key"),
            gocompat_b64(&secret(1, 32)) + "\n",
        )
        .unwrap();
        if let Some(v) = doc_bytes(&meta["vpn"]) {
            std::fs::write(work.join("vpn-doc/vpn.json"), v).unwrap();
        }
        let start_clock = steps[0]["clock"].as_str().unwrap();
        let clock = Arc::new(Mutex::new(at(start_clock)));
        let (c1, c2) = (clock.clone(), clock.clone());
        let hooks = Hooks {
            now: Arc::new(move || *c1.lock().unwrap()),
            status_every: wg::status::INTERVAL,
            watch_every: serve::WATCH_EVERY,
            watch_now: Arc::new(move || *c2.lock().unwrap()),
        };
        let env = env_for(profile, &work, &meta["env"]);
        let cfg = wg::config::load(&|k: &str| env.get(k).cloned()).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let _ = log();
        let mut side = Side {
            work: work.clone(),
            clock: clock.clone(),
            held: BTreeMap::new(),
            prev: BTreeMap::new(),
            ticked_base: BTreeMap::new(),
            log_seen: log().0.lock().unwrap().len(),
            traefik: traefik.clone(),
            dns: dns.clone(),
            raw_scan: Vec::new(),
            peers: BTreeMap::new(),
            shook: std::collections::BTreeSet::new(),
            rt: rt.handle().clone(),
        };
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        // cli.rs serve_until_signal's shape: both inside the runtime.
        let handle = {
            let _in_rt = rt.enter();
            let state = serve::start_state(cfg, hooks).unwrap();
            serve::serve_with(
                state,
                Listeners {
                    shutdown: Box::pin(async move {
                        let _ = rx.await;
                    }),
                    metrics: None,
                },
            )
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while !side.status_file().exists() {
            assert!(
                Instant::now() < deadline,
                "{name}: no status.json within 30 s"
            );
            thread::sleep(Duration::from_millis(50));
        }
        thread::sleep(Duration::from_secs(1));
        if metrics_get().is_none() {
            thread::sleep(Duration::from_secs(2));
        }
        // What the record says of each peer's start handshake (`shook`:
        // the peers it answered). Every peer is in it; one started
        // without a handshake (no_handshake) is recorded as not tried.
        let recorded = steps
            .iter()
            .find(|r| r["action"]["do"] == "start")
            .map(|r| r["rust"]["outcome"]["peers"].clone())
            .unwrap_or(Value::Null);
        for p in meta["peers"].as_array().into_iter().flatten() {
            let n = p["name"].as_str().unwrap();
            let hs = recorded.get(n).unwrap_or_else(|| {
                panic!("diff_fixed: {name}: the start step records no handshake for {n}")
            });
            if p["no_handshake"] == true {
                assert!(
                    hs.is_null(),
                    "diff_fixed: {name}: {n} has no_handshake but a recorded start handshake {hs}"
                );
            }
            if *hs == true {
                side.shook.insert(n.to_string());
            }
        }
        // run.py Side.start: the peers, then the metrics base.
        let mut started = Map::new();
        for p in meta["peers"].as_array().into_iter().flatten() {
            let hs = side.start_peer(p);
            started.insert(p["name"].as_str().unwrap().to_string(), hs);
        }
        side.prev = parse_metrics(metrics_get().as_deref());
        for rec in steps {
            let step = rec["step"].as_str().unwrap();
            let act = &rec["action"];
            *side.clock.lock().unwrap() = at(rec["clock"].as_str().unwrap());
            let got = match act["do"].as_str().unwrap() {
                "start" => side.collect(act, json!({"peers": started}), true),
                "stop" => break,
                _ => {
                    let mut a = act.clone();
                    a["_clock"] = rec["clock"].clone();
                    let outcome = side.act(&a);
                    side.collect(act, outcome, false)
                }
            };
            compare(name, step, &rec["rust"], &got, fails);
        }
        side.peers.clear();
        let _ = tx.send(());
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(20), handle)
                .await
                .expect("serve ends")
                .unwrap();
        });
        thread::sleep(Duration::from_millis(200));
        let last = steps.last().unwrap();
        if last["action"]["do"] == "stop" {
            let traefik_rest = side.traefik.take(Duration::from_millis(100));
            let got = json!({"outcome": {"exit": 0}, "traefik_bytes": traefik_rest, "preamble": [], "agent": [],
                             "dns_bytes": side.dns.take(), "metrics_delta": {}, "status_json": null,
                             "logs": side.new_lines()});
            compare(name, "stop", &last["rust"], &got, fails);
        }
        if let Ok(b) = std::fs::read(side.status_file()) {
            side.raw_scan.extend_from_slice(&b);
        }
        for f in scan_forms()
            .into_iter()
            .chain(key_der_forms(&work.join("keys")))
        {
            assert!(
                !side.raw_scan.windows(f.len()).any(|w| w == f.as_slice()),
                "{name}: a secret (raw, hex or base64) in the log, /metrics or status.json"
            );
        }
        for l in key_lines(&work.join("keys")) {
            assert!(
                !side.raw_scan.windows(l.len()).any(|w| w == l.as_slice()),
                "{name}: a line of a key file in the log, /metrics or status.json"
            );
        }
        drop(rt);
        let _ = std::fs::remove_dir_all(&work);
    }

    fn gocompat_b64(b: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for ch in b.chunks(3) {
            let n = (u32::from(ch[0]) << 16)
                | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
                | u32::from(*ch.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= ch.len() {
                    out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// A failed run's export is no expectation (run.py writes none then;
    /// this refuses one anyway), and the committed one is the pinned run.
    fn check_export(export: &Value, raw: &[u8]) {
        let counts = &export["counts"];
        assert_eq!(
            counts["failures"].as_u64(),
            Some(0),
            "diff_fixed: the export is from a run with failures ({})",
            counts
        );
        assert_eq!(
            counts["critical"].as_u64(),
            Some(0),
            "diff_fixed: the export is from a run with a CRITICAL ({})",
            counts
        );
        if let Some(id) = super::EXPECTED_RUN_ID {
            assert_eq!(
                export["run_id"].as_str(),
                Some(id),
                "diff_fixed: export run id"
            );
        }
        if let Some(want) = super::EXPECTED_COUNTS {
            for (k, n) in want {
                assert_eq!(counts[k].as_u64(), Some(n), "diff_fixed: export counts.{k}");
            }
        }
        if let Some(want) = super::EXPECTED_SHA256 {
            use sha2::Digest;
            assert_eq!(
                hex::encode(sha2::Sha256::digest(raw)),
                want,
                "diff_fixed: export sha256"
            );
        }
    }

    /// generators.secret_forms: raw, hex (both cases), base64 / base64url
    /// at the three alignments (the part no neighbouring byte touches).
    fn secret_forms(b: &[u8]) -> Vec<Vec<u8>> {
        let mut forms = vec![
            b.to_vec(),
            hex::encode(b).into_bytes(),
            hex::encode_upper(b).into_bytes(),
        ];
        for pad in 0..3 {
            let mut padded = vec![0u8; pad];
            padded.extend_from_slice(b);
            let enc = gocompat_b64(&padded).into_bytes();
            let skip = (pad * 8).div_ceil(6);
            let len = (b.len() * 8) / 6 - 1;
            let core: Vec<u8> = enc.iter().skip(skip).take(len).copied().collect();
            if core.len() >= 8 {
                let url: Vec<u8> = core
                    .iter()
                    .map(|&c| match c {
                        b'+' => b'-',
                        b'/' => b'_',
                        c => c,
                    })
                    .collect();
                forms.push(core);
                forms.push(url);
            }
        }
        forms
    }

    /// run.py pem_lines over every `*.key` the replay gives wg (its keys
    /// dir; the TLS keys run.py scans are the link profile's, which isn't
    /// replayed, so any a replayed profile gets is scanned the same way):
    /// each non-armour line of 16 characters or more.
    fn key_lines(dir: &Path) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(dir) else {
            return out;
        };
        let mut files: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "key"))
            .collect();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap_or_default();
            for l in text.lines() {
                if l.len() >= 16 && !l.starts_with("-----") {
                    out.push(l.as_bytes().to_vec());
                }
            }
        }
        out
    }

    /// generators.clamp: a WireGuard key as X25519 uses it (RFC 7748).
    fn clamp(b: &[u8]) -> Vec<u8> {
        let mut k = b.to_vec();
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        k
    }

    /// generators.marker_forms + key_forms (final review C-I3): the
    /// marker and its tail past byte 0, each secret, and for a 32-byte
    /// WireGuard key its clamped scalar and the bytes clamping never
    /// touches (1..30).
    fn scan_forms() -> Vec<Vec<u8>> {
        let mut out = secret_forms(b"RDSECRET");
        out.extend(secret_forms(b"DSECRET"));
        for s in secrets() {
            out.extend(secret_forms(&s));
            if s.len() == 32 {
                out.extend(secret_forms(&clamp(&s)));
                out.extend(secret_forms(&s[1..31]));
            }
        }
        out
    }

    /// generators._der_octets: every OCTET STRING's contents, at any depth.
    fn der_octets(d: &[u8], out: &mut Vec<Vec<u8>>) {
        let mut i = 0;
        while i + 1 < d.len() {
            let tag = d[i];
            let first = d[i + 1];
            let (n, j) = if first < 0x80 {
                (first as usize, i + 2)
            } else {
                let k = (first & 0x7f) as usize;
                if k > 4 || i + 2 + k > d.len() {
                    return;
                }
                let n = d[i + 2..i + 2 + k]
                    .iter()
                    .fold(0usize, |a, &b| (a << 8) | b as usize);
                (n, i + 2 + k)
            };
            let body = &d[j..(j + n).min(d.len())];
            if tag == 0x04 {
                out.push(body.to_vec());
                der_octets(body, out);
            } else if tag & 0x20 != 0 {
                der_octets(body, out);
            }
            i = j + n;
        }
    }

    /// generators.MIN_KEY_DER.
    const MIN_KEY_DER: usize = 32;

    /// generators.tls_key_secrets over every `*.key` of dir: each PEM
    /// block's DER, its OCTET STRINGs of 16 bytes or more (PKCS#8's SEC1
    /// key, the raw scalar), in every secret form.
    fn key_der_forms(dir: &Path) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(dir) else {
            return out;
        };
        for e in rd.filter_map(Result::ok) {
            let p = e.path();
            if p.extension().is_none_or(|x| x != "key") {
                continue;
            }
            let text = std::fs::read(&p).unwrap_or_default();
            let mut rest: &[u8] = &text;
            while let Some((b, r)) = gocompat::pem::decode(rest) {
                rest = r;
                // generators.MIN_KEY_DER: only a DER SEQUENCE of a key's
                // size is a key (a fixture's placeholder isn't).
                if b.bytes.len() < MIN_KEY_DER || b.bytes.first() != Some(&0x30) {
                    continue;
                }
                let mut parts = vec![b.bytes.clone()];
                der_octets(&b.bytes, &mut parts);
                for s in parts.iter().filter(|s| s.len() >= 16) {
                    out.extend(secret_forms(s));
                }
            }
        }
        out
    }

    #[test]
    fn the_scan_finds_a_clamped_key_and_a_tls_key() {
        let forms = scan_forms();
        let k = clamp(&secret(1, 32));
        assert!(k.starts_with(b"PDSECRET"));
        let hit = |blob: &[u8], forms: &[Vec<u8>]| {
            forms
                .iter()
                .any(|f| blob.windows(f.len()).any(|w| w == f.as_slice()))
        };
        for leak in [
            k.clone(),
            hex::encode(&k).into_bytes(),
            gocompat_b64(&k).into_bytes(),
            gocompat_b64(&b"xy".iter().chain(&k).copied().collect::<Vec<_>>())
                .replace('+', "-")
                .replace('/', "_")
                .into_bytes(),
        ] {
            assert!(hit(&leak, &forms), "{}", String::from_utf8_lossy(&leak));
        }
        let d: Vec<u8> = (0x40..0x60).collect();
        let mut sec1 = vec![0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20];
        sec1.extend_from_slice(&d);
        let dir = std::env::temp_dir().join(format!("diff-fixed-keys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("w1.key"),
            format!(
                "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
                gocompat_b64(&sec1)
            ),
        )
        .unwrap();
        // A fixture's placeholder block ("fake") is no key: no form of it.
        std::fs::write(
            dir.join("w2.key"),
            "-----BEGIN X-----\nZmFrZQ==\n-----END X-----\n",
        )
        .unwrap();
        let tls = key_der_forms(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !hit(b"fake_edge 66616b65", &tls),
            "a placeholder block is no key"
        );
        assert!(hit(hex::encode(&sec1).as_bytes(), &tls), "the DER in hex");
        assert!(hit(hex::encode(&d).as_bytes(), &tls), "the scalar in hex");
        assert!(hit(&d, &tls), "the raw scalar");
    }

    /// The profiles replayed here (the module doc).
    const REPLAYED_PROFILES: [&str; 3] = ["edge", "pod", "people"];

    pub fn replay(path: &Path, from: &str) {
        let export = load(path);
        assert_eq!(export["version"], 1, "export version");
        check_export(&export, &std::fs::read(path).unwrap());
        let steps = export["steps"].as_array().unwrap();
        let mut skipped = Vec::new();
        for meta in export["scenarios"].as_array().unwrap() {
            let name = meta["name"].as_str().unwrap();
            let p = meta["profile"].as_str().unwrap();
            if !REPLAYED_PROFILES.contains(&p) {
                skipped.push(format!("{name} ({p}: tunnel peers)"));
            }
        }
        assert_eq!(
            skipped,
            super::NOT_REPLAYED,
            "diff_fixed: the scenarios not replayed"
        );
        // What the replay drives (final review 2 B-M4), checked on the
        // export itself so it holds where the replay is skipped too: the
        // totals, and a stop only as its scenario's last step (the loop
        // ends at it: a step after it would count uncompared).
        let (mut planned, mut planned_steps) = (0, 0);
        for meta in export["scenarios"].as_array().unwrap() {
            if !REPLAYED_PROFILES.contains(&meta["profile"].as_str().unwrap()) {
                continue;
            }
            let name = meta["name"].as_str().unwrap();
            let mine: Vec<&Value> = steps.iter().filter(|s| s["scenario"] == name).collect();
            for (i, s) in mine.iter().enumerate() {
                if s["action"]["do"] == "stop" {
                    assert_eq!(
                        i + 1,
                        mine.len(),
                        "diff_fixed: {name}: a stop at step {i} of {}, not the last",
                        mine.len()
                    );
                }
            }
            planned += 1;
            planned_steps += mine.len();
        }
        assert_eq!(
            (planned, planned_steps),
            super::REPLAYED,
            "diff_fixed: the scenarios / steps replayed"
        );
        let missing: Vec<String> = ALL
            .iter()
            .filter(|a| std::net::TcpListener::bind((addr(a), 0)).is_err())
            .map(|a| format!("{a} ({})", addr(a)))
            .collect();
        if !missing.is_empty() {
            assert!(
                !std::env::var("WG_REPLAY_REQUIRE").is_ok_and(|v| v == "1"),
                "diff_fixed: WG_REPLAY_REQUIRE=1 but these harness addresses aren't local: {} (wg-rust.sh replay adds them to lo)",
                missing.join(", ")
            );
            println!(
                "diff_fixed: SKIP the replay, export checked ({from}); the harness addresses aren't local: {}",
                missing.join(", ")
            );
            return;
        }
        let traefik = Arc::new(Traefik::start());
        let dns = Dns::start(&format!("{}:53", addr("dns"))).expect(
            "diff_fixed: the fake DNS upstream's 172.30.99.53:53 (port 53: ip_unprivileged_port_start, wg-rust.sh replay lowers it)",
        );
        let mut fails = Vec::new();
        let (mut replayed, mut nsteps) = (0, 0);
        for meta in export["scenarios"].as_array().unwrap() {
            let name = meta["name"].as_str().unwrap();
            let mine: Vec<&Value> = steps.iter().filter(|s| s["scenario"] == name).collect();
            if REPLAYED_PROFILES.contains(&meta["profile"].as_str().unwrap()) {
                replay_scenario(meta, &mine, &traefik, &dns, &mut fails);
                replayed += 1;
                nsteps += mine.len();
            }
        }
        assert!(
            replayed > 0,
            "diff_fixed: the export has no edge / pod / people scenario to replay"
        );
        assert_eq!(
            (replayed, nsteps),
            super::REPLAYED,
            "diff_fixed: the scenarios / steps driven"
        );
        for f in &fails {
            println!("diff_fixed: FAIL {f}");
        }
        assert!(
            fails.is_empty(),
            "diff_fixed: {} differences from the export",
            fails.len()
        );
        println!(
            "diff_fixed: PASS, {replayed} scenarios / {nsteps} steps replayed from {from} (run {}); not replayed: {}",
            export["run_id"].as_str().unwrap_or("?"),
            if skipped.is_empty() { "none".to_string() } else { skipped.join(", ") }
        );
    }
}
