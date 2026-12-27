//! The protocol replay's last green run, replayed against the Rust wg with
//! `tests/e2e/vpn-client` (plan 2026-12-23-rust-wg Tasks 20 and 23; design
//! "After Go is deleted: fixed-vector replay"). `tests/wg_replay/run.py
//! --export` (CI wg-replay, deleted with the Go wg) wrote every case it ran
//! against the Go and the Rust wg through independent clients
//! (vpn-client, wireguard-go peers, kernel WireGuard): the case (its
//! clients by key index, its steps), the starting documents built at a
//! fixed epoch, and each step's normalised Go and Rust outcomes. The
//! committed export is CI run 52069943079's (`tests/vectors/
//! replay_tunnel.json`, pinned below by run id, counts and sha256).
//!
//! This test refuses an export with a failure or a CRITICAL, then (Unix,
//! with the harness addresses local: CI wg-rust's `wg-rust.sh replay`
//! adds them to lo) does two in-process replays, each case on a fresh
//! Rust wg (`serve::start_state` + `serve_with`, the clock at the export's
//! epoch, run.py's environment) with run.py's fake Traefik (vpnsecure
//! 172.31.254.66:8443) and fake DNS upstream (172.30.99.53:53,
//! `tests/support/fake_dns.rs`):
//!
//! - **The steps** (`WG_VPN_CLIENT`, the `tests/e2e/vpn-client` binary).
//!   Every `people` case is replayed in its recorded order; per driven
//!   step the outcome, the fake Traefik's records (source, PROXY header
//!   with the source port by shape, first bytes) and the upstream's
//!   queries (id masked) must equal Go's recorded ones (Rust's recorded
//!   ones where run.py classed the step with a pinned transport class of
//!   `tests/vectors/accepted/replay.json`; no driven step has one). `plan`
//!   says which steps are driven, by run.py's client kinds:
//!   - vpn-client's steps (`handshake`, `probe`, `dns`) by vpn-client, an
//!     independent WireGuard implementation (wireguard-go + gVisor); every
//!     `handshake` step too, the kernel client's and the wireguard-go
//!     peer's keys included (the outcome is whether wg answers that key's
//!     initiation, whichever client sends it). A recorded `false` must be
//!     vpn-client's own "no handshake within" (exit 3), a `true` exit 0:
//!     a client failure never passes for wg's silence.
//!   - The kernel client's and the wireguard-go peer's steps (long-lived
//!     devices) on raw packets through the Rust test client's tunnel
//!     (`tests/support/rawip.rs`, emulating kernel_wg.py's sockets and the
//!     wg_diff peer's gVisor reads; the device's own noise crate, a
//!     cross-check rather than an independent client): their `udp`
//!     (IPv6 included) and `tcp` steps (not the MSS reads), the kernel
//!     client's `probe`s (TCP connects, UDP datagrams, ICMP echo) and
//!     `route_src`, from the client's address or a spoofed one (all of
//!     `allowed_ip_spoofing`). After a positive handshake step that
//!     client's raw device handshakes too (the kernel client's device
//!     stays up between steps).
//!   - `doc` (the case's next vpn.json, built at the replay's clock as
//!     run.py builds it at its own) and `sleep`.
//!
//!   Checked structurally only (records held by `check_export`): `bulk`,
//!   `hold`, `held`, `hs_time`, the MSS reads (`tcp` with `mss`), `reset`,
//!   `roam`, `readdr` and `flood` (the deleted kernel client's own device
//!   state and network namespace, the wireguard-go peer's bulk stream, the
//!   flood's load), every later step of a client after its `reset` /
//!   `roam` / `readdr` and of every client after a `flood` (the state
//!   those left isn't replayed), and the `link` profile's cases (the
//!   worker listeners and link.json's TLS identities). `REPLAYED` /
//!   `STRUCTURAL` pin the split.
//! - **The Rust test client** (`tests/support/client.rs`): each people
//!   case's leading handshake steps, Go's recorded answer per key.
//!
//! The export: `WG_REPLAY_TUNNEL` (CI wg-replay: this run's, set only by
//! .github/ci/wg-replay.sh; the pins aren't checked then), else the
//! committed one. `WG_REPLAY_REQUIRE=1` (wg-rust's replay stage) makes a
//! missing address or `WG_VPN_CLIENT` a failure; without it the replay
//! says so and only the export is checked.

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

#[cfg(unix)]
#[path = "support/fake_dns.rs"]
mod fake_dns;
#[cfg(unix)]
#[path = "support/people.rs"]
mod people;
#[cfg(unix)]
#[path = "support/rawip.rs"]
mod rawip;
#[cfg(unix)]
#[path = "support/client.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use serde_json::Value;

/// The committed export.
const EXPORT: &str = "tests/vectors/replay_tunnel.json";
/// The export format run.py writes.
const VERSION: u64 = 1;

/// The committed export's pins (Task 23): CI run 52069943079 (head
/// 78b7004d, jobs wg-replay / wg-diff / wg-rust green), the counts and
/// the sha256 of the file's bytes.
const EXPECTED_RUN_ID: &str = "52069943079";
const EXPECTED_SHA256: &str = "61a4d0eef421ade76274d4405165eeb078f580ad42e2a9f87e1e43c7a2de6bb5";
const EXPECTED_COUNTS: [(&str, u64); 6] = [
    ("cases", 12),
    ("steps", 159),
    ("equal", 149),
    ("transport", 10),
    ("failures", 0),
    ("critical", 0),
];
/// The committed export's split (`plan`, checked on every run): the
/// steps the replay drives (101 of the people cases' 128) and the ones
/// checked structurally only: the people cases' 27 (kernel: hs_time 5,
/// tcp 7 — the 3 MSS reads, 4 after a readdr / roam / flood —, reset 2,
/// roam 2, hold 2, bulk 2, readdr 1, probe 1 after a roam; wireguard-go
/// peer bulk 2; held 2, flood 1) and the link cases' 31.
const REPLAYED: usize = 101;
const STRUCTURAL: usize = 58;

#[test]
fn replay_tunnel() {
    let (path, committed) = match std::env::var("WG_REPLAY_TUNNEL") {
        Ok(p) if !p.is_empty() => (std::path::PathBuf::from(p), false),
        _ => (
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(EXPORT),
            true,
        ),
    };
    let bytes = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "replay_tunnel: {}: {e} (the committed export is a fixed expectation)",
            path.display()
        )
    });
    let export: Value = serde_json::from_slice(&bytes).unwrap();
    if committed {
        check_pins(&export, &bytes);
    }
    check_export(&export);
    let (replayed, structural) = split(&export);
    let nstructural: usize = structural.values().sum();
    println!(
        "replay_tunnel: the split: {replayed} steps driven, {nstructural} structural only ({})",
        labels(&structural)
    );
    if committed {
        assert_eq!(
            (replayed, nstructural),
            (REPLAYED, STRUCTURAL),
            "replay_tunnel: the committed export's split (driven, structural)"
        );
    }
    // Every driven step's fields parse and its preconditions hold, before
    // anything starts (on every platform, so not first found on Linux).
    let errors = driven_field_errors(&export);
    assert!(
        errors.is_empty(),
        "replay_tunnel: driven steps the replay can't drive: {errors:#?}"
    );
    #[cfg(unix)]
    unix::replay(&export, committed);
    #[cfg(not(unix))]
    println!("replay_tunnel: export checked; the in-process replay needs Unix");
}

/// The committed export is the pinned run, byte for byte.
fn check_pins(export: &Value, bytes: &[u8]) {
    use sha2::Digest;
    assert_eq!(
        hex::encode(sha2::Sha256::digest(bytes)),
        EXPECTED_SHA256,
        "replay_tunnel: export sha256"
    );
    assert_eq!(
        export["run_id"].as_str(),
        Some(EXPECTED_RUN_ID),
        "replay_tunnel: export run id"
    );
    for (k, n) in EXPECTED_COUNTS {
        assert_eq!(
            export["counts"][k].as_u64(),
            Some(n),
            "replay_tunnel: export counts.{k}"
        );
    }
}

/// An export the replay accepts: this format, no failure, no CRITICAL,
/// at least one case, every case's steps with both sides' outcomes.
fn check_export(export: &Value) {
    assert_eq!(export["version"].as_u64(), Some(VERSION), "export version");
    let counts = &export["counts"];
    assert_eq!(
        counts["failures"].as_u64(),
        Some(0),
        "an export with failures"
    );
    assert_eq!(
        counts["critical"].as_u64(),
        Some(0),
        "an export with a CRITICAL"
    );
    let cases = export["cases"].as_array().expect("cases");
    assert!(!cases.is_empty(), "an export with no case");
    let mut steps = 0;
    for c in cases {
        let name = c["case"]["name"].as_str().unwrap();
        let recs = c["steps"].as_array().unwrap();
        let defs = c["case"]["steps"].as_array().unwrap();
        assert_eq!(recs.len(), defs.len(), "{name}: a step without its record");
        for (s, d) in recs.iter().zip(defs) {
            assert_eq!(s["step"], d["name"], "{name}: the records' order");
            assert!(
                s["go"]["outcome"].is_object(),
                "{name}: a step without Go's outcome"
            );
            assert!(
                s["rust"]["outcome"].is_object(),
                "{name}: a step without Rust's outcome"
            );
            // "equal", or the transport class of a pin
            // (tests/vectors/accepted/replay.json).
            let class = s["class"].as_str().unwrap();
            assert!(
                class == "equal" || accepted_classes().iter().any(|c| c == class),
                "{name}: a {class} step"
            );
            steps += 1;
        }
    }
    assert_eq!(counts["steps"].as_u64(), Some(steps), "the counted steps");
}

/// The transport classes the replay's pins accept.
fn accepted_classes() -> Vec<String> {
    let p =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/accepted/replay.json");
    let v: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    v["pins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["class"].as_str().unwrap().to_string())
        .collect()
}

/// A case's client kinds by name (run.py's "vpnclient", "kernel",
/// "wgpeer").
fn kinds(case: &Value) -> BTreeMap<&str, &str> {
    case["clients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["name"].as_str().unwrap(), x["kind"].as_str().unwrap()))
        .collect()
}

/// A step's client kind ("-": no client).
fn kind_of<'a>(kinds: &BTreeMap<&str, &'a str>, st: &Value) -> &'a str {
    st["client"].as_str().map_or("-", |n| kinds[n])
}

/// Whether the replay drives each step of a case (the module doc's
/// rules): vpn-client's steps and every handshake by vpn-client, the
/// kernel client's and the wireguard-go peer's udp / tcp (no MSS read),
/// the kernel's probe / route_src on raw packets, doc and sleep; a
/// client's steps after its reset / roam / readdr and every client's
/// after a flood are left structural, as are the link profile's cases.
fn plan(c: &Value) -> Vec<bool> {
    let case = &c["case"];
    let steps = case["steps"].as_array().unwrap();
    if case["profile"].as_str() != Some("people") {
        return vec![false; steps.len()];
    }
    let kinds = kinds(case);
    let (mut tainted, mut flooded) = (BTreeSet::new(), false);
    let mut out = Vec::new();
    for st in steps {
        let client = st["client"].as_str();
        let kind = kind_of(&kinds, st);
        let fresh = client.is_none_or(|n| !flooded && !tainted.contains(n));
        let raw = matches!(kind, "kernel" | "wgpeer") && fresh;
        out.push(match st["do"].as_str().unwrap() {
            "handshake" | "doc" | "sleep" => true,
            "probe" => kind == "vpnclient" || (kind == "kernel" && fresh),
            "dns" => kind == "vpnclient",
            "udp" => raw,
            "tcp" => raw && st.get("mss").is_none(),
            "route_src" => kind == "kernel" && fresh,
            "reset" | "roam" | "readdr" => {
                tainted.insert(client.unwrap());
                false
            }
            "flood" => {
                flooded = true;
                false
            }
            _ => false,
        });
    }
    out
}

/// The export's split: the steps driven, and the structural ones by
/// "<do> (<kind>[, link case])".
fn split(export: &Value) -> (usize, BTreeMap<String, usize>) {
    let (mut replayed, mut structural) = (0, BTreeMap::new());
    for c in export["cases"].as_array().unwrap() {
        let case = &c["case"];
        let kinds = kinds(case);
        let link = case["profile"].as_str() != Some("people");
        for (st, driven) in case["steps"].as_array().unwrap().iter().zip(plan(c)) {
            if driven {
                replayed += 1;
                continue;
            }
            let kind = kind_of(&kinds, st);
            let label = if link {
                format!("{} ({kind}, link case)", st["do"].as_str().unwrap())
            } else {
                format!("{} ({kind})", st["do"].as_str().unwrap())
            };
            *structural.entry(label).or_default() += 1;
        }
    }
    (replayed, structural)
}

fn labels(structural: &BTreeMap<String, usize>) -> String {
    structural
        .iter()
        .map(|(k, n)| format!("{n} {k}"))
        .collect::<Vec<_>>()
        .join(", ")
}

// --- the driven steps' fields, parsed before anything runs -------------

/// Python truthiness of a JSON value.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// scenarios.client_allowed_ips for a people client.
fn allowed_ips(c: &Value) -> Vec<String> {
    if let Some(a) = c["allowed_ips"].as_array() {
        return a
            .iter()
            .map(|x| x.as_str().unwrap_or("").to_string())
            .collect();
    }
    let mut out = vec!["10.213.0.0/22".to_string()];
    if c.get("ipv6").is_some_and(|v| !v.is_null()) {
        out.push("fd00:213::/64".into());
    }
    out
}

/// An AllowedIPs prefix.
fn prefix(p: &str) -> Result<(IpAddr, u32), String> {
    let bad = || format!("allowed_ips {p:?} doesn't parse");
    let (net, bits) = p.split_once('/').ok_or_else(bad)?;
    let net: IpAddr = net.parse().map_err(|_| bad())?;
    let bits: u32 = bits.parse().map_err(|_| bad())?;
    let max = if net.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return Err(bad());
    }
    Ok((net, bits))
}

/// Whether `ip` is in one of the client's AllowedIPs (its kernel's
/// routes: outside them nothing is sent). A prefix that doesn't parse
/// routes nothing (`driven_field_errors` refuses it first).
fn routed(c: &Value, ip: IpAddr) -> bool {
    allowed_ips(c).iter().any(|p| match (ip, prefix(p)) {
        (IpAddr::V4(a), Ok((IpAddr::V4(n), bits))) => {
            let m = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), Ok((IpAddr::V6(n), bits))) => {
            let m = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    })
}

/// kernel_wg.py parse_ports.
fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let bad = || format!("ports {spec:?}: {part:?} doesn't parse");
        let lo: u16 = lo.parse().map_err(|_| bad())?;
        let hi: u16 = hi.parse().map_err(|_| bad())?;
        if lo > hi {
            return Err(bad());
        }
        out.extend(lo..=hi);
    }
    Ok(out)
}

fn text<'a>(st: &'a Value, k: &str) -> Result<&'a str, String> {
    st[k]
        .as_str()
        .ok_or_else(|| format!("{k}: missing or not a string ({})", st[k]))
}

fn parsed<T: FromStr>(st: &Value, k: &str) -> Result<T, String> {
    let s = text(st, k)?;
    s.parse()
        .map_err(|_| format!("{k}: {s:?} doesn't parse as {}", std::any::type_name::<T>()))
}

fn parsed_opt<T: FromStr>(st: &Value, k: &str) -> Result<Option<T>, String> {
    match st.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => parsed(st, k).map(Some),
    }
}

fn hex_of(st: &Value, k: &str, required: bool) -> Result<Vec<u8>, String> {
    match st.get(k) {
        None | Some(Value::Null) if !required => Ok(Vec::new()),
        _ => hex::decode(text(st, k)?).map_err(|e| format!("{k}: not hex ({e})")),
    }
}

fn ms(st: &Value, k: &str, default: u64) -> Result<Duration, String> {
    match st.get(k) {
        None | Some(Value::Null) => Ok(Duration::from_millis(default)),
        Some(v) => v
            .as_u64()
            .map(Duration::from_millis)
            .ok_or_else(|| format!("{k}: {v} isn't a whole number of milliseconds")),
    }
}

/// A bound source must be of the destination's family.
fn same_family(dst: IpAddr, bound: Option<IpAddr>) -> Result<(), String> {
    match bound {
        Some(b) if b.is_ipv4() != dst.is_ipv4() => {
            Err(format!("src {b} and dst {dst} are of different families"))
        }
        _ => Ok(()),
    }
}

/// A raw-packet step's fields (the kernel client's / wireguard-go peer's
/// udp, tcp, probe and route_src), parsed: whatever doesn't parse is an
/// error naming it before the replay starts, never a panic in the middle
/// of it (review r1 Critical 1: an IPv6 tcp target read as IPv4).
#[derive(Debug)]
enum RawArgs {
    RouteSrc {
        dst: Ipv4Addr,
        src: Ipv4Addr,
    },
    Udp {
        dst: SocketAddr,
        bound: Option<IpAddr>,
        payload: Vec<u8>,
        wait: Duration,
    },
    Tcp {
        dst: SocketAddr,
        bound: Option<IpAddr>,
        sport: Option<u16>,
        send: Vec<u8>,
        close_write: bool,
        wait: Duration,
        idle: Duration,
        http: bool,
    },
    /// kernel_wg.py's probes are IPv4 (an IPv6 target is refused here).
    Probe {
        dst: Ipv4Addr,
        bound: Option<Ipv4Addr>,
        tcp: Option<Vec<u16>>,
        udp: Option<Vec<u16>>,
        icmp: bool,
    },
}

fn raw_args(st: &Value) -> Result<RawArgs, String> {
    Ok(match text(st, "do")? {
        "route_src" => RawArgs::RouteSrc {
            dst: parsed(st, "dst")?,
            src: parsed(st, "src")?,
        },
        "udp" => {
            let dst: SocketAddr = parsed(st, "dst")?;
            let bound = parsed_opt(st, "src")?;
            same_family(dst.ip(), bound)?;
            RawArgs::Udp {
                dst,
                bound,
                payload: hex_of(st, "hex", true)?,
                wait: ms(st, "wait_ms", 1500)?,
            }
        }
        "tcp" => {
            let dst: SocketAddr = parsed(st, "dst")?;
            let bound = parsed_opt(st, "src")?;
            same_family(dst.ip(), bound)?;
            let sport = match st.get("sport") {
                None | Some(Value::Null) => None,
                Some(v) => Some(
                    v.as_u64()
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or_else(|| format!("sport: {v} isn't a port"))?,
                ),
            };
            RawArgs::Tcp {
                dst,
                bound,
                sport,
                send: hex_of(st, "send", false)?,
                close_write: truthy(st.get("close_write")),
                wait: ms(st, "wait_ms", 2000)?,
                idle: ms(st, "idle_ms", 0)?,
                http: truthy(st.get("http")),
            }
        }
        "probe" => {
            let dst: Ipv4Addr = parsed(st, "dst")
                .map_err(|e| format!("{e} (the raw probes are IPv4, as kernel_wg.py's)"))?;
            let tcp = match st.get("tcp") {
                None | Some(Value::Null) => None,
                Some(_) => Some(text(st, "tcp")?).filter(|s| !s.is_empty()),
            };
            let udp = match st.get("udp") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let a = v
                        .as_array()
                        .ok_or_else(|| format!("udp: {v} isn't a list"))?;
                    let ports = a
                        .iter()
                        .map(|p| {
                            p.as_u64()
                                .and_then(|p| u16::try_from(p).ok())
                                .ok_or_else(|| format!("udp: {p} isn't a port"))
                        })
                        .collect::<Result<Vec<u16>, String>>()?;
                    Some(ports).filter(|p| !p.is_empty())
                }
            };
            RawArgs::Probe {
                dst,
                bound: parsed_opt(st, "src")?,
                tcp: tcp.map(parse_ports).transpose()?,
                udp,
                icmp: truthy(st.get("icmp")),
            }
        }
        d => return Err(format!("{d} isn't a raw-packet step")),
    })
}

/// A people client's fields the replay reads (key, address, AllowedIPs).
fn client_errors(c: &Value) -> Result<(), String> {
    c["key"].as_u64().ok_or("key: not a number")?;
    parsed::<Ipv4Addr>(c, "ip")?;
    parsed_opt::<Ipv6Addr>(c, "ipv6")?;
    if c.get("allowed_ips").is_some_and(|v| !v.is_null()) {
        c["allowed_ips"]
            .as_array()
            .ok_or("allowed_ips: not a list")?
            .iter()
            .try_for_each(|p| prefix(p.as_str().unwrap_or("")).map(|_| ()))?;
    }
    Ok(())
}

/// Every driven step's fields through the replay's own parsers (on every
/// platform, `every_driven_step_parses`; and before a replay starts):
/// "<case>/<step>: <why>" for each that wouldn't parse or couldn't be
/// driven as planned. A raw step also needs its client's last handshake
/// before it recorded true by Go: its packet is then always sent (a raw
/// handshake failure is the replay's failure, never read as silence).
fn driven_field_errors(export: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for c in export["cases"].as_array().map_or(&[][..], Vec::as_slice) {
        let case = &c["case"];
        if case["profile"].as_str() != Some("people") {
            continue;
        }
        let name = case["name"].as_str().unwrap_or("?");
        let clients: BTreeMap<&str, &Value> = case["clients"]
            .as_array()
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(|x| Some((x["name"].as_str()?, x)))
            .collect();
        for (n, cl) in &clients {
            if let Err(e) = client_errors(cl) {
                out.push(format!("{name}: client {n}: {e}"));
            }
        }
        let defs = case["steps"].as_array().map_or(&[][..], Vec::as_slice);
        let recs = c["steps"].as_array().map_or(&[][..], Vec::as_slice);
        let mut shook: BTreeMap<&str, bool> = BTreeMap::new();
        for ((st, rec), driven) in defs.iter().zip(recs).zip(plan(c)) {
            let step = st["name"].as_str().unwrap_or("?");
            let client = st["client"].as_str();
            let cl = client.and_then(|n| clients.get(n).copied());
            let kind = cl.and_then(|c| c["kind"].as_str()).unwrap_or("-");
            let what = st["do"].as_str().unwrap_or("");
            if what == "handshake" {
                if let Some(n) = client {
                    shook.insert(n, rec["go"]["outcome"]["handshake"] == true);
                }
            }
            if !driven {
                continue;
            }
            let mut err = |e: String| out.push(format!("{name}/{step}: {e}"));
            if client.is_some() && cl.is_none() {
                err(format!("client {client:?} isn't one of the case's"));
                continue;
            }
            let check = match what {
                "doc" => vpn_spec(&st["vpn"]),
                "sleep" => st["s"]
                    .as_f64()
                    .map(|_| ())
                    .ok_or_else(|| s("s: not a number")),
                "handshake" => ms(st, "wait_ms", 10000).map(|_| ()),
                "probe" | "dns" if kind == "vpnclient" => vpn_args(st),
                "udp" | "tcp" | "probe" | "route_src" => {
                    raw_check(st, cl, client.is_some_and(|n| shook.get(n) == Some(&true)))
                }
                d => Err(format!("{d} ({kind}) is planned but has no driver")),
            };
            if let Err(e) = check {
                err(e);
            }
        }
    }
    out
}

fn s(x: &str) -> String {
    x.to_string()
}

/// A doc step's vpn.json spec, every field build_vpn reads
/// (generators.vpn_doc's input): `valid_for` seconds, peers `{device,
/// ip, key (a number or people / link), expires}`, providers `[id, edge
/// port, gateway ip, ranges, refreshed, stale after]`, devices `[ip,
/// provider, user, id, expires]`; the clock offsets are seconds or null.
fn vpn_spec(spec: &Value) -> Result<(), String> {
    let offset = |v: &Value, what: &str| -> Result<(), String> {
        if v.is_null() || v.as_i64().is_some() {
            Ok(())
        } else {
            Err(format!("vpn: {what}: {v} isn't seconds or null"))
        }
    };
    let list = |v: &Value, what: &str| -> Result<Vec<Value>, String> {
        match v {
            Value::Null => Ok(Vec::new()),
            Value::Array(a) => Ok(a.clone()),
            _ => Err(format!("vpn: {what} isn't a list")),
        }
    };
    let string = |v: &Value, what: &str| -> Result<(), String> {
        v.as_str()
            .map(|_| ())
            .ok_or_else(|| format!("vpn: {what}: {v} isn't a string"))
    };
    if !spec.is_object() {
        return Err(format!("vpn: {spec} isn't a spec"));
    }
    offset(&spec["valid_for"], "valid_for")?;
    if !spec["peers"].is_array() {
        return Err(s("vpn: peers isn't a list"));
    }
    for p in list(&spec["peers"], "peers")? {
        string(&p["device"], "peer device")?;
        parsed::<Ipv4Addr>(&p, "ip").map_err(|e| format!("vpn: peer {e}"))?;
        let key = &p["key"];
        if !(key.as_u64().is_some() || matches!(key.as_str(), Some("people" | "link"))) {
            return Err(format!("vpn: peer key {key} isn't a key number"));
        }
        offset(&p["expires"], "peer expires")?;
    }
    for p in list(&spec["providers"], "providers")? {
        let f = p.as_array().filter(|a| a.len() == 6).ok_or_else(|| {
            format!("vpn: provider {p} isn't [id, port, gateway, ranges, refreshed, stale]")
        })?;
        string(&f[0], "provider id")?;
        f[1].as_u64()
            .filter(|n| *n <= 65535)
            .ok_or_else(|| format!("vpn: provider port {} isn't a port", f[1]))?;
        string(&f[2], "provider gateway")?;
        for r in list(&f[3], "provider ranges")? {
            prefix(r.as_str().unwrap_or("")).map_err(|e| format!("vpn: provider {e}"))?;
        }
        offset(&f[4], "provider refreshed_at")?;
        offset(&f[5], "provider stale_after")?;
    }
    for d in list(&spec["devices"], "devices")? {
        let f = d
            .as_array()
            .filter(|a| a.len() == 5)
            .ok_or_else(|| format!("vpn: device {d} isn't [ip, provider, user, id, expires]"))?;
        for (i, what) in ["device ip", "device provider", "device user", "device id"]
            .iter()
            .enumerate()
        {
            string(&f[i], what)?;
        }
        offset(&f[4], "device expires")?;
    }
    Ok(())
}

/// A vpn-client probe's / dns query's fields (its argv).
fn vpn_args(st: &Value) -> Result<(), String> {
    match text(st, "do")? {
        "probe" => {
            parsed::<IpAddr>(st, "dst")?;
            parse_ports(text(st, "tcp")?).map(|_| ())
        }
        _ => text(st, "qname").and(text(st, "type")).map(|_| ()),
    }
}

/// A raw step's fields, its client's device and address family, routing
/// (a udp step outside the routes has no recorded meaning) and the
/// session it needs.
fn raw_check(st: &Value, cl: Option<&Value>, shook: bool) -> Result<(), String> {
    let cl = cl.ok_or("a raw step without a client")?;
    if !matches!(cl["kind"].as_str(), Some("kernel" | "wgpeer")) {
        return Err(format!("a raw step for a {} client", cl["kind"]));
    }
    let args = raw_args(st)?;
    let v6_src = |dst: SocketAddr, bound: Option<IpAddr>| match dst {
        SocketAddr::V6(_) if bound.is_none() && cl["ipv6"].as_str().is_none() => {
            Err(format!("an IPv6 target {dst} from a client without IPv6"))
        }
        _ => Ok(()),
    };
    match &args {
        RawArgs::Udp { dst, bound, .. } => {
            v6_src(*dst, *bound)?;
            if !routed(cl, dst.ip()) {
                return Err(format!("udp to {dst} outside the client's routes"));
            }
        }
        RawArgs::Tcp { dst, bound, .. } => v6_src(*dst, *bound)?,
        RawArgs::RouteSrc { .. } | RawArgs::Probe { .. } => {}
    }
    let sends = !matches!(args, RawArgs::RouteSrc { .. });
    if sends && !shook {
        return Err(s(
            "no recorded handshake of its client before it: a raw handshake failure \
             couldn't be told from the server's silence",
        ));
    }
    Ok(())
}

#[test]
fn every_driven_step_parses() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(EXPORT);
    let export: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let errors = driven_field_errors(&export);
    assert!(errors.is_empty(), "{errors:#?}");
    // The IPv6 target the review found (reachability_people/k1_ipv6_tcp)
    // parses as one.
    let st = serde_json::json!({"do": "tcp", "dst": "[fd00:213::1]:443", "send": "70696e670a"});
    match raw_args(&st) {
        Ok(RawArgs::Tcp {
            dst: SocketAddr::V6(d),
            ..
        }) => assert_eq!(d.port(), 443),
        other => panic!("{other:?}"),
    }
    // And the checker isn't vacuous: what would have panicked is named.
    for (bad, why) in [
        (
            serde_json::json!({"do": "probe", "dst": "fd00:213::1"}),
            "IPv4",
        ),
        (serde_json::json!({"do": "tcp", "dst": "10.213.0.1"}), "dst"),
        (
            serde_json::json!({"do": "udp", "dst": "[fd00:213::1]:53", "src": "10.213.0.6", "hex": ""}),
            "families",
        ),
        (
            serde_json::json!({"do": "udp", "dst": "10.213.0.1:53", "hex": "zz"}),
            "hex",
        ),
        (
            serde_json::json!({"do": "tcp", "dst": "10.213.0.1:1", "sport": 70000}),
            "sport",
        ),
        (
            serde_json::json!({"do": "probe", "dst": "10.213.0.1", "tcp": "9-1"}),
            "ports",
        ),
    ] {
        let e = raw_args(&bad).unwrap_err();
        assert!(e.contains(why), "{bad}: {e}");
    }
    let kernel = serde_json::json!({"kind": "kernel", "ip": "10.213.0.6", "key": 41});
    let tcp6 = serde_json::json!({"do": "tcp", "dst": "[fd00:213::1]:443"});
    assert!(
        raw_check(&tcp6, Some(&kernel), true).is_err(),
        "no IPv6 address"
    );
    let tcp4 = serde_json::json!({"do": "tcp", "dst": "10.213.0.1:443"});
    assert!(raw_check(&tcp4, Some(&kernel), true).is_ok());
    assert!(
        raw_check(&tcp4, Some(&kernel), false).is_err(),
        "no handshake before"
    );
    // The doc steps' specs: what build_vpn reads.
    let ok = serde_json::json!({"devices": [], "providers": [], "valid_for": 3600,
        "peers": [{"device": "a", "expires": null, "ip": "10.213.0.5", "key": 40}]});
    assert!(vpn_spec(&ok).is_ok());
    for (path, v, why) in [
        ("/peers/0/key", serde_json::json!("nobody"), "key"),
        ("/peers/0/ip", serde_json::json!("10.213.0"), "ip"),
        ("/peers/0/expires", serde_json::json!("soon"), "expires"),
        ("/peers", serde_json::json!(null), "peers"),
        ("/valid_for", serde_json::json!("1h"), "valid_for"),
        ("/providers", serde_json::json!([["p", 1, "g"]]), "provider"),
        (
            "/devices",
            serde_json::json!([[1, "p", "u", "d", null]]),
            "device ip",
        ),
    ] {
        let mut bad = ok.clone();
        *bad.pointer_mut(path).unwrap() = v;
        let e = vpn_spec(&bad).unwrap_err();
        assert!(e.contains(why), "{path}: {e}");
    }
    assert!(
        vpn_spec(&Value::Null).is_err(),
        "a doc step without its spec"
    );
}

#[test]
fn check_export_refuses_failures() {
    let ok = serde_json::json!({"version": 1, "counts": {"failures": 0, "critical": 0, "steps": 1},
        "cases": [{"case": {"name": "c", "steps": [{"name": "s"}]}, "steps": [{"step": "s",
        "go": {"outcome": {}}, "rust": {"outcome": {}}, "class": "equal"}]}]});
    check_export(&ok);
    for (k, v) in [("failures", 1), ("critical", 1)] {
        let mut bad = ok.clone();
        bad["counts"][k] = serde_json::json!(v);
        assert!(
            std::panic::catch_unwind(|| check_export(&bad)).is_err(),
            "{k}"
        );
    }
    for class in ["CRITICAL", "differs", "fail"] {
        let mut bad = ok.clone();
        bad["cases"][0]["steps"][0]["class"] = serde_json::json!(class);
        assert!(
            std::panic::catch_unwind(|| check_export(&bad)).is_err(),
            "{class}"
        );
    }
    let mut bad = ok.clone();
    bad["cases"][0]["steps"][0]["step"] = serde_json::json!("other");
    assert!(std::panic::catch_unwind(|| check_export(&bad)).is_err());
}

#[cfg(unix)]
mod unix {
    use super::fake_dns::{answer, dns_encode, Dns};
    use super::rawip::{RawFail, RawIp, TcpStep};
    use super::support::Client;
    use super::{allowed_ips, routed, truthy, RawArgs};
    use serde_json::{json, Map, Value};
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};
    use wg::serve::{self, Hooks, Listeners};

    // --- tests/wg_diff/net.py and run.py's constants -------------------

    const EGRESS: &str = "172.30.99.2:51820";
    const TRAEFIK: &str = "172.31.254.66:8443";
    const DNS: &str = "172.30.99.53:53";
    const PEOPLE_IP: &str = "10.213.0.1";
    const DOMAIN: &str = "portcullis.test";
    /// The addresses a people case's wg and fakes bind (net.py's).
    const ADDRS: [&str; 6] = [
        "172.30.99.2",
        "172.30.99.53",
        "172.30.98.2",
        "172.31.254.3",
        "172.31.254.66",
        "172.31.254.67",
    ];
    const CORE_SUBNETS: &str = "172.31.250.0/24 172.31.251.0/28 172.31.252.0/28 172.31.253.0/28 172.31.254.0/26 172.31.254.64/28 172.31.255.16/28 172.31.254.80/29 172.31.254.128/26";
    /// run.py DOC_SETTLE.
    const DOC_SETTLE: Duration = Duration::from_millis(2700);
    const SIG: &[u8] = b"\r\n\r\n\x00\r\nQUIT\n";

    fn required() -> bool {
        std::env::var("WG_REPLAY_REQUIRE").is_ok_and(|v| v == "1")
    }

    /// generators.secret(n): RDSECRET<n> padded with '-' to 32 bytes.
    fn secret(n: u64) -> [u8; 32] {
        let mut out = [b'-'; 32];
        let head = format!("RDSECRET{n}");
        for (o, b) in out.iter_mut().zip(head.bytes()) {
            *o = b;
        }
        out
    }

    fn b64(b: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for ch in b.chunks(3) {
            let n = (u32::from(ch[0]) << 16)
                | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
                | u32::from(*ch.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= ch.len() {
                    out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn public(n: u64) -> [u8; 32] {
        gotatun::x25519::PublicKey::from(&gotatun::x25519::StaticSecret::from(secret(n))).to_bytes()
    }

    /// The marker's forms (raw, hex, base64 / base64url at each
    /// alignment, its tail past byte 0 for a clamped key): any of them in
    /// a client's output or status.json is a key leaked.
    fn marker_forms() -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for m in [&b"RDSECRET"[..], &b"DSECRET"[..]] {
            out.push(m.to_vec());
            out.push(hex::encode(m).into_bytes());
            out.push(hex::encode_upper(m).into_bytes());
            for pad in 0..3 {
                let mut padded = vec![0u8; pad];
                padded.extend_from_slice(m);
                let enc = b64(&padded).into_bytes();
                let skip = (pad * 8).div_ceil(6);
                let len = (m.len() * 8) / 6 - 1;
                let core: Vec<u8> = enc.iter().skip(skip).take(len).copied().collect();
                let url: Vec<u8> = core
                    .iter()
                    .map(|&c| match c {
                        b'+' => b'-',
                        b'/' => b'_',
                        c => c,
                    })
                    .collect();
                out.push(core);
                out.push(url);
            }
        }
        out
    }

    fn leaks(blob: &[u8]) -> bool {
        marker_forms()
            .iter()
            .any(|f| blob.windows(f.len()).any(|w| w == f.as_slice()))
    }

    fn at(s: &str) -> SystemTime {
        wg::clock::to_system_time(gocompat::gotime::parse_rfc3339_nano(s.as_bytes()).unwrap())
    }

    fn rfc(t: SystemTime) -> String {
        gocompat::gotime::format_rfc3339(gocompat::gotime::Time::from_system_time(t))
    }

    fn addrs_ready() -> bool {
        ADDRS
            .iter()
            .all(|a| UdpSocket::bind(format!("{a}:0")).is_ok())
    }

    /// run.py wg_env("people", work).
    fn env_for(work: &Path) -> BTreeMap<String, String> {
        let p = |s: &str| work.join(s).to_string_lossy().into_owned();
        [
            ("WG_VPN_FILE", p("vpn-doc/vpn.json")),
            ("WG_STATUS_FILE", p("data/status.json")),
            ("WG_PEOPLE_KEY", p("keys/people.key")),
            ("WG_PEOPLE", "on".into()),
            ("WG_PORT", "51820".into()),
            ("WG_SUBNET", "10.213.0.0/22".into()),
            ("WG_VPN_ADDR", "172.31.254.3".into()),
            ("WG_EDGE_ADDR", "172.31.254.67".into()),
            ("WG_TRAEFIK", TRAEFIK.into()),
            ("WG_DNS_UPSTREAM", "172.30.99.53".into()),
            ("WG_DOMAIN", DOMAIN.into()),
            ("WG_MODE", "apps".into()),
            ("WG_METRICS", "172.30.98.2:9100".into()),
            ("WG_CORE_SUBNETS", CORE_SUBNETS.into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    // --- one Rust wg ------------------------------------------------------

    struct Wg {
        rt: tokio::runtime::Runtime,
        tx: Option<tokio::sync::oneshot::Sender<()>>,
        handle: Option<tokio::task::JoinHandle<()>>,
        work: PathBuf,
        now: wg::edge::Clock,
    }

    impl Wg {
        /// A fresh wg in its own work dir with the case's starting
        /// vpn.json, its clock at the epoch (then real time).
        fn start(name: &str, doc: &str, epoch: &str) -> Wg {
            let base = std::env::var("WG_REPLAY_WORK")
                .map_or_else(|_| std::env::temp_dir(), PathBuf::from);
            let work = base.join(format!("replay-tunnel-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&work);
            for d in ["vpn-doc", "data", "keys"] {
                std::fs::create_dir_all(work.join(d)).unwrap();
            }
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(work.join("data"), std::fs::Permissions::from_mode(0o750))
                    .unwrap();
            }
            std::fs::write(work.join("keys/people.key"), b64(&secret(1)) + "\n").unwrap();
            std::fs::write(work.join("vpn-doc/vpn.json"), doc).unwrap();
            let t0 = at(epoch);
            let started = Instant::now();
            let now: wg::edge::Clock = Arc::new(move || t0 + started.elapsed());
            let hooks = Hooks {
                now: now.clone(),
                status_every: wg::status::INTERVAL,
                watch_every: serve::WATCH_EVERY,
                watch_now: now.clone(),
            };
            let env = env_for(&work);
            let cfg = wg::config::load(&|k: &str| env.get(k).cloned()).unwrap();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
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
            while !work.join("data/status.json").exists() {
                assert!(
                    Instant::now() < deadline,
                    "{name}: no status.json within 30 s"
                );
                thread::sleep(Duration::from_millis(50));
            }
            Wg {
                rt,
                tx: Some(tx),
                handle: Some(handle),
                work,
                now,
            }
        }

        /// Stops wg; its last status.json must hold no key.
        fn stop(mut self, name: &str) {
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(());
            }
            if let Some(h) = self.handle.take() {
                let _ = self
                    .rt
                    .block_on(async { tokio::time::timeout(Duration::from_secs(20), h).await });
            }
            let status = std::fs::read(self.work.join("data/status.json")).unwrap_or_default();
            assert!(!leaks(&status), "{name}: a key in status.json");
            let _ = std::fs::remove_dir_all(&self.work);
        }
    }

    // --- the fake Traefik (run.py Traefik) --------------------------------

    #[derive(Default)]
    struct TRec {
        source: String,
        header: String,
        first: Vec<u8>,
        bytes: u64,
    }

    #[derive(Clone, Default)]
    struct Traefik {
        recs: Arc<Mutex<Vec<Arc<Mutex<TRec>>>>>,
    }

    impl Traefik {
        fn start() -> Option<Traefik> {
            let ln = TcpListener::bind(TRAEFIK).ok()?;
            let t = Traefik::default();
            let recs = t.recs.clone();
            thread::spawn(move || {
                for c in ln.incoming() {
                    let Ok(c) = c else { return };
                    let rec = Arc::new(Mutex::new(TRec::default()));
                    recs.lock().unwrap().push(rec.clone());
                    thread::spawn(move || serve_traefik(c, &rec));
                }
            });
            Some(t)
        }

        /// run.py's per-step records: the header's source port by shape
        /// unless the step fixed it.
        fn take(&self, settle: Duration, keep_port: bool) -> Value {
            thread::sleep(settle);
            let v: Vec<_> = std::mem::take(&mut *self.recs.lock().unwrap());
            Value::Array(
                v.iter()
                    .map(|r| {
                        let r = r.lock().unwrap();
                        let mut h = r.header.clone();
                        if !keep_port && h.len() >= 56 && h.starts_with(&hex::encode(SIG)) {
                            h = format!("{}xxxx{}", &h[..48], &h[52..]);
                        }
                        json!({"source": r.source, "header": h, "first": hex::encode(&r.first),
                               "bytes": r.bytes})
                    })
                    .collect(),
            )
        }
    }

    /// run.py Traefik._serve: the PROXY v2 header, then the line protocol
    /// ("hold" → "held", any other line → "pong:<line>"; the bulk lines
    /// aren't used by a replayed step).
    fn serve_traefik(mut c: TcpStream, rec: &Mutex<TRec>) {
        rec.lock().unwrap().source = c
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let (mut buf, mut header) = (Vec::new(), false);
        let mut b = vec![0u8; 1 << 18];
        loop {
            let n = match c.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&b[..n]);
            let mut new_from = buf.len() - n;
            if !header {
                if buf.len() < 16 {
                    continue;
                }
                if &buf[..12] != SIG {
                    rec.lock().unwrap().header = "not-proxy-v2".into();
                } else {
                    let need = 16 + u16::from_be_bytes([buf[14], buf[15]]) as usize;
                    if buf.len() < need {
                        continue;
                    }
                    rec.lock().unwrap().header = hex::encode(&buf[..need]);
                    buf.drain(..need);
                }
                header = true;
                new_from = 0;
            }
            {
                let mut r = rec.lock().unwrap();
                let new = &buf[new_from..];
                r.bytes += new.len() as u64;
                let room = 64usize.saturating_sub(r.first.len());
                r.first.extend_from_slice(&new[..new.len().min(room)]);
            }
            while let Some(i) = buf.iter().position(|&x| x == b'\n') {
                let line: Vec<u8> = buf.drain(..=i).collect();
                let line = &line[..line.len() - 1];
                let out = if line == b"hold" {
                    b"held\n".to_vec()
                } else {
                    [&b"pong:"[..], line, b"\n"].concat()
                };
                let _ = c.write_all(&out);
            }
        }
        let _ = c.shutdown(std::net::Shutdown::Write);
    }

    // --- the fake DNS upstream (tests/support/fake_dns.rs) ----------------

    #[test]
    fn the_fake_dns_answers_as_fake_dns_py() {
        // A query for people.portcullis.test A with an EDNS OPT (the one
        // wg forwarded in the recorded dns case).
        let q = hex::decode("abcd010000010000000000010670656f706c650a706f727463756c6c69730474657374000001000100002904d0000080000000").unwrap();
        let a = answer(&q, true).unwrap();
        assert_eq!(
            &a[..12],
            &hex::decode("abcd81800001000100000000").unwrap()[..]
        );
        assert!(a.ends_with(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 10]));
        let nx = hex::decode("000101000001000000000001000000").unwrap();
        assert!(answer(&nx, true).is_none(), "a truncated question");
        let mut nxd = dns_encode("nx.example.org.");
        nxd.splice(0..0, hex::decode("000201000001000000000000").unwrap());
        nxd.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(answer(&nxd, true).unwrap()[3] & 0x0f, 3);
    }

    // --- the raw client (tests/support/rawip.rs) ---------------------------

    #[test]
    fn the_raw_packets_checksum() {
        use super::rawip::{checksums_ok, icmp4_echo, tcp4, tcp6, udp4, udp6, PSH, SYN};
        let (a6, b6) = (
            "fd00:213::6".parse().unwrap(),
            "fd00:213::1".parse().unwrap(),
        );
        assert!(checksums_ok(&tcp6(
            a6,
            b6,
            41000,
            443,
            SYN,
            7,
            0,
            Some(1220),
            &[]
        )));
        assert!(checksums_ok(&tcp6(
            a6, b6, 41000, 443, PSH, 7, 9, None, b"odd"
        )));
        let (a, b) = (Ipv4Addr::new(10, 213, 0, 5), Ipv4Addr::new(10, 213, 0, 1));
        assert!(checksums_ok(&tcp4(
            a,
            b,
            41000,
            80,
            SYN,
            7,
            0,
            Some(1240),
            &[]
        )));
        assert!(checksums_ok(&tcp4(
            a, b, 41000, 80, PSH, 7, 9, None, b"odd"
        )));
        assert!(checksums_ok(&udp4(a, b, 41000, 53, b"q")));
        assert!(checksums_ok(&udp6(
            "fd00:213::6".parse().unwrap(),
            "fd00:213::1".parse().unwrap(),
            41000,
            53,
            b"abc"
        )));
        assert!(checksums_ok(&icmp4_echo(a, b, 1, 1, b"wg-replay-echo")));
    }

    /// The raw client's steps against a people role on loopback (the
    /// people tests' role; NopDns answers a query with itself): what the
    /// replay relies on, runnable anywhere.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_raw_client_against_a_people_role() {
        use super::people::{doc, edge, new_role, pt0, NopDns, TestClock};
        let c = TestClock::new(pt0());
        let (role, srv) = new_role(&c);
        let srv_pub = wg::vpndoc::parse_key(&srv.public_key()).unwrap();
        let server = SocketAddr::from((Ipv4Addr::LOCALHOST, srv.listen_port()));
        let cl = Client::new(srv_pub, server).await;
        let me_key = wg::tunnel::key_string(&cl.public);
        role.set_doc(Some(doc(&srv.public_key(), &[&me_key])), None);
        let ctx = gocompat::http::server::Ctx::new();
        let (r, x, e) = (role.clone(), ctx.clone(), edge(&c));
        let serve = tokio::spawn(async move { r.serve_with(x, e, Arc::new(NopDns), None).await });
        let me = Ipv4Addr::new(10, 213, 0, 5);
        let wg_ip = Ipv4Addr::new(10, 213, 0, 1);
        let mut raw = RawIp::new(cl, me, None);
        assert!(raw.handshake(Duration::from_secs(5)).await, "handshake");
        // The listeners come up with the serve task.
        let mut probed = (Vec::new(), 0, 0);
        for _ in 0..50 {
            probed = raw.probe_tcp(me, wg_ip, &[9, 53, 80, 443]).await.unwrap();
            if probed.0.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(probed, (vec![53, 80, 443], 1, 0), "the TCP probe");
        let step = |src: Ipv4Addr, dport: u16, send: &'static [u8], wait_s: u64| TcpStep {
            src: IpAddr::V4(src),
            sport: None,
            dst: IpAddr::V4(wg_ip),
            dport,
            send,
            close_write: false,
            wait: Duration::from_secs(wait_s),
            idle: Duration::from_millis(400),
            idle_from_last: false,
            connect_timeout: Duration::from_secs(wait_s),
        };
        let get = b"GET /x?y=1 HTTP/1.1\r\nHost: people.portcullis.test\r\n\r\n";
        let out = raw.tcp(&step(me, 80, get, 2)).await.unwrap();
        assert_eq!(out.connect, "connected");
        assert!(
            out.recv.starts_with(b"HTTP/1.1 308 "),
            "{}",
            String::from_utf8_lossy(&out.recv)
        );
        let bad = raw
            .tcp(&step(me, 80, b"\x00\x01\x02\r\n\r\n", 2))
            .await
            .unwrap();
        assert!(bad.recv.starts_with(b"HTTP/1.1 400 "), "a 400");
        assert_eq!(bad.end.kernel(), "fin", "the 400 closes");
        assert_eq!(
            raw.tcp(&step(me, 9, b"", 2)).await.unwrap().connect,
            "refused"
        );
        let (rep, icmp) = raw
            .udp(
                IpAddr::V4(me),
                SocketAddr::from((wg_ip, 9)),
                &[0],
                Duration::from_millis(1500),
            )
            .await
            .unwrap();
        assert!(rep.is_empty() && icmp, "udp :9 is a port unreachable");
        let q = hex::decode("1234010000010000000000000a706f727463756c6c697304746573740000010001")
            .unwrap();
        let (rep, icmp) = raw
            .udp(
                IpAddr::V4(me),
                SocketAddr::from((wg_ip, 53)),
                &q,
                Duration::from_millis(1500),
            )
            .await
            .unwrap();
        assert_eq!((rep.len(), icmp), (1, false), "a DNS query is answered");
        let u = raw.probe_udp(me, wg_ip, &[9, 53]).await.unwrap();
        assert_eq!(
            (u.unreachable, u.reply, u.silent),
            (vec![9], vec![], vec![53]),
            "the UDP probe"
        );
        assert!(
            raw.echo(me, wg_ip, Duration::from_millis(1500))
                .await
                .unwrap(),
            "echo"
        );
        // A spoofed source is dropped (cryptokey routing), whatever it is:
        // the packets were sent (a session), nothing came back.
        let spoof = Ipv4Addr::new(10, 213, 0, 200);
        assert_eq!(
            raw.tcp(&step(spoof, 80, get, 1)).await.unwrap().connect,
            "no_answer"
        );
        let (rep, icmp) = raw
            .udp(
                IpAddr::V4(spoof),
                SocketAddr::from((wg_ip, 9)),
                &[0],
                Duration::from_millis(500),
            )
            .await
            .unwrap();
        assert!(rep.is_empty() && !icmp, "a spoofed datagram");
        assert!(
            !raw.echo(spoof, wg_ip, Duration::from_millis(500))
                .await
                .unwrap(),
            "a spoofed echo"
        );
        // IPv6 TCP (reachability_people/k1_ipv6_tcp's shape): the doc's
        // peer has no IPv6 address, so its IPv6 source is dropped too.
        let me6: std::net::Ipv6Addr = "fd00:213::5".parse().unwrap();
        let wg6: std::net::Ipv6Addr = "fd00:213::1".parse().unwrap();
        let mut s6 = step(me, 443, b"ping\n", 1);
        (s6.src, s6.dst) = (IpAddr::V6(me6), IpAddr::V6(wg6));
        assert_eq!(raw.tcp(&s6).await.unwrap().connect, "no_answer");
        // Mixed families are the client's error, not a packet.
        let mut mixed = step(me, 443, b"", 1);
        mixed.dst = IpAddr::V6(wg6);
        assert!(matches!(raw.tcp(&mixed).await, Err(RawFail::Family(..))));
        raw.route_src(wg_ip, spoof);
        assert_eq!(raw.src_for(wg_ip, None), spoof);
        assert_eq!(raw.src_for(wg_ip, Some(me)), me);
        // A key the doc doesn't hold: its handshake isn't answered, and
        // that is the raw client's NoSession, never an empty result.
        let stranger = Client::new(srv_pub, server).await;
        let mut other = RawIp::new(stranger, Ipv4Addr::new(10, 213, 0, 9), None);
        let mut s = step(me, 80, get, 1);
        s.src = IpAddr::V4(Ipv4Addr::new(10, 213, 0, 9));
        assert_eq!(other.tcp(&s).await.err(), Some(RawFail::NoSession));
        assert_eq!(
            other
                .udp(
                    IpAddr::V4(Ipv4Addr::new(10, 213, 0, 9)),
                    SocketAddr::from((wg_ip, 53)),
                    &q,
                    Duration::from_millis(500),
                )
                .await
                .err(),
            Some(RawFail::NoSession)
        );
        serve.abort();
    }

    // --- run.py's documents and the vpn-client ----------------------------

    /// generators.vpn_doc through run.py build_vpn, at `now`: a spec
    /// `vpn_spec` refuses is an error (checked on every platform by
    /// `driven_field_errors` first).
    fn build_vpn(spec: &Value, now: SystemTime) -> Result<Vec<u8>, String> {
        super::vpn_spec(spec)?;
        let at = |off: &Value| -> Value {
            off.as_i64().map_or(Value::Null, |s| {
                let t = if s >= 0 {
                    now + Duration::from_secs(s as u64)
                } else {
                    now - Duration::from_secs(s.unsigned_abs())
                };
                Value::String(rfc(t))
            })
        };
        // (vpn_spec checked every key: a name or a number.)
        let pubk = |k: &Value| -> String {
            let n = match k.as_str() {
                Some("people") => 1,
                Some("link") => 2,
                _ => k.as_u64().unwrap_or(0),
            };
            b64(&public(n))
        };
        let valid_for = spec
            .get("valid_for")
            .and_then(Value::as_i64)
            .unwrap_or(3600);
        let peers = spec["peers"].as_array().ok_or("vpn: peers isn't a list")?;
        let mut provs = vec![
            json!({"id": "builtin", "source": "builtin", "ranges": ["10.213.0.0/22"],
                                    "edge_port": 0, "gateway_ip": "", "stale": false}),
        ];
        for p in spec["providers"].as_array().into_iter().flatten() {
            provs.push(
                json!({"id": p[0], "source": "hook", "label": p[0], "ranges": p[3],
                              "edge_port": p[1], "gateway_ip": p[2], "refreshed_at": at(&p[4]),
                              "stale_after": at(&p[5]), "stale": false}),
            );
        }
        let mut devs: Vec<Value> = peers
            .iter()
            .map(|p| {
                let d = p["device"].as_str().unwrap_or("");
                json!({"ip": p["ip"], "provider": "builtin", "user": format!("user-{d}"),
                       "device_id": d, "name": d, "expires": at(&p["expires"])})
            })
            .collect();
        for d in spec["devices"].as_array().into_iter().flatten() {
            devs.push(
                json!({"ip": d[0], "provider": d[1], "user": d[2], "device_id": d[3],
                             "name": d[3], "expires": at(&d[4])}),
            );
        }
        let doc = json!({
            "version": 2,
            "valid_until": at(&json!(valid_for)),
            "builtin": {
                "subnet": "10.213.0.0/22",
                "server_public_key": b64(&public(1)),
                "domains": ["apps.example.test"],
                "peers": peers.iter().map(|p| json!({"ip": p["ip"], "public_key": pubk(&p["key"]),
                    "device_id": p["device"], "expires": at(&p["expires"])})).collect::<Vec<_>>(),
            },
            "providers": provs,
            "devices": devs,
        });
        let mut out = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
        out.push(b'\n');
        Ok(out)
    }

    /// run.py write_atomic.
    fn write_atomic(path: &Path, data: &[u8]) {
        let tmp = path.with_file_name(format!(
            ".{}.tmp",
            path.file_name().unwrap().to_string_lossy()
        ));
        std::fs::write(&tmp, data).unwrap();
        std::fs::rename(&tmp, path).unwrap();
    }

    /// run.py VpnClient.run: one vpn-client process (a fresh device), the
    /// wg-quick config (the key) on its stdin only.
    fn vpn_client(bin: &Path, c: &Value, args: &[String]) -> Value {
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/32\nMTU = 1280\n[Peer]\nPublicKey = {}\nEndpoint = {EGRESS}\nAllowedIPs = {}\n",
            b64(&secret(c["key"].as_u64().unwrap())),
            c["ip"].as_str().unwrap(),
            b64(&public(1)),
            allowed_ips(c).join(", ")
        );
        let mut child = Command::new(bin)
            .arg("--endpoint")
            .arg(EGRESS)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("vpn-client {}: {e}", bin.display()));
        child
            .stdin
            .take()
            .unwrap()
            .write_all(conf.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            !leaks(&out.stdout) && !leaks(&out.stderr),
            "vpn-client printed a key"
        );
        let mut v: Value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|_| json!({"error": "no JSON"}));
        if !v.is_object() {
            v = json!({"error": "no JSON"});
        }
        v["_exit"] = json!(out.status.code());
        v
    }

    /// A vpn-client run's own failure, if any (review M1): a handshake
    /// is its exit 0 with no error; no handshake is exactly its "no
    /// handshake within" (exit 3), never a crash, a bad flag or no JSON.
    fn client_failure(r: &Value) -> Option<String> {
        let exit = r["_exit"].as_i64();
        let error = r.get("error").and_then(Value::as_str).unwrap_or("");
        let ok = if truthy(r.get("handshake")) {
            exit == Some(0) && error.is_empty()
        } else {
            exit == Some(3) && error.starts_with("no handshake within ")
        };
        (!ok).then(|| format!("vpn-client failed itself (exit {exit:?}, error {error:?})"))
    }

    /// run.py VpnClient.handshake / probe / dns: the normalised outcome,
    /// and vpn-client's own failure (`client_failure`; not for dns, whose
    /// lookup errors are part of the outcome).
    fn vpn_step(bin: &Path, c: &Value, st: &Value) -> (Value, Option<String>) {
        let s = |x: &str| x.to_string();
        match st["do"].as_str().unwrap() {
            "handshake" => {
                let w = st["wait_ms"].as_u64().unwrap_or(10000);
                let r = vpn_client(
                    bin,
                    c,
                    &[
                        s("--wait-handshake"),
                        format!("{w}ms"),
                        s("--probe"),
                        s(PEOPLE_IP),
                        s("--ports"),
                        s("9"),
                    ],
                );
                (
                    json!({"handshake": truthy(r.get("handshake"))}),
                    client_failure(&r),
                )
            }
            "probe" => {
                let r = vpn_client(
                    bin,
                    c,
                    &[
                        s("--wait-handshake"),
                        s("12s"),
                        s("--probe"),
                        s(st["dst"].as_str().unwrap()),
                        s("--ports"),
                        s(st["tcp"].as_str().unwrap()),
                    ],
                );
                let failed = client_failure(&r);
                if !truthy(r.get("handshake")) {
                    return (json!({"handshake": false}), failed);
                }
                let open = r
                    .get("open")
                    .filter(|v| truthy(Some(v)))
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                let refused = r.get("refused").and_then(Value::as_i64).unwrap_or(0);
                let probed = r.get("probed").and_then(Value::as_i64).unwrap_or(0);
                let silent = probed - open.as_array().unwrap().len() as i64 - refused;
                (
                    json!({"tcp": {"open": open, "refused": refused, "silent": silent}}),
                    failed,
                )
            }
            "dns" => {
                let r = vpn_client(
                    bin,
                    c,
                    &[
                        s("--wait-handshake"),
                        s("12s"),
                        s("--dns"),
                        s(st["qname"].as_str().unwrap()),
                        s("--type"),
                        s(st["type"].as_str().unwrap()),
                        s("--server"),
                        format!("{PEOPLE_IP}:53"),
                    ],
                );
                let failed = (!truthy(r.get("handshake")))
                    .then(|| client_failure(&r))
                    .flatten();
                (
                    json!({"handshake": truthy(r.get("handshake")), "rcode": r.get("rcode").cloned().unwrap_or(Value::Null),
                           "answers": r.get("answers").cloned().unwrap_or(Value::Null),
                           "ad": truthy(r.get("ad")), "error": truthy(r.get("error"))}),
                    failed,
                )
            }
            d => panic!("vpn_step: {d}"),
        }
    }

    // --- the kernel client and the wireguard-go peer on raw packets -------

    /// kernel_wg.py summarize.
    fn summarize(out: &mut Map<String, Value>, b: &[u8]) {
        use sha2::Digest;
        if b.len() <= 65536 {
            out.insert("recv".into(), json!(hex::encode(b)));
        } else {
            out.insert("recv_len".into(), json!(b.len()));
            out.insert(
                "recv_sha256".into(),
                json!(hex::encode(sha2::Sha256::digest(b))),
            );
        }
    }

    /// run.py norm_http (DATE_RE: "\r\nDate: <anything>" as <date>).
    fn norm_http(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i..].starts_with(b"\r\nDate: ") {
                out.extend_from_slice(b"\r\nDate: <date>");
                i += 8;
                while i < b.len() && b[i] != b'\r' && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        out
    }

    /// run.py Kernel / WgPeer udp, tcp, probe and route_src (do_tcp's
    /// http normalisation included), on the client's raw device. An
    /// `Err` is the replay's own failure (fields that don't parse — the
    /// export was checked by `driven_field_errors` first —, or the raw
    /// client's handshake not answered: its packet never sent, which is
    /// never read as the server's silence).
    async fn raw_step(r: &mut RawIp, c: &Value, st: &Value) -> Result<Value, String> {
        let kernel = c["kind"] == "kernel";
        // The source a socket to `dst` takes: the bound one, the route's
        // (IPv4), the client's address of that family.
        let src_of = |r: &RawIp, dst: IpAddr, bound: Option<IpAddr>| match (dst, bound) {
            (_, Some(b)) => Ok(b),
            (IpAddr::V4(d), None) => Ok(IpAddr::V4(r.src_for(d, None))),
            (IpAddr::V6(_), None) => r
                .ip6
                .map(IpAddr::V6)
                .ok_or_else(|| format!("an IPv6 target {dst} from a client without IPv6")),
        };
        let fail = |e: RawFail| e.to_string();
        Ok(match super::raw_args(st)? {
            RawArgs::RouteSrc { dst, src } => {
                r.route_src(dst, src);
                json!({})
            }
            RawArgs::Udp {
                dst,
                bound,
                payload,
                wait,
            } => {
                if !routed(c, dst.ip()) {
                    return Err(format!("udp to {dst} outside the client's routes"));
                }
                let src = src_of(r, dst.ip(), bound)?;
                let (replies, icmp) = r.udp(src, dst, &payload, wait).await.map_err(fail)?;
                let replies: Vec<String> = replies.iter().map(hex::encode).collect();
                // WgPeer.udp: never an ICMP error.
                json!({"replies": replies, "icmp_unreachable": kernel && icmp})
            }
            RawArgs::Tcp {
                dst,
                bound,
                sport,
                send,
                close_write,
                wait,
                idle,
                http,
            } => {
                let o = TcpStep {
                    src: src_of(r, dst.ip(), bound)?,
                    sport,
                    dst: dst.ip(),
                    dport: dst.port(),
                    send: &send,
                    close_write,
                    wait,
                    idle,
                    idle_from_last: !kernel,
                    connect_timeout: Duration::from_secs(3),
                };
                let mut out = Map::new();
                if routed(c, dst.ip()) {
                    let t = r.tcp(&o).await.map_err(fail)?;
                    out.insert("connect".into(), json!(t.connect));
                    if t.connect == "connected" {
                        let end = if kernel {
                            t.end.kernel()
                        } else {
                            t.end.gvisor()
                        };
                        out.insert("end".into(), json!(end));
                        summarize(&mut out, &t.recv);
                    } else {
                        out.insert("end".into(), json!(t.connect));
                        summarize(&mut out, b"");
                    }
                } else {
                    // kernel_wg.py connect: ENETUNREACH is no_answer.
                    out.insert("connect".into(), json!("no_answer"));
                    out.insert("end".into(), json!("no_answer"));
                    summarize(&mut out, b"");
                }
                if http {
                    if let Some(h) = out.get("recv").and_then(Value::as_str) {
                        let b = norm_http(&hex::decode(h).unwrap());
                        let status = std::str::from_utf8(b.get(9..12).unwrap_or(b""))
                            .ok()
                            .filter(|_| b.starts_with(b"HTTP/1.1 ") || b.starts_with(b"HTTP/1.0 "))
                            .and_then(|s| s.parse::<u16>().ok());
                        out.insert("recv".into(), json!(hex::encode(&b)));
                        out.insert("status".into(), json!(status));
                    }
                }
                Value::Object(out)
            }
            RawArgs::Probe {
                dst,
                bound,
                tcp,
                udp,
                icmp,
            } => {
                let src = r.src_for(dst, bound);
                let on_route = routed(c, IpAddr::V4(dst));
                let mut out = Map::new();
                if let Some(ports) = tcp {
                    out.insert(
                        "tcp".into(),
                        if on_route {
                            let (open, refused, silent) =
                                r.probe_tcp(src, dst, &ports).await.map_err(fail)?;
                            json!({"open": open, "refused": refused, "silent": silent})
                        } else {
                            json!({"open": [], "refused": 0, "silent": 0, "no_route": ports.len()})
                        },
                    );
                }
                if let Some(ports) = udp {
                    out.insert(
                        "udp".into(),
                        if on_route {
                            let u = r.probe_udp(src, dst, &ports).await.map_err(fail)?;
                            json!({"no_route": [], "reply": u.reply, "silent": u.silent,
                                   "unreachable": u.unreachable})
                        } else {
                            json!({"no_route": ports, "reply": [], "silent": [], "unreachable": []})
                        },
                    );
                }
                if icmp {
                    let icmp = if !on_route {
                        "no_route"
                    } else if r
                        .echo(src, dst, Duration::from_millis(1500))
                        .await
                        .map_err(fail)?
                    {
                        "echo"
                    } else {
                        "silent"
                    };
                    out.insert("icmp".into(), json!(icmp));
                }
                Value::Object(out)
            }
        })
    }

    #[derive(Default)]
    struct Tally {
        replayed: usize,
        fails: Vec<String>,
    }

    /// One case in its recorded order: the planned steps driven (`plan`),
    /// each compared with the record.
    fn replay_case(c: &Value, bin: &Path, traefik: &Traefik, dns: &Dns, t: &mut Tally) {
        let case = &c["case"];
        if case["profile"].as_str() != Some("people") {
            return;
        }
        let name = case["name"].as_str().unwrap();
        let defs = case["steps"].as_array().unwrap();
        let recs = c["steps"].as_array().unwrap();
        let clients: BTreeMap<&str, &Value> = case["clients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x["name"].as_str().unwrap(), x))
            .collect();
        let w = Wg::start(
            name,
            c["documents"]["vpn"].as_str().unwrap(),
            c["documents"]["epoch"].as_str().unwrap(),
        );
        // The kernel clients' and wireguard-go peers' devices: raw
        // packets through the Rust test client's tunnel, the client's key.
        let mut raws: BTreeMap<&str, RawIp> = BTreeMap::new();
        for (n, cl) in &clients {
            if matches!(cl["kind"].as_str(), Some("kernel" | "wgpeer")) {
                let key = secret(cl["key"].as_u64().unwrap());
                let server: SocketAddr = EGRESS.parse().unwrap();
                let client =
                    w.rt.block_on(async { Client::with_key(key, public(1), server).await });
                let ip = cl["ip"].as_str().unwrap().parse().unwrap();
                let ip6 = cl["ipv6"].as_str().map(|s| s.parse().unwrap());
                raws.insert(n, RawIp::new(client, ip, ip6));
            }
        }
        thread::sleep(Duration::from_millis(500));
        traefik.take(Duration::ZERO, false);
        dns.take();
        for ((st, rec), driven) in defs.iter().zip(recs).zip(super::plan(c)) {
            if !driven {
                continue;
            }
            let step = st["name"].as_str().unwrap();
            let client = st["client"].as_str();
            let kind = client.map_or("-", |n| clients[n]["kind"].as_str().unwrap());
            let outcome = match st["do"].as_str().unwrap() {
                "doc" => {
                    let doc = match build_vpn(&st["vpn"], (w.now)()) {
                        Ok(d) => d,
                        Err(e) => {
                            t.fails.push(format!("{name}/{step}: {e}"));
                            t.replayed += 1;
                            continue;
                        }
                    };
                    write_atomic(&w.work.join("vpn-doc/vpn.json"), &doc);
                    thread::sleep(DOC_SETTLE);
                    json!({})
                }
                "sleep" => {
                    thread::sleep(Duration::from_secs_f64(st["s"].as_f64().unwrap()));
                    json!({})
                }
                "handshake" | "probe" | "dns" if kind == "vpnclient" || st["do"] == "handshake" => {
                    let n = client.unwrap();
                    let (v, failed) = vpn_step(bin, clients[n], st);
                    if let Some(f) = failed {
                        t.fails.push(format!("{name}/{step}: {f}"));
                    }
                    // A kernel client's / peer's device stays up after its
                    // handshake: the raw one handshakes now (its session
                    // was replaced by vpn-client's in any case).
                    if let Some(r) = raws.get_mut(n) {
                        r.renew();
                        if v["handshake"] == true
                            && !w.rt.block_on(r.ensure(Duration::from_secs(5)))
                        {
                            t.fails.push(format!(
                                "{name}/{step}: the raw device's handshake after vpn-client's failed"
                            ));
                        }
                    }
                    v
                }
                _ => {
                    let n = client.unwrap();
                    let r = raws.get_mut(n).unwrap();
                    match w.rt.block_on(raw_step(r, clients[n], st)) {
                        Ok(v) => v,
                        Err(e) => {
                            t.fails.push(format!("{name}/{step}: {e}"));
                            t.replayed += 1;
                            continue;
                        }
                    }
                }
            };
            // run.py's settle before the Traefik records.
            let settle = match st["do"].as_str().unwrap() {
                "tcp" | "udp" => Duration::from_millis(300),
                _ => Duration::from_millis(50),
            };
            let traefik_got = traefik.take(settle, truthy(st.get("sport")));
            let got = json!({"outcome": outcome, "traefik": traefik_got, "upstream": dns.take(), "worker": []});
            // Go's recorded outcome; where run.py classed the step a
            // pinned transport difference, Rust's recorded one.
            let side = if rec["class"] == "equal" {
                "go"
            } else {
                "rust"
            };
            for comp in ["outcome", "traefik", "upstream", "worker"] {
                if got[comp] != rec[side][comp] {
                    t.fails.push(format!(
                        "{name}/{step}: {comp}: {side} recorded {} replayed {}",
                        rec[side][comp], got[comp]
                    ));
                }
            }
            t.replayed += 1;
        }
        drop(raws);
        w.stop(name);
    }

    pub fn replay(export: &Value, committed: bool) {
        if !addrs_ready() {
            assert!(
                !required(),
                "replay_tunnel: WG_REPLAY_REQUIRE=1 but the harness addresses aren't local ({ADDRS:?} on lo: wg-rust.sh replay)"
            );
            println!("replay_tunnel: SKIP the in-process replay, the harness addresses aren't local ({ADDRS:?}; wg-rust.sh replay adds them)");
            return;
        }
        // The vpn-client replay first (the fakes on their fixed addresses).
        match std::env::var_os("WG_VPN_CLIENT").filter(|v| !v.is_empty()) {
            Some(bin) => {
                let bin = PathBuf::from(bin);
                let traefik = Traefik::start()
                    .expect("replay_tunnel: the fake Traefik's address 172.31.254.66:8443");
                let dns = Dns::start(DNS).expect(
                    "replay_tunnel: the fake DNS upstream's 172.30.99.53:53 (port 53: ip_unprivileged_port_start)",
                );
                let mut t = Tally::default();
                for c in export["cases"].as_array().unwrap() {
                    replay_case(c, &bin, &traefik, &dns, &mut t);
                }
                for f in &t.fails {
                    println!("replay_tunnel: FAIL {f}");
                }
                assert!(
                    t.fails.is_empty(),
                    "replay_tunnel: {} differences from the export",
                    t.fails.len()
                );
                let (planned, structural) = super::split(export);
                assert_eq!(t.replayed, planned, "replay_tunnel: the steps driven");
                assert!(t.replayed > 0, "replay_tunnel: no step driven");
                let committed_run = if committed { " (pinned)" } else { "" };
                println!(
                    "replay_tunnel: PASS, {} steps replayed with vpn-client and the raw devices (run {}{committed_run}); structural only: {} ({})",
                    t.replayed,
                    export["run_id"].as_str().unwrap_or("?"),
                    structural.values().sum::<usize>(),
                    super::labels(&structural)
                );
            }
            None => {
                assert!(
                    !required(),
                    "replay_tunnel: WG_REPLAY_REQUIRE=1 but WG_VPN_CLIENT (the tests/e2e/vpn-client binary) isn't set"
                );
                println!("replay_tunnel: SKIP the vpn-client replay, WG_VPN_CLIENT isn't set");
            }
        }
        cross_check(export);
    }

    /// The Rust test client's cross-check: each people case's leading
    /// handshake steps (before the first document write, reset or flood),
    /// Go's recorded answer per client key.
    fn cross_check(export: &Value) {
        let mut replayed = 0;
        for c in export["cases"].as_array().unwrap() {
            let case = &c["case"];
            if case["profile"].as_str() != Some("people") {
                continue;
            }
            let Some(doc) = c["documents"]["vpn"].as_str() else {
                continue;
            };
            let keys: BTreeMap<String, u64> = case["clients"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| {
                    (
                        x["name"].as_str().unwrap().to_string(),
                        x["key"].as_u64().unwrap(),
                    )
                })
                .collect();
            let mut want = Vec::new();
            for (s, rec) in case["steps"]
                .as_array()
                .unwrap()
                .iter()
                .zip(c["steps"].as_array().unwrap())
            {
                match s["do"].as_str().unwrap() {
                    "handshake" => {
                        let key = keys[s["client"].as_str().unwrap()];
                        let go = rec["go"]["outcome"]["handshake"].as_bool().unwrap();
                        want.push((s["name"].as_str().unwrap().to_string(), key, go));
                    }
                    "doc" | "reset" | "flood" => break,
                    _ => {}
                }
            }
            if want.is_empty() {
                continue;
            }
            let name = case["name"].as_str().unwrap();
            let w = Wg::start(name, doc, c["documents"]["epoch"].as_str().unwrap());
            let server: SocketAddr = EGRESS.parse().unwrap();
            let server_pub = public(1);
            for (step, key, go) in &want {
                let got = w.rt.block_on(async {
                    let mut cl = Client::with_key(secret(*key), server_pub, server).await;
                    let init = cl.initiation();
                    cl.send_raw(&init).await;
                    match cl.recv_raw(Duration::from_secs(3)).await {
                        Some(resp) => {
                            matches!(cl.process(&resp, server), super::support::Got::Network(_))
                        }
                        None => false,
                    }
                });
                assert_eq!(
                    got, *go,
                    "{name}/{step}: the Rust client's handshake vs Go's recorded answer"
                );
            }
            w.stop(name);
            replayed += 1;
        }
        assert!(
            replayed > 0,
            "replay_tunnel: no people case with handshake steps"
        );
        println!("replay_tunnel: {replayed} cases replayed with the Rust test client");
    }
}
