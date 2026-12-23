//! internal/vpndoc: the `vpn.json` reader and its derived maps
//! (vpndoc.go). It fails closed where Go does: an unknown version
//! or key, a duplicate key, a parse error, overlapping provider ranges or
//! a duplicate address refuses the whole file. Errors are Go's
//! `err.Error()` texts, which name JSON paths and no string value of the
//! document; Go does echo a few things that aren't paths: an unknown or
//! duplicate key's name (`unknown key "<k>"`, `duplicate key "<k>"`), the
//! version number (`version <n>, want 2`) and the provider id of an
//! overlapped range (`overlaps a range of <id>`).
//!
//! Two deny-side classes (PORTING.md "Deny-side classes", W2, controller
//! ruling 2026-12-23), where Rust refuses what Go accepts:
//! - `vpndoc-trailing-close`: a document followed by a `}` or `]` (Go's
//!   `Decoder.More` is false there) is "vpn.json: trailing data"
//!   (`tests/vectors/accepted/vpndoc_trailing_close.json`);
//! - `vpndoc-duplicate-key-bytes`: two built-in peers whose keys decode to
//!   the same 32 bytes (strings that differ only by CR / LF, which the
//!   base64 decoder skips; Go compares the strings) is
//!   "builtin.peers[<i>].public_key: duplicate key"
//!   (`tests/vectors/accepted/vpndoc_duplicate_key_bytes.json`).
//!
//! The steps are Go's, in Go's order: `checkShape` (the strict shape check
//! on gocompat's `json::Decoder::token` / `more` / `decode_raw`, G-W3),
//! then gocompat's `json` decode with v1's rules (Go 1.27's jsonv2-backed
//! `encoding/json`), then `validate`, then the clock bounds. Go's
//! package-global `reserved` (+ `Reserve`) is the value [`Reserved`].
//! Pinned by `tests/vectors/vpndoc_parse.json` and `vpndoc_lookup.json`
//! (internal/vpndoc/oracle_test.go).

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use gocompat::base64::Encoding;
use gocompat::gotime::{duration_string, Time};
use gocompat::json::{self, DecodeError, DecodeOpts, Decoder, GoElem, GoTime, Slice, Token};
use gocompat::netip::{self, Addr, Prefix};
use gocompat::strconv::quote;
use gocompat::strings::trim_space;

/// Go `Version`: the only vpn.json version this reader accepts.
pub const VERSION: i64 = 2;
/// Go `BuiltinID`: the provider id of the built-in people role.
pub const BUILTIN_ID: &str = "builtin";
/// Go `SourceBuiltin`.
pub const SOURCE_BUILTIN: &str = "builtin";
/// Go `SourceHook`: a hook-sourced map (refreshed by the Hub, goes stale).
pub const SOURCE_HOOK: &str = "hook";
/// Go `SourceStatic`: an admin's static map (never stale).
pub const SOURCE_STATIC: &str = "static";
/// Go `EdgePortFirst`: 9001 + slot 0.
pub const EDGE_PORT_FIRST: i64 = 9001;
/// Go `EdgePortLast`: 9001 + slot 46.
pub const EDGE_PORT_LAST: i64 = 9001 + 46;
/// Go `MaxStaleSpan` (30 min) in nanoseconds.
pub const MAX_STALE_SPAN_NS: i64 = 30 * 60 * 1_000_000_000;
/// Go `MaxValidAhead` (1 h 5 min) in nanoseconds.
pub const MAX_VALID_AHEAD_NS: i64 = 65 * 60 * 1_000_000_000;
/// Go `MaxClockSkew` (2 min) in nanoseconds.
pub const MAX_CLOCK_SKEW_NS: i64 = 2 * 60 * 1_000_000_000;
/// Go `MaxSize`: 64 MiB.
pub const MAX_SIZE: usize = 64 << 20;

/// Go's `reserved`: ranges no provider may claim (Docker's default pools
/// 172.16.0.0/12 and 192.168.0.0/16, the link subnet 10.214.0.0/24) plus
/// the core subnets the service is given (`Reserve`, startup only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reserved(Vec<Prefix>);

impl Reserved {
    /// The three fixed ranges, then `core` (Go `Reserve(core...)`).
    pub fn new(core: &[Prefix]) -> Reserved {
        let mut v: Vec<Prefix> = ["172.16.0.0/12", "192.168.0.0/16", "10.214.0.0/24"]
            .iter()
            .filter_map(|s| netip::parse_prefix(s).ok())
            .collect();
        v.extend(core.iter().cloned());
        Reserved(v)
    }

    /// The ranges, in Go's order.
    pub fn prefixes(&self) -> &[Prefix] {
        &self.0
    }
}

impl Default for Reserved {
    fn default() -> Self {
        Reserved::new(&[])
    }
}

/// Go `Doc`, with the derived address index.
#[derive(Debug, Clone, Default)]
pub struct Doc {
    pub version: i64,
    /// Required: at or past it the whole file is invalid ([`Doc::valid`]).
    pub valid_until: Option<Time>,
    pub builtin: Option<Builtin>,
    pub providers: Vec<Provider>,
    pub devices: Vec<Device>,
    by_addr: HashMap<IpAddr, usize>,
}

/// Go `Builtin`.
#[derive(Debug, Clone, Default)]
pub struct Builtin {
    pub subnet: String,
    pub server_public_key: String,
    pub domains: Vec<String>,
    pub peers: Vec<Peer>,
    subnet_prefix: Option<Prefix>,
}

/// Go `Peer`.
#[derive(Debug, Clone, Default)]
pub struct Peer {
    pub ip: String,
    pub public_key: String,
    pub device_id: String,
    pub expires: Option<Time>,
}

/// Go `Provider`, with its parsed ranges and gateway.
#[derive(Debug, Clone, Default)]
pub struct Provider {
    pub id: String,
    pub source: String,
    pub label: String,
    pub ranges: Vec<String>,
    pub edge_port: i64,
    pub gateway_ip: String,
    pub refreshed_at: Option<Time>,
    pub stale_after: Option<Time>,
    pub stale: bool,
    prefixes: Vec<Prefix>,
    gateway: Option<Addr>,
}

/// Go `Device`, with its parsed address.
#[derive(Debug, Clone, Default)]
pub struct Device {
    pub ip: String,
    pub provider: String,
    pub user: String,
    pub device_id: String,
    pub name: String,
    pub expires: Option<Time>,
    addr: Option<Addr>,
}

/// Go `BuiltinPeer`: a parsed built-in peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinPeer {
    pub ip: Addr,
    pub public_key: [u8; 32],
    pub device_id: String,
}

// --- the decode structs (Go's field order and tags) ---

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct RawPeer: "vpndoc.Peer", "Peer" {
        ip: String => "ip",
        public_key: String => "public_key",
        device_id: String => "device_id",
        expires: Option<GoTime> => "expires",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct RawBuiltin: "vpndoc.Builtin", "Builtin" {
        subnet: String => "subnet",
        server_public_key: String => "server_public_key",
        domains: Slice<String> => "domains",
        peers: Slice<RawPeer> => "peers",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct RawProvider: "vpndoc.Provider", "Provider" {
        id: String => "id",
        source: String => "source",
        label: String => "label",
        ranges: Slice<String> => "ranges",
        edge_port: i64 => "edge_port",
        gateway_ip: String => "gateway_ip",
        refreshed_at: Option<GoTime> => "refreshed_at",
        stale_after: Option<GoTime> => "stale_after",
        stale: bool => "stale",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct RawDevice: "vpndoc.Device", "Device" {
        ip: String => "ip",
        provider: String => "provider",
        user: String => "user",
        device_id: String => "device_id",
        name: String => "name",
        expires: Option<GoTime> => "expires",
    }
}

gocompat::go_struct! {
    decode:
    #[derive(Debug, Default)]
    struct RawDoc: "vpndoc.Doc", "Doc" {
        version: i64 => "version",
        valid_until: Option<GoTime> => "valid_until",
        builtin: Option<RawBuiltin> => "builtin",
        providers: Slice<RawProvider> => "providers",
        devices: Slice<RawDevice> => "devices",
    }
}

// The Go element sizes (64-bit) for Go's slice growth; not observable here.
impl GoElem for RawPeer {
    const GO_SIZE: usize = 56;
    const GO_NOSCAN: bool = false;
}
impl GoElem for RawProvider {
    const GO_SIZE: usize = 168;
    const GO_NOSCAN: bool = false;
}
impl GoElem for RawDevice {
    const GO_SIZE: usize = 112;
    const GO_NOSCAN: bool = false;
}

fn time_of(t: Option<GoTime>) -> Option<Time> {
    t.map(|g| g.0)
}

impl From<RawDoc> for Doc {
    fn from(r: RawDoc) -> Doc {
        Doc {
            version: r.version,
            valid_until: time_of(r.valid_until),
            builtin: r.builtin.map(|b| Builtin {
                subnet: b.subnet,
                server_public_key: b.server_public_key,
                domains: b.domains.into_vec(),
                peers: b
                    .peers
                    .into_vec()
                    .into_iter()
                    .map(|p| Peer {
                        ip: p.ip,
                        public_key: p.public_key,
                        device_id: p.device_id,
                        expires: time_of(p.expires),
                    })
                    .collect(),
                subnet_prefix: None,
            }),
            providers: r
                .providers
                .into_vec()
                .into_iter()
                .map(|p| Provider {
                    id: p.id,
                    source: p.source,
                    label: p.label,
                    ranges: p.ranges.into_vec(),
                    edge_port: p.edge_port,
                    gateway_ip: p.gateway_ip,
                    refreshed_at: time_of(p.refreshed_at),
                    stale_after: time_of(p.stale_after),
                    stale: p.stale,
                    prefixes: Vec::new(),
                    gateway: None,
                })
                .collect(),
            devices: r
                .devices
                .into_vec()
                .into_iter()
                .map(|d| Device {
                    ip: d.ip,
                    provider: d.provider,
                    user: d.user,
                    device_id: d.device_id,
                    name: d.name,
                    expires: time_of(d.expires),
                    addr: None,
                })
                .collect(),
            by_addr: HashMap::new(),
        }
    }
}

// --- time ---

/// The instant in nanoseconds since the Unix epoch (wide enough for every
/// Go time this reader decodes, years 0–9999).
fn ns(t: Time) -> i128 {
    i128::from(t.unix)
        .saturating_mul(1_000_000_000)
        .saturating_add(i128::from(t.nsec))
}

fn now_ns(now: SystemTime) -> i128 {
    ns(Time::from_system_time(now))
}

/// Go `expired(t, now)`: t set and now not before it.
fn expired(t: Option<Time>, now: i128) -> bool {
    t.is_some_and(|t| now >= ns(t))
}

// --- parse ---

/// Go `ParseAt`: decode and validate `b` with the clock bounds checked
/// against `now` and the given reserved ranges. Errors are Go's texts.
pub fn parse_at(b: &[u8], now: SystemTime, reserved: &Reserved) -> Result<Doc, String> {
    if b.len() > MAX_SIZE {
        return Err("vpn.json: too large".to_string());
    }
    check_shape(b, Ty::Struct(DOC), "$").map_err(|e| format!("vpn.json: {e}"))?;
    let mut dec = Decoder::new(b, DecodeOpts::default());
    let mut raw = RawDoc::default();
    if dec.decode(&mut raw).is_err() {
        return Err("vpn.json: malformed".to_string());
    }
    if dec.more() {
        return Err("vpn.json: trailing data".to_string());
    }
    // Deny-side class vpndoc-trailing-close (PORTING.md): Go's More is
    // false before a `}` or `]` too, and Go goes on; only the end of the
    // input is the end of the document here.
    if !matches!(dec.token(), Err(DecodeError::Eof)) {
        return Err("vpn.json: trailing data".to_string());
    }
    let mut d = Doc::from(raw);
    d.validate(reserved).map_err(|e| format!("vpn.json: {e}"))?;
    let now = now_ns(now);
    if d.valid_until
        .is_some_and(|v| ns(v) > now.saturating_add(i128::from(MAX_VALID_AHEAD_NS)))
    {
        return Err(format!(
            "vpn.json: valid_until: more than {} ahead",
            duration_string(MAX_VALID_AHEAD_NS)
        ));
    }
    for (i, p) in d.providers.iter().enumerate() {
        if p.refreshed_at
            .is_some_and(|r| ns(r) > now.saturating_add(i128::from(MAX_CLOCK_SKEW_NS)))
        {
            return Err(format!(
                "vpn.json: providers[{i}].refreshed_at: in the future (more than {})",
                duration_string(MAX_CLOCK_SKEW_NS)
            ));
        }
    }
    Ok(d)
}

/// Go `ParseKey`: a strict standard base64 WireGuard key (CR and LF are
/// skipped, as Go's decoder skips them).
#[allow(clippy::result_unit_err)]
pub fn parse_key(s: &str) -> Result<[u8; 32], ()> {
    let b = Encoding::STD
        .strict()
        .decode_string(s.as_bytes())
        .map_err(|_| ())?;
    <[u8; 32]>::try_from(b.as_slice()).map_err(|_| ())
}

/// Go `Load`: read and parse `path` once.
pub fn load(path: &Path, now: SystemTime, reserved: &Reserved) -> Result<Doc, String> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err("vpn.json: missing".to_string())
        }
        Err(_) => return Err("vpn.json: unreadable".to_string()),
    };
    // Go reads the whole file and then refuses one over MaxSize; one byte
    // past it decides the same without holding the rest.
    let mut b = Vec::new();
    let limit = u64::try_from(MAX_SIZE)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if f.take(limit).read_to_end(&mut b).is_err() {
        return Err("vpn.json: unreadable".to_string());
    }
    parse_at(&b, now, reserved)
}

fn is_ipv4_prefix_8_30(p: &Prefix) -> bool {
    p.addr().is4() && p.masked() == *p && p.bits() >= 8 && p.bits() <= 30
}

/// Go `broadcast(p)`: the subnet's last address.
fn broadcast(p: &Prefix) -> Option<Addr> {
    let a = p.addr().as4()?;
    let host = 1u32
        .checked_shl(32u32.saturating_sub(u32::from(p.bits())))
        .unwrap_or(0)
        .wrapping_sub(1);
    let v = u32::from_be_bytes(a) | host;
    Some(Addr::from4(v.to_be_bytes()))
}

fn parse_v4(s: &str) -> Option<Addr> {
    netip::parse_addr(s).ok().filter(Addr::is4)
}

impl Doc {
    /// Go `validate`, in Go's order.
    fn validate(&mut self, reserved: &Reserved) -> Result<(), String> {
        if self.version != VERSION {
            return Err(format!("version {}, want {VERSION}", self.version));
        }
        if self.valid_until.is_none() {
            return Err("valid_until: missing".to_string());
        }
        if let Some(b) = self.builtin.as_mut() {
            let p = netip::parse_prefix(&b.subnet)
                .ok()
                .filter(is_ipv4_prefix_8_30)
                .ok_or("builtin.subnet: not an IPv4 prefix between /8 and /30")?;
            b.subnet_prefix = Some(p.clone());
            if parse_key(&b.server_public_key).is_err() {
                return Err("builtin.server_public_key: not a WireGuard key".to_string());
            }
            let server = p.addr().next();
            let base = p.addr();
            let bc = broadcast(&p);
            let mut ips: HashSet<IpAddr> = HashSet::new();
            let mut keys: HashSet<[u8; 32]> = HashSet::new();
            for (i, pe) in b.peers.iter().enumerate() {
                let a = parse_v4(&pe.ip)
                    .filter(|a| {
                        p.contains(a)
                            && server.as_ref() != Some(a)
                            && *a != base
                            && bc.as_ref() != Some(a)
                    })
                    .ok_or_else(|| {
                        format!("builtin.peers[{i}].ip: not a client address of the subnet")
                    })?;
                if !ips.insert(a.ip) {
                    return Err(format!("builtin.peers[{i}].ip: duplicate address"));
                }
                let Ok(key) = parse_key(&pe.public_key) else {
                    return Err(format!(
                        "builtin.peers[{i}].public_key: not a WireGuard key"
                    ));
                };
                // Go compares the key strings; equal strings are equal
                // bytes, so the decoded key catches every case Go does, at
                // the same index, plus deny-side class
                // vpndoc-duplicate-key-bytes (PORTING.md): strings that
                // differ only by CR / LF but name one key.
                if !keys.insert(key) {
                    return Err(format!("builtin.peers[{i}].public_key: duplicate key"));
                }
                if pe.device_id.is_empty() {
                    return Err(format!("builtin.peers[{i}].device_id: empty"));
                }
            }
        }
        let builtin_subnet = self.builtin.as_ref().and_then(|b| b.subnet_prefix.clone());
        let has_builtin = self.builtin.is_some();
        let mut ids: HashSet<String> = HashSet::new();
        let mut ports: HashSet<i64> = HashSet::new();
        let mut all: Vec<(Prefix, String)> = Vec::new();
        for (i, p) in self.providers.iter_mut().enumerate() {
            if p.id.is_empty() || ids.contains(&p.id) {
                return Err(format!("providers[{i}].id: empty or duplicate"));
            }
            ids.insert(p.id.clone());
            if p.ranges.is_empty() || p.ranges.len() > 8 {
                return Err(format!("providers[{i}].ranges: 1–8 IPv4 prefixes"));
            }
            for (j, r) in p.ranges.iter().enumerate() {
                let pr = netip::parse_prefix(r)
                    .ok()
                    .filter(is_ipv4_prefix_8_30)
                    .ok_or_else(|| {
                        format!("providers[{i}].ranges[{j}]: not an IPv4 prefix between /8 and /30")
                    })?;
                if reserved.0.iter().any(|rp| rp.overlaps(&pr)) {
                    return Err(format!(
                        "providers[{i}].ranges[{j}]: overlaps a Docker or core network"
                    ));
                }
                if let Some((_, owner)) = all.iter().find(|(o, _)| o.overlaps(&pr)) {
                    return Err(format!(
                        "providers[{i}].ranges[{j}]: overlaps a range of {owner}"
                    ));
                }
                all.push((pr.clone(), p.id.clone()));
                p.prefixes.push(pr);
            }
            match p.source.as_str() {
                SOURCE_BUILTIN | SOURCE_HOOK | SOURCE_STATIC => {}
                _ => return Err(format!("providers[{i}].source: builtin, hook or static")),
            }
            if (p.id == BUILTIN_ID) != (p.source == SOURCE_BUILTIN) {
                return Err(format!(
                    "providers[{i}]: the builtin id and source go together"
                ));
            }
            if p.id == BUILTIN_ID {
                if !has_builtin {
                    return Err("providers: builtin provider without a builtin section".to_string());
                }
                if p.prefixes.len() != 1 || p.prefixes.first() != builtin_subnet.as_ref() {
                    return Err("providers: builtin ranges differ from builtin.subnet".to_string());
                }
                if p.edge_port != 0
                    || !p.gateway_ip.is_empty()
                    || p.refreshed_at.is_some()
                    || p.stale_after.is_some()
                {
                    return Err("providers: builtin has an edge port, a gateway, refreshed_at or stale_after".to_string());
                }
                continue;
            }
            if p.edge_port < EDGE_PORT_FIRST
                || p.edge_port > EDGE_PORT_LAST
                || ports.contains(&p.edge_port)
            {
                return Err(format!(
                    "providers[{i}].edge_port: outside {EDGE_PORT_FIRST}–{EDGE_PORT_LAST} or duplicate"
                ));
            }
            ports.insert(p.edge_port);
            if p.source == SOURCE_HOOK {
                let (Some(r), Some(s)) = (p.refreshed_at, p.stale_after) else {
                    return Err(format!(
                        "providers[{i}]: a hook provider needs refreshed_at and stale_after"
                    ));
                };
                // Go's Sub saturates at ±292 years; the sign and the
                // comparison with 30 min are the same unsaturated.
                let span = ns(s).saturating_sub(ns(r));
                if span <= 0 || span > i128::from(MAX_STALE_SPAN_NS) {
                    return Err(format!(
                        "providers[{i}].stale_after: not within {} after refreshed_at",
                        duration_string(MAX_STALE_SPAN_NS)
                    ));
                }
            } else if p.refreshed_at.is_some() || p.stale_after.is_some() {
                return Err(format!(
                    "providers[{i}]: a static provider carries no refreshed_at or stale_after"
                ));
            }
            let g = parse_v4(&p.gateway_ip)
                .ok_or_else(|| format!("providers[{i}].gateway_ip: not an IPv4 address"))?;
            p.gateway = Some(g);
        }
        if has_builtin && self.provider_by_id(BUILTIN_ID).is_none() {
            return Err("builtin: a builtin section without a builtin provider".to_string());
        }
        let mut by_addr: HashMap<IpAddr, usize> = HashMap::new();
        for i in 0..self.devices.len() {
            let Some(dv) = self.devices.get(i) else {
                break;
            };
            let a =
                parse_v4(&dv.ip).ok_or_else(|| format!("devices[{i}].ip: not an IPv4 address"))?;
            if by_addr.contains_key(&a.ip) {
                return Err(format!("devices[{i}].ip: duplicate address"));
            }
            let Some(p) = self.provider_by_id(&dv.provider) else {
                return Err(format!("devices[{i}].provider: not a provider of the file"));
            };
            if !p.contains(&a) {
                return Err(format!("devices[{i}].ip: outside its provider's ranges"));
            }
            if dv.user.is_empty() || dv.device_id.is_empty() {
                return Err(format!("devices[{i}]: empty user or device_id"));
            }
            by_addr.insert(a.ip, i);
            if let Some(dv) = self.devices.get_mut(i) {
                dv.addr = Some(a);
            }
        }
        self.by_addr = by_addr;
        Ok(())
    }

    /// Go `ProviderOf`: the provider whose ranges hold `a` (ranges are
    /// disjoint).
    pub fn provider_of(&self, a: &Addr) -> Option<&Provider> {
        self.providers.iter().find(|p| p.contains(a))
    }

    /// Go `ProviderByID`.
    pub fn provider_by_id(&self, id: &str) -> Option<&Provider> {
        self.providers.iter().find(|p| p.id == id)
    }

    /// Go `Device`: the device with address `a` under `provider` (which
    /// must come from the ingress the connection arrived through), or
    /// None when the document is invalid at `now`, the provider is absent,
    /// stale or doesn't hold `a`, no device of it has `a`, the device has
    /// expired, or (built-in) its peer is missing or expired.
    pub fn device(&self, provider: &str, a: &Addr, now: SystemTime) -> Option<&Device> {
        if !self.valid(now) {
            return None;
        }
        let p = self.provider_by_id(provider)?;
        if !p.contains(a) || !p.fresh(now) {
            return None;
        }
        let dv = self.devices.get(*self.by_addr.get(&a.ip)?)?;
        if dv.provider != provider {
            return None;
        }
        let now = now_ns(now);
        if expired(dv.expires, now) {
            return None;
        }
        if provider == BUILTIN_ID {
            let b = self.builtin.as_ref()?;
            let ok = b.peers.iter().any(|pe| {
                pe.ip == dv.ip && pe.device_id == dv.device_id && !expired(pe.expires, now)
            });
            if !ok {
                return None;
            }
        }
        Some(dv)
    }

    /// Go `Valid`: valid_until still ahead at `now`.
    pub fn valid(&self, now: SystemTime) -> bool {
        self.valid_until.is_some_and(|v| now_ns(now) < ns(v))
    }

    /// Go `BuiltinPeers`: the built-in peers not expired at `now` (none
    /// past valid_until).
    pub fn builtin_peers(&self, now: SystemTime) -> Vec<BuiltinPeer> {
        let Some(b) = self.builtin.as_ref().filter(|_| self.valid(now)) else {
            return Vec::new();
        };
        let now = now_ns(now);
        b.peers
            .iter()
            .filter(|pe| !expired(pe.expires, now))
            .filter_map(|pe| {
                Some(BuiltinPeer {
                    ip: netip::parse_addr(&pe.ip).ok()?,
                    public_key: parse_key(&pe.public_key).ok()?,
                    device_id: pe.device_id.clone(),
                })
            })
            .collect()
    }
}

impl Builtin {
    /// Go `SubnetPrefix`: the parsed built-in subnet.
    pub fn subnet_prefix(&self) -> Option<&Prefix> {
        self.subnet_prefix.as_ref()
    }
}

impl Provider {
    fn contains(&self, a: &Addr) -> bool {
        self.prefixes.iter().any(|p| p.contains(a))
    }

    /// Go `Prefixes`: the parsed ranges.
    pub fn prefixes(&self) -> &[Prefix] {
        &self.prefixes
    }

    /// Go `Gateway`: the assigned gateway on portcullis-vpn (None for the
    /// built-in).
    pub fn gateway(&self) -> Option<&Addr> {
        self.gateway.as_ref()
    }

    /// Go `Fresh`: never when marked stale; the built-in and a static map
    /// always; a hook map only before its stale_after; an unknown source
    /// never.
    pub fn fresh(&self, now: SystemTime) -> bool {
        if self.stale {
            return false;
        }
        match self.source.as_str() {
            SOURCE_BUILTIN | SOURCE_STATIC => true,
            SOURCE_HOOK => self.stale_after.is_some_and(|s| now_ns(now) < ns(s)),
            _ => false,
        }
    }
}

impl Device {
    /// The parsed address (set on every device of an accepted document).
    pub fn addr(&self) -> Option<&Addr> {
        self.addr.as_ref()
    }
}

// --- checkShape: unknown / duplicate / case-folded keys, nulls ---

/// The reflect.Type shapes checkShape walks.
#[derive(Clone, Copy)]
enum Ty {
    Str,
    Int,
    Bool,
    /// `*time.Time`.
    PtrTime,
    /// `*Builtin`.
    PtrStruct(&'static [(&'static str, Ty)]),
    Struct(&'static [(&'static str, Ty)]),
    Slice(&'static Ty),
}

const PEER: &[(&str, Ty)] = &[
    ("ip", Ty::Str),
    ("public_key", Ty::Str),
    ("device_id", Ty::Str),
    ("expires", Ty::PtrTime),
];
const BUILTIN: &[(&str, Ty)] = &[
    ("subnet", Ty::Str),
    ("server_public_key", Ty::Str),
    ("domains", Ty::Slice(&Ty::Str)),
    ("peers", Ty::Slice(&Ty::Struct(PEER))),
];
const PROVIDER: &[(&str, Ty)] = &[
    ("id", Ty::Str),
    ("source", Ty::Str),
    ("label", Ty::Str),
    ("ranges", Ty::Slice(&Ty::Str)),
    ("edge_port", Ty::Int),
    ("gateway_ip", Ty::Str),
    ("refreshed_at", Ty::PtrTime),
    ("stale_after", Ty::PtrTime),
    ("stale", Ty::Bool),
];
const DEVICE: &[(&str, Ty)] = &[
    ("ip", Ty::Str),
    ("provider", Ty::Str),
    ("user", Ty::Str),
    ("device_id", Ty::Str),
    ("name", Ty::Str),
    ("expires", Ty::PtrTime),
];
const DOC: &[(&str, Ty)] = &[
    ("version", Ty::Int),
    ("valid_until", Ty::PtrTime),
    ("builtin", Ty::PtrStruct(BUILTIN)),
    ("providers", Ty::Slice(&Ty::Struct(PROVIDER))),
    ("devices", Ty::Slice(&Ty::Struct(DEVICE))),
];

/// Go `checkShape(raw, t, path)`. The recursion follows the schema (at
/// most four levels), never the input's nesting.
fn check_shape(raw: &[u8], t: Ty, path: &str) -> Result<(), String> {
    let raw = trim_space(raw);
    if raw == b"null" {
        // null only where the contract allows it: the optional times and
        // builtin (a null valid_until is then refused by validate).
        if path == "$" || !matches!(t, Ty::PtrTime | Ty::PtrStruct(_)) {
            return Err(format!("{path}: null"));
        }
        return Ok(());
    }
    match t {
        Ty::PtrTime => {
            let mut tm = GoTime::default();
            json::unmarshal_bytes(raw, &mut tm).map_err(|_| format!("{path}: not an RFC 3339 time"))
        }
        Ty::Struct(fields) | Ty::PtrStruct(fields) => {
            let (keys, vals) = object(raw, path)?;
            for (k, v) in keys.iter().zip(vals.iter()) {
                let Some((_, ft)) = fields.iter().find(|(name, _)| name == k) else {
                    return Err(format!("{path}: unknown key {}", quote(k)));
                };
                check_shape(v, *ft, &format!("{path}.{k}"))?;
            }
            if path == "$" && !keys.iter().any(|k| k == "version") {
                return Err("$: missing version".to_string());
            }
            Ok(())
        }
        Ty::Slice(elem) => {
            let items = list(raw).ok_or_else(|| format!("{path}: not a list"))?;
            for (i, it) in items.iter().enumerate() {
                check_shape(it, *elem, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        Ty::Str | Ty::Int | Ty::Bool => Ok(()),
    }
}

/// Go `json.Unmarshal(raw, &[]json.RawMessage)` of one valid value: its
/// items, or None when it isn't an array.
fn list(raw: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut dec = Decoder::new(raw, DecodeOpts::default());
    if dec.token().ok()? != Token::Delim('[') {
        return None;
    }
    let mut items = Vec::new();
    while dec.more() {
        items.push(dec.decode_raw().ok()?);
    }
    dec.token().ok()?;
    Some(items)
}

/// Go `object(raw, path)`: the keys and raw values of an object, refusing
/// a duplicate key (after unescaping).
fn object(raw: &[u8], path: &str) -> Result<(Vec<String>, Vec<Vec<u8>>), String> {
    let mut dec = Decoder::new(raw, DecodeOpts::default());
    match dec.token() {
        Ok(Token::Delim('{')) => {}
        _ => return Err(format!("{path}: not an object")),
    }
    let malformed = || format!("{path}: malformed object");
    let mut keys: Vec<String> = Vec::new();
    let mut vals: Vec<Vec<u8>> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    while dec.more() {
        let k = match dec.token().map_err(|_| malformed())? {
            Token::String(s) => s,
            _ => String::new(),
        };
        if seen.contains(&k) {
            return Err(format!("{path}: duplicate key {}", quote(&k)));
        }
        seen.insert(k.clone());
        let v = dec.decode_raw().map_err(|_| malformed())?;
        keys.push(k);
        vals.push(v);
    }
    dec.token().map_err(|_| malformed())?;
    Ok((keys, vals))
}

// --- the watcher ---

/// Go `Watcher`: polls a vpn.json path by stat and calls back on every
/// change (also when the file appears, disappears or stops parsing); the
/// first poll always calls back.
#[derive(Debug, Clone)]
pub struct Watcher {
    pub path: PathBuf,
    /// Zero = 2 s.
    pub every: Duration,
}

impl Watcher {
    /// Go `Run`: poll until the future is dropped. `f` gets the parsed
    /// document or the error (a stat error = "vpn.json: unreadable"); the
    /// clock and the reserved ranges are Parse's.
    pub async fn run(
        &self,
        clock: impl Fn() -> SystemTime,
        reserved: &Reserved,
        mut f: impl FnMut(Result<Doc, String>),
    ) {
        crate::watch::run(&self.path, self.every, |stamp| {
            if stamp.is_error() {
                f(Err("vpn.json: unreadable".to_string()));
            } else {
                f(load(&self.path, clock(), reserved));
            }
        })
        .await;
    }
}
