//! The VPN binding (group-gate.py ~1700–2230, contract §4 / §16): the Hub's
//! `vpn.json` v2 (`parse_vpn_doc`, `load_vpn_file`), the device lookup, the
//! client address, the core-host classes and `vpn_binding`.
//!
//! Everything fails closed, as in Python: a missing / unreadable / invalid
//! vpn.json (`load_vpn_file` → None) satisfies no binding. The document is
//! read with `pyjson::py_json_load_bytes_unique_keys` (`_vpn_pairs`: a
//! duplicate key refuses it, raised as its object closes). A text
//! `json.loads` accepts but `pyjson` refuses (`JsonError::Unsupported`) is
//! invalid here too — Python refuses most of those as well (no float, deep
//! value or lone surrogate is valid anywhere but a label / name); where it
//! would load (a lone surrogate in a `label` or `name`) Rust denies every
//! VPN-only request instead (stricter, PORTING.md).
//!
//! Times are `f64` epoch seconds compared exactly as Python compares floats
//! (NaN never `<`). The only ints compared are `version` and `edge_port`,
//! as their exact decimal text (`PyValue::Int`), never through a float.

use crate::config::VpnMode;
use crate::paths::normalize_path_candidates;
use crate::policy::{py_os_error_name, HostKind, Policy};
use crate::pydatetime::parse_rfc3339;
use crate::pydict::PyDict;
use crate::pyfmt::py_repr_str;
use crate::pyipaddress::{ipv4_to_string, parse_ipv4_address, IPv4Network};
use crate::pyjson::{py_json_load_bytes_unique_keys, JsonError, PyMap, PyValue};
use crate::pyunicode::{py_lower, py_strip};
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::sync::{Arc, Mutex};

/// VPN_AUTH_PATH / VPN_PORTAL_PATH / VPN_PUBLIC_GUARD_PATH.
pub const VPN_AUTH_PATH: &str = "/auth/vpn";
pub const VPN_PORTAL_PATH: &str = "/portal/vpn";
pub const VPN_PUBLIC_GUARD_PATH: &str = "/public-guard/vpn";
/// VPN_DOC_VERSION.
pub const VPN_DOC_VERSION: &str = "2";
/// VPN_BUILTIN.
pub const VPN_BUILTIN: &str = "builtin";
/// VPN_EDGE_PORTS = range(9001, 9001 + 47).
pub const VPN_EDGE_PORTS: std::ops::RangeInclusive<i64> = 9001..=9047;
/// VPN_MAX_STALE_SPAN: a hook provider's stale_after − refreshed_at.
pub const VPN_MAX_STALE_SPAN: f64 = 1800.0;
/// VPN_MAX_VALID_AHEAD (s).
pub const VPN_MAX_VALID_AHEAD: f64 = 3900.0;
/// VPN_MAX_CLOCK_SKEW (s).
pub const VPN_MAX_CLOCK_SKEW: f64 = 120.0;
/// VPN_REQUIRED_TEXT / VPN_NOT_YOURS_TEXT / VPN_STALE_TEXT.
pub const VPN_REQUIRED_TEXT: &str =
    "This app is only reachable over a Portcullis VPN. Connect your device and reload.";
pub const VPN_NOT_YOURS_TEXT: &str = "this device isn't yours; sign in on your own device";
pub const VPN_STALE_TEXT: &str = "your VPN's device list is out of date; try again in a minute";

/// A provider's `source` (VPN_SOURCES).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnSource {
    Builtin,
    Hook,
    Static,
}

impl VpnSource {
    pub fn as_str(self) -> &'static str {
        match self {
            VpnSource::Builtin => "builtin",
            VpnSource::Hook => "hook",
            VpnSource::Static => "static",
        }
    }
}

/// `providers[id]`.
#[derive(Debug, Clone, PartialEq)]
pub struct VpnProvider {
    pub id: String,
    pub source: VpnSource,
    pub nets: Vec<IPv4Network>,
    pub stale: bool,
    pub stale_after: Option<f64>,
    pub refreshed_at: Option<f64>,
}

/// `devices[ip]`.
#[derive(Debug, Clone, PartialEq)]
pub struct VpnDevice {
    /// `str(IPv4Address)`.
    pub ip: String,
    pub addr: u32,
    pub provider: String,
    pub user: String,
    pub device_id: String,
    pub name: String,
    pub expires: Option<f64>,
}

/// The validated vpn.json (`parse_vpn_doc`'s dict).
#[derive(Debug, Clone, PartialEq)]
pub struct VpnDoc {
    pub valid_until: f64,
    pub providers: PyDict<VpnProvider>,
    /// [(net, provider id)] in file order.
    pub nets: Vec<(IPv4Network, String)>,
    pub devices: PyDict<VpnDevice>,
    /// The built-in peers: (ip, device_id, expires), file order.
    pub peers: Vec<(String, String, Option<f64>)>,
    peer_index: HashMap<(String, String), Option<f64>>,
}

impl VpnDoc {
    fn peer(&self, ip: &str, device_id: &str) -> Option<Option<f64>> {
        self.peer_index
            .get(&(ip.to_string(), device_id.to_string()))
            .copied()
    }
}

/// `_vpn_keys(obj, allowed, where)`: the object, or why not.
fn vpn_keys<'a>(obj: Option<&'a PyValue>, allowed: &[&str], w: &str) -> Result<&'a PyMap, String> {
    let Some(PyValue::Object(m)) = obj else {
        return Err(format!("{w}: not an object"));
    };
    // sorted(unknown)[0]: str order = code point order = UTF-8 byte order.
    let unknown = m.keys().filter(|k| !allowed.contains(&k.as_str())).min();
    match unknown {
        Some(k) => Err(format!("{w}: unknown key {}", py_repr_str(k))),
        None => Ok(m),
    }
}

/// `_vpn_str(obj, key, where, nonempty)`.
fn vpn_str(obj: &PyMap, key: &str, w: &str, nonempty: bool) -> Result<String, String> {
    match obj.get(key) {
        None if !nonempty => Ok(String::new()),
        Some(PyValue::String(s)) if !(nonempty && s.is_empty()) => Ok(s.clone()),
        _ => Err(format!(
            "{w}.{key}: not a{} string",
            if nonempty { " non-empty" } else { "" }
        )),
    }
}

/// `_vpn_time(obj, key, where)`: None for missing / null.
fn vpn_time(obj: &PyMap, key: &str, w: &str) -> Result<Option<f64>, String> {
    match obj.get(key) {
        None | Some(PyValue::Null) => Ok(None),
        Some(PyValue::String(s)) => parse_rfc3339(s)
            .map(Some)
            .map_err(|_| format!("{w}.{key}: not an RFC 3339 time")),
        Some(_) => Err(format!("{w}.{key}: not an RFC 3339 time")),
    }
}

/// `IPv4Address(x)` for an int (a bool is an int): 0–2**32-1.
fn int_address(v: &PyValue) -> Option<Option<u32>> {
    match v {
        PyValue::Bool(b) => Some(Some(u32::from(*b))),
        PyValue::Int(text) => Some(text.parse::<u32>().ok()),
        _ => None,
    }
}

/// `IPv4Address(value)`: a str, or an int (bool) in range; anything else's
/// `str()` is never an address.
fn py_ipv4_address(v: Option<&PyValue>) -> Option<u32> {
    match v {
        Some(PyValue::String(s)) => parse_ipv4_address(s),
        Some(x) => int_address(x).flatten(),
        None => None,
    }
}

/// `_vpn_v4(text, where)`.
fn vpn_v4(v: Option<&PyValue>, w: &str) -> Result<u32, String> {
    py_ipv4_address(v).ok_or_else(|| format!("{w}: not an IPv4 address"))
}

/// `_vpn_net(text, where)`: `IPv4Network(text, strict=True)`, /8–/30.
fn vpn_net(v: Option<&PyValue>, w: &str) -> Result<IPv4Network, String> {
    let net = match v {
        Some(PyValue::String(s)) => IPv4Network::parse_strict(s),
        Some(x) => int_address(x).flatten().map(IPv4Network::from_int),
        None => None,
    }
    .ok_or_else(|| format!("{w}: not an IPv4 prefix without host bits"))?;
    if !(8..=30).contains(&net.prefixlen()) {
        return Err(format!("{w}: not between /8 and /30"));
    }
    Ok(net)
}

/// The standard base64 alphabet, in value order.
const B64_ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_value(c: char) -> Option<usize> {
    B64_ALPHABET.find(c)
}

/// `_vpn_key_ok(text)`: `b64decode(text, validate=True)` is 32 bytes whose
/// `b64encode` is `text` — exactly 43 alphabet characters (the last with
/// its two low bits clear) and one `=`.
fn vpn_key_ok(v: Option<&PyValue>) -> bool {
    let Some(PyValue::String(s)) = v else {
        return false;
    };
    let chars: Vec<char> = s.chars().collect();
    let (Some(body), Some('=')) = (chars.get(..43), chars.get(43)) else {
        return false;
    };
    chars.len() == 44
        && body.iter().all(|&c| b64_value(c).is_some())
        && body
            .last()
            .and_then(|&c| b64_value(c))
            .is_some_and(|x| x & 3 == 0)
}

/// `type(v) is int` (not bool): the int's decimal text.
fn exact_int(v: Option<&PyValue>) -> Option<&str> {
    match v {
        Some(PyValue::Int(t)) => Some(t.as_str()),
        _ => None,
    }
}

/// `parse_vpn_doc(doc, now)`: the validated vpn.json, or the ValueError's
/// text. `reserved` = VPN_RESERVED (`Config::vpn_reserved`).
pub fn parse_vpn_doc(doc: &PyValue, now: f64, reserved: &[IPv4Network]) -> Result<VpnDoc, String> {
    let doc = vpn_keys(
        Some(doc),
        &["version", "valid_until", "builtin", "providers", "devices"],
        "$",
    )?;
    if exact_int(doc.get("version")) != Some(VPN_DOC_VERSION) {
        return Err(format!("version: only {VPN_DOC_VERSION}"));
    }
    if !matches!(doc.get("valid_until"), Some(PyValue::String(_))) {
        return Err("valid_until: missing".into());
    }
    let valid_until = vpn_time(doc, "valid_until", "$")?.unwrap_or(f64::NAN);
    let builtin = doc.get("builtin").filter(|b| !b.is_null());
    let mut subnet = None;
    let mut peers = Vec::new();
    let mut peer_index = HashMap::new();
    if let Some(b) = builtin {
        let b = vpn_keys(
            Some(b),
            &["subnet", "server_public_key", "domains", "peers"],
            "builtin",
        )?;
        let net = vpn_net(b.get("subnet"), "builtin.subnet")?;
        subnet = Some(net);
        if !vpn_key_ok(b.get("server_public_key")) {
            return Err("builtin.server_public_key: not a WireGuard key".into());
        }
        let domains_ok = match b.get("domains") {
            None => true,
            Some(PyValue::Array(items)) => items.iter().all(|x| x.as_str().is_some()),
            Some(_) => false,
        };
        if !domains_ok {
            return Err("builtin.domains: not a list of names".into());
        }
        let empty = Vec::new();
        let plist = match b.get("peers") {
            None => &empty,
            Some(PyValue::Array(items)) => items,
            Some(_) => return Err("builtin.peers: not a list".into()),
        };
        let mut ips = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for (i, pe) in plist.iter().enumerate() {
            let w = format!("builtin.peers[{i}]");
            let pe = vpn_keys(Some(pe), &["ip", "public_key", "device_id", "expires"], &w)?;
            let a = vpn_v4(pe.get("ip"), &format!("{w}.ip"))?;
            let n = net.network_address();
            let special = a == n || Some(a) == n.checked_add(1) || a == net.broadcast_address();
            if !net.contains(a) || special {
                return Err(format!("{w}.ip: not a client address of the subnet"));
            }
            if ips.contains(&a) {
                return Err(format!("{w}.ip: duplicate address"));
            }
            let key = pe.get("public_key");
            let dup = key
                .and_then(PyValue::as_str)
                .is_some_and(|k| keys.contains(k));
            if !vpn_key_ok(key) || dup {
                return Err(format!("{w}.public_key: not a WireGuard key or duplicate"));
            }
            let did = vpn_str(pe, "device_id", &w, true)?;
            ips.insert(a);
            keys.insert(
                key.and_then(PyValue::as_str)
                    .unwrap_or_default()
                    .to_string(),
            );
            let expires = vpn_time(pe, "expires", &w)?;
            let ip = ipv4_to_string(a);
            peer_index.insert((ip.clone(), did.clone()), expires);
            peers.push((ip, did, expires));
        }
    }

    let empty = Vec::new();
    let plist = match doc.get("providers") {
        None => &empty,
        Some(PyValue::Array(items)) => items,
        Some(_) => return Err("providers: not a list".into()),
    };
    let mut providers: PyDict<VpnProvider> = PyDict::new();
    let mut nets: Vec<(IPv4Network, String)> = Vec::new();
    let mut ports: BTreeSet<String> = BTreeSet::new();
    for (i, p) in plist.iter().enumerate() {
        let w = format!("providers[{i}]");
        let p = vpn_keys(
            Some(p),
            &[
                "id",
                "source",
                "label",
                "ranges",
                "edge_port",
                "gateway_ip",
                "refreshed_at",
                "stale_after",
                "stale",
            ],
            &w,
        )?;
        let pid = vpn_str(p, "id", &w, true)?;
        if providers.contains_key(&pid) {
            return Err(format!("{w}.id: duplicate"));
        }
        let source = match p.get("source").and_then(PyValue::as_str) {
            Some("builtin") => VpnSource::Builtin,
            Some("hook") => VpnSource::Hook,
            Some("static") => VpnSource::Static,
            _ => return Err(format!("{w}.source: builtin, hook or static")),
        };
        if (pid == VPN_BUILTIN) != (source == VpnSource::Builtin) {
            return Err(format!("{w}: the builtin id and source go together"));
        }
        vpn_str(p, "label", &w, false)?;
        let ranges = match p.get("ranges") {
            Some(PyValue::Array(r)) if (1..=8).contains(&r.len()) => r,
            _ => return Err(format!("{w}.ranges: 1–8 IPv4 prefixes")),
        };
        let mut own = Vec::new();
        for (j, r) in ranges.iter().enumerate() {
            let wr = format!("{w}.ranges[{j}]");
            let n = vpn_net(Some(r), &wr)?;
            if reserved.iter().any(|core| n.overlaps(core)) {
                return Err(format!("{wr}: overlaps a Docker or core network"));
            }
            if let Some((_, oid)) = nets.iter().find(|(other, _)| other.overlaps(&n)) {
                return Err(format!("{wr}: overlaps a range of {oid}"));
            }
            nets.push((n, pid.clone()));
            own.push(n);
        }
        let stale = match p.get("stale") {
            None => false,
            Some(PyValue::Bool(b)) => *b,
            Some(_) => return Err(format!("{w}.stale: not a boolean")),
        };
        let port = match p.get("edge_port") {
            None => "0",
            Some(PyValue::Int(t)) => t.as_str(),
            Some(_) => return Err(format!("{w}.edge_port: not an integer")),
        };
        let gateway = vpn_str(p, "gateway_ip", &w, false)?;
        let refreshed = vpn_time(p, "refreshed_at", &w)?;
        let stale_after = vpn_time(p, "stale_after", &w)?;
        if pid == VPN_BUILTIN {
            let Some(net) = subnet else {
                return Err("providers: a builtin provider without a builtin section".into());
            };
            if own != [net] {
                return Err("providers: builtin ranges differ from builtin.subnet".into());
            }
            if port != "0" || !gateway.is_empty() || refreshed.is_some() || stale_after.is_some() {
                return Err(
                    "providers: builtin has an edge port, a gateway, refreshed_at or stale_after"
                        .into(),
                );
            }
        } else {
            let in_range = port
                .parse::<i64>()
                .is_ok_and(|n| VPN_EDGE_PORTS.contains(&n));
            if !in_range || ports.contains(port) {
                return Err(format!("{w}.edge_port: outside 9001–9047 or duplicate"));
            }
            ports.insert(port.to_string());
            vpn_v4(
                Some(&PyValue::String(gateway.clone())),
                &format!("{w}.gateway_ip"),
            )?;
            if source == VpnSource::Hook {
                let (Some(r), Some(s)) = (refreshed, stale_after) else {
                    return Err(format!(
                        "{w}: a hook provider needs refreshed_at and stale_after"
                    ));
                };
                let span = s - r;
                if !(0.0 < span && span <= VPN_MAX_STALE_SPAN) {
                    return Err(format!(
                        "{w}.stale_after: not within 30 min after refreshed_at"
                    ));
                }
            } else if refreshed.is_some() || stale_after.is_some() {
                return Err(format!(
                    "{w}: a static provider carries no refreshed_at or stale_after"
                ));
            }
        }
        providers.insert(
            pid.clone(),
            VpnProvider {
                id: pid,
                source,
                nets: own,
                stale,
                stale_after,
                refreshed_at: refreshed,
            },
        );
    }
    if builtin.is_some() && !providers.contains_key(VPN_BUILTIN) {
        return Err("builtin: a builtin section without a builtin provider".into());
    }

    let dlist = match doc.get("devices") {
        None => &empty,
        Some(PyValue::Array(items)) => items,
        Some(_) => return Err("devices: not a list".into()),
    };
    let mut devices: PyDict<VpnDevice> = PyDict::new();
    for (i, d) in dlist.iter().enumerate() {
        let w = format!("devices[{i}]");
        let d = vpn_keys(
            Some(d),
            &["ip", "provider", "user", "device_id", "name", "expires"],
            &w,
        )?;
        let a = vpn_v4(d.get("ip"), &format!("{w}.ip"))?;
        let ip = ipv4_to_string(a);
        if devices.contains_key(&ip) {
            return Err(format!("{w}.ip: duplicate address"));
        }
        let pid = vpn_str(d, "provider", &w, true)?;
        let Some(p) = providers.get(&pid) else {
            return Err(format!("{w}.provider: not a provider of the file"));
        };
        if !p.nets.iter().any(|n| n.contains(a)) {
            return Err(format!("{w}.ip: outside its provider's ranges"));
        }
        let user = vpn_str(d, "user", &w, true)?;
        let device_id = vpn_str(d, "device_id", &w, true)?;
        let name = vpn_str(d, "name", &w, false)?;
        let expires = vpn_time(d, "expires", &w)?;
        devices.insert(
            ip.clone(),
            VpnDevice {
                ip,
                addr: a,
                provider: pid,
                user,
                device_id,
                name,
                expires,
            },
        );
    }
    if valid_until > now + VPN_MAX_VALID_AHEAD {
        return Err("valid_until: more than 1h5m ahead".into());
    }
    for (pid, p) in providers.iter() {
        if p.refreshed_at.is_some_and(|r| r > now + VPN_MAX_CLOCK_SKEW) {
            return Err(format!(
                "providers[{pid}].refreshed_at: in the future (more than 2m)"
            ));
        }
    }
    Ok(VpnDoc {
        valid_until,
        providers,
        nets,
        devices,
        peers,
        peer_index,
    })
}

/// `vpn_doc_valid(doc, now)`: valid_until still ahead.
pub fn vpn_doc_valid(doc: Option<&VpnDoc>, now: f64) -> bool {
    doc.is_some_and(|d| now < d.valid_until)
}

/// `vpn_provider_fresh(p, now)`.
pub fn vpn_provider_fresh(p: &VpnProvider, now: f64) -> bool {
    if p.stale {
        return false;
    }
    match p.source {
        VpnSource::Builtin | VpnSource::Static => true,
        VpnSource::Hook => p.stale_after.is_some_and(|s| now < s),
    }
}

/// `vpn_provider_of(doc, addr)`: the provider of the first range holding it.
pub fn vpn_provider_of(doc: &VpnDoc, addr: u32) -> Option<&VpnProvider> {
    doc.nets
        .iter()
        .find(|(n, _)| n.contains(addr))
        .and_then(|(_, pid)| doc.providers.get(pid))
}

/// `_vpn_device_state(doc, provider, addr, now)`: (device, "") or (None,
/// "unknown" | "expired" | "stale" | "outside" | "doc_expired").
fn device_state<'a>(
    doc: &'a VpnDoc,
    provider: &str,
    addr: u32,
    now: f64,
) -> (Option<&'a VpnDevice>, &'static str) {
    if !vpn_doc_valid(Some(doc), now) {
        return (None, "doc_expired");
    }
    let Some(p) = doc.providers.get(provider) else {
        return (None, "outside");
    };
    if vpn_provider_of(doc, addr).map(|x| x.id.as_str()) != Some(p.id.as_str()) {
        return (None, "outside");
    }
    if !vpn_provider_fresh(p, now) {
        return (None, "stale");
    }
    let Some(d) = doc
        .devices
        .get(&ipv4_to_string(addr))
        .filter(|d| d.provider == provider)
    else {
        return (None, "unknown");
    };
    if d.expires.is_some_and(|e| now >= e) {
        return (None, "expired");
    }
    if provider == VPN_BUILTIN {
        match doc.peer(&d.ip, &d.device_id) {
            None => return (None, "unknown"),
            Some(Some(e)) if now >= e => return (None, "expired"),
            Some(_) => {}
        }
    }
    (Some(d), "")
}

/// `vpn_device(doc, provider, ip, now)`: the usable device of `provider`
/// at `ip` (an address string), or None.
pub fn vpn_device<'a>(
    doc: &'a VpnDoc,
    provider: &str,
    ip: &str,
    now: f64,
) -> Option<&'a VpnDevice> {
    let addr = parse_ipv4_address(ip)?;
    device_state(doc, provider, addr, now).0
}

/// `client_address(headers)`: the last X-Forwarded-For entry as IPv4.
/// `headers` = (name, value) pairs as the server hands them over;
/// `HTTPMessage.get` = the first header of that name.
pub fn client_address(headers: &[(String, String)]) -> Option<u32> {
    let raw = headers
        .iter()
        .find(|(k, _)| py_lower(k) == "x-forwarded-for")
        .map_or("", |(_, v)| v.as_str());
    let last = raw.rsplit(',').next().unwrap_or_default();
    parse_ipv4_address(py_strip(last))
}

/// A core host's class (CORE_HOST_CLASSES; `enrol` = people's /vpn/ paths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreClass {
    Admin,
    Core,
    Enrol,
}

impl CoreClass {
    pub fn as_str(self) -> &'static str {
        match self {
            CoreClass::Admin => "admin",
            CoreClass::Core => "core",
            CoreClass::Enrol => "enrol",
        }
    }
}

/// `core_class(host, raw_uri)` (`raw_uri` None = no header).
pub fn core_class(domain: &str, host: &str, raw_uri: Option<&str>) -> Option<CoreClass> {
    let sub: String = if host == domain {
        String::new()
    } else {
        // host[: -len(DOMAIN) - 1]
        let n = host.chars().count();
        let k = domain.chars().count().saturating_add(1);
        host.chars().take(n.saturating_sub(k)).collect()
    };
    let cls = match sub.as_str() {
        "traefik" | "hub" | "directory" | "metrics" | "auth" => CoreClass::Admin,
        "people" | "" => CoreClass::Core,
        _ => return None,
    };
    if cls == CoreClass::Core && sub == "people" {
        let uri = raw_uri.filter(|u| !u.is_empty()).unwrap_or("/");
        return match normalize_path_candidates(uri) {
            Err(_) => Some(CoreClass::Core),
            Ok(c) if !c.is_empty() && c.iter().all(|x| x.starts_with("/vpn/")) => {
                Some(CoreClass::Enrol)
            }
            Ok(_) => Some(CoreClass::Core),
        };
    }
    Some(cls)
}

/// GATE_VPN_MODE (unset = apps): `vpn_mode_from_env`'s first check.
pub fn vpn_mode_value(mode: Option<&str>) -> Result<VpnMode, String> {
    match mode.unwrap_or("apps") {
        "apps" => Ok(VpnMode::Apps),
        "admin" => Ok(VpnMode::Admin),
        "server" => Ok(VpnMode::Server),
        _ => Err("GATE_VPN_MODE must be apps, admin or server".into()),
    }
}

/// GATE_VPN_PUBLIC_ENROL (unset = true): `vpn_mode_from_env`'s second check.
pub fn public_enrol_value(pe: Option<&str>) -> Result<bool, String> {
    match pe.unwrap_or("true") {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err("GATE_VPN_PUBLIC_ENROL must be true or false".into()),
    }
}

/// `vpn_mode_from_env(env)`: (mode, public_enrol) or the ValueError's text
/// (group-gate refuses to start; `Config` reads these at start-up).
pub fn vpn_mode_from_env(mode: Option<&str>, pe: Option<&str>) -> Result<(VpnMode, bool), String> {
    Ok((vpn_mode_value(mode)?, public_enrol_value(pe)?))
}

/// `vpn_binding`'s answer: reason None = allowed (device set when the
/// binding ran).
#[derive(Debug, Clone, PartialEq)]
pub struct VpnBinding {
    pub reason: Option<&'static str>,
    pub text: &'static str,
    pub device: Option<VpnDevice>,
}

fn deny(reason: &'static str, text: &'static str) -> VpnBinding {
    VpnBinding {
        reason: Some(reason),
        text,
        device: None,
    }
}

/// The core VPN mode (GATE_VPN_MODE / _PUBLIC_ENROL, group-gate's own) and
/// `_VPN_MODE_WARNED`.
#[derive(Debug)]
pub struct VpnGate {
    domain: String,
    mode: VpnMode,
    public_enrol: bool,
    warned: Mutex<BTreeSet<(&'static str, bool)>>,
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

impl VpnGate {
    pub fn new(domain: &str, mode: VpnMode, public_enrol: bool) -> VpnGate {
        VpnGate {
            domain: domain.to_string(),
            mode,
            public_enrol,
            warned: Mutex::new(BTreeSet::new()),
        }
    }

    /// `_vpn_required(policy, host, kind, raw_uri)`: the `via` of a request
    /// that needs the binding, or None (internet). Core hosts follow the
    /// env mode, never the policy's (a disagreement warns once).
    pub fn vpn_required(
        &self,
        policy: &Policy,
        host: &str,
        kind: Option<HostKind>,
        raw_uri: &str,
        log: &mut dyn FnMut(String),
    ) -> Option<Vec<String>> {
        let v = policy.doc().get("vpn");
        let flag = |k: &str| v.and_then(|v| v.get(k)).and_then(PyValue::as_bool);
        if kind == Some(HostKind::Core) {
            let theirs_mode = if flag("server_mode").unwrap_or(false) {
                "server"
            } else if flag("admin_only").unwrap_or(false) {
                "admin"
            } else {
                "apps"
            };
            let theirs = (theirs_mode, flag("public_enrol").unwrap_or(false));
            if theirs != (self.mode.as_str(), self.public_enrol) {
                let mut warned = self.warned.lock().unwrap_or_else(|e| e.into_inner());
                if warned.insert(theirs) {
                    log(format!(
                        "group-gate: WARNING: the policy's VPN mode ({}, public enrolment {}) differs from \
                         GATE_VPN_MODE ({}, public enrolment {}): using GATE_VPN_MODE (./portcullis vpn mode \
                         sets it; the Hub catches up when it runs)",
                        theirs.0,
                        on_off(theirs.1),
                        self.mode.as_str(),
                        on_off(self.public_enrol)
                    ));
                }
            }
            let cls = core_class(&self.domain, host, Some(raw_uri));
            let (mode, pe) = (self.mode, self.public_enrol);
            let on = match cls {
                Some(CoreClass::Admin) => matches!(mode, VpnMode::Admin | VpnMode::Server),
                Some(CoreClass::Core) => mode == VpnMode::Server,
                Some(CoreClass::Enrol) => mode == VpnMode::Server && !pe,
                None => false,
            };
            return on.then(|| vec!["*".to_string()]);
        }
        let entry = v.and_then(|v| v.get("hosts")).and_then(|h| h.get(host))?;
        // Validated: `via` is ["*"] or a list of provider ids. Anything else
        // (never reached) is no provider at all: every address denied.
        let via = entry
            .get("via")
            .and_then(PyValue::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|x| x.as_str().unwrap_or_default().to_string())
                    .collect()
            })
            .unwrap_or_default();
        Some(via)
    }

    /// `vpn_binding(policy, vpn_doc, host, kind, path, addr, username, now,
    /// vpn_path)`. username None skips the owner check (the public guard);
    /// vpn_path false = not a VPN path: a VPN-only host is denied.
    #[allow(clippy::too_many_arguments)]
    pub fn vpn_binding(
        &self,
        policy: &Policy,
        vpn_doc: Option<&VpnDoc>,
        host: &str,
        kind: Option<HostKind>,
        path: &str,
        addr: Option<u32>,
        username: Option<&str>,
        now: f64,
        vpn_path: bool,
        log: &mut dyn FnMut(String),
    ) -> VpnBinding {
        let Some(via) = self.vpn_required(policy, host, kind, path, log) else {
            return VpnBinding {
                reason: None,
                text: "",
                device: None,
            };
        };
        if !vpn_path {
            return deny("vpn_not_vpn", VPN_REQUIRED_TEXT);
        }
        let Some(doc) = vpn_doc else {
            return deny("vpn_no_doc", VPN_REQUIRED_TEXT);
        };
        if !vpn_doc_valid(Some(doc), now) {
            return deny("vpn_doc_expired", VPN_REQUIRED_TEXT);
        }
        let Some((addr, p)) = addr.and_then(|a| vpn_provider_of(doc, a).map(|p| (a, p))) else {
            return deny("vpn_not_vpn", VPN_REQUIRED_TEXT);
        };
        if via != ["*"] && !via.contains(&p.id) {
            return deny("vpn_via", VPN_REQUIRED_TEXT);
        }
        let (d, why) = device_state(doc, &p.id, addr, now);
        if why == "stale" {
            return deny("vpn_stale", VPN_STALE_TEXT);
        }
        if why == "expired" {
            return deny("vpn_expired", VPN_REQUIRED_TEXT);
        }
        let Some(d) = d else {
            return deny("vpn_unknown_device", VPN_REQUIRED_TEXT);
        };
        if username.is_some_and(|u| d.user != py_lower(u)) {
            return deny("vpn_other_owner", VPN_NOT_YOURS_TEXT);
        }
        VpnBinding {
            reason: None,
            text: "",
            device: Some(d.clone()),
        }
    }

    /// `vpn_check(...)`: None = allowed, else (reason, page text).
    #[allow(clippy::too_many_arguments)]
    pub fn vpn_check(
        &self,
        policy: &Policy,
        vpn_doc: Option<&VpnDoc>,
        host: &str,
        kind: Option<HostKind>,
        path: &str,
        addr: Option<u32>,
        username: Option<&str>,
        now: f64,
        vpn_path: bool,
        log: &mut dyn FnMut(String),
    ) -> Option<(&'static str, &'static str)> {
        let b = self.vpn_binding(
            policy, vpn_doc, host, kind, path, addr, username, now, vpn_path, log,
        );
        b.reason.map(|r| (r, b.text))
    }
}

/// `_VPN_CACHE["stamp"]`: (dev, inode, mtime ns, size), or ("missing",
/// the stat error's class name).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stamp {
    File {
        dev: u64,
        ino: u64,
        mtime: i64,
        nsec: i64,
        size: u64,
    },
    Missing(&'static str),
}

pub(crate) fn stamp_of(path: &str) -> Stamp {
    use std::os::unix::fs::MetadataExt;
    match std::fs::metadata(path) {
        Ok(m) => Stamp::File {
            dev: m.dev(),
            ino: m.ino(),
            mtime: m.mtime(),
            nsec: m.mtime_nsec(),
            size: m.size(),
        },
        Err(e) => Stamp::Missing(py_os_error_name(&e)),
    }
}

/// Why a stamped file couldn't be used: `can't be read (<Class>)` or
/// `is invalid (<text[:160]>)` (the loaders' shared shape).
pub(crate) enum FileText {
    Bytes(Vec<u8>),
    Error(String),
}

/// `open(path, encoding="utf-8")` + `read()`: the bytes, or the
/// `can't be read (<OSError class>)` text.
pub(crate) fn read_stamped(path: &str) -> FileText {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return FileText::Error(format!("can't be read ({})", py_os_error_name(&e))),
    };
    if file.metadata().is_ok_and(|m| m.is_dir()) {
        return FileText::Error("can't be read (IsADirectoryError)".into());
    }
    let mut bytes = Vec::new();
    match file.read_to_end(&mut bytes) {
        Ok(_) => FileText::Bytes(bytes),
        Err(e) => FileText::Error(format!("can't be read ({})", py_os_error_name(&e))),
    }
}

/// `str(e)[:160]` (code points).
pub(crate) fn first_160(text: &str) -> String {
    text.chars().take(160).collect()
}

/// The text of a JSON text `json.loads` accepts and this gate refuses.
pub(crate) fn unsupported_text(what: &str) -> String {
    format!("is invalid ({what}: json.loads accepts it, this gate does not)")
}

type CachedDoc = Option<Arc<VpnDoc>>;

/// `load_vpn_file` with `_VPN_CACHE` (VPN_FILE).
#[derive(Debug)]
pub struct VpnLoader {
    path: String,
    cache: Mutex<Option<(Stamp, CachedDoc)>>,
}

impl VpnLoader {
    /// `path` = VPN_FILE (`Config::vpn_file`).
    pub fn new(path: &str) -> VpnLoader {
        VpnLoader {
            path: path.to_string(),
            cache: Mutex::new(None),
        }
    }

    /// `load_vpn_file()`: the validated vpn.json, cached by its stamp, or
    /// None when it is missing, unreadable or invalid (logged once per
    /// change of the file, never its content). `now` is the clock the
    /// parse checks (Python: `time.time()` at the load); `reserved` =
    /// VPN_RESERVED.
    pub fn load_vpn_file(
        &self,
        now: f64,
        reserved: &[IPv4Network],
        log: &mut dyn FnMut(String),
    ) -> CachedDoc {
        let stamp = stamp_of(&self.path);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((s, doc)) = cache.as_ref() {
            if *s == stamp {
                return doc.clone();
            }
        }
        let outcome: Result<VpnDoc, String> = match &stamp {
            Stamp::Missing(name) => Err(format!("can't be read ({name})")),
            Stamp::File { .. } => match read_stamped(&self.path) {
                FileText::Error(e) => Err(e),
                FileText::Bytes(bytes) => match py_json_load_bytes_unique_keys(&bytes) {
                    Err(JsonError::Python(text)) => {
                        Err(format!("is invalid ({})", first_160(&text)))
                    }
                    Err(JsonError::Unsupported(what)) => Err(unsupported_text(what)),
                    Ok(v) => parse_vpn_doc(&v, now, reserved)
                        .map_err(|e| format!("is invalid ({})", first_160(&e))),
                },
            },
        };
        let doc = match outcome {
            Ok(d) => Some(Arc::new(d)),
            Err(err) => {
                log(format!(
                    "group-gate: {} {err}: every VPN-only request is denied",
                    self.path
                ));
                None
            }
        };
        *cache = Some((stamp, doc.clone()));
        doc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_keys() {
        let k = |s: &str| vpn_key_ok(Some(&PyValue::String(s.into())));
        assert!(k("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="));
        assert!(!k("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykx="));
        assert!(!k("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw"));
        assert!(!k(""));
        assert!(!vpn_key_ok(Some(&PyValue::Null)));
    }
}
