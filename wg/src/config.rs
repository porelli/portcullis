//! main.go `loadConfig`, `edgeLimits`, `linkConfig`, `metricsAddr`,
//! `metricsNever`, `lookupIPs`: the WG_* environment, its defaults and its
//! refusal texts (verbatim, in Go's order). Pinned by
//! `tests/vectors/config.json` and `metrics_addr.json`
//! (`cli_oracle_test.go`).
//!
//! `get` is Go's `getenv`: `None` and `Some("")` are both "unset" for
//! every key read through `envOr`; the keys Go reads without `envOr`
//! (`WG_DOMAIN`, the addresses, `WG_CORE_SUBNETS`, `WG_STATUS_LISTEN`)
//! treat them alike too.

use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use gocompat::gotime::{duration_string, parse_duration};
use gocompat::net::split_host_port;
use gocompat::netip::{self, Addr, AddrPort, Prefix};
use gocompat::strconv::atoi;
use gocompat::strings::{fields, to_lower_str, trim_space_str};

use crate::edge;

/// Go `defaultLinkTLSKey`.
pub const DEFAULT_LINK_TLS_KEY: &str = "/run/portcullis/wg/link-tls.key";
/// Go `defaultLinkTLSCert`.
pub const DEFAULT_LINK_TLS_CERT: &str = "/run/portcullis/wg/link-tls.crt";
/// Go `defaultLinkCA`.
pub const DEFAULT_LINK_CA: &str = "/run/portcullis/wg/node-ca.crt";

/// Go's `config`. The addresses are IPv4 by construction (Go checks
/// `Is4` on each); Go's zero `AddrPort` (a role off) is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub vpn_file: String,
    pub status_file: String,
    pub people_key: String,
    pub people: bool,
    pub port: u16,
    pub subnet: Prefix,
    /// `docker` (separate networks) | `pod` (Kubernetes: one pod address).
    pub addr_mode: String,
    /// portcullis-vpn: the edge ports gateways connect to.
    pub vpn_addr: Ipv4Addr,
    /// portcullis-vpn-edge: the only source Traefik trusts PROXY from.
    pub edge_addr: Ipv4Addr,
    pub traefik: SocketAddrV4,
    pub upstreams: Vec<String>,
    pub domain: String,
    pub mode: String,
    /// host:port, "" = off.
    pub metrics: String,
    pub core_subnets: Vec<Prefix>,
    pub max_per_provider: i64,
    pub max_per_user: i64,
    pub max_per_client: i64,
    pub pressure_percent: i64,
    /// Nanoseconds (Go `time.Duration`).
    pub pressure_idle_ns: i64,
    pub link: bool,
    pub link_key: String,
    pub link_file: String,
    /// 0 while the link role is off.
    pub link_port: u16,
    pub link_control: Option<SocketAddrV4>,
    pub link_data: Option<SocketAddrV4>,
    pub link_tls_key: String,
    pub link_tls_cert: String,
    pub link_ca_file: String,
    /// The status port (Kubernetes HA only); `None` = off.
    pub status_listen: Option<SocketAddrV4>,
}

impl Config {
    /// `pressure_idle_ns` as a `Duration` (at least 1 s by construction).
    pub fn pressure_idle(&self) -> Duration {
        Duration::from_nanos(self.pressure_idle_ns.unsigned_abs())
    }
}

/// Go `envOr(getenv, k, def)`.
fn env_or(get: &dyn Fn(&str) -> Option<String>, k: &str, def: &str) -> String {
    match get(k) {
        Some(v) if !v.is_empty() => v,
        _ => def.to_string(),
    }
}

fn env(get: &dyn Fn(&str) -> Option<String>, k: &str) -> String {
    get(k).unwrap_or_default()
}

fn v4(a: &IpAddr) -> Option<Ipv4Addr> {
    match a {
        IpAddr::V4(x) => Some(*x),
        IpAddr::V6(_) => None,
    }
}

/// Go `strconv.Atoi` as a port: `Some` for 1–65535.
fn port_of(s: &str) -> Option<u16> {
    atoi(s.as_bytes())
        .ok()
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p >= 1)
}

/// Go `loadConfig(getenv)`.
pub fn load(get: &dyn Fn(&str) -> Option<String>) -> Result<Config, String> {
    let vpn_file = env_or(get, "WG_VPN_FILE", "/vpn-doc/vpn.json");
    let status_file = env_or(get, "WG_STATUS_FILE", "/data/status.json");
    let people_key = env_or(get, "WG_PEOPLE_KEY", "/run/portcullis/wg/people.key");
    let domain = to_lower_str(trim_space_str(&env(get, "WG_DOMAIN")));
    let people = match env_or(get, "WG_PEOPLE", "off").as_str() {
        "on" => true,
        "off" => false,
        _ => return Err("WG_PEOPLE must be on or off".into()),
    };
    let port = port_of(&env_or(get, "WG_PORT", "51820")).ok_or("WG_PORT must be a port number")?;
    let subnet = netip::parse_prefix(&env_or(get, "WG_SUBNET", "10.213.0.0/22"))
        .ok()
        .filter(|sn| {
            matches!(sn.addr, IpAddr::V4(_)) && sn.masked() == *sn && (8..=30).contains(&sn.bits)
        })
        .ok_or("WG_SUBNET must be an IPv4 network between /8 and /30")?;
    // WG_ADDR_MODE (K7): docker (the default) or pod (Kubernetes).
    let addr_mode = env_or(get, "WG_ADDR_MODE", "docker");
    let pod = match addr_mode.as_str() {
        "docker" => false,
        "pod" => true,
        _ => return Err("WG_ADDR_MODE must be docker or pod".into()),
    };
    let vpn: Option<Addr> = netip::parse_addr(&env(get, "WG_VPN_ADDR")).ok();
    let Some(vpn_addr) = vpn.as_ref().and_then(|a| v4(&a.ip)) else {
        if pod {
            return Err("WG_VPN_ADDR must be the pod's IPv4 address (WG_ADDR_MODE=pod)".into());
        }
        return Err("WG_VPN_ADDR must be wg's IPv4 address on portcullis-vpn".into());
    };
    let edge_parsed: Option<Addr> = netip::parse_addr(&env(get, "WG_EDGE_ADDR")).ok();
    let edge_v4 = edge_parsed.as_ref().and_then(|a| v4(&a.ip));
    let edge_addr = if pod {
        // `ea != a` compares the whole Addr: only the same IPv4 passes.
        match edge_v4 {
            Some(e) if e == vpn_addr => e,
            _ => {
                return Err(
                    "WG_EDGE_ADDR must be the pod's IPv4 address, = WG_VPN_ADDR (WG_ADDR_MODE=pod)"
                        .into(),
                )
            }
        }
    } else {
        match edge_v4 {
            Some(e) if e != vpn_addr => e,
            _ => return Err("WG_EDGE_ADDR must be wg's IPv4 address on portcullis-vpn-edge (not its portcullis-vpn one)".into()),
        }
    };
    let traefik = netip::parse_addr_port(&env(get, "WG_TRAEFIK"))
        .ok()
        .and_then(|tr| v4(&tr.addr).map(|a| SocketAddrV4::new(a, tr.port)))
        .ok_or("WG_TRAEFIK must be Traefik's vpnsecure <ipv4>:<port> on portcullis-vpn-edge")?;
    let upstreams = crate::resolver::upstreams(&env_or(get, "WG_DNS_UPSTREAM", "1.1.1.1,9.9.9.9"))
        .map_err(|_| "WG_DNS_UPSTREAM must be a comma-separated list of IP addresses")?;
    let mut core_subnets = Vec::new();
    for f in fields(env(get, "WG_CORE_SUBNETS").as_bytes()) {
        let pr = std::str::from_utf8(f)
            .ok()
            .and_then(|s| netip::parse_prefix(s).ok())
            .filter(|p| matches!(p.addr, IpAddr::V4(_)))
            .ok_or("WG_CORE_SUBNETS must be IPv4 networks, space-separated")?;
        core_subnets.push(pr.masked());
    }
    let mode = env_or(get, "WG_MODE", "apps");
    if !matches!(mode.as_str(), "apps" | "admin" | "server") {
        return Err("WG_MODE must be apps, admin or server".into());
    }
    if people && domain.is_empty() {
        return Err("WG_DOMAIN is required with WG_PEOPLE=on".into());
    }
    let m = env_or(get, "WG_METRICS", "wg-metrics:9100");
    let metrics = if m == "off" {
        String::new()
    } else {
        const BAD: &str = "WG_METRICS must be <host>:<port> or off";
        let (h, p) = split_host_port(&m).map_err(|_| BAD)?;
        if h.is_empty() || port_of(&p).is_none() {
            return Err(BAD.into());
        }
        m
    };
    let v = env(get, "WG_STATUS_LISTEN");
    let status_listen = if v.is_empty() {
        None
    } else {
        // Under docker any address of wg is on a network a gateway or
        // Traefik shares, so the status port is refused there.
        if !pod {
            return Err(
                "WG_STATUS_LISTEN needs WG_ADDR_MODE=pod (the Hub reads status.json on Docker)"
                    .into(),
            );
        }
        let a: Option<AddrPort> = netip::parse_addr_port(&v).ok();
        match a {
            Some(a) if a.addr == IpAddr::V4(vpn_addr) && a.zone.is_none() && a.port != 0 => {
                Some(SocketAddrV4::new(vpn_addr, a.port))
            }
            _ => {
                return Err(
                    "WG_STATUS_LISTEN must be the pod's <ipv4>:<port> (= WG_VPN_ADDR)".into(),
                )
            }
        }
    };
    let mut c = Config {
        vpn_file,
        status_file,
        people_key,
        people,
        port,
        subnet,
        addr_mode,
        vpn_addr,
        edge_addr,
        traefik,
        upstreams,
        domain,
        mode,
        metrics,
        core_subnets,
        max_per_provider: 0,
        max_per_user: 0,
        max_per_client: 0,
        pressure_percent: 0,
        pressure_idle_ns: 0,
        link: false,
        link_key: String::new(),
        link_file: String::new(),
        link_port: 0,
        link_control: None,
        link_data: None,
        link_tls_key: String::new(),
        link_tls_cert: String::new(),
        link_ca_file: String::new(),
        status_listen,
    };
    edge_limits(get, &mut c)?;
    link_config(get, &mut c)?;
    Ok(c)
}

/// Go `edgeLimits`: positive caps with client <= user <= provider, a
/// percent 1–100, an idle of at least 1 s.
fn edge_limits(get: &dyn Fn(&str) -> Option<String>, c: &mut Config) -> Result<(), String> {
    let num = |k: &str, def: i64| -> Result<i64, String> {
        match get(k).filter(|v| !v.is_empty()) {
            None => Ok(def),
            Some(v) => atoi(v.as_bytes())
                .ok()
                .filter(|n| *n >= 1)
                .ok_or_else(|| format!("{k} must be a positive integer")),
        }
    };
    c.max_per_provider = num("WG_EDGE_MAX_PER_PROVIDER", edge::DEFAULT_MAX_PER_PROVIDER)?;
    c.max_per_user = num("WG_EDGE_MAX_PER_USER", edge::DEFAULT_MAX_PER_USER)?;
    c.max_per_client = num("WG_EDGE_MAX_PER_CLIENT", edge::DEFAULT_MAX_PER_CLIENT)?;
    if c.max_per_client > c.max_per_user || c.max_per_user > c.max_per_provider {
        return Err(
            "WG_EDGE_MAX_PER_CLIENT <= WG_EDGE_MAX_PER_USER <= WG_EDGE_MAX_PER_PROVIDER".into(),
        );
    }
    c.pressure_percent = num("WG_EDGE_PRESSURE_PERCENT", edge::DEFAULT_PRESSURE_PERCENT)
        .ok()
        .filter(|p| *p <= 100)
        .ok_or("WG_EDGE_PRESSURE_PERCENT must be 1–100")?;
    let idle = env_or(
        get,
        "WG_EDGE_PRESSURE_IDLE",
        &duration_string(edge::DEFAULT_PRESSURE_IDLE_NS),
    );
    c.pressure_idle_ns = parse_duration(idle.as_bytes())
        .ok()
        .filter(|d| *d >= 1_000_000_000)
        .ok_or("WG_EDGE_PRESSURE_IDLE must be a duration of at least 1s")?;
    Ok(())
}

/// Go `linkConfig`: WG_LINK (on|off, default off) and, when on, the
/// role's files, port and the two CONNECT listener addresses.
fn link_config(get: &dyn Fn(&str) -> Option<String>, c: &mut Config) -> Result<(), String> {
    match env_or(get, "WG_LINK", "off").as_str() {
        "on" => c.link = true,
        "off" => return Ok(()),
        _ => return Err("WG_LINK must be on or off".into()),
    }
    if c.addr_mode == "pod" {
        return Err(
            "WG_LINK=on needs WG_ADDR_MODE=docker (servers need a Docker or Podman primary)".into(),
        );
    }
    c.link_key = env_or(get, "WG_LINK_KEY", "/run/portcullis/wg/link.key");
    c.link_file = env_or(get, "WG_LINK_FILE", "/link-doc/link.json");
    c.link_tls_key = env_or(get, "WG_LINK_TLS_KEY", DEFAULT_LINK_TLS_KEY);
    c.link_tls_cert = env_or(get, "WG_LINK_TLS_CERT", DEFAULT_LINK_TLS_CERT);
    c.link_ca_file = env_or(get, "WG_LINK_CA", DEFAULT_LINK_CA);
    c.link_port = port_of(&env_or(get, "WG_LINK_PORT", "51821"))
        .filter(|p| !(c.people && *p == c.port))
        .ok_or("WG_LINK_PORT must be a port number other than WG_PORT")?;
    let addr = |k: &str, what: &str| -> Result<SocketAddrV4, String> {
        netip::parse_addr_port(&env(get, k))
            .ok()
            .and_then(|a| v4(&a.addr).map(|ip| SocketAddrV4::new(ip, a.port)))
            .filter(|a| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_loopback())
            .ok_or_else(|| format!("{k} must be wg's <ipv4>:<port> on {what}"))
    };
    let control = addr("WG_LINK_CONTROL_ADDR", "portcullis-link")?;
    let data = addr("WG_LINK_DATA_ADDR", "portcullis-link-data")?;
    c.link_control = Some(control);
    c.link_data = Some(data);
    for a in [control.ip(), data.ip()] {
        if *a == c.vpn_addr || *a == c.edge_addr {
            return Err("WG_LINK_CONTROL_ADDR / WG_LINK_DATA_ADDR must be on their own networks (not a VPN address)".into());
        }
    }
    if control.ip() == data.ip() {
        return Err(
            "WG_LINK_CONTROL_ADDR and WG_LINK_DATA_ADDR must be on different networks".into(),
        );
    }
    Ok(())
}

/// Go `metricsAddr(hostport, lookup, local, never...)`: the one IPv4
/// address the host part resolves to, which must be the container's own
/// (`is_local`: W13's bind probe in production), never loopback and never
/// one of `never`. Errors are Go's texts (a lookup's error as `lookup`
/// gives it).
pub fn metrics_addr(
    hostport: &str,
    lookup: &dyn Fn(&str) -> Result<Vec<Addr>, String>,
    is_local: &dyn Fn(&Addr) -> bool,
    never: &[Addr],
) -> Result<SocketAddrV4, String> {
    let (h, port) = split_host_port(hostport)?;
    let n = atoi(port.as_bytes()).map_err(|e| e.to_string())?;
    let ips = lookup(&h)?;
    let v4s: Vec<Addr> = ips.iter().map(Addr::unmap).filter(|ip| ip.is4()).collect();
    let [ip] = v4s.as_slice() else {
        return Err(format!(
            "{h} resolves to {} IPv4 addresses, want 1",
            v4s.len()
        ));
    };
    if ip.is_loopback() || never.iter().any(|x| x == ip) {
        return Err(format!("{h} resolves to an address metrics may not use"));
    }
    let Some(a) = v4(&ip.ip) else {
        return Err(format!("{h} isn't an address of this container"));
    };
    if !is_local(ip) {
        return Err(format!("{h} isn't an address of this container"));
    }
    // Go's uint16(n): the low 16 bits.
    let port = u16::try_from(n.rem_euclid(65536)).unwrap_or(0);
    Ok(SocketAddrV4::new(a, port))
}

/// Go `metricsNever(cfg)`: the VPN and edge addresses under docker, none
/// under pod mode.
pub fn metrics_never(cfg: &Config) -> Vec<Addr> {
    if cfg.addr_mode == "pod" {
        return Vec::new();
    }
    vec![
        Addr::from4(cfg.vpn_addr.octets()),
        Addr::from4(cfg.edge_addr.octets()),
    ]
}

/// Go `localAddrs()` + `metricsAddr`'s membership test: is `ip` one of
/// this container's interface addresses? Go's list comes from
/// `net.InterfaceAddrs`, which never holds the unspecified, a multicast
/// or a broadcast address; a bind probe alone accepts all three (and, with
/// `ip_nonlocal_bind`, any address), so three checks must all pass:
///
/// 1. a unicast address: not 0.0.0.0, not multicast, not 255.255.255.255;
/// 2. a `/32 host LOCAL` entry of the kernel's local table
///    (`/proc/net/fib_trie`, this network namespace's): the routes the
///    kernel adds for each interface address, never a subnet's broadcast
///    (`/32 link BROADCAST`); unreadable (no /proc, not Linux) = none;
/// 3. W13's bind probe: a UDP socket binds to it (port 0, closed at once).
///
/// Every refusal is Go's "isn't an address of this container" (Go checks
/// membership last, after loopback and `never`; so does `metrics_addr`).
pub fn is_local_addr(ip: &Addr) -> bool {
    let Some(a) = v4(&ip.ip) else {
        return false;
    };
    if !is_unicast(a) {
        return false;
    }
    let Ok(trie) = std::fs::read_to_string("/proc/net/fib_trie") else {
        return false;
    };
    if !fib_trie_local(&trie).contains(&a) {
        return false;
    }
    std::net::UdpSocket::bind(SocketAddrV4::new(a, 0)).is_ok()
}

/// Not an address any interface can hold (Go's `InterfaceAddrs` never
/// lists it): the unspecified, multicast and limited-broadcast addresses.
pub fn is_unicast(a: Ipv4Addr) -> bool {
    !(a.is_unspecified() || a.is_multicast() || a.is_broadcast())
}

/// The addresses of `/proc/net/fib_trie`'s `/32 host LOCAL` entries: each
/// `|-- <addr>` leaf line names the address its following type lines
/// describe.
pub fn fib_trie_local(trie: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut leaf: Option<Ipv4Addr> = None;
    for line in trie.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        match t.as_slice() {
            ["|--", a] => leaf = a.parse().ok(),
            ["+--", ..] => leaf = None,
            ["/32", "host", "LOCAL"] => {
                if let Some(a) = leaf {
                    if !out.contains(&a) {
                        out.push(a);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Go `lookupIPs(h)`: the host's IPv4 addresses within 5 s. The error
/// texts are Rust's resolver's (a recorded difference: Go names its own
/// resolver's failure); every error refuses the start alike.
pub async fn lookup_ipv4(h: &str) -> Result<Vec<Addr>, String> {
    let fut = tokio::net::lookup_host((h, 0u16));
    match tokio::time::timeout(Duration::from_secs(5), fut).await {
        Err(_) => Err(format!("lookup {h}: i/o timeout")),
        Ok(Err(_)) => Err(format!("lookup {h}: no such host")),
        Ok(Ok(it)) => {
            let out: Vec<Addr> = it
                .filter_map(|sa| match sa.ip() {
                    IpAddr::V4(a) => Some(Addr::from4(a.octets())),
                    IpAddr::V6(_) => None,
                })
                .collect();
            if out.is_empty() {
                return Err(format!("lookup {h}: no such host"));
            }
            Ok(out)
        }
    }
}
