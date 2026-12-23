//! main.go's config: `TestLoadConfig`, `TestLoadConfigPodMode`,
//! `TestLoadConfigLink`, `TestMetricsAddr` (main_test.go) and the oracle
//! vectors `config.json` / `metrics_addr.json` (cli_oracle_test.go).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

use std::collections::BTreeMap;

use serde_json::Value;
use wg::config::{self, Config};
use wg::gocompat::netip::{self, Addr};

fn vectors(name: &str) -> Value {
    let p = format!("{}/tests/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

fn load(env: &BTreeMap<String, String>) -> Result<Config, String> {
    config::load(&|k: &str| env.get(k).cloned())
}

fn with(base: &[(&str, &str)], over: &[(&str, &str)]) -> BTreeMap<String, String> {
    let mut m: BTreeMap<String, String> = base
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    for (k, v) in over {
        m.insert(k.to_string(), v.to_string());
    }
    m
}

fn addr(s: &str) -> Addr {
    netip::parse_addr(s).unwrap()
}

/// Go's `configJSON(c)`: every field in Go's String() forms.
fn config_json(c: &Config) -> Value {
    let ap = |a: &Option<std::net::SocketAddrV4>| {
        a.map_or_else(|| "invalid AddrPort".to_string(), |a| a.to_string())
    };
    serde_json::json!({
        "vpn_file": c.vpn_file, "status_file": c.status_file, "people_key": c.people_key, "people": c.people,
        "port": c.port, "subnet": c.subnet.to_string(), "addr_mode": c.addr_mode, "vpn_addr": c.vpn_addr.to_string(),
        "edge_addr": c.edge_addr.to_string(), "traefik": c.traefik.to_string(), "upstreams": c.upstreams,
        "domain": c.domain, "mode": c.mode, "metrics": c.metrics,
        "core_subnets": c.core_subnets.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
        "max_per_provider": c.max_per_provider, "max_per_user": c.max_per_user, "max_per_client": c.max_per_client,
        "pressure_percent": c.pressure_percent, "pressure_idle_ns": c.pressure_idle_ns,
        "link": c.link, "link_key": c.link_key, "link_file": c.link_file, "link_port": c.link_port,
        "link_control": ap(&c.link_control), "link_data": ap(&c.link_data),
        "link_tls_key": c.link_tls_key, "link_tls_cert": c.link_tls_cert, "link_ca_file": c.link_ca_file,
        "status_listen": ap(&c.status_listen),
    })
}

#[test]
fn config_vectors() {
    let v = vectors("config");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 3000);
    let mut accepted = 0;
    for (i, c) in cases.iter().enumerate() {
        let env: BTreeMap<String, String> = c["env"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        match (load(&env), c.get("err")) {
            (Err(e), Some(want)) => assert_eq!(e, want.as_str().unwrap(), "case {i} {env:?}"),
            (Ok(cfg), None) => {
                accepted += 1;
                assert_eq!(config_json(&cfg), c["config"], "case {i} {env:?}");
            }
            (got, want) => panic!("case {i} {env:?}: got {got:?}, Go {want:?}"),
        }
    }
    assert!(accepted > 100, "only {accepted} accepted cases");
}

#[test]
fn metrics_addr_vectors() {
    let v = vectors("metrics_addr");
    for (i, c) in v["cases"].as_array().unwrap().iter().enumerate() {
        let strs = |x: &Value| -> Vec<Addr> {
            x.as_array()
                .map(|a| a.iter().map(|s| addr(s.as_str().unwrap())).collect())
                .unwrap_or_default()
        };
        let local = strs(&c["local"]);
        let never = strs(&c["never"]);
        let lk = &c["lookup"];
        let lookup = |_: &str| -> Result<Vec<Addr>, String> {
            match lk.get("err") {
                Some(e) => Err(e.as_str().unwrap().to_string()),
                None => Ok(strs(&lk["ips"])),
            }
        };
        let is_local = |a: &Addr| local.contains(a);
        let got = config::metrics_addr(c["hostport"].as_str().unwrap(), &lookup, &is_local, &never);
        match (got, c.get("err")) {
            (Err(e), Some(want)) => assert_eq!(e, want.as_str().unwrap(), "case {i} {c}"),
            (Ok(a), None) => assert_eq!(a.to_string(), c["addr"].as_str().unwrap(), "case {i}"),
            (got, _) => panic!("case {i} {c}: got {got:?}"),
        }
    }
}

const DOCKER: &[(&str, &str)] = &[
    ("WG_VPN_ADDR", "172.31.254.3"),
    ("WG_EDGE_ADDR", "172.31.254.67"),
    ("WG_TRAEFIK", "172.31.254.66:8443"),
    ("WG_DOMAIN", "example.org"),
];

/// Go `TestLoadConfig`.
#[test]
fn load_config() {
    let c = load(&with(DOCKER, &[])).unwrap();
    assert!(!c.people);
    assert_eq!(c.port, 51820);
    assert_eq!(c.subnet, netip::parse_prefix("10.213.0.0/22").unwrap());
    assert_eq!(c.mode, "apps");
    assert_eq!(c.vpn_file, "/vpn-doc/vpn.json");
    assert_eq!(c.edge_addr.to_string(), "172.31.254.67");
    assert_eq!(c.status_file, "/data/status.json");
    assert_eq!(c.people_key, "/run/portcullis/wg/people.key");
    assert_eq!(c.upstreams.len(), 2);
    assert_eq!(c.metrics, "wg-metrics:9100");
    assert_eq!(
        (
            c.max_per_provider,
            c.max_per_user,
            c.max_per_client,
            c.pressure_percent
        ),
        (1024, 128, 32, 90)
    );
    assert_eq!(c.pressure_idle(), std::time::Duration::from_secs(120));
    let c = load(&with(
        DOCKER,
        &[
            ("WG_EDGE_MAX_PER_PROVIDER", "2048"),
            ("WG_EDGE_MAX_PER_USER", "64"),
            ("WG_EDGE_MAX_PER_CLIENT", "16"),
            ("WG_EDGE_PRESSURE_PERCENT", "80"),
            ("WG_EDGE_PRESSURE_IDLE", "5m"),
        ],
    ))
    .unwrap();
    assert_eq!(
        (
            c.max_per_provider,
            c.max_per_user,
            c.max_per_client,
            c.pressure_percent
        ),
        (2048, 64, 16, 80)
    );
    assert_eq!(c.pressure_idle(), std::time::Duration::from_secs(300));
    for (name, over) in [
        ("people bogus", [("WG_PEOPLE", "yes")].as_slice()),
        ("port", &[("WG_PORT", "0")]),
        ("port text", &[("WG_PORT", "x")]),
        ("subnet v6", &[("WG_SUBNET", "fd00::/64")]),
        ("subnet unmasked", &[("WG_SUBNET", "10.213.0.1/22")]),
        ("subnet /31", &[("WG_SUBNET", "10.213.0.0/31")]),
        ("vpn addr", &[("WG_VPN_ADDR", "")]),
        ("edge addr", &[("WG_EDGE_ADDR", "")]),
        ("edge = vpn addr", &[("WG_EDGE_ADDR", "172.31.254.3")]),
        ("traefik", &[("WG_TRAEFIK", "traefik:8443")]),
        ("mode", &[("WG_MODE", "everything")]),
        ("upstream", &[("WG_DNS_UPSTREAM", "dns.google")]),
        ("domain", &[("WG_PEOPLE", "on"), ("WG_DOMAIN", "")]),
        ("metrics", &[("WG_METRICS", "9100")]),
        (
            "core subnets",
            &[("WG_CORE_SUBNETS", "172.31.250.0/24 nonsense")],
        ),
        ("provider cap 0", &[("WG_EDGE_MAX_PER_PROVIDER", "0")]),
        ("user cap text", &[("WG_EDGE_MAX_PER_USER", "lots")]),
        ("client > user", &[("WG_EDGE_MAX_PER_CLIENT", "200")]),
        ("user > provider", &[("WG_EDGE_MAX_PER_USER", "2000")]),
        ("percent 0", &[("WG_EDGE_PRESSURE_PERCENT", "0")]),
        ("percent 101", &[("WG_EDGE_PRESSURE_PERCENT", "101")]),
        ("idle text", &[("WG_EDGE_PRESSURE_IDLE", "soon")]),
        ("idle under 1 s", &[("WG_EDGE_PRESSURE_IDLE", "500ms")]),
    ] {
        assert!(load(&with(DOCKER, over)).is_err(), "{name}: accepted");
    }
    let c = load(&with(
        DOCKER,
        &[
            ("WG_PEOPLE", "on"),
            ("WG_MODE", "server"),
            ("WG_METRICS", "off"),
        ],
    ))
    .unwrap();
    assert!(c.people && c.mode == "server" && c.metrics.is_empty());
    let c = load(&with(DOCKER, &[("WG_ADDR_MODE", "docker")])).unwrap();
    assert_eq!(c.addr_mode, "docker");
}

/// Go `TestLoadConfigPodMode` (K7).
#[test]
fn load_config_pod_mode() {
    let pod: &[(&str, &str)] = &[
        ("WG_ADDR_MODE", "pod"),
        ("WG_VPN_ADDR", "10.42.0.17"),
        ("WG_EDGE_ADDR", "10.42.0.17"),
        ("WG_TRAEFIK", "10.43.0.21:8444"),
        ("WG_DOMAIN", "example.org"),
        ("WG_METRICS", "10.42.0.17:9100"),
    ];
    let c = load(&with(pod, &[])).unwrap();
    assert_eq!(c.addr_mode, "pod");
    assert_eq!(c.vpn_addr, c.edge_addr);
    assert_eq!(c.vpn_addr.to_string(), "10.42.0.17");
    assert_eq!(c.metrics, "10.42.0.17:9100");
    for (name, over) in [
        (
            "pod: addresses differ",
            [("WG_EDGE_ADDR", "10.42.0.18")].as_slice(),
        ),
        (
            "pod: no address",
            &[("WG_VPN_ADDR", ""), ("WG_EDGE_ADDR", "")],
        ),
        (
            "pod: v6 address",
            &[("WG_VPN_ADDR", "fd00::1"), ("WG_EDGE_ADDR", "fd00::1")],
        ),
        ("unknown mode", &[("WG_ADDR_MODE", "host")]),
        ("empty-ish mode", &[("WG_ADDR_MODE", "Pod")]),
        ("docker: one address", &[("WG_ADDR_MODE", "docker")]),
    ] {
        assert!(load(&with(pod, over)).is_err(), "{name}: accepted");
    }
    let ip = addr("10.42.0.17");
    let local = [addr("127.0.0.1"), ip.clone()];
    let is_local = |a: &Addr| local.contains(a);
    let look = |_: &str| -> Result<Vec<Addr>, String> { Ok(vec![addr("10.42.0.17")]) };
    let a = config::metrics_addr(
        "10.42.0.17:9100",
        &look,
        &is_local,
        &config::metrics_never(&c),
    )
    .unwrap();
    assert_eq!(a.to_string(), "10.42.0.17:9100");
    let mut d = c.clone();
    d.addr_mode = "docker".into();
    d.edge_addr = "10.42.0.18".parse().unwrap();
    assert!(
        config::metrics_addr(
            "10.42.0.17:9100",
            &look,
            &is_local,
            &config::metrics_never(&d)
        )
        .is_err(),
        "docker mode: metrics on the VPN address accepted"
    );
}

/// Go `TestMetricsAddr` (V23).
#[test]
fn metrics_addr_rules() {
    let vpn = addr("172.31.254.3");
    let edge = addr("172.31.254.67");
    let local = [
        addr("127.0.0.1"),
        vpn.clone(),
        edge.clone(),
        addr("172.18.0.5"),
        addr("172.19.0.7"),
    ];
    let is_local = |a: &Addr| local.contains(a);
    let never = [vpn, edge];
    let look = |ips: &'static [&'static str]| {
        move |_: &str| -> Result<Vec<Addr>, String> { Ok(ips.iter().map(|s| addr(s)).collect()) }
    };
    let got = config::metrics_addr("wg-metrics:9100", &look(&["172.18.0.5"]), &is_local, &never);
    assert_eq!(got.unwrap().to_string(), "172.18.0.5:9100");
    for (name, ips) in [
        ("vpn address", ["172.31.254.3"].as_slice()),
        ("edge address", &["172.31.254.67"]),
        ("not local", &["10.1.1.1"]),
        ("two answers", &["172.18.0.5", "172.19.0.7"]),
        ("no answer", &[]),
        ("ipv6 answer", &["fd00::5"]),
        ("loopback too", &["127.0.0.1"]),
    ] {
        assert!(
            config::metrics_addr("wg-metrics:9100", &look(ips), &is_local, &never).is_err(),
            "{name}: accepted"
        );
    }
}

/// The production membership test (`is_local_addr`): only an interface
/// address of this network namespace, as Go's `net.InterfaceAddrs`. The
/// unspecified, multicast and broadcast addresses bind on Linux but are
/// never interface addresses: Go refuses them ("isn't an address of this
/// container"), and so does Rust, on every platform.
#[test]
fn metrics_bind_probe() {
    #[cfg(target_os = "linux")]
    assert!(config::is_local_addr(&addr("127.0.0.1")));
    for a in [
        "192.0.2.123",
        "::1",
        "0.0.0.0",
        "224.0.0.1",
        "239.255.255.250",
        "255.255.255.255",
    ] {
        assert!(!config::is_local_addr(&addr(a)), "{a}: local");
    }
    let never: Vec<Addr> = Vec::new();
    for a in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let look = |_: &str| -> Result<Vec<Addr>, String> { Ok(vec![addr(a)]) };
        assert_eq!(
            config::metrics_addr("h:9100", &look, &config::is_local_addr, &never),
            Err("h isn't an address of this container".to_string()),
            "{a}"
        );
    }
    let ip = |s: &str| s.parse::<std::net::Ipv4Addr>().unwrap();
    for a in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        assert!(!config::is_unicast(ip(a)), "{a}");
    }
    assert!(config::is_unicast(ip("172.17.0.2")));
}

/// `/proc/net/fib_trie`'s `/32 host LOCAL` leaves are the interface
/// addresses; a subnet broadcast (`/32 link BROADCAST`), a `/8 host
/// LOCAL` route and the unicast prefix routes aren't.
#[test]
fn fib_trie_local_addresses() {
    let trie = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
        |-- 127.255.255.255
           /32 link BROADCAST
     +-- 172.31.254.0/26 2 0 2
        +-- 172.31.254.0/30 2 0 2
           |-- 172.31.254.0
              /26 link UNICAST
           |-- 172.31.254.3
              /32 host LOCAL
        |-- 172.31.254.63
           /32 link BROADCAST
Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 172.31.254.3
        /32 host LOCAL
";
    let got: Vec<String> = config::fib_trie_local(trie)
        .iter()
        .map(|a| a.to_string())
        .collect();
    assert_eq!(got, ["127.0.0.1", "172.31.254.3"]);
    assert!(config::fib_trie_local("").is_empty());
}

/// Go `TestLoadConfigLink`.
#[test]
fn load_config_link() {
    let base: &[(&str, &str)] = &[
        ("WG_VPN_ADDR", "172.31.254.3"),
        ("WG_EDGE_ADDR", "172.31.254.67"),
        ("WG_TRAEFIK", "172.31.254.66:8443"),
        ("WG_LINK", "on"),
        ("WG_LINK_CONTROL_ADDR", "172.31.254.83:3128"),
        ("WG_LINK_DATA_ADDR", "172.31.254.130:3129"),
    ];
    let c = load(&with(base, &[])).unwrap();
    assert!(c.link);
    assert_eq!(c.link_port, 51821);
    assert_eq!(c.link_key, "/run/portcullis/wg/link.key");
    assert_eq!(c.link_file, "/link-doc/link.json");
    assert_eq!(c.link_control.unwrap().to_string(), "172.31.254.83:3128");
    assert_eq!(c.link_data.unwrap().to_string(), "172.31.254.130:3129");
    assert_eq!(c.link_tls_key, config::DEFAULT_LINK_TLS_KEY);
    assert_eq!(c.link_tls_cert, config::DEFAULT_LINK_TLS_CERT);
    assert_eq!(c.link_ca_file, config::DEFAULT_LINK_CA);
    assert!(!load(&with(base, &[("WG_LINK", "")])).unwrap().link);
    for (name, over) in [
        ("link bogus", [("WG_LINK", "yes")].as_slice()),
        ("port", &[("WG_LINK_PORT", "0")]),
        (
            "port = people port",
            &[
                ("WG_PEOPLE", "on"),
                ("WG_DOMAIN", "example.org"),
                ("WG_LINK_PORT", "51820"),
            ],
        ),
        ("no control addr", &[("WG_LINK_CONTROL_ADDR", "")]),
        ("no data addr", &[("WG_LINK_DATA_ADDR", "")]),
        ("control hostname", &[("WG_LINK_CONTROL_ADDR", "wg:3128")]),
        (
            "control loopback",
            &[("WG_LINK_CONTROL_ADDR", "127.0.0.1:3128")],
        ),
        ("control any", &[("WG_LINK_CONTROL_ADDR", "0.0.0.0:3128")]),
        ("data v6", &[("WG_LINK_DATA_ADDR", "[fd00::1]:3129")]),
        (
            "control = data",
            &[("WG_LINK_DATA_ADDR", "172.31.254.83:3129")],
        ),
        (
            "control on vpn net",
            &[("WG_LINK_CONTROL_ADDR", "172.31.254.3:3128")],
        ),
        (
            "data on edge net",
            &[("WG_LINK_DATA_ADDR", "172.31.254.67:3129")],
        ),
        (
            "pod mode (Kubernetes)",
            &[
                ("WG_ADDR_MODE", "pod"),
                ("WG_EDGE_ADDR", "172.31.254.3"),
                ("WG_METRICS", "off"),
            ],
        ),
    ] {
        assert!(load(&with(base, over)).is_err(), "{name}: accepted");
    }
}
