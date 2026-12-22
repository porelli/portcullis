//! Tests for gocompat::net pinned by Go oracle vectors.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load, Mismatches};
use std::net::IpAddr;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn split_host_port_vectors() {
    let mut m = Mismatches::default();
    for (i, v) in load("net_splithostport.json").iter().enumerate() {
        m.checked();
        let input = v["in"].as_str().expect("in");
        let result = gocompat::net::split_host_port(input);
        if v["ok"].as_bool().expect("ok") {
            let out: serde_json::Value =
                serde_json::from_str(v["out"].as_str().expect("out")).expect("out json");
            let want = (
                out["host"].as_str().expect("host").to_string(),
                out["port"].as_str().expect("port").to_string(),
            );
            match result {
                Ok(got) if got == want => {}
                other => m.add(format!("#{i} {input:?}: want Ok {want:?}, got {other:?}")),
            }
        } else {
            let want = v["err"].as_str().expect("err");
            match result {
                Err(e) if e == want => {}
                other => m.add(format!("#{i} {input:?}: want Err {want:?}, got {other:?}")),
            }
        }
    }
    m.finish("split_host_port");
}

#[test]
fn parse_ip_vectors() {
    let mut m = Mismatches::default();
    for (i, v) in load("net_parseip.json").iter().enumerate() {
        m.checked();
        let input = v["in"].as_str().expect("in");
        let result = gocompat::net::parse_ip(input);
        if v["ok"].as_bool().expect("ok") {
            let out: serde_json::Value =
                serde_json::from_str(v["out"].as_str().expect("out")).expect("out json");
            let Some(ip) = result else {
                m.add(format!("#{i} {input:?}: want {out}, got None"));
                continue;
            };
            // Go's 16-byte form and To4() (empty when nil) of the result.
            let (b16, v4) = match ip {
                IpAddr::V4(v4) => (hex(&v4.to_ipv6_mapped().octets()), hex(&v4.octets())),
                IpAddr::V6(v6) => (
                    hex(&v6.octets()),
                    v6.to_ipv4_mapped()
                        .map(|a| hex(&a.octets()))
                        .unwrap_or_default(),
                ),
            };
            let checks = [
                ("String()", ip.to_string(), out["ip"].as_str().expect("ip")),
                ("To16()", b16, out["b16"].as_str().expect("b16")),
                ("To4()", v4, out["v4"].as_str().expect("v4")),
            ];
            for (what, got, want) in checks {
                if got != want {
                    m.add(format!("#{i} {input:?}: {what} want {want:?}, got {got:?}"));
                }
            }
        } else if let Some(ip) = result {
            m.add(format!("#{i} {input:?}: want None, got {ip}"));
        }
    }
    m.finish("parse_ip");
}

#[test]
fn parse_port_vectors() {
    let mut m = Mismatches::default();
    for (i, v) in load("net_parseport.json").iter().enumerate() {
        m.checked();
        let input = v["in"].as_str().expect("in");
        let want = v["out"].as_str().expect("out");
        let got = match gocompat::net::parse_port(input) {
            gocompat::net::Port::Number(n) => format!("Number({n})"),
            gocompat::net::Port::Invalid => "Invalid".to_string(),
            gocompat::net::Port::Service => "Service".to_string(),
        };
        if got != want {
            m.add(format!("#{i} {input:?}: want {want}, got {got}"));
        }
    }
    m.finish("parse_port");
}

/// The listen error texts as the forwarder's startup vectors pin them
/// (forwarder/tests/vectors/startup.json; Linux errnos 13 and 98 have the
/// same text on amd64 and arm64).
#[test]
fn listen_error_texts() {
    assert_eq!(
        gocompat::net::listen_error_text(":443", "bind", 13),
        "listen tcp :443: bind: permission denied"
    );
    assert_eq!(
        gocompat::net::listen_error_text("127.0.0.1:1", "bind", 98),
        "listen tcp 127.0.0.1:1: bind: address already in use"
    );
    assert_eq!(
        gocompat::net::listen_op_error_text(None, "address 99999: invalid port"),
        "listen tcp: address 99999: invalid port"
    );
}
