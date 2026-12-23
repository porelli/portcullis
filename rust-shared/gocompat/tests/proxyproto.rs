//! Tests for gocompat::proxyproto pinned by Go oracle vectors.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use common::{load, Mismatches};
use std::net::SocketAddr;

#[test]
fn header_vectors() {
    let mut m = Mismatches::default();
    for (i, v) in load("proxyproto_v2_from_addrs.json").iter().enumerate() {
        m.checked();
        let ok = v["ok"].as_bool().expect("ok");
        if !ok {
            continue;
        }

        // Parse input
        let in_obj = v["in"].as_object().expect("in");
        let src_ip = in_obj["src_ip"].as_str().expect("src_ip");
        let src_port = in_obj["src_port"].as_u64().expect("src_port") as u16;
        let dst_ip = in_obj["dst_ip"].as_str().expect("dst_ip");
        let dst_port = in_obj["dst_port"].as_u64().expect("dst_port") as u16;

        // Build SocketAddr - zones are ignored in the output
        // For IPv6, we need to wrap in brackets
        let src_addr_str = if src_ip.contains(':') {
            format!("[{}]:{}", src_ip, src_port)
        } else {
            format!("{}:{}", src_ip, src_port)
        };
        let dst_addr_str = if dst_ip.contains(':') {
            format!("[{}]:{}", dst_ip, dst_port)
        } else {
            format!("{}:{}", dst_ip, dst_port)
        };

        let src: SocketAddr = src_addr_str.parse().unwrap();
        let dst: SocketAddr = dst_addr_str.parse().unwrap();

        // Parse expected output
        let out: serde_json::Value =
            serde_json::from_str(v["out"].as_str().expect("out")).expect("out json");
        let expected_hex = out["hex"].as_str().expect("hex");

        // Call our function
        let result = gocompat::proxyproto::header_v2_from_addrs(src, dst);
        let result_hex = hex::encode(&result);

        // Compare
        if result_hex != expected_hex {
            m.add(format!(
                "#{i} ({}, {}): want {}, got {}",
                src, dst, expected_hex, result_hex
            ));
        }
    }
    m.finish("proxyproto_v2_from_addrs");
}

#[test]
fn header_has_no_tlvs_and_exact_length() {
    // TCPv4: total 28 bytes, length field = 12
    let v4_src: SocketAddr = "10.0.0.1:1234".parse().unwrap();
    let v4_dst: SocketAddr = "10.0.0.2:5678".parse().unwrap();
    let v4_header = gocompat::proxyproto::header_v2_from_addrs(v4_src, v4_dst);

    assert_eq!(v4_header.len(), 28, "TCPv4 header must be exactly 28 bytes");

    // Check length field (bytes 14-15, big-endian)
    let v4_length = u16::from_be_bytes([v4_header[14], v4_header[15]]);
    assert_eq!(v4_length, 12, "TCPv4 length field must be 12");

    // TCPv6: total 52 bytes, length field = 36
    let v6_src: SocketAddr = "[::1]:1234".parse().unwrap();
    let v6_dst: SocketAddr = "[::1]:5678".parse().unwrap();
    let v6_header = gocompat::proxyproto::header_v2_from_addrs(v6_src, v6_dst);

    assert_eq!(v6_header.len(), 52, "TCPv6 header must be exactly 52 bytes");

    // Check length field (bytes 14-15, big-endian)
    let v6_length = u16::from_be_bytes([v6_header[14], v6_header[15]]);
    assert_eq!(v6_length, 36, "TCPv6 length field must be 36");
}
