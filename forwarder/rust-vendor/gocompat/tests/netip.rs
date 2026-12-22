//! Tests for gocompat::netip pinned by Go oracle vectors.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load, Mismatches};

#[test]
fn netip_addrport_vectors() {
    let mut m = Mismatches::default();
    for (i, v) in load("netip_addrport.json").iter().enumerate() {
        m.checked();
        let input = v["in"].as_str().expect("in");
        let ok = v["ok"].as_bool().expect("ok");
        let result = gocompat::netip::parse_addr_port(input);

        if !ok {
            let want = v["err"].as_str().expect("err");
            match result {
                Ok(ap) => m.add(format!("#{i} {input:?}: want Err {want:?}, got Ok {ap}")),
                Err(e) if e != want => {
                    m.add(format!("#{i} {input:?}: want Err {want:?}, got Err {e:?}"))
                }
                Err(_) => {}
            }
            continue;
        }

        let out: serde_json::Value =
            serde_json::from_str(v["out"].as_str().expect("out")).expect("out json");
        let ap = match result {
            Ok(ap) => ap,
            Err(e) => {
                m.add(format!("#{i} {input:?}: want Ok, got Err {e:?}"));
                continue;
            }
        };
        let addr = gocompat::netip::Addr {
            ip: ap.addr,
            zone: ap.zone.clone(),
        };
        let checks = [
            (
                "Addr().String()",
                addr.to_string(),
                out["addr"].as_str().expect("addr").to_string(),
            ),
            (
                "AddrPort.String()",
                ap.to_string(),
                out["string"].as_str().expect("string").to_string(),
            ),
            (
                "Port()",
                ap.port.to_string(),
                out["port"].as_u64().expect("port").to_string(),
            ),
            (
                "Is4()",
                ap.is4().to_string(),
                out["is4"].as_bool().expect("is4").to_string(),
            ),
            (
                "Zone()",
                ap.zone.clone().unwrap_or_default(),
                out["zone"].as_str().unwrap_or("").to_string(),
            ),
        ];
        for (what, got, want) in checks {
            if got != want {
                m.add(format!("#{i} {input:?}: {what} want {want:?}, got {got:?}"));
            }
        }
    }
    m.finish("netip_addrport");
}
