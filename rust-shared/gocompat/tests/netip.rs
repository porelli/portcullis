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

/// Go `netip.ParsePrefix`, `Masked`, `String`, `Bits` (enroll's oracle,
/// netip_prefix.json). Inputs that aren't UTF-8 can't reach the Rust API
/// (enroll's values come from a JSON string) and are skipped: one.
#[test]
fn netip_prefix_vectors() {
    let obj = common::load_obj("netip_prefix.json");
    let mut m = Mismatches::default();
    let mut skipped = 0;
    for r in obj["records"].as_array().expect("records") {
        let raw = common::unhex(r["in"].as_str().expect("in"));
        let Ok(input) = String::from_utf8(raw) else {
            skipped += 1;
            continue;
        };
        m.checked();
        let got = gocompat::netip::parse_prefix(&input);
        if !r["ok"].as_bool().expect("ok") {
            let want = r["err"].as_str().expect("err");
            match got {
                Ok(p) => m.add(format!("{input:?}: want Err {want:?}, got Ok {p}")),
                Err(e) if e != want => m.add(format!("{input:?}: want Err {want:?}, got {e:?}")),
                Err(_) => {}
            }
            continue;
        }
        match got {
            Err(e) => m.add(format!("{input:?}: want Ok, got Err {e:?}")),
            Ok(p) => {
                let s = p.to_string();
                let masked = p.masked().to_string();
                if s != r["string"].as_str().expect("string")
                    || masked != r["masked"].as_str().expect("masked")
                    || u64::from(p.bits) != r["bits"].as_u64().expect("bits")
                {
                    m.add(format!("{input:?}: got {s} / {masked} / {}", p.bits));
                }
            }
        }
    }
    assert!(skipped <= 1, "{skipped} non-UTF-8 inputs");
    m.finish("netip prefix");
}

/// wg's additions (G-W6), pinned by wg/gocompat_netip_oracle_test.go:
/// Addr.Next / Unmap / IsLoopback / IsUnspecified / Is4 / As4,
/// AddrFrom4, Prefix.Bits / Addr / Contains / Overlaps.
#[test]
fn netip_wg_vectors() {
    use gocompat::netip::{parse_addr, parse_prefix, Addr};
    let obj = common::load_obj("netip_wg.json");
    let list = |k: &str| obj[k].as_array().expect(k).clone();
    let s = |v: &serde_json::Value, k: &str| v[k].as_str().expect(k).to_string();
    let b = |v: &serde_json::Value, k: &str| v[k].as_bool().expect(k);
    let mut m = Mismatches::default();
    for v in list("addrs") {
        m.checked();
        let a = parse_addr(&s(&v, "in")).expect("in");
        let next = a
            .next()
            .map_or_else(|| "invalid IP".to_string(), |n| n.to_string());
        let as4 = a.as4().map_or_else(|| "panic".to_string(), hex::encode);
        let got = (
            next,
            a.unmap().to_string(),
            a.is_loopback(),
            a.is_unspecified(),
            a.is4(),
            as4,
        );
        let want = (
            s(&v, "next"),
            s(&v, "unmap"),
            b(&v, "loopback"),
            b(&v, "unspecified"),
            b(&v, "is4"),
            s(&v, "as4"),
        );
        if got != want {
            m.add(format!("addr {}: got {got:?}, want {want:?}", s(&v, "in")));
        }
    }
    for v in list("from4") {
        m.checked();
        let raw: [u8; 4] = hex::decode(s(&v, "in")).unwrap().try_into().unwrap();
        let got = Addr::from4(raw).to_string();
        if got != s(&v, "out") {
            m.add(format!(
                "from4 {}: got {got}, want {}",
                s(&v, "in"),
                s(&v, "out")
            ));
        }
    }
    for v in list("prefixes") {
        m.checked();
        let p = parse_prefix(&s(&v, "in")).expect("in");
        let got = (i64::from(p.bits()), p.addr().to_string());
        let want = (v["bits"].as_i64().expect("bits"), s(&v, "addr"));
        if got != want {
            m.add(format!(
                "prefix {}: got {got:?}, want {want:?}",
                s(&v, "in")
            ));
        }
    }
    for v in list("contains") {
        m.checked();
        let p = parse_prefix(&s(&v, "a")).expect("a");
        let a = parse_addr(&s(&v, "b")).expect("b");
        if p.contains(&a) != b(&v, "ok") {
            m.add(format!(
                "{} contains {}: want {}",
                s(&v, "a"),
                s(&v, "b"),
                b(&v, "ok")
            ));
        }
    }
    for v in list("overlaps") {
        m.checked();
        let p = parse_prefix(&s(&v, "a")).expect("a");
        let o = parse_prefix(&s(&v, "b")).expect("b");
        if p.overlaps(&o) != b(&v, "ok") {
            m.add(format!(
                "{} overlaps {}: want {}",
                s(&v, "a"),
                s(&v, "b"),
                b(&v, "ok")
            ));
        }
    }
    m.finish("netip wg");
}
