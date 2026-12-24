//! The miekg/dns v1.1.74 codec subset (wg/src/goport/dns, ruling D19 /
//! plan W8) against the in-package Go oracle's vectors
//! (wg/internal/resolver/oracle_test.go → tests/vectors/dns_codec.json and
//! dns_string.json), plus hickory-proto parsing every message the port
//! emits.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

#[path = "support/dns_hickory.rs"]
mod dns_hickory;

use serde_json::Value;
use wg::goport::dns::{fqdn, Msg};

fn vectors(name: &str) -> Value {
    let p = format!("{}/tests/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

fn b64(s: &str) -> Vec<u8> {
    wg::gocompat::base64::std_decode(s.as_bytes()).unwrap()
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn hdr_of(m: &Msg) -> Vec<i64> {
    let h = &m.hdr;
    let b = |x: bool| i64::from(x);
    vec![
        i64::from(h.id),
        b(h.response),
        i64::from(h.opcode),
        b(h.authoritative),
        b(h.truncated),
        b(h.recursion_desired),
        b(h.recursion_available),
        b(h.zero),
        b(h.authenticated_data),
        b(h.checking_disabled),
        i64::from(h.rcode),
    ]
}

fn fresh(input: &[u8]) -> Msg {
    Msg::unpack_partial(input).0
}

/// Pack (`Ok` = base64 of the bytes) as the vectors write it.
fn packed(r: Result<Vec<u8>, String>) -> Result<String, String> {
    r.map(|b| wg::gocompat::base64::std_encode(&b))
}

#[test]
fn dns_codec_vectors() {
    let v = vectors("dns_codec");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() > 4000, "{} cases", cases.len());
    let mut failures = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let input_b64 = c["in"].as_str().unwrap();
        let input = b64(input_b64);
        let mut bad = Vec::new();

        let (m, err) = Msg::unpack_partial(&input);
        if err != s(c, "err") {
            bad.push(format!("err {err:?} want {:?}", s(c, "err")));
        }
        let want_hdr: Vec<i64> = c["hdr"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_i64().unwrap())
            .collect();
        if hdr_of(&m) != want_hdr {
            bad.push(format!("hdr {:?} want {want_hdr:?}", hdr_of(&m)));
        }
        let q: Vec<Value> = m
            .question
            .iter()
            .map(|q| serde_json::json!([q.name, q.qtype, q.qclass]))
            .collect();
        if Value::Array(q.clone()) != c["q"] {
            bad.push(format!("q {q:?} want {}", c["q"]));
        }
        let n = serde_json::json!([m.answer.len(), m.ns.len(), m.extra.len()]);
        if n != c["n"] {
            bad.push(format!("n {n} want {}", c["n"]));
        }
        let edns = m.is_edns0_index().map(|i| {
            let o = m.is_edns0().unwrap();
            serde_json::json!([i, o.udp_size()])
        });
        if edns.as_ref() != c.get("edns") {
            bad.push(format!("edns {edns:?} want {:?}", c.get("edns")));
        }
        let mut mc = fresh(&input);
        mc.compress = true;
        let lens = serde_json::json!([m.len(), mc.len()]);
        if lens != c["len"] {
            bad.push(format!("len {lens} want {}", c["len"]));
        }

        let p = packed(m.pack());
        let want_p = match s(c, "pack_err") {
            Some(e) => Err(e),
            None => Ok(s(c, "pack").unwrap_or_else(|| input_b64.to_string())),
        };
        if p != want_p {
            bad.push(format!("pack {p:?} want {want_p:?}"));
        }
        let cp = packed(m.copy().pack());
        let want_cp = match (s(c, "copy"), s(c, "copy_err")) {
            (Some(x), _) => Ok(x),
            (None, Some(e)) => Err(e),
            (None, None) => want_p.clone(),
        };
        if cp != want_cp {
            bad.push(format!("copy {cp:?} want {want_cp:?}"));
        }
        let pc = packed(mc.pack());
        let want_pc = match (s(c, "packc"), s(c, "packc_err")) {
            (Some(x), _) => Ok(x),
            (None, Some(e)) => Err(e),
            (None, None) => want_p.clone(),
        };
        if pc != want_pc {
            bad.push(format!("packc {pc:?} want {want_pc:?}"));
        }
        if let Ok(p64) = &p {
            let pb = b64(p64);
            let got = match Msg::unpack(&pb) {
                Err(e) => Err(e),
                Ok(m2) => packed(m2.pack()).map_err(|e| format!("pack: {e}")),
            };
            let want = match (s(c, "repack"), s(c, "repack_err")) {
                (Some(x), _) => Ok(x),
                (None, Some(e)) => Err(e),
                (None, None) => Ok(p64.clone()),
            };
            if got != want {
                bad.push(format!("repack {got:?} want {want:?}"));
            }
        }
        if let Some(rows) = c.get("trunc").and_then(Value::as_array) {
            for row in rows {
                let row = row.as_array().unwrap();
                let size = row[0].as_u64().unwrap() as usize;
                let mut mt = fresh(&input);
                mt.truncate(size);
                let got = serde_json::json!([
                    size,
                    i64::from(mt.hdr.truncated),
                    mt.answer.len(),
                    mt.ns.len(),
                    mt.extra.len(),
                    i64::from(mt.compress),
                    match mt.pack() {
                        Ok(b) => wg::gocompat::base64::std_encode(&b),
                        Err(e) => format!("err:{e}"),
                    }
                ]);
                if got != Value::Array(row.clone()) {
                    bad.push(format!("trunc {got} want {row:?}"));
                }
            }
        }
        if !bad.is_empty() {
            failures.push(format!("{name}: {}", bad.join("; ")));
        }
    }

    for c in v["set_question"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let qtype = c["qtype"].as_u64().unwrap() as u16;
        let f = fqdn(name);
        if f != c["fqdn"].as_str().unwrap() {
            failures.push(format!("fqdn {name:?}: {f:?} want {}", c["fqdn"]));
        }
        let mut m = Msg::default();
        m.set_question_with_id(&f, qtype, 0xBEEF);
        let got = packed(m.pack());
        let want = match s(c, "err") {
            Some(e) => Err(e),
            None => Ok(s(c, "pack").unwrap()),
        };
        if got != want {
            failures.push(format!(
                "set_question {name:?} {qtype}: {got:?} want {want:?}"
            ));
        }
    }

    let by_name: std::collections::HashMap<&str, &Value> = cases
        .iter()
        .map(|c| (c["name"].as_str().unwrap(), c))
        .collect();
    let set_rcode = v["set_rcode"].as_array().unwrap();
    assert!(!set_rcode.is_empty());
    for c in set_rcode {
        let name = c["name"].as_str().unwrap();
        let rcode = c["rcode"].as_u64().unwrap() as u16;
        let q = Msg::unpack(&b64(by_name[name]["in"].as_str().unwrap())).unwrap();
        let m = Msg::default().set_rcode(&q, rcode);
        let got = packed(m.pack());
        let want = match s(c, "err") {
            Some(e) => Err(e),
            None => Ok(s(c, "pack").unwrap()),
        };
        if got != want {
            failures.push(format!("set_rcode {name} {rcode}: {got:?} want {want:?}"));
        }
    }

    if !failures.is_empty() {
        let n = failures.len();
        failures.truncate(40);
        panic!("{n} failing cases:\n{}", failures.join("\n"));
    }
}

#[test]
fn dns_string_vectors() {
    let v = vectors("dns_string");
    let codec = vectors("dns_codec");
    let inputs: std::collections::HashMap<&str, &str> = codec["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["name"].as_str().unwrap(), c["in"].as_str().unwrap()))
        .collect();
    let cases = v.as_array().unwrap();
    assert!(cases.len() > 1500, "{} cases", cases.len());
    let mut failures = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let m = Msg::unpack(&b64(inputs[name])).unwrap();
        let got: Vec<Vec<u8>> = m
            .answer
            .iter()
            .chain(&m.ns)
            .chain(&m.extra)
            .map(|r| r.string_bytes())
            .collect();
        let want: Vec<Vec<u8>> = c["s"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| match x {
                Value::String(t) => t.as_bytes().to_vec(),
                _ => b64(x["b64"].as_str().unwrap()),
            })
            .collect();
        if got.len() != want.len() {
            failures.push(format!("{name}: {} strings want {}", got.len(), want.len()));
            continue;
        }
        for (g, w) in got.iter().zip(&want) {
            if g != w {
                failures.push(format!(
                    "{name}: {:?}\n    want {:?}",
                    String::from_utf8_lossy(g),
                    String::from_utf8_lossy(w)
                ));
            }
        }
        // string() is the same text whenever it is UTF-8.
        for r in m.answer.iter().chain(&m.ns).chain(&m.extra) {
            if let Ok(t) = String::from_utf8(r.string_bytes()) {
                assert_eq!(r.string(), t, "{name}");
            }
        }
    }
    if !failures.is_empty() {
        let n = failures.len();
        failures.truncate(40);
        panic!("{n} failing strings:\n{}", failures.join("\n"));
    }
}

/// hickory-proto parses every message the port emits (pack, compressed,
/// truncated to 512 / 1232), except the reasons `support/dns_hickory.rs`
/// lists (each counted).
#[test]
fn hickory_parses_every_emitted_message() {
    let codec = vectors("dns_codec");
    let mut emitted = 0usize;
    let mut exempt: std::collections::BTreeMap<&str, (usize, usize)> = Default::default();
    let mut failures = Vec::new();
    for c in codec["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let input = b64(c["in"].as_str().unwrap());
        let mut outs = Vec::new();
        let m = fresh(&input);
        outs.push(m.pack());
        let mut mc = fresh(&input);
        mc.compress = true;
        outs.push(mc.pack());
        for size in [512usize, 1232] {
            let mut mt = fresh(&input);
            mt.truncate(size);
            outs.push(mt.pack());
        }
        for out in outs.into_iter().flatten() {
            emitted += 1;
            match dns_hickory::check(&m, &out) {
                Ok(None) => {}
                // Counted as (refused, parsed anyway): an exemption no
                // refusal needs shows as zero refusals.
                Ok(Some((why, refused))) => {
                    let e = exempt.entry(why).or_default();
                    if refused {
                        e.0 += 1;
                    } else {
                        e.1 += 1;
                    }
                }
                Err(e) => failures.push(format!("{name}: {e}")),
            }
        }
    }
    assert!(emitted > 10_000, "{emitted}");
    eprintln!("emitted {emitted}, exempt {exempt:?}");
    if !failures.is_empty() {
        let n = failures.len();
        // One line per kind of refusal (digits dropped), then examples.
        let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
        for f in &failures {
            let body = f.split_once(": ").map_or(f.as_str(), |x| x.1);
            let (err, types) = body.split_once(" (types ").unwrap_or((body, ""));
            let err: String = err.chars().filter(|c| !c.is_ascii_digit()).collect();
            let types = types.split_once(')').map_or("", |x| x.0);
            *kinds.entry(format!("{err} {types}")).or_default() += 1;
        }
        failures.truncate(30);
        panic!(
            "{n} messages hickory refuses:\n{kinds:#?}\n{}",
            failures.join("\n")
        );
    }
}
