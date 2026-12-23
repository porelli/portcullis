//! gocompat::url pinned by Go's net/url (vectors/url.json, enroll's
//! oracle_url_test.go `generateURL`): Go's escape table itself, url.Parse's
//! fields and enroll's validLanding outcome on them, ParseQuery,
//! Values.Encode, QueryEscape / PathEscape, URL.String / RequestURI /
//! IsAbs, URL.Parse(ref).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{load_obj, records, unhex, unhex_list, Mismatches};
use gocompat::url::{self, Mode, Values};

/// "x<hex>" fields.
fn xb(s: &str) -> Vec<u8> {
    let h = s
        .strip_prefix('x')
        .unwrap_or_else(|| panic!("bad field {s:?}"));
    unhex(h)
}

fn values_from(f: &[&str]) -> (Values, usize) {
    let n: usize = f[0].parse().unwrap();
    let mut v = Values::new();
    for i in 0..n {
        v.insert(xb(f[1 + 2 * i]), unhex_list(f[2 + 2 * i]));
    }
    (v, 1 + 2 * n)
}

/// invite.go validLanding (Task 13's port must keep this shape): https, no
/// userinfo, a host, no port, no non-ASCII byte in the hostname (checked
/// before folding: the U+0130 / U+212A open redirect, user ruling
/// 2026-12-22), the lowercased hostname the domain or under it.
fn valid_landing(raw: &[u8], domain: &[u8]) -> bool {
    let Ok(u) = url::parse(raw) else {
        return false;
    };
    if u.scheme != b"https" || u.user.is_some() || u.host.is_empty() || !u.port().is_empty() {
        return false;
    }
    if !u.hostname().is_ascii() {
        return false;
    }
    let h = gocompat::strings::to_lower(u.hostname());
    let mut sub = b".".to_vec();
    sub.extend_from_slice(domain);
    h == domain || h.ends_with(&sub)
}

#[test]
fn url_vectors() {
    let obj = load_obj("url.json");

    // Go's table: bit set = the mode leaves the byte alone.
    let mut m = Mismatches::default();
    let table = obj["table"].as_array().unwrap();
    assert_eq!(table.len(), 256);
    let modes = [
        Mode::Path,
        Mode::PathSegment,
        Mode::Host,
        Mode::Zone,
        Mode::UserPassword,
        Mode::QueryComponent,
        Mode::Fragment,
    ];
    for (c, t) in table.iter().enumerate() {
        let t = t.as_u64().unwrap();
        let c = u8::try_from(c).unwrap();
        for (bit, mode) in modes.iter().enumerate() {
            m.checked();
            let go = t & (1 << bit) == 0;
            if url::should_escape(c, *mode) != go {
                m.add(format!("should_escape({c}, {mode:?}) != {go}"));
            }
        }
        m.checked();
        if url::ishex(c) != (t & 128 != 0) {
            m.add(format!("ishex({c})"));
        }
    }
    m.finish("url table");

    let domains: Vec<Vec<u8>> = obj["domains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap().as_bytes().to_vec())
        .collect();
    let mut m = Mismatches::default();
    for r in records(&obj, "parse") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let raw = xb(f[0]);
        let got = url::parse(&raw);
        let land = &f[f.len() - domains.len()..];
        for (d, want) in domains.iter().zip(land) {
            if valid_landing(&raw, d) != (*want == "1") {
                m.add(format!(
                    "{r}: validLanding({:?}) != {want}",
                    String::from_utf8_lossy(d)
                ));
            }
        }
        match (f[1], got) {
            ("E", Err(e)) => {
                if e.as_bytes() != xb(f[2]) {
                    m.add(format!("{r}: error {e:?}"));
                }
            }
            ("O", Ok(u)) => {
                let user = match &u.user {
                    None => "-".to_string(),
                    Some(ui) => format!(
                        "x{},x{},{}",
                        hex::encode(&ui.username),
                        hex::encode(&ui.password),
                        u8::from(ui.password_set)
                    ),
                };
                let x = |b: &[u8]| format!("x{}", hex::encode(b));
                let got = [
                    x(&u.scheme),
                    x(&u.opaque),
                    user,
                    x(&u.host),
                    x(&u.path),
                    x(&u.raw_path),
                    x(&u.raw_query),
                    x(&u.fragment),
                    x(&u.raw_fragment),
                    u8::from(u.force_query).to_string(),
                    u8::from(u.omit_host).to_string(),
                    x(u.hostname()),
                    x(u.port()),
                ];
                if got.iter().map(String::as_str).ne(f[2..15].iter().copied()) {
                    m.add(format!("{r}: got {}", got.join(" ")));
                }
            }
            (_, g) => m.add(format!("{r}: got {g:?}")),
        }
    }
    m.finish("url parse");

    // URL.String, RequestURI, IsAbs of every URL the corpus parses.
    let mut m = Mismatches::default();
    for r in records(&obj, "string") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let u = url::parse(&xb(f[0])).unwrap();
        if u.string() != xb(f[1]) || u.request_uri() != xb(f[2]) || u.is_abs() != (f[3] == "1") {
            m.add(format!(
                "{r}: got x{} x{} {}",
                hex::encode(u.string()),
                hex::encode(u.request_uri()),
                u.is_abs()
            ));
        }
    }
    m.finish("url string");

    // URL.Parse(ref) against a few bases.
    let mut m = Mismatches::default();
    for r in records(&obj, "resolve") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let base = url::parse(&xb(f[0])).unwrap();
        match (f[2], base.parse_ref(&xb(f[1]))) {
            ("E", Err(e)) if e.as_bytes() == xb(f[3]).as_slice() => {}
            ("O", Ok(u))
                if u.string() == xb(f[3])
                    && u.request_uri() == xb(f[4])
                    && u.path == xb(f[5])
                    && u.raw_path == xb(f[6]) => {}
            (_, got) => m.add(format!("{r}: got {got:?}")),
        }
    }
    m.finish("url resolve");

    let mut m = Mismatches::default();
    for r in records(&obj, "query") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let (v, err) = url::parse_query(&xb(f[0]));
        let want_err = xb(f[1]);
        let got_err = err.map(String::into_bytes).unwrap_or_default();
        let (want, used) = values_from(&f[2..]);
        assert_eq!(used + 2, f.len(), "{r}");
        if got_err != want_err || v != want {
            m.add(format!("{r}: got {v:?} {got_err:?}"));
        }
    }
    m.finish("url query");

    let mut m = Mismatches::default();
    for r in records(&obj, "encode") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let (v, used) = values_from(&f[1..]);
        assert_eq!(used + 1, f.len(), "{r}");
        let got = url::encode(&v);
        if got != xb(f[0]) {
            m.add(format!("{r}: got {}", String::from_utf8_lossy(&got)));
        }
    }
    m.finish("url encode");

    let mut m = Mismatches::default();
    for r in records(&obj, "escape") {
        m.checked();
        let f: Vec<&str> = r.split(' ').collect();
        let s = xb(f[0]);
        if url::query_escape(&s) != xb(f[1]) || url::path_escape(&s) != xb(f[2]) {
            m.add(r.to_string());
        }
    }
    m.finish("url escape");
}

#[test]
fn values_get_first() {
    let (v, _) = url::parse_query(b"a=1&a=2&b=");
    assert_eq!(url::values_get(&v, b"a"), b"1");
    assert_eq!(url::values_get(&v, b"b"), b"");
    assert_eq!(url::values_get(&v, b"c"), b"");
    let u = url::parse(b"https://x/?a=%zz&b=2").unwrap();
    assert_eq!(url::values_get(&u.query(), b"b"), b"2");
}
