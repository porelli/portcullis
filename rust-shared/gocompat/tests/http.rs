//! gocompat::http pinned by Go 1.27.4's net/http (enroll's
//! oracle_http_test.go): the 1.22 ServeMux on enroll's four muxes and a
//! synthetic one (vectors/http_mux.json), CrossOriginProtection
//! (http_cop.json), cookies (http_cookie.json), ParseForm /
//! ParseMediaType / BasicAuth / MaxBytesReader / LimitReader
//! (http_form.json), Error / NotFound / Redirect / DetectContentType /
//! CanonicalMIMEHeaderKey / StatusText (http_answer.json) and the
//! server's header limits (http_header_limit.json, a real Go server).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions
)]

mod common;

use std::collections::BTreeMap;

use common::{load_obj, records, unhex, unhex_list, Mismatches};
use gocompat::http::cookie::{self, Cookie, SameSite};
use gocompat::http::io::{GoReader, LimitReader, MaxBytesReader, ReadError, SliceReader};
use gocompat::http::mux::{Mux, Routed};
use gocompat::http::{self, Answer, Body, Header};
use gocompat::url::{self, Url, Values};

/// "x<hex>" fields.
fn xb(s: &str) -> Vec<u8> {
    let h = s
        .strip_prefix('x')
        .unwrap_or_else(|| panic!("bad field {s:?}"));
    unhex(h)
}

fn xf(b: &[u8]) -> String {
    format!("x{}", hex::encode(b))
}

fn hex_list(xs: &[Vec<u8>]) -> String {
    let parts: Vec<String> = xs.iter().map(hex::encode).collect();
    format!("{}:{}", xs.len(), parts.join(","))
}

fn hex_list_nil(s: &str) -> Option<Vec<Vec<u8>>> {
    if s == "nil" {
        None
    } else {
        Some(unhex_list(s))
    }
}

fn header_fields(h: &Header) -> String {
    let mut f = vec![h.len().to_string()];
    for (k, vs) in h.iter() {
        f.push(xf(k));
        f.push(hex_list(vs));
    }
    f.join(" ")
}

/// oracle_http_test.go answerFields.
fn answer_fields(a: &Answer) -> String {
    let code = if a.status == 0 { 200 } else { a.status };
    format!(
        "{code} {} {}",
        header_fields(&a.header),
        xf(a.body.as_bytes())
    )
}

fn values_fields(v: &Values) -> String {
    let mut f = vec![v.len().to_string()];
    for (k, vs) in v {
        f.push(xf(k));
        f.push(hex_list(vs));
    }
    f.join(" ")
}

fn err_field(e: Option<&str>) -> String {
    match e {
        None => "nil".to_string(),
        Some(e) => xf(e.as_bytes()),
    }
}

/// http.ReadRequest's URL and Host for a request line `method uri
/// HTTP/1.1` and an optional Host header (request.go readRequestLimit).
fn read_request(method: &[u8], uri: &[u8], host: &[u8]) -> Result<(Url, Vec<u8>), String> {
    let just_authority = method == b"CONNECT" && !uri.starts_with(b"/");
    let mut raw = uri.to_vec();
    if just_authority {
        raw = [b"http://".as_slice(), uri].concat();
    }
    let mut u = url::parse_request_uri(&raw)?;
    if just_authority {
        u.scheme.clear();
    }
    let h = if u.host.is_empty() {
        host.to_vec()
    } else {
        u.host.clone()
    };
    Ok((u, h))
}

#[test]
fn mux_vectors() {
    let obj = load_obj("http_mux.json");
    let mut muxes: BTreeMap<String, Mux<usize>> = BTreeMap::new();
    let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, pats) in obj["muxes"].as_object().unwrap() {
        let mut m = Mux::new();
        let mut list = Vec::new();
        for (i, p) in pats.as_array().unwrap().iter().enumerate() {
            let p = p.as_str().unwrap();
            m.handle(p, i)
                .unwrap_or_else(|e| panic!("mux {name}: {p}: {e}"));
            list.push(p.to_string());
        }
        muxes.insert(name.clone(), m);
        names.insert(name.clone(), list);
    }
    assert_eq!(muxes.len(), 5);

    let mut mm = Mismatches::default();
    let mut matched = 0usize;
    for rec in records(&obj, "route") {
        mm.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let name = String::from_utf8(xb(f[0])).unwrap();
        let (method, uri, host) = (xb(f[1]), xb(f[2]), xb(f[3]));
        let prefix = f[..4].join(" ");
        let got = match read_request(&method, &uri, &host) {
            Err(e) => format!("{prefix} E {}", xf(e.as_bytes())),
            Ok((u, h)) => match muxes[&name].route(&method, &uri, &u, &h, true) {
                Routed::Match(m) => {
                    matched += 1;
                    assert_eq!(names[&name][m.route], m.pattern);
                    let mut s =
                        format!("{prefix} M {} {}", xf(m.pattern.as_bytes()), m.values.len());
                    for (n, v) in &m.values {
                        s.push_str(&format!(" {} {}", xf(n.as_bytes()), xf(v)));
                        assert_eq!(m.path_value(n), v.as_slice());
                    }
                    s
                }
                Routed::Answer(a) => format!("{prefix} A {}", answer_fields(&a)),
            },
        };
        if got != rec {
            mm.add(format!(
                "mux {name} {:?} {:?} host {:?}:\n    got  {got}\n    want {rec}",
                String::from_utf8_lossy(&method),
                String::from_utf8_lossy(&uri),
                String::from_utf8_lossy(&host)
            ));
        }
    }
    assert!(matched > 100, "only {matched} matches");
    mm.finish("http mux route");

    let mut mp = Mismatches::default();
    for rec in records(&obj, "parse") {
        mp.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let p = String::from_utf8(xb(f[1])).unwrap();
        let got = match Mux::new().handle(&p, 0) {
            Ok(()) => format!("P {} ok", f[1]),
            Err(e) => format!("P {} E {}", f[1], xf(e.as_bytes())),
        };
        if got != rec {
            mp.add(format!("pattern {p:?}: got {got}, want {rec}"));
        }
    }
    mp.finish("http mux parse");
}

/// Conflicts: the outcomes Go 1.27.4's ServeMux.Handle gives for these
/// sequences (ok / panic), checked by hand with go run; Rust's refusal
/// text is shorter than Go's panic (mux.rs module doc).
#[test]
fn mux_conflicts_refused() {
    for seq in [
        &[
            ("GET /invite/{token}", true),
            ("GET /invite/{other}", false),
            ("/invite/{token}", true),
            ("HEAD /invite/{x}", true),
            ("HEAD /invite/{y}", false),
        ][..],
        &[
            ("GET /a/{x}", true),
            ("GET /{y}/b", false),
            ("GET /a/", true),
            ("GET /a/{z...}", false),
            ("/", true),
        ][..],
    ] {
        let mut m = Mux::new();
        for (i, &(p, ok)) in seq.iter().enumerate() {
            let r = m.handle(p, i);
            assert_eq!(r.is_ok(), ok, "{p}: {r:?}");
            if let Err(e) = r {
                assert!(
                    e.starts_with(&format!("pattern {p:?} conflicts with pattern ")),
                    "{e}"
                );
            }
        }
    }
}

#[test]
fn cop_vectors() {
    let obj = load_obj("http_cop.json");
    let mut mm = Mismatches::default();
    for rec in records(&obj, "check") {
        mm.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let method = xb(f[0]);
        let mut h = Header::new();
        if let Some(v) = hex_list_nil(f[1]) {
            h.insert_raw(b"Sec-Fetch-Site".to_vec(), v);
        }
        if let Some(v) = hex_list_nil(f[2]) {
            h.insert_raw(b"Origin".to_vec(), v);
        }
        let host = xb(f[3]);
        let res = match http::cop::check(&method, &h, &host) {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("E {}", xf(e.as_bytes())),
        };
        let got = format!("{} {res}", f[..4].join(" "));
        if got != rec {
            mm.add(format!("got {got}, want {rec}"));
        }
    }
    mm.finish("http cop check");

    let want = obj["refusal"].as_str().unwrap();
    let got = answer_fields(&http::cop::refusal(http::cop::ERR_CROSS_ORIGIN_REQUEST));
    assert_eq!(got, want, "cop refusal");
}

fn cookie_list(cs: &[Cookie]) -> String {
    let mut f = vec![cs.len().to_string()];
    for c in cs {
        f.push(xf(&c.name));
        f.push(xf(&c.value));
        f.push(if c.quoted { "1" } else { "0" }.to_string());
    }
    f.join(" ")
}

#[test]
fn cookie_vectors() {
    let obj = load_obj("http_cookie.json");
    let mut mm = Mismatches::default();
    for rec in records(&obj, "read") {
        mm.checked();
        let lines_field = rec.split(' ').next().unwrap();
        let mut h = Header::new();
        if let Some(lines) = hex_list_nil(lines_field) {
            h.insert_raw(b"Cookie".to_vec(), lines);
        }
        let one = match cookie::cookie(&h, b"portcullis_invite") {
            None => "none".to_string(),
            Some(c) => format!("C {} {}", xf(&c.value), if c.quoted { "1" } else { "0" }),
        };
        let got = format!("{lines_field} {} {one}", cookie_list(&cookie::cookies(&h)));
        if got != rec {
            mm.add(format!("got {got}, want {rec}"));
        }
    }
    mm.finish("http cookie read");

    let mut ms = Mismatches::default();
    for rec in records(&obj, "set") {
        ms.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let c = Cookie {
            name: xb(f[0]),
            value: xb(f[1]),
            quoted: f[2] == "1",
            path: xb(f[3]),
            domain: xb(f[4]),
            max_age: f[5].parse().unwrap(),
            http_only: f[6] == "1",
            secure: f[7] == "1",
            partitioned: f[8] == "1",
            same_site: match f[9] {
                "0" => SameSite::Unset,
                "1" => SameSite::Default,
                "2" => SameSite::Lax,
                "3" => SameSite::Strict,
                "4" => SameSite::None,
                s => panic!("same site {s}"),
            },
        };
        let (s, logs) = c.string();
        let logged: String = logs.iter().map(|l| format!("{l}\n")).collect();
        let mut h = Header::new();
        let set_logs = cookie::set_cookie(&mut h, &c);
        assert_eq!(set_logs, logs);
        assert_eq!(h.values(b"Set-Cookie").is_empty(), s.is_empty());
        let got = format!("{} {} {}", f[..10].join(" "), xf(&s), xf(logged.as_bytes()));
        if got != rec {
            ms.add(format!("got {got}, want {rec}"));
        }
    }
    ms.finish("http cookie set");
}

/// oracle_http_test.go chunkReader: the data in chunks of the given sizes
/// (the last repeats), then EOF.
struct ChunkReader {
    data: Vec<u8>,
    sizes: Vec<usize>,
    i: usize,
}

impl GoReader for ChunkReader {
    fn read(&mut self, p: &mut [u8]) -> (usize, Option<ReadError>) {
        if self.data.is_empty() {
            return (0, Some(ReadError::Eof));
        }
        let n = self.sizes[self.i.min(self.sizes.len() - 1)];
        self.i += 1;
        let n = n.min(p.len()).min(self.data.len());
        p[..n].copy_from_slice(&self.data[..n]);
        self.data.drain(..n);
        (n, None)
    }
}

/// oracle_http_test.go readSeq.
fn read_seq(r: &mut dyn GoReader, bufs: &[usize]) -> String {
    let mut f = Vec::new();
    for i in 0..1000 {
        let mut p = vec![0u8; bufs[i.min(bufs.len() - 1)]];
        let (n, err) = r.read(&mut p);
        let e = match &err {
            None => "nil".to_string(),
            Some(e) => hex::encode(e.to_string()),
        };
        f.push(format!("{n}:{e}"));
        if err.is_some() {
            break;
        }
    }
    format!("{} {}", f.len(), f.join(" "))
}

fn ints(s: &str) -> Vec<usize> {
    s.split(',').map(|x| x.parse().unwrap()).collect()
}

#[test]
fn form_vectors() {
    let obj = load_obj("http_form.json");
    let mut mm = Mismatches::default();
    for rec in records(&obj, "parse_form") {
        mm.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let method = xb(f[0]);
        let mut h = Header::new();
        if let Some(ct) = hex_list_nil(f[1]) {
            h.insert_raw(b"Content-Type".to_vec(), ct);
        }
        let (q, body) = (xb(f[2]), xb(f[3]));
        let mut r = SliceReader::new(&body);
        let (form, err) = http::form::parse_form(&method, &h, &q, &mut r, false);
        let got = format!(
            "{} {} {} {}",
            f[..4].join(" "),
            values_fields(&form.post_form),
            values_fields(&form.form),
            err_field(err.as_deref())
        );
        if got != rec {
            let short = |s: &str| s.chars().take(400).collect::<String>();
            mm.add(format!("got  {}\n    want {}", short(&got), short(rec)));
        }
    }
    mm.finish("http form parse_form");

    let mut mb = Mismatches::default();
    for rec in records(&obj, "big") {
        mb.checked();
        let n: usize = rec.split(' ').next().unwrap().parse().unwrap();
        let mut body = b"a=".to_vec();
        body.resize(n, b'b');
        let mut h = Header::new();
        h.set(b"Content-Type", b"application/x-www-form-urlencoded");
        let (form, err) =
            http::form::parse_form(b"POST", &h, b"", &mut SliceReader::new(&body), false);
        let got = format!(
            "{n} {} {} {}",
            form.post_form.len(),
            url::values_get(&form.post_form, b"a").len(),
            err_field(err.as_deref())
        );
        if got != rec {
            mb.add(format!("got {got}, want {rec}"));
        }
    }
    mb.finish("http form big");

    let mut mt = Mismatches::default();
    for rec in records(&obj, "media_type") {
        mt.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let (mt_got, err) = http::form::parse_media_type(&xb(f[0]));
        let got = format!("{} {} {}", f[0], xf(&mt_got), err_field(err));
        if got != rec {
            mt.add(format!("got {got}, want {rec}"));
        }
    }
    mt.finish("http form media_type");

    let mut ba = Mismatches::default();
    for rec in records(&obj, "basic_auth") {
        ba.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let mut h = Header::new();
        if let Some(a) = hex_list_nil(f[0]) {
            h.insert_raw(b"Authorization".to_vec(), a);
        }
        let got = match http::form::basic_auth(&h) {
            Some((u, p)) => format!("{} {} {} 1", f[0], xf(&u), xf(&p)),
            None => format!("{} x x 0", f[0]),
        };
        if got != rec {
            ba.add(format!("got {got}, want {rec}"));
        }
    }
    ba.finish("http form basic_auth");

    for key in ["max_bytes", "limit"] {
        let mut ml = Mismatches::default();
        for rec in records(&obj, key) {
            ml.checked();
            let f: Vec<&str> = rec.split(' ').collect();
            let n: u64 = f[0].parse().unwrap();
            let l: usize = f[1].parse().unwrap();
            let chunks = ints(f[2]);
            let bufs = ints(f[3]);
            let cr = ChunkReader {
                data: vec![b'z'; l],
                sizes: chunks,
                i: 0,
            };
            let seq = if key == "max_bytes" {
                let mut r = MaxBytesReader::new(cr, n);
                let s = read_seq(&mut r, &bufs);
                // The limit is hit exactly when the body is longer.
                let over = u64::try_from(l).unwrap() > n;
                if s.contains(&hex::encode(gocompat::http::io::MAX_BYTES_ERROR)) != r.limit_hit()
                    || (r.limit_hit() && !over)
                {
                    ml.add(format!("limit_hit {} for {rec}", r.limit_hit()));
                }
                s
            } else {
                read_seq(&mut LimitReader::new(cr, n), &bufs)
            };
            let got = format!("{} {seq}", f[..4].join(" "));
            if got != rec {
                ml.add(format!("got {got}, want {rec}"));
            }
        }
        ml.finish(&format!("http form {key}"));
    }
}

#[test]
fn answer_vectors() {
    let obj = load_obj("http_answer.json");
    let pre = |i: usize| -> Header {
        let mut h = Header::new();
        match i {
            0 => {}
            1 => {
                h.insert_raw(b"Content-Length".to_vec(), vec![b"12".to_vec()]);
                h.insert_raw(b"Cache-Control".to_vec(), vec![b"no-store".to_vec()]);
            }
            2 => {
                h.insert_raw(b"Content-Type".to_vec(), vec![b"application/json".to_vec()]);
                h.insert_raw(b"Allow".to_vec(), vec![b"GET, HEAD".to_vec()]);
            }
            3 => h.insert_raw(
                b"X-Content-Type-Options".to_vec(),
                vec![b"x".to_vec(), b"y".to_vec()],
            ),
            _ => panic!("pre {i}"),
        }
        h
    };
    let mut me = Mismatches::default();
    for rec in records(&obj, "error") {
        me.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let code: u16 = f[1].parse().unwrap();
        let a = http::error(pre(f[2].parse().unwrap()), &xb(f[0]), code);
        let got = format!("{} {}", f[..3].join(" "), answer_fields(&a));
        if got != rec {
            me.add(format!("got {got}, want {rec}"));
        }
    }
    me.finish("http answer error");
    assert_eq!(
        answer_fields(&http::not_found()),
        obj["not_found"].as_str().unwrap(),
        "not_found"
    );

    let mut mr = Mismatches::default();
    for rec in records(&obj, "redirect") {
        mr.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let (target, method) = (xb(f[0]), xb(f[1]));
        let code: u16 = f[2].parse().unwrap();
        let req = Url {
            path: xb(f[3]),
            raw_path: xb(f[4]),
            ..Url::default()
        };
        let mut h = Header::new();
        if f[5] == "1" {
            h.set(b"Content-Type", b"text/plain");
        }
        let a = http::redirect(h, &method, &req, &target, code);
        let got = format!("{} {}", f[..6].join(" "), answer_fields(&a));
        if got != rec {
            mr.add(format!("got {got}, want {rec}"));
        }
    }
    mr.finish("http answer redirect");

    let mut ms = Mismatches::default();
    for rec in records(&obj, "sniff") {
        ms.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let got = http::sniff::detect_content_type(&xb(f[0]));
        if xf(got.as_bytes()) != f[1] {
            ms.add(format!(
                "{}: got {got:?}, want {:?}",
                f[0],
                String::from_utf8_lossy(&xb(f[1]))
            ));
        }
    }
    ms.finish("http answer sniff");

    let mut mc = Mismatches::default();
    for rec in records(&obj, "canonical") {
        mc.checked();
        let f: Vec<&str> = rec.split(' ').collect();
        let k = xb(f[0]);
        let got = http::canonical_mime_header_key(&k);
        if xf(&got) != f[1] || f[1] != f[2] {
            mc.add(format!(
                "{:?}: got {:?}, want {rec}",
                String::from_utf8_lossy(&k),
                String::from_utf8_lossy(&got)
            ));
        }
    }
    mc.finish("http answer canonical");

    let mut st = Mismatches::default();
    let mut known = BTreeMap::new();
    for rec in records(&obj, "status_text") {
        let (c, x) = rec.split_once(' ').unwrap();
        known.insert(c.parse::<u16>().unwrap(), xb(x));
    }
    for code in 0..=1000u16 {
        st.checked();
        let want = known.get(&code).cloned().unwrap_or_default();
        if http::status_text(code).as_bytes() != want.as_slice() {
            st.add(format!("{code}: got {:?}", http::status_text(code)));
        }
    }
    st.finish("http answer status_text");
}

#[test]
fn header_limit_vectors() {
    let obj = load_obj("http_header_limit.json");
    assert_eq!(
        obj["limit"].as_u64().unwrap(),
        http::limits::INITIAL_READ_LIMIT
    );
    let mut mm = Mismatches::default();
    for (key, fits) in [
        ("sizes", http::limits::head_fits as fn(u64) -> bool),
        ("counts", http::limits::header_count_fits as fn(u64) -> bool),
    ] {
        let mut refused = 0;
        for rec in records(&obj, key) {
            mm.checked();
            let (n, x) = rec.split_once(' ').unwrap();
            let n: u64 = n.parse().unwrap();
            let answer = xb(x);
            if answer.starts_with(b"HTTP/1.1 431 ") {
                refused += 1;
                if fits(n) || answer != http::limits::REQUEST_HEADER_FIELDS_TOO_LARGE {
                    mm.add(format!("{key} {n}: Go refused, Rust fits={}", fits(n)));
                }
            } else if !answer.starts_with(b"HTTP/1.1 200 OK\r\n") || !fits(n) {
                mm.add(format!("{key} {n}: Go served, Rust fits={}", fits(n)));
            }
        }
        assert!(refused > 0, "{key}: no refusal in the vectors");
    }
    mm.finish("http header limit");
}

#[test]
fn secret_body_stays_out_of_debug() {
    let mut b = Body::Secret(zeroize::Zeroizing::new(b"s3cret".to_vec()));
    b.write(&[b'x'; 100]);
    assert_eq!(b.len(), 106);
    assert!(b.as_bytes().starts_with(b"s3cretx"));
    let a = Answer {
        status: 200,
        header: Header::new(),
        body: b,
    };
    let dbg = format!("{a:?}");
    assert!(
        !dbg.contains("s3cret") && dbg.contains("Secret(106 bytes)"),
        "{dbg}"
    );
    let mut h = Header::new();
    h.set(b"authorization", b"Basic c2VjcmV0");
    assert!(!format!("{h:?}").contains("c2VjcmV0"));
    assert_eq!(h.get(b"AUTHORIZATION"), b"Basic c2VjcmV0");
}
