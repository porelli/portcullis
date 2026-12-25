#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

//! web/invite.html as Go renders it (vectors `pages.json`, oracle
//! `oracle_pages_test.go` `generatePages`): every `s.page` call site of
//! invite.go (read from the Go source) × hostile strings in every field.
//! Each case pins Go's body, the handler's write sizes and a Go server's
//! whole answer (Date masked); pages over 2048 bytes are chunked by those
//! writes.
//!
//! Every case is an HTML page (`Content-Type: text/html; charset=utf-8`),
//! so since Plan 10c Task 3a (the user's rulings 4/5 of 2026-12-22, ruling
//! R5) it is compared by what it shows (`html_view`'s projection, lossy
//! UTF-8 on both sides) and its headers by `compare_html_headers` (byte
//! for byte, in order, but the live body's Content-Length and, once
//! `expected_csp` says so, the invite CSP); the write-size pin is dropped
//! and the chunk sizes aren't compared (the framing header is: a length
//! one must be length-framed live). Since Task 4 the pages are sent whole
//! (ruling R4), so a recorded chunked page (Go chunked the 112 over 2048
//! bytes) is compared under ruling R8: `r8_length_framed`.

#[path = "support/html_view.rs"]
mod html_view;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use enroll::gocompat::http::server::{self, Body, Config, Handler, HandlerFuture, Request};
use enroll::invite::ERROR_PAGES;
use enroll::pages::{page, render_invite, PageData};
use serde_json::Value;

fn vectors() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/pages.json");
        serde_json::from_slice(&std::fs::read(&path).expect("read pages.json")).expect("parse")
    })
}

/// "x<hex>" → bytes.
fn xf(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("xf string");
    hex::decode(s.strip_prefix('x').expect("x prefix")).expect("hex")
}

/// A case's data map: key → bytes (a missing key is absent).
fn data_of(c: &Value) -> BTreeMap<String, Vec<u8>> {
    c["data"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), xf(v)))
        .collect()
}

fn page_data(d: &BTreeMap<String, Vec<u8>>) -> PageData<'_> {
    let get = |k: &str| d.get(k).map(Vec::as_slice).unwrap_or(b"");
    for k in d.keys() {
        assert!(
            ["Error", "User", "Domain", "Expires"].contains(&k.as_str()),
            "a key PageData lacks: {k}"
        );
    }
    PageData {
        error: get("Error"),
        user: get("User"),
        domain: get("Domain"),
        expires: get("Expires"),
        ..Default::default()
    }
}

/// The body of an HTTP/1.1 answer (Content-Length / close-delimited or
/// chunked without trailers) and whether it was chunked.
fn answer_body(resp: &[u8]) -> (Vec<u8>, bool) {
    let at = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = &resp[..at];
    let mut rest = &resp[at + 4..];
    let chunked = head
        .split(|&b| b == b'\n')
        .any(|l| l.trim_ascii() == b"Transfer-Encoding: chunked");
    if !chunked {
        return (rest.to_vec(), false);
    }
    let mut out = Vec::new();
    loop {
        let eol = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let n = usize::from_str_radix(std::str::from_utf8(&rest[..eol]).unwrap(), 16).unwrap();
        rest = &rest[eol + 2..];
        if n == 0 {
            assert_eq!(rest, b"\r\n", "chunked trailer");
            return (out, true);
        }
        out.extend_from_slice(&rest[..n]);
        assert_eq!(&rest[n..n + 2], b"\r\n");
        rest = &rest[n + 2..];
    }
}

/// Where two byte strings first differ, with 200 bytes of each from there.
fn first_diff(want: &[u8], got: &[u8]) -> String {
    let i = want
        .iter()
        .zip(got)
        .position(|(a, b)| a != b)
        .unwrap_or(want.len().min(got.len()));
    let cut =
        |b: &[u8]| String::from_utf8_lossy(&b[i.min(b.len())..(i + 200).min(b.len())]).into_owned();
    format!(
        "first difference at byte {i} (go {} bytes, rust {} bytes)\n  go:   {:?}\n  rust: {:?}",
        want.len(),
        got.len(),
        cut(want),
        cut(got)
    )
}

/// The CSP every page must gain (ruling R6): the invite CSP for the case's
/// own Domain (pages.json puts hostile strings in every field, Domain
/// too: those fail closed to `form-action 'self'`).
fn expected_csp(domain: &[u8]) -> Option<String> {
    Some(enroll::pages::invite_csp(domain))
}

/// An answer's status line, headers (`Date: *` masked as recorded) and
/// decoded body.
fn split_answer(resp: &[u8]) -> (String, Vec<(String, String)>, Vec<u8>) {
    let at = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    // The head as latin-1 (every byte one char, as diff_fixed reads it).
    let head: String = resp[..at].iter().map(|&c| char::from(c)).collect();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().to_string();
    let headers = lines
        .map(|l| {
            let (k, v) = l.split_once(": ").unwrap_or((l, ""));
            (k.to_string(), v.to_string())
        })
        .collect();
    (status, headers, answer_body(resp).0)
}

fn cases() -> &'static [Value] {
    let c = vectors()["cases"].as_array().unwrap();
    assert!(c.len() > 600, "pages.json has {} cases", c.len());
    c
}

#[test]
fn pages_byte_identical() {
    let mut bad = Vec::new();
    let (mut chunked, mut over) = (0, 0);
    for c in cases() {
        let name = c["name"].as_str().unwrap();
        let d = data_of(c);
        let (want, was_chunked) = answer_body(&xf(&c["response"]));
        let want_writes: Vec<usize> = c["writes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_u64().unwrap() as usize)
            .collect();
        assert_eq!(
            want_writes.iter().sum::<usize>(),
            want.len(),
            "{name}: Go's writes"
        );
        chunked += usize::from(was_chunked);
        over += usize::from(want.len() > 2048);
        let (got, _writes) = render_invite(&page_data(&d)).expect("the template cuts");
        let (_, want_h, _) = split_answer(&xf(&c["response"]));
        assert!(html_view::is_html(&want_h), "{name}: not an HTML page");
        // What it shows (ruling R5); no write-size pin.
        if let Err(e) = html_view::compare_bodies(&want_h, &want, &got) {
            bad.push(format!("{name}: {e}"));
        }
    }
    // The 2048-byte carry is exercised: pages over the buffer, chunked.
    assert!(
        over > 50 && chunked == over,
        "over 2048: {over}, chunked: {chunked}"
    );
    assert!(
        bad.is_empty(),
        "{} of {} differ:\n{}",
        bad.len(),
        cases().len(),
        bad[..bad.len().min(10)].join("\n")
    );
}

/// The handler: Go's `page` with the case's status and data.
type Case = (u16, BTreeMap<String, Vec<u8>>);

struct Pages(Mutex<Option<Case>>);

impl Handler for Pages {
    fn serve<'a, 'c: 'a>(
        &'a self,
        _req: &'a Request,
        _body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        let (status, d) = self.0.lock().unwrap().clone().expect("a case");
        Box::pin(async move { page(status, &page_data(&d)) })
    }
}

fn date_mask(b: &[u8]) -> Vec<u8> {
    let Some(i) = b.windows(8).position(|w| w == b"\r\nDate: ") else {
        return b.to_vec();
    };
    let j = b[i + 2..].windows(2).position(|w| w == b"\r\n").unwrap();
    let mut out = b[..i + 2].to_vec();
    out.extend_from_slice(b"Date: *");
    out.extend_from_slice(&b[i + 2 + j..]);
    out
}

#[test]
fn pages_wire_matches_go() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let h = Arc::new(Pages(Mutex::new(None)));
    let l = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = l.local_addr().unwrap();
    let hh: Arc<dyn Handler> = h.clone();
    rt.spawn(async move {
        let e = server::serve(l, hh, Config::default()).await;
        panic!("serve: {e}");
    });
    let mut bad = Vec::new();
    let mut r8_cases = 0;
    for c in cases() {
        let name = c["name"].as_str().unwrap();
        let status = c["status"].as_u64().unwrap() as u16;
        *h.0.lock().unwrap() = Some((status, data_of(c)));
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(
            b"GET /invite/x HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        let got = date_mask(&got);
        let want = xf(&c["response"]);
        let (want_status, want_h, want_body) = split_answer(&want);
        if !html_view::is_html(&want_h) {
            if got != want {
                bad.push(format!("{name}: {}", first_diff(&want, &got)));
            }
            continue;
        }
        let (got_status, got_h, got_body) = split_answer(&got);
        if got_status != want_status {
            bad.push(format!("{name}: status {got_status:?}, Go {want_status:?}"));
        }
        let data = data_of(c);
        let csp = expected_csp(data.get("Domain").map(Vec::as_slice).unwrap_or(b""));
        if want_h.iter().any(|(k, _)| k == "Transfer-Encoding") {
            r8_cases += 1;
        }
        let want_h = r8_length_framed(&want_h);
        for e in html_view::compare_html_answer(
            &want_h,
            &want_body,
            &got_h,
            &got_body,
            false,
            status,
            csp.as_deref(),
        ) {
            bad.push(format!("{name}: {e}"));
        }
    }
    // Go chunked every page over 2048 bytes (pages_byte_identical pins
    // them): each is compared under R8.
    assert_eq!(r8_cases, 112, "recorded chunked pages");
    assert!(
        bad.is_empty(),
        "{} of {} differ:\n{}",
        bad.len(),
        cases().len(),
        bad[..bad.len().min(10)].join("\n")
    );
}

/// Ruling R8 (pages.json only; diff_fixed and invite_flow stay strict):
/// Go chunked a page over 2048 bytes (`… Date, [Connection,]
/// Transfer-Encoding: chunked`), the restyled pages are sent whole (R4:
/// `… Date, Content-Length, [Connection]`). Such a recorded head is
/// compared as the length-framed head Go writes for a short body: the
/// `Transfer-Encoding: chunked` dropped and a decimal Content-Length put
/// right after `Date`, which exception 1 then holds to the live body's
/// length (the body itself is compared de-chunked, by projection). Only
/// that exact shape is rewritten — exactly one Date, no Content-Length,
/// exactly one Transfer-Encoding, `chunked`, as the last header —;
/// anything else is returned unchanged (strict).
fn r8_length_framed(recorded: &[(String, String)]) -> Vec<(String, String)> {
    let count = |name: &str| {
        recorded
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .count()
    };
    let shape = count("Date") == 1
        && count("Content-Length") == 0
        && count("Transfer-Encoding") == 1
        && recorded
            .last()
            .is_some_and(|(k, v)| k == "Transfer-Encoding" && v == "chunked");
    if !shape {
        return recorded.to_vec();
    }
    let mut out = Vec::with_capacity(recorded.len());
    for (k, v) in &recorded[..recorded.len() - 1] {
        out.push((k.clone(), v.clone()));
        if k == "Date" {
            // A decimal: exception 1 compares it with the live length.
            out.push(("Content-Length".to_string(), "0".to_string()));
        }
    }
    out
}

#[test]
fn r8_rule_both_ways() {
    let h = |v: &[(&str, &str)]| -> Vec<(String, String)> {
        v.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    let base = [
        ("Cache-Control", "no-store"),
        ("Content-Type", "text/html; charset=utf-8"),
        ("Date", "*"),
    ];
    let chunked = h(&[
        &base[..],
        &[("Connection", "close"), ("Transfer-Encoding", "chunked")],
    ]
    .concat());
    let cmp = |rec: &[(String, String)], got: &[(String, String)], len: usize| {
        html_view::compare_html_headers(&r8_length_framed(rec), got, len, false, 403, None)
    };
    // Recorded chunked ↔ live Content-Length right after Date: exception 1.
    let live = h(&[
        &base[..],
        &[("Content-Length", "4316"), ("Connection", "close")],
    ]
    .concat());
    assert_eq!(cmp(&chunked, &live, 4316), Ok(()));
    // Without Connection too.
    let rec = h(&[&base[..], &[("Transfer-Encoding", "chunked")]].concat());
    let got = h(&[&base[..], &[("Content-Length", "9")]].concat());
    assert_eq!(cmp(&rec, &got, 9), Ok(()));
    // The wrong length, the wrong position, still chunked, both: refused.
    assert!(cmp(&chunked, &live, 4315).is_err());
    let early = h(&[
        ("Cache-Control", "no-store"),
        ("Content-Length", "4316"),
        ("Content-Type", "text/html; charset=utf-8"),
        ("Date", "*"),
        ("Connection", "close"),
    ]);
    assert!(cmp(&chunked, &early, 4316).is_err());
    let late = h(&[
        &base[..],
        &[("Connection", "close"), ("Content-Length", "4316")],
    ]
    .concat());
    assert!(cmp(&chunked, &late, 4316).is_err());
    assert!(cmp(&chunked, &chunked, 4316).is_err(), "live chunked");
    let both = h(&[
        &base[..],
        &[
            ("Content-Length", "4316"),
            ("Connection", "close"),
            ("Transfer-Encoding", "chunked"),
        ],
    ]
    .concat());
    assert!(cmp(&chunked, &both, 4316).is_err());
    // A recorded length-framed answer is not touched: live chunked fails.
    let short = h(&[
        &base[..],
        &[("Content-Length", "1306"), ("Connection", "close")],
    ]
    .concat());
    assert_eq!(r8_length_framed(&short), short);
    assert!(cmp(&short, &chunked, 1306).is_err());
    // Any other recorded shape stays strict.
    for odd in [
        h(&[&base[..], &[("Transfer-Encoding", "gzip, chunked")]].concat()),
        h(&[
            &base[..],
            &[("Transfer-Encoding", "chunked"), ("Connection", "close")],
        ]
        .concat()),
        h(&[
            &base[..],
            &[("Content-Length", "5"), ("Transfer-Encoding", "chunked")],
        ]
        .concat()),
        h(&[
            ("Content-Type", "text/html; charset=utf-8"),
            ("Transfer-Encoding", "chunked"),
        ]),
        h(&[
            &base[..],
            &[("Date", "*"), ("Transfer-Encoding", "chunked")],
        ]
        .concat()),
    ] {
        assert_eq!(r8_length_framed(&odd), odd, "{odd:?}");
    }
}

/// The Go call sites (read from invite.go by the oracle) are Rust's: the
/// five error pages with their statuses in source order, one show page
/// with User and Expires, and no key PageData lacks.
#[test]
fn pages_call_sites_are_rusts() {
    let sites = vectors()["sites"].as_array().unwrap();
    let mut errors = Vec::new();
    let mut shows = 0;
    for s in sites {
        let status = s["status"].as_u64().unwrap() as u16;
        let lit = s["literal"].as_object().unwrap();
        let expr = s["expr"].as_object().unwrap();
        let mut keys: Vec<&str> = lit.keys().chain(expr.keys()).map(String::as_str).collect();
        keys.sort_unstable();
        match keys.as_slice() {
            ["Error"] if expr.is_empty() => errors.push((status, xf(&lit["Error"]))),
            ["Expires", "User"] if lit.is_empty() => {
                assert_eq!(status, 200);
                shows += 1;
            }
            k => panic!("a call site Rust doesn't have: {status} {k:?}"),
        }
    }
    assert_eq!(shows, 1);
    let rust: Vec<(u16, Vec<u8>)> = ERROR_PAGES.iter().map(|(s, t)| (*s, t.to_vec())).collect();
    assert_eq!(errors, rust);
}
