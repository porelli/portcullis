//! The four listeners as main wires them (src/server.rs): Go's
//! `TestPublicMuxOnlyInvite`, every route × method × listener of the Go
//! oracle's mux vectors (gocompat http_mux.json, whose four enroll muxes
//! Go's oracle checked against enroll's real constructors) on the real
//! muxes and over the wire, no route on a listener Go doesn't register it
//! on, every pattern reaching its handler, CrossOriginProtection on the
//! public listener only, the read-before-write frame (Go's cert_api.json
//! / ssh.json / nodes.json answers that need no Vault call, replayed on
//! the real API listener), the production clocks and crypto, the cookie
//! log path, and main's start-up order and `log.Fatal` bind failures.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

mod support;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use enroll::gocompat::http::mux::Routed;
use enroll::gocompat::http::Header;
use enroll::server::{self, Listener};
use serde_json::Value;
use support::world::{
    date_mask, exchange, log_mask, parse, parse_head, raw, request, scratch, send, serial,
    test_env, World, API_SECRET,
};

const BEARER: &str = "Bearer 0123456789abcdef0123456789abcdef-api";

fn listener(name: &str) -> Listener {
    *Listener::ALL.iter().find(|l| l.name() == name).unwrap()
}

/// A pattern's method and a path it matches (`{token}` / `{hg}` /
/// `{name...}` filled).
fn pattern_request(p: &str) -> (&str, String) {
    let (m, path) = p.split_once(' ').unwrap();
    (
        m,
        path.replace("{token}", "tok")
            .replace("{hg}", "hg-1")
            .replace("{name...}", "portcullis-base.css"),
    )
}

// ---------------------------------------------------------------- Go's test

/// Go `TestPublicMuxOnlyInvite` (certapi_test.go): the public listener
/// answers 404 (not HTML) for everything but /healthz and /invite/*, even
/// with the Hub's bearer; /healthz is "ok\n"; /invite/<x> is the invite
/// page's "invalid link"; only invite.html is left of enroll's pages.
/// Over the real listener: no Vault or LDAP call for any of them.
#[test]
fn public_mux_only_invite() {
    let _g = serial();
    let w = World::new();
    let public = w.addr(Listener::Public).to_string();
    for (method, path) in [
        ("GET", "/"),
        ("GET", "/users"),
        ("GET", "/certs"),
        ("GET", "/self"),
        ("GET", "/enroll/alice"),
        ("GET", "/api/users"),
        ("POST", "/api/sign"),
        ("POST", "/api/self/renew"),
        ("GET", "/internal/certificates"),
        ("POST", "/internal/browser-certificates"),
        ("POST", "/internal/invites"),
        ("GET", "/oidc/jwks"),
        ("GET", "/static/x"),
    ] {
        let r = send(
            &public,
            method,
            path,
            "{}",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", BEARER),
            ],
        );
        let ct = String::from_utf8_lossy(r.header("Content-Type").unwrap_or_default()).into_owned();
        assert!(
            r.code == 404 && !ct.contains("html"),
            "{method} {path}: {} {ct:?}",
            r.code
        );
    }
    let r = send(&public, "GET", "/healthz", "", &[]);
    assert!(
        r.code == 200 && r.body == b"ok\n",
        "/healthz: {} {:?}",
        r.code,
        r.body_str()
    );
    assert_eq!(
        r.header("Content-Type"),
        Some(&b"text/plain; charset=utf-8"[..])
    );
    let r = send(&public, "GET", "/invite/x", "", &[]);
    let ct = r.header("Content-Type").unwrap_or_default().to_vec();
    assert!(
        r.code == 404 && ct.starts_with(b"text/html") && r.body_str().contains("setup link"),
        "/invite/x: {} {:?} {}",
        r.code,
        String::from_utf8_lossy(&ct),
        r.body_str()
    );
    assert!(w.fp.calls().is_empty(), "{:?}", w.fp.calls());
    assert_eq!(w.ldap_conns(), 0);
    // Only invite.html is left of enroll's pages, beside the shared CSS
    // and fonts of /invite/_assets/ (plan 10c; tests/assets.rs): the
    // files the crate embeds (Go embeds web/*). The licence files ship
    // in web/fonts/ but aren't embedded.
    let mut web: Vec<String> = std::fs::read_dir("web")
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    web.sort();
    assert_eq!(
        web,
        [
            "fonts",
            "invite.html",
            "portcullis-base.css",
            "portcullis-tokens.css"
        ]
    );
    let mut fonts: Vec<String> = std::fs::read_dir("web/fonts")
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    fonts.sort();
    assert_eq!(
        fonts,
        [
            "LICENSE-Inter.txt",
            "LICENSE-JetBrainsMono.txt",
            "inter-latin-wght-normal.woff2",
            "jetbrains-mono-latin-wght-normal.woff2",
            "portcullis-fonts.css",
        ]
    );
    let mut embeds = vec!["include_bytes!(\"../web/invite.html\")".to_string()];
    for a in &enroll::assets::ASSETS {
        embeds.push(format!("include_bytes!(\"../web/{}\")", a.name));
    }
    for (path, src) in sources() {
        for needle in ["include_bytes!", "include_str!"] {
            for (i, _) in src.match_indices(needle) {
                assert!(
                    embeds.iter().any(|e| src[i..].starts_with(e.as_str())),
                    "{path}: another embedded file"
                );
            }
        }
    }
    // The pages are in src/pages.rs, the assets in src/assets.rs.
    for (path, src) in sources() {
        let n = src.matches("include_bytes!(\"../web/").count();
        let want = if path.ends_with("pages.rs") {
            1
        } else if path.ends_with("assets.rs") {
            enroll::assets::ASSETS.len()
        } else {
            0
        };
        assert_eq!(n, want, "{path}");
    }
}

// ---------------------------------------------------------------- the mux vectors

fn xb(s: &str) -> Vec<u8> {
    hex::decode(s.strip_prefix('x').unwrap()).unwrap()
}

fn xf(b: &[u8]) -> String {
    format!("x{}", hex::encode(b))
}

fn hex_list(xs: &[Vec<u8>]) -> String {
    let parts: Vec<String> = xs.iter().map(hex::encode).collect();
    format!("{}:{}", xs.len(), parts.join(","))
}

fn unhex_list(s: &str) -> Vec<Vec<u8>> {
    let (_, rest) = s.split_once(':').unwrap();
    if rest.is_empty() {
        return Vec::new();
    }
    rest.split(',').map(|h| hex::decode(h).unwrap()).collect()
}

fn header_fields(h: &Header) -> String {
    let mut f = vec![h.len().to_string()];
    for (k, vs) in h.iter() {
        f.push(xf(k));
        f.push(hex_list(vs));
    }
    f.join(" ")
}

/// gocompat tests/http.rs `read_request`: the request line as Go's
/// ReadRequest reads it.
fn read_request(
    method: &[u8],
    uri: &[u8],
    host: &[u8],
) -> Result<(enroll::gocompat::url::Url, Vec<u8>), String> {
    let just_authority = method == b"CONNECT" && !uri.starts_with(b"/");
    let mut raw = uri.to_vec();
    if just_authority {
        raw = [b"http://".as_slice(), uri].concat();
    }
    let mut u = enroll::gocompat::url::parse_request_uri(&raw)?;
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

fn mux_vectors() -> serde_json::Map<String, Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../rust-shared/gocompat/tests/vectors/http_mux.json"
    );
    match serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap() {
        Value::Object(m) => m,
        _ => panic!("not an object"),
    }
}

/// Every route × method × listener of Go's mux vectors: the four muxes'
/// patterns are Go's in Go's order; each record routes through the real
/// listener handler's mux to Go's pattern and wildcard values or to Go's
/// answer; and each mux answer (a request with a Host) comes back over
/// the wire with Go's status, headers and body (the server adding only
/// Date, Content-Length and Connection).
#[test]
fn routes_match_go() {
    let _g = serial();
    let w = World::new();
    let obj = mux_vectors();
    let muxes = obj["muxes"].as_object().unwrap();
    let mut handlers = BTreeMap::new();
    for l in Listener::ALL {
        let mut want: Vec<&str> = muxes[l.name()]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        // Plan 10c's one route after Go's (the vectors are fixed and
        // predate it; none of their records is under /invite/_assets/,
        // asserted below, so every record still routes as in Go).
        if l == Listener::Public {
            want.push(enroll::assets::ROUTE_ASSET);
        }
        assert_eq!(l.patterns(), want.as_slice(), "{} patterns", l.name());
        let h = server::listener_handler(&w.state, l).unwrap();
        assert_eq!(h.patterns(), want.as_slice());
        assert_eq!(h.cop(), l == Listener::Public, "{} cop", l.name());
        handlers.insert(l.name(), h);
    }
    let mut bad = Vec::new();
    let mut matched = 0usize;
    let mut wire = Vec::new();
    for rec in obj["route"].as_array().unwrap() {
        let rec = rec.as_str().unwrap();
        let f: Vec<&str> = rec.split(' ').collect();
        let name = String::from_utf8(xb(f[0])).unwrap();
        let Some(h) = handlers.get(name.as_str()) else {
            continue; // the synthetic "extra" mux
        };
        let (method, uri, host) = (xb(f[1]), xb(f[2]), xb(f[3]));
        assert!(
            !uri.to_ascii_lowercase()
                .windows(b"_assets".len())
                .any(|w| w == b"_assets"),
            "a Go record under the new route: {rec}"
        );
        let prefix = f[..4].join(" ");
        let got = match read_request(&method, &uri, &host) {
            Err(e) => format!("{prefix} E {}", xf(e.as_bytes())),
            Ok((u, hh)) => match h.mux().route(&method, &uri, &u, &hh, true) {
                Routed::Match(m) => {
                    matched += 1;
                    let mut s =
                        format!("{prefix} M {} {}", xf(m.pattern.as_bytes()), m.values.len());
                    for (n, v) in &m.values {
                        s.push_str(&format!(" {} {}", xf(n.as_bytes()), xf(v)));
                    }
                    s
                }
                Routed::Answer(a) => {
                    let code = if a.status == 0 { 200 } else { a.status };
                    format!(
                        "{prefix} A {code} {} {}",
                        header_fields(&a.header),
                        xf(a.body.as_bytes())
                    )
                }
            },
        };
        if got != rec {
            bad.push(format!("{name}: got  {got}\n    want {rec}"));
        }
        // Go's server answers `OPTIONS *` itself (serverHandler.ServeHTTP's
        // globalOptionsHandler) before any handler: checked below.
        if f[4] == "A" && !host.is_empty() && !(method == b"OPTIONS" && uri == b"*") {
            wire.push((name, method, uri, host, f[5..].to_vec()));
        }
    }
    assert!(matched > 100, "only {matched} matches");
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );

    // Over the wire.
    let mut n = 0;
    for (name, method, uri, host, a) in &wire {
        let addr = w.addr(listener(name));
        let mut req = Vec::new();
        req.extend_from_slice(method);
        req.push(b' ');
        req.extend_from_slice(uri);
        req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        req.extend_from_slice(host);
        req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
        let out = exchange(addr, &req);
        let r = if method == b"HEAD" {
            parse_head(&out)
        } else {
            parse(&out)
        };
        let code: u16 = a[0].parse().unwrap();
        let nh: usize = a[1].parse().unwrap();
        let mut want_h = Vec::new();
        for i in 0..nh {
            let k = String::from_utf8(xb(a[2 + 2 * i])).unwrap();
            for v in unhex_list(a[3 + 2 * i]) {
                want_h.push((k.clone(), v));
            }
        }
        let body = xb(a[2 + 2 * nh]);
        let what = format!(
            "{name} {} {} host {}",
            String::from_utf8_lossy(method),
            String::from_utf8_lossy(uri),
            String::from_utf8_lossy(host)
        );
        assert_eq!(r.code, code, "{what}");
        let want_body: &[u8] = if method == b"HEAD" { b"" } else { &body };
        assert_eq!(r.body, want_body, "{what}");
        for (k, v) in &want_h {
            assert!(
                r.headers.iter().any(|(rk, rv)| rk == k && rv == v),
                "{what}: no {k}: {:?} in {:?}",
                String::from_utf8_lossy(v),
                r.headers
            );
        }
        for (k, _) in &r.headers {
            assert!(
                want_h.iter().any(|(wk, _)| wk == k)
                    || ["Date", "Content-Length", "Connection"].contains(&k.as_str()),
                "{what}: extra header {k}"
            );
        }
        n += 1;
    }
    assert!(n > 1000, "only {n} wire answers");
    for l in Listener::ALL {
        let r = parse(&exchange(
            w.addr(l),
            b"OPTIONS * HTTP/1.1\r\nHost: e\r\nConnection: close\r\n\r\n",
        ));
        assert_eq!(r.code, 200, "{} OPTIONS *", l.name());
        assert_eq!(r.header("Content-Length"), Some(&b"0"[..]));
        assert!(r.body.is_empty());
    }
    assert!(w.fp.calls().is_empty(), "{:?}", w.fp.calls());
    assert_eq!(w.ldap_conns(), 0);
}

/// No route on a listener Go doesn't register it on: every pattern of
/// every listener, sent to each listener that doesn't have it, is that
/// listener's mux answer (404 / 405, Go's texts), with no Vault or LDAP
/// call and no handler log line.
#[test]
fn routes_only_on_their_listener() {
    let _g = serial();
    let w = World::new();
    let all: Vec<&str> = Listener::ALL
        .iter()
        .flat_map(|l| l.patterns().iter().copied())
        .collect();
    let mut checked = 0;
    for l in Listener::ALL {
        let h = server::listener_handler(&w.state, l).unwrap();
        for p in &all {
            if l.patterns().contains(p) {
                continue;
            }
            let (m, path) = pattern_request(p);
            let (u, host) = read_request(m.as_bytes(), path.as_bytes(), b"x").unwrap();
            let want = match h
                .mux()
                .route(m.as_bytes(), path.as_bytes(), &u, &host, true)
            {
                Routed::Answer(a) => a,
                Routed::Match(mm) => panic!("{p} matches {} on {}", mm.pattern, l.name()),
            };
            let r = send(w.addr(l), m, &path, "{}", &[("Authorization", BEARER)]);
            assert!(
                r.code == want.status && r.body == want.body.as_bytes(),
                "{p} on {}: {} {}",
                l.name(),
                r.code,
                r.body_str()
            );
            assert!([404, 405].contains(&r.code), "{p} on {}", l.name());
            checked += 1;
        }
    }
    assert!(checked > 40, "{checked}");
    assert!(w.fp.calls().is_empty(), "{:?}", w.fp.calls());
    assert_eq!(w.ldap_conns(), 0);
    assert_eq!(w.logs(), "", "a handler ran");
}

/// Every pattern of every listener reaches its own handler: never the
/// mux's answer, never the unreachable fallback.
#[test]
fn every_pattern_dispatches() {
    let _g = serial();
    let w = World::new();
    for l in Listener::ALL {
        for p in l.patterns() {
            let (m, path) = pattern_request(p);
            let r = send(w.addr(l), m, &path, "{}", &[("Authorization", BEARER)]);
            assert!(
                !(r.body == b"404 page not found\n" || r.body == b"Method Not Allowed\n"),
                "{p} on {}: the mux answered {}",
                l.name(),
                r.code
            );
        }
    }
    assert!(
        !w.logs().contains("ERROR: request handler panicked"),
        "{}",
        w.logs()
    );
}

/// CrossOriginProtection runs before the mux on the public listener only
/// (main.go:723): a cross-site POST is its 403 there, a handler's answer
/// on the three others.
#[test]
fn cop_only_on_public() {
    let _g = serial();
    let w = World::new();
    const COP: &[u8] = b"cross-origin request detected from Sec-Fetch-Site header\n";
    let r = send(
        w.addr(Listener::Public),
        "POST",
        "/invite/tok",
        "",
        &[("Sec-Fetch-Site", "cross-site")],
    );
    assert!(
        r.code == 403 && r.body == COP,
        "{} {}",
        r.code,
        r.body_str()
    );
    // Before the mux: a cross-site POST /healthz is 403, not 405.
    let r = send(
        w.addr(Listener::Public),
        "POST",
        "/healthz",
        "",
        &[("Sec-Fetch-Site", "cross-site")],
    );
    assert!(
        r.code == 403 && r.body == COP,
        "{} {}",
        r.code,
        r.body_str()
    );
    // A same-origin one reaches the route.
    let r = send(
        w.addr(Listener::Public),
        "POST",
        "/invite/tok",
        "",
        &[("Sec-Fetch-Site", "same-origin")],
    );
    assert_eq!(r.code, 404, "{}", r.body_str());
    for l in [Listener::Oidc, Listener::Api, Listener::Local] {
        for p in l.patterns() {
            let (m, path) = pattern_request(p);
            if m == "GET" {
                continue;
            }
            let r = send(
                w.addr(l),
                m,
                &path,
                "{}",
                &[
                    ("Sec-Fetch-Site", "cross-site"),
                    ("Origin", "https://evil.example"),
                ],
            );
            assert!(
                r.body != COP,
                "{p} on {}: cross-origin protection",
                l.name()
            );
        }
    }
}

// ---------------------------------------------------------------- read before write

fn vectors(name: &str) -> Value {
    let p = format!("tests/vectors/{name}.json");
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// oracle_certapi_test.go `capiReq.bytes`.
fn capi_bytes(st: &Value) -> Vec<u8> {
    let mut body = hx(&st["body"]);
    let n = st["pad_n"].as_u64().unwrap() as usize;
    body.extend(st["pad_char"].as_str().unwrap().as_bytes().repeat(n));
    body.extend(hx(&st["tail"]));
    let method = st["method"].as_str().unwrap();
    let mut b = format!(
        "{method} {} HTTP/1.1\r\nHost: enroll.example.org\r\n",
        st["target"].as_str().unwrap()
    )
    .into_bytes();
    if !st["keep_alive"].as_bool().unwrap() {
        b.extend_from_slice(b"Connection: close\r\n");
    }
    for h in st["header"].as_array().into_iter().flatten() {
        b.extend_from_slice(
            format!("{}: {}\r\n", h[0].as_str().unwrap(), h[1].as_str().unwrap()).as_bytes(),
        );
    }
    if st["chunked"].as_bool().unwrap() {
        b.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        if !body.is_empty() {
            b.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
            b.extend_from_slice(&body);
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice(b"0\r\n\r\n");
    } else {
        if !body.is_empty() || method == "POST" {
            b.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        b.extend_from_slice(b"\r\n");
        b.extend_from_slice(&body);
    }
    if st["keep_alive"].as_bool().unwrap() {
        // capiNext: answered (by the listener's own mux) only when the
        // server kept the connection after the handler.
        b.extend_from_slice(
            b"GET /next HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n",
        );
    }
    b
}

/// One replayed exchange against Go's recorded answer and log lines.
fn replay(
    w: &World,
    addr: &str,
    name: &str,
    req: &[u8],
    want: &[u8],
    want_log: &[u8],
    bad: &mut Vec<String>,
) {
    let before = w.logs.0.lock().unwrap().len();
    let got = date_mask(&exchange(addr, req));
    let logs = log_mask(&w.logs.0.lock().unwrap()[before..]);
    if got != want {
        bad.push(format!(
            "{name}: answer\n--- go\n{}\n--- rust\n{}",
            String::from_utf8_lossy(&want[..want.len().min(600)]),
            String::from_utf8_lossy(&got[..got.len().min(600)])
        ));
    }
    if logs != want_log {
        bad.push(format!(
            "{name}: log\n--- go\n{}--- rust\n{}",
            String::from_utf8_lossy(want_log),
            String::from_utf8_lossy(&logs)
        ));
    }
}

/// Go's read-then-write order on the real wiring: every Go-recorded
/// exchange of the certificate, SSH and node routes that needs no Vault
/// call (bearer refusals, oversized bodies — 413 and Connection: close —,
/// chunked and malformed bodies, the strict decoder's refusals, the
/// grammar checks) comes back byte for byte (Date masked) with Go's log
/// lines from the real API and loopback listeners, and nothing reaches
/// Vault.
#[test]
fn read_before_write_frame_matches_go() {
    let _g = serial();
    let w = World::new();
    let mut bad = Vec::new();
    let mut n = 0;
    let v = vectors("cert_api");
    assert_eq!(v["api_secret"], API_SECRET);
    for st in v["steps"].as_array().unwrap() {
        if !st["wired"].as_bool().unwrap() || st["args"].as_str().unwrap() != "" {
            continue;
        }
        let l = listener(st["listener"].as_str().unwrap());
        let name = st["name"].as_str().unwrap();
        replay(
            &w,
            w.addr(l),
            name,
            &capi_bytes(st),
            &hx(&st["response"]),
            &hx(&st["log"]),
            &mut bad,
        );
        n += 1;
    }
    for f in ["ssh", "nodes"] {
        let v = vectors(f);
        assert_eq!(v["api_secret"], API_SECRET);
        for sc in v["scenarios"].as_array().unwrap() {
            // Only the exchanges Go refused at the frame, bearer, body or
            // grammar checks (400 / 401 / 405 / 413, no Vault request):
            // the others depend on the scenario's scripted Vault CA and
            // LDAP users (replayed by tests/ssh.rs and tests/nodes.rs).
            let resp = hx(&sc["response"]);
            let frame = [
                &b"HTTP/1.1 400 "[..],
                b"HTTP/1.1 401 ",
                b"HTTP/1.1 405 ",
                b"HTTP/1.1 413 ",
            ]
            .iter()
            .any(|p| resp.starts_with(p));
            let no_vault = sc["requests"].as_array().unwrap().is_empty() && frame;
            if !no_vault
                || sc["unwired"].as_bool().unwrap()
                || sc["no_users"].as_bool() == Some(true)
            {
                continue;
            }
            if f == "nodes"
                && sc["nodeadm"].as_str().unwrap_or("") != support::world::NODEADM_SECRET
            {
                continue;
            }
            let name = format!("{f} {}", sc["name"].as_str().unwrap());
            replay(
                &w,
                w.addr(Listener::Api),
                &name,
                &hx(&sc["request"]),
                &hx(&sc["response"]),
                &hx(&sc["log"]),
                &mut bad,
            );
            n += 1;
        }
    }
    assert!(
        bad.is_empty(),
        "{} differences:\n{}",
        bad.len(),
        bad.join("\n")
    );
    assert!(n > 450, "only {n} exchanges");
    assert!(w.fp.calls().is_empty(), "{:?}", w.fp.calls());
}

// ---------------------------------------------------------------- production wiring

/// main's wiring uses the real clocks (each wired clock reads the wall
/// time and moves with it) and the real crypto (each start makes a fresh
/// key and key id; an invite's expiry is the wall clock's now + 72 h).
#[test]
fn production_wiring_uses_real_clock_and_crypto() {
    let _g = serial();
    let w = World::new();
    let a = w.state.clock_readings();
    assert_eq!(a.len(), 4);
    let now = SystemTime::now();
    for (name, t) in &a {
        let d = now.duration_since(*t).unwrap_or_else(|e| e.duration());
        assert!(d < Duration::from_secs(5), "{name} clock is {d:?} off");
    }
    std::thread::sleep(Duration::from_millis(1200));
    for ((name, t0), (_, t1)) in a.iter().zip(w.state.clock_readings()) {
        let d = t1.duration_since(*t0).unwrap();
        assert!(
            d >= Duration::from_secs(1) && d < Duration::from_secs(10),
            "{name} clock moved {d:?}"
        );
    }
    let jwks = |w: &World| send(w.addr(Listener::Oidc), "GET", "/oidc/jwks", "", &[]).body;
    let j1 = jwks(&w);
    let other = World::new();
    let j2 = jwks(&other);
    drop(other);
    let k = |b: &[u8]| -> (String, String, String) {
        let v: Value = serde_json::from_slice(b).unwrap();
        let k = &v["keys"][0];
        (
            k["kid"].as_str().unwrap().into(),
            k["x"].as_str().unwrap().into(),
            k["y"].as_str().unwrap().into(),
        )
    };
    let (k1, k2) = (k(&j1), k(&j2));
    assert!(
        k1.0 != k2.0 && k1.1 != k2.1 && k1.2 != k2.2,
        "{k1:?} {k2:?}"
    );
    assert_eq!(k1.0.len(), 12, "randomToken(9)");
    // The loopback invite: expiry = the wall clock + 72 h.
    let before = SystemTime::now();
    let r = send(
        w.addr(Listener::Local),
        "POST",
        "/internal/invites",
        r#"{"username":"alice"}"#,
        &[],
    );
    let after = SystemTime::now();
    assert_eq!(r.code, 201, "{}", r.body_str());
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    let exp = enroll::gocompat::gotime::parse_rfc3339(v["expires_at"].as_str().unwrap().as_bytes())
        .unwrap()
        .unix;
    let unix = |t: SystemTime| t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as i64;
    assert!(
        exp >= unix(before) + 72 * 3600 - 1 && exp <= unix(after) + 72 * 3600 + 1,
        "expires_at {exp}"
    );
}

fn sources() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut dirs = vec![std::path::PathBuf::from("src")];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push((
                    p.display().to_string(),
                    std::fs::read_to_string(&p).unwrap(),
                ));
            }
        }
    }
    out
}

/// Go's `http.SetCookie` logs its refusals with `log.Printf`: the one
/// place enroll sets a cookie prints them through gocompat::log.
#[test]
fn cookie_logs_go_through_gocompat_log() {
    let mut sites = Vec::new();
    for (path, src) in sources() {
        for (i, _) in src.match_indices("cookie::set_cookie(") {
            sites.push((
                path.clone(),
                src[..i].rsplit("fn ").next().unwrap().to_string(),
                src[i..].to_string(),
            ));
        }
    }
    assert_eq!(
        sites.len(),
        1,
        "{:?}",
        sites.iter().map(|s| &s.0).collect::<Vec<_>>()
    );
    let (path, before, after) = &sites[0];
    assert!(path.ends_with("invite/mod.rs"), "{path}");
    assert!(
        before.starts_with("set_cookie(h: &mut Header, c: &Cookie)"),
        "{before}"
    );
    let body = after.split("\n}\n").next().unwrap();
    assert!(
        body.contains("gocompat::log::printf(&l)"),
        "the lines don't reach gocompat::log: {body}"
    );
}

// ---------------------------------------------------------------- the binary

/// The fixed API / loopback ports: one binary run at a time.
fn bin_serial() -> std::sync::MutexGuard<'static, ()> {
    static M: Mutex<()> = Mutex::new(());
    M.lock().unwrap_or_else(|e| e.into_inner())
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Whether :8444 and 127.0.0.1:8446 are free here (they are fixed, as in
/// Go).
fn fixed_ports_free() -> bool {
    std::net::TcpListener::bind("0.0.0.0:8444").is_ok()
        && std::net::TcpListener::bind("127.0.0.1:8446").is_ok()
}

fn enroll_cmd(env: &std::collections::HashMap<String, Vec<u8>>) -> Command {
    use std::os::unix::ffi::OsStrExt;
    let mut c = Command::new(env!("CARGO_BIN_EXE_enroll"));
    c.env_clear();
    for (k, v) in env {
        c.env(k, std::ffi::OsStr::from_bytes(v));
    }
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    c
}

fn lines(stderr: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(&log_mask(stderr))
        .lines()
        .map(str::to_string)
        .collect()
}

/// A bind failure is Go's `log.Fatal(err)`: the `listen tcp …` text, exit
/// 1 — for a goroutine listener (before the Vault line) and for the
/// public one (after the Vault and ready lines).
#[test]
fn bind_failure_is_gos_fatal() {
    let _b = bin_serial();
    let dir = scratch("bind");
    let mut env = test_env(&dir, "http://127.0.0.1:9", "127.0.0.1:9");
    // INVITE_OIDC_ADDR taken.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    env.insert(
        "INVITE_OIDC_ADDR".into(),
        format!("127.0.0.1:{port}").into_bytes(),
    );
    let out = enroll_cmd(&env).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let l = lines(&out.stderr);
    assert_eq!(
        l.last().map(String::as_str),
        Some("listen tcp 127.0.0.1:*: bind: address already in use"),
        "{l:?}"
    );
    assert!(!l.iter().any(|x| x.contains("Vault AppRole")), "{l:?}");
    if !fixed_ports_free() {
        eprintln!("bind_failure_is_gos_fatal: :8444 / 127.0.0.1:8446 in use here, the public and :8444 cases skipped");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    // LISTEN_ADDR taken: after the Vault line and the two ready lines.
    env.insert(
        "INVITE_OIDC_ADDR".into(),
        format!("127.0.0.1:{}", free_port()).into_bytes(),
    );
    env.insert(
        "LISTEN_ADDR".into(),
        format!("127.0.0.1:{port}").into_bytes(),
    );
    let out = enroll_cmd(&env).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let l = lines(&out.stderr);
    let n = l.len();
    assert!(n >= 4, "{l:?}");
    assert!(
        l[n - 4].starts_with("WARNING: Vault AppRole login failed: "),
        "{l:?}"
    );
    assert_eq!(
        l[n - 3],
        "Portcullis enroll (setup links) listening on 127.0.0.1:*"
    );
    assert_eq!(l[n - 2], "Domain: example.org");
    assert_eq!(
        l[n - 1],
        "listen tcp 127.0.0.1:*: bind: address already in use"
    );
    // :8444 taken (inviteAPIAddr).
    let api = std::net::TcpListener::bind("0.0.0.0:8444").unwrap();
    env.insert(
        "LISTEN_ADDR".into(),
        format!("127.0.0.1:{}", free_port()).into_bytes(),
    );
    let out = enroll_cmd(&env).output().unwrap();
    drop(api);
    assert_eq!(out.status.code(), Some(1));
    let l = lines(&out.stderr);
    assert_eq!(
        l.last().map(String::as_str),
        Some("listen tcp :8444: bind: address already in use"),
        "{l:?}"
    );
    drop(busy);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The binary serves: main's start-up lines in Go's order, /healthz on
/// LISTEN_ADDR, the JWKS on INVITE_OIDC_ADDR, the Hub API's bearer
/// refusal on :8444, and `enroll invite`'s loopback path on
/// 127.0.0.1:8446 answering with the wall clock's 72 h expiry.
#[test]
fn binary_serves_the_four_listeners() {
    let _b = bin_serial();
    if !fixed_ports_free() {
        eprintln!("binary_serves_the_four_listeners: :8444 / 127.0.0.1:8446 in use here, skipped");
        return;
    }
    let ldap = support::fake_ldap::FakeLdap::tcp(
        support::fake_ldap::Mode::Directory {
            bind_dn: support::world::BIND_DN.as_bytes().to_vec(),
            bind_pw: support::world::LDAP_PW.as_bytes().to_vec(),
            base: support::world::BASE_DN.as_bytes().to_vec(),
        },
        Duration::from_secs(30),
    );
    let dir = scratch("bin");
    let mut env = test_env(&dir, "http://127.0.0.1:9", &ldap.addr);
    let (public, oidc) = (free_port(), free_port());
    env.insert(
        "LISTEN_ADDR".into(),
        format!("127.0.0.1:{public}").into_bytes(),
    );
    env.insert(
        "INVITE_OIDC_ADDR".into(),
        format!("127.0.0.1:{oidc}").into_bytes(),
    );
    let mut child = enroll_cmd(&env).spawn().unwrap();
    let public = format!("127.0.0.1:{public}");
    let start = Instant::now();
    loop {
        if let Ok(mut c) = TcpStream::connect(&public) {
            let _ = c.write_all(&request("GET", "/healthz", "", &[]));
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out);
            let r = parse(&out);
            assert!(r.code == 200 && r.body == b"ok\n");
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "never served");
        std::thread::sleep(Duration::from_millis(50));
    }
    let r = send(&format!("127.0.0.1:{oidc}"), "GET", "/oidc/jwks", "", &[]);
    assert_eq!(r.code, 200, "{}", r.body_str());
    let r = send("127.0.0.1:8444", "GET", "/internal/certificates", "", &[]);
    assert_eq!(r.code, 401, "{}", r.body_str());
    let before = SystemTime::now();
    let r = send(
        "127.0.0.1:8446",
        "POST",
        "/internal/invites",
        r#"{"username":"alice"}"#,
        &[],
    );
    assert_eq!(r.code, 201, "{}", r.body_str());
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    let exp = enroll::gocompat::gotime::parse_rfc3339(v["expires_at"].as_str().unwrap().as_bytes())
        .unwrap()
        .unix;
    let b = before
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!((exp - b - 72 * 3600).abs() <= 5, "expires_at {exp} vs {b}");
    child.kill().unwrap();
    let out = child.wait_with_output().unwrap();
    let l = lines(&out.stderr);
    let i = l
        .iter()
        .position(|x| x.starts_with("WARNING: Vault AppRole login failed: "))
        .unwrap_or_else(|| panic!("{l:?}"));
    assert_eq!(
        l[i + 1],
        "Portcullis enroll (setup links) listening on 127.0.0.1:*"
    );
    assert_eq!(l[i + 2], "Domain: example.org");
    let all = l.join("\n");
    for s in ["RDSECRET", "/invite/"] {
        assert!(!all.contains(s), "{s} in the log: {all}");
    }
    drop(ldap.close());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- the test client

/// A one-shot fake server: reads the request head, writes `answer`, then
/// keeps the connection open for `hold` before closing it.
fn fake_server(answer: &'static [u8], hold: Duration) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut got = Vec::new();
        let mut b = [0u8; 1024];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match c.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&b[..n]),
            }
        }
        let _ = c.write_all(answer);
        std::thread::sleep(hold);
    });
    addr
}

/// The helpers the replays rely on fail on a server that keeps the
/// connection open after a `Connection: close` request, on a body shorter
/// than its Content-Length; they skip interim 100 Continue heads and
/// follow chunk framing.
#[test]
fn test_client_refuses_open_and_short_answers() {
    let req = request("GET", "/", "", &[]);
    let quiet =
        |f: Box<dyn FnOnce() + std::panic::UnwindSafe>| std::panic::catch_unwind(f).is_err();
    // Kept open after a whole answer: raw says so, exchange fails.
    let a = fake_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        Duration::from_secs(3),
    );
    let (out, closed) = raw(&a, &req);
    assert!(!closed && out.ends_with(b"ok"));
    let a = fake_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        Duration::from_secs(3),
    );
    let r = req.clone();
    assert!(quiet(Box::new(move || {
        exchange(&a, &r);
    })));
    // A short body, then close: parse fails.
    let a = fake_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nok",
        Duration::ZERO,
    );
    let (out, closed) = raw(&a, &req);
    assert!(closed);
    assert!(quiet(Box::new(move || {
        parse(&out);
    })));
    // Interim 100 Continue, then a chunked answer whose body holds
    // "0\r\n\r\n": whole only at the real last chunk.
    let a = fake_server(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n0\r\n\r\n\r\n0\r\n\r\n",
        Duration::from_secs(3),
    );
    let t = Instant::now();
    let (out, closed) = raw(&a, &req);
    assert!(!closed && out.ends_with(b"\r\n0\r\n\r\n"));
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    // An incomplete chunked answer held open: raw never calls it whole
    // (it waits for the close, then hands back what came).
    let a = fake_server(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n0\r\n\r\n\r\n",
        Duration::from_secs(1),
    );
    let t = Instant::now();
    let (_, closed) = raw(&a, &req);
    assert!(closed && t.elapsed() >= Duration::from_millis(900));
}
