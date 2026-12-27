#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::string_slice
)]

//! `GET /invite/_assets/{name...}` (src/assets.rs): the shared CSS and
//! fonts the invite page links, served from the crate's embedded copies
//! of `web/` on the real public listener. Plan 10c Task 2's
//! `TestInviteAssetsServed`, `TestInviteAssetsRefused` and
//! `TestInviteAssetsIgnoreTheLimiter`, plus the methods (Go 1.22's `GET`
//! pattern also matches HEAD; any other method is the mux's 405).

mod support;

use enroll::assets::{self, ASSETS, ROUTE_ASSET};
use enroll::server::{Listener, PUBLIC_ROUTES};
use support::world::{exchange, parse, parse_head, send, serial, World};

/// The brief's `inviteAssets`, verbatim: name → content type.
const WANT: [(&str, &str); 5] = [
    ("portcullis-tokens.css", "text/css; charset=utf-8"),
    ("portcullis-base.css", "text/css; charset=utf-8"),
    ("fonts/portcullis-fonts.css", "text/css; charset=utf-8"),
    ("fonts/inter-latin-wght-normal.woff2", "font/woff2"),
    ("fonts/jetbrains-mono-latin-wght-normal.woff2", "font/woff2"),
];

fn raw_get(addr: &str, method: &str, target: &str) -> Vec<u8> {
    exchange(
        addr,
        format!(
            "{method} {target} HTTP/1.1\r\nHost: enroll.example.org\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
}

fn assert_not_found(r: &support::world::Resp, what: &str) {
    assert_eq!(r.code, 404, "{what}: {}", r.body_str());
    assert_eq!(r.body, b"not found\n", "{what}");
    assert_eq!(
        r.header("Content-Type"),
        Some(&b"text/plain; charset=utf-8"[..]),
        "{what}"
    );
    assert_eq!(r.header("X-Content-Type-Options"), Some(&b"nosniff"[..]));
    assert_eq!(r.header("Cache-Control"), None, "{what}");
    assert_eq!(r.header("Content-Security-Policy"), None, "{what}");
}

/// The allowlist is the brief's, exactly, and the route is registered on
/// the public listener only.
#[test]
fn invite_assets_allowlist() {
    let got: Vec<(&str, &str)> = ASSETS.iter().map(|a| (a.name, a.content_type)).collect();
    assert_eq!(got, WANT.to_vec());
    assert_eq!(ROUTE_ASSET, "GET /invite/_assets/{name...}");
    assert!(PUBLIC_ROUTES.contains(&ROUTE_ASSET));
    for l in Listener::ALL {
        assert_eq!(
            l.patterns().contains(&ROUTE_ASSET),
            l == Listener::Public,
            "{}",
            l.name()
        );
    }
}

/// Each allowlisted name: 200, its content type, the cache and nosniff
/// headers, Content-Length framing, and the bytes of the file under web/.
#[test]
fn invite_assets_served() {
    let _g = serial();
    let w = World::new();
    let public = w.addr(Listener::Public).to_string();
    for (name, ct) in WANT {
        let file = std::fs::read(format!("web/{name}")).unwrap();
        let (got_ct, body) = assets::lookup(name.as_bytes()).unwrap();
        assert_eq!((got_ct, body), (ct, file.as_slice()), "{name}");

        let r = send(&public, "GET", &format!("/invite/_assets/{name}"), "", &[]);
        assert_eq!(r.code, 200, "{name}: {}", r.body_str());
        assert_eq!(r.header("Content-Type"), Some(ct.as_bytes()), "{name}");
        assert_eq!(
            r.header("Cache-Control"),
            Some(&b"public, max-age=3600"[..]),
            "{name}"
        );
        assert_eq!(
            r.header("X-Content-Type-Options"),
            Some(&b"nosniff"[..]),
            "{name}"
        );
        assert_eq!(
            r.header("Content-Length"),
            Some(file.len().to_string().as_bytes()),
            "{name}"
        );
        // R10: no Referer from the font CSS's own requests.
        assert_eq!(
            r.header("Referrer-Policy"),
            Some(&b"no-referrer"[..]),
            "{name}"
        );
        // Go's sorted header order, then the server's.
        let names: Vec<&str> = r.headers.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "Cache-Control",
                "Content-Length",
                "Content-Type",
                "Referrer-Policy",
                "X-Content-Type-Options",
                "Date",
                "Connection",
            ],
            "{name}"
        );
        assert_eq!(r.header("Transfer-Encoding"), None, "{name}");
        assert_eq!(r.header("Set-Cookie"), None, "{name}");
        // Plan 10c Task 3: the CSP is the pages' alone.
        assert_eq!(r.header("Content-Security-Policy"), None, "{name}");
        assert!(r.body == file, "{name}: body differs");
    }
    assert!(w.fp.calls().is_empty(), "{:?}", w.fp.calls());
    assert_eq!(w.ldap_conns(), 0);
    assert_eq!(w.logs(), "", "an asset logged");
}

/// HEAD is GET without the body (Go 1.22: a `GET` pattern matches HEAD);
/// any other method is the mux's 405 with `Allow: GET, HEAD`, before the
/// handler.
#[test]
fn invite_assets_methods() {
    let _g = serial();
    let w = World::new();
    let public = w.addr(Listener::Public).to_string();
    let r = parse_head(&raw_get(
        &public,
        "HEAD",
        "/invite/_assets/portcullis-base.css",
    ));
    let file = std::fs::read("web/portcullis-base.css").unwrap();
    assert_eq!(r.code, 200);
    assert_eq!(
        r.header("Content-Length"),
        Some(file.len().to_string().as_bytes())
    );
    assert_eq!(
        r.header("Content-Type"),
        Some(&b"text/css; charset=utf-8"[..])
    );
    assert_eq!(
        r.header("Cache-Control"),
        Some(&b"public, max-age=3600"[..])
    );
    let r = parse_head(&raw_get(&public, "HEAD", "/invite/_assets/nope.css"));
    assert_eq!(r.code, 404);
    for m in ["POST", "PUT", "DELETE", "PATCH"] {
        let r = send(&public, m, "/invite/_assets/portcullis-base.css", "", &[]);
        assert_eq!(r.code, 405, "{m}");
        assert_eq!(r.header("Allow"), Some(&b"GET, HEAD"[..]), "{m}");
        assert_eq!(r.body, b"Method Not Allowed\n", "{m}");
    }
    assert_eq!(w.logs(), "", "a handler ran");
}

/// Refused names at the lookup: nothing outside the allowlist, no case
/// folding, no trailing slash, no licence file, no other web/ file.
#[test]
fn invite_assets_lookup_refuses() {
    for name in [
        "",
        "/",
        "../invite.html",
        "%2e%2e/invite.html",
        "fonts/../../main.go",
        "/etc/passwd",
        "PORTCULLIS-BASE.CSS",
        "Portcullis-base.css",
        "portcullis-base.css/",
        "portcullis-base.css ",
        "./portcullis-base.css",
        "fonts//portcullis-fonts.css",
        "fonts/",
        "fonts",
        "nope.css",
        "invite.html",
        "fonts/LICENSE-Inter.txt",
        "fonts/LICENSE-JetBrainsMono.txt",
        "portcullis-base.css\0",
    ] {
        assert!(assets::lookup(name.as_bytes()).is_none(), "{name:?}");
    }
}

/// The brief's refused names as raw request targets on the real public
/// listener. The handler answers 404 `not found\n` for every name that
/// reaches it; a target whose path isn't clean never reaches it: the
/// mux redirects to the cleaned path first (Go's ServeMux), and that
/// cleaned path is either another asset name (refused too) or not an
/// asset URL at all.
#[test]
fn invite_assets_refused() {
    let _g = serial();
    let w = World::new();
    let public = w.addr(Listener::Public).to_string();
    for name in [
        "PORTCULLIS-BASE.CSS",
        "portcullis-base.css/",
        "nope.css",
        "fonts/LICENSE-Inter.txt",
        "fonts/LICENSE-JetBrainsMono.txt",
        "invite.html",
        "fonts/",
        "",
        "%2e%2e",
        // Go 1.22 matches the escaped path: these reach the handler
        // with the unescaped name `../invite.html` (refused by the exact
        // match), not the mux's clean-path redirect.
        "%2e%2e/invite.html",
        "%2e%2e%2finvite.html",
        "%2E%2E/invite.html",
        "fonts%2f..%2f..%2fmain.go",
        "portcullis-base.css%00",
        "portcullis-base.css%20",
    ] {
        let r = parse(&raw_get(&public, "GET", &format!("/invite/_assets/{name}")));
        assert_not_found(&r, name);
    }
    // Unclean paths: the mux's redirect, never the handler.
    for (name, location) in [
        ("../invite.html", "/invite/invite.html"),
        ("fonts/../../main.go", "/invite/main.go"),
        ("//etc/passwd", "/invite/_assets/etc/passwd"),
        (
            "./portcullis-base.css",
            "/invite/_assets/portcullis-base.css",
        ),
    ] {
        let r = parse(&raw_get(&public, "GET", &format!("/invite/_assets/{name}")));
        // Go's ServeMux: 307 to the cleaned path (the mux vectors' code).
        assert_eq!(r.code, 307, "{name}: {}", r.body_str());
        assert_eq!(r.header("Location"), Some(location.as_bytes()), "{name}");
        assert_eq!(r.header("Cache-Control"), None, "{name}");
    }
    let r = parse(&raw_get(&public, "GET", "/invite/_assets/etc/passwd"));
    assert_not_found(&r, "etc/passwd");
    // An escaped slash unescapes into an allowlisted name: the same file
    // (nothing outside the allowlist).
    let r = parse(&raw_get(
        &public,
        "GET",
        "/invite/_assets/fonts%2fportcullis-fonts.css",
    ));
    assert_eq!(r.code, 200);
    assert!(r.body == std::fs::read("web/fonts/portcullis-fonts.css").unwrap());
    assert!(w.fp.calls().is_empty(), "{:?}", w.fp.calls());
    assert_eq!(w.ldap_conns(), 0);
    assert_eq!(w.logs(), "", "a handler logged");
}

/// The assets never touch the failure budget: 50 refused asset requests
/// leave the IP unlimited, and with the IP limited an asset is still 200
/// (while a setup link is the 429).
#[test]
fn invite_assets_ignore_the_limiter() {
    let _g = serial();
    let w = World::new();
    let public = w.addr(Listener::Public).to_string();
    let inv = w.state.invite();
    let ip = b"127.0.0.1";
    // The brief's refused names, raw (unclean ones are the mux's 307).
    let refused = [
        "../invite.html",
        "%2e%2e/invite.html",
        "//etc/passwd",
        "fonts/../../main.go",
        "PORTCULLIS-BASE.CSS",
        "portcullis-base.css/",
        "nope.css",
        "fonts/LICENSE-Inter.txt",
        "",
    ];
    for i in 0..50 {
        let name = refused[i % refused.len()];
        let r = parse(&raw_get(&public, "GET", &format!("/invite/_assets/{name}")));
        assert!([404, 307].contains(&r.code), "{name}: {}", r.code);
    }
    assert!(!inv.limited(ip), "refused assets counted as failures");

    for _ in 0..enroll::invite::rate::INVITE_FAIL_PER_MIN {
        inv.fail(ip);
    }
    assert!(inv.limited(ip));
    let r = send(&public, "GET", "/invite/x", "", &[]);
    assert_eq!(r.code, 429, "{}", r.body_str());
    for (name, _) in WANT {
        let r = send(&public, "GET", &format!("/invite/_assets/{name}"), "", &[]);
        assert_eq!(r.code, 200, "{name} while limited");
    }
    let r = send(&public, "GET", "/invite/_assets/nope.css", "", &[]);
    assert_not_found(&r, "nope.css while limited");
}
