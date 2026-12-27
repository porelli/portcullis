//! assets — `GET /invite/_assets/{name...}` (plan 10c): the shared CSS and
//! fonts the invite page links, byte copies of the Hub's `dist/shared`
//! (`scripts/shared-css.copies`, checked by `scripts/check-shared-css.sh`)
//! embedded in the binary (include_bytes).
//!
//! Only the names in [`ASSETS`] are served, matched exactly (no case
//! folding, no path handling: the mux has already cleaned the path, and
//! an unclean one never gets here — the mux redirects it). Anything else
//! is 404 `not found\n` (`http.Error`'s shape). The licence files are in
//! `web/fonts/` but not served (no page links them).
//!
//! The route needs no state: it never sees the invite service, so it
//! can't call `limited`, `fail`, `peek` or `consume` — an asset request,
//! served or refused, never touches a client's failure budget.
//!
//! Methods: the pattern is Go 1.22's `GET`, which also matches HEAD (the
//! server sends the headers, Content-Length included, without the body);
//! any other method is the mux's 405 `Allow: GET, HEAD`.

use gocompat::http::server::Reply;
use gocompat::http::{Answer, Body, Header};

/// The public listener's pattern (more segments than
/// `GET /invite/{token}`, so the two don't conflict).
pub const ROUTE_ASSET: &str = "GET /invite/_assets/{name...}";

/// One servable file: its name under `/invite/_assets/` (= its path
/// under `web/`), its content type and its bytes.
pub struct Asset {
    pub name: &'static str,
    pub content_type: &'static str,
    pub bytes: &'static [u8],
}

const CSS: &str = "text/css; charset=utf-8";
const WOFF2: &str = "font/woff2";

/// The only files `/invite/_assets/` serves.
pub const ASSETS: [Asset; 5] = [
    Asset {
        name: "portcullis-tokens.css",
        content_type: CSS,
        bytes: include_bytes!("../web/portcullis-tokens.css"),
    },
    Asset {
        name: "portcullis-base.css",
        content_type: CSS,
        bytes: include_bytes!("../web/portcullis-base.css"),
    },
    Asset {
        name: "fonts/portcullis-fonts.css",
        content_type: CSS,
        bytes: include_bytes!("../web/fonts/portcullis-fonts.css"),
    },
    Asset {
        name: "fonts/inter-latin-wght-normal.woff2",
        content_type: WOFF2,
        bytes: include_bytes!("../web/fonts/inter-latin-wght-normal.woff2"),
    },
    Asset {
        name: "fonts/jetbrains-mono-latin-wght-normal.woff2",
        content_type: WOFF2,
        bytes: include_bytes!("../web/fonts/jetbrains-mono-latin-wght-normal.woff2"),
    },
];

/// The content type and bytes of the asset named exactly `name`.
pub fn lookup(name: &[u8]) -> Option<(&'static str, &'static [u8])> {
    ASSETS
        .iter()
        .find(|a| a.name.as_bytes() == name)
        .map(|a| (a.content_type, a.bytes))
}

/// The answer to `GET /invite/_assets/<name>` (`name` = the wildcard's
/// value): 200 with the file, `Cache-Control: public, max-age=3600`,
/// `Referrer-Policy: no-referrer` (R10), `X-Content-Type-Options:
/// nosniff`, its fixed content type and an
/// explicit Content-Length (as `http.ServeContent` sets; no chunking);
/// anything else 404 `not found\n`.
pub fn serve(name: &[u8]) -> Reply {
    let Some((content_type, bytes)) = lookup(name) else {
        return gocompat::http::error(Header::new(), b"not found", 404).into();
    };
    let mut header = Header::new();
    header.set(b"Cache-Control", b"public, max-age=3600");
    header.set(b"Content-Length", bytes.len().to_string().as_bytes());
    header.set(b"Content-Type", content_type.as_bytes());
    // R10: the fonts are fetched by fonts/portcullis-fonts.css under the
    // stylesheet's own referrer policy (not the page's meta tag), so
    // without this a font request would send the CSS URL as Referer.
    header.set(b"Referrer-Policy", b"no-referrer");
    header.set(b"X-Content-Type-Options", b"nosniff");
    Answer {
        status: 200,
        header,
        body: Body::Plain(bytes.to_vec()),
    }
    .into()
}
