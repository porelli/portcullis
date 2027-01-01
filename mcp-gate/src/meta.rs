//! internal/meta: RFC 9728 protected resource metadata (contract §15.1).
//!
//! JSON mode (PORTING "JSON call sites"): the document is `json.Marshal`
//! ([`gocompat::json::marshal`], HTML-escaped as Go's).

use gocompat::go_struct;
use gocompat::http::server::Request as HttpRequest;
use gocompat::http::{self, Answer, Body, Header};
use gocompat::json::{self, Slice};

use crate::authz;
use crate::config::Snapshot;

/// meta.go `Prefix`.
pub const PREFIX: &str = "/.well-known/oauth-protected-resource";

go_struct! {
    encode:
    #[derive(Debug, Default)]
    struct Document: "meta.document", "document" {
        resource: String => "resource",
        authorization_servers: Slice<String> => "authorization_servers",
        scopes_supported: Slice<String> => "scopes_supported",
        bearer_methods_supported: Slice<String> => "bearer_methods_supported",
        resource_name: String => "resource_name",
    }
}

/// `Handler`'s answer for one request: GET / HEAD only, nothing while AI
/// support is off or the files are refused, the exact request target, and
/// the resource of the Host header (never X-Forwarded-Host) and the path
/// after [`PREFIX`].
pub fn answer(r: &HttpRequest, sn: &Snapshot) -> Answer {
    let mut h = Header::new();
    h.set(b"Cache-Control", b"no-store");
    h.set(b"X-Content-Type-Options", b"nosniff");
    if r.method != b"GET" && r.method != b"HEAD" {
        h.set(b"Allow", b"GET, HEAD");
        return http::error(h, b"method not allowed", 405);
    }
    let gate = match &sn.file {
        Some(g) if sn.err.is_none() && !sn.off && g.file().enabled => g,
        _ => return http::error(h, authz::OFF_MESSAGE.as_bytes(), 503),
    };
    let Ok(target) = authz::target(r) else {
        return http::error(h, b"bad request target", 400);
    };
    let not_found = |h: Header| http::error(h, b"404 page not found", 404);
    let path = match target.strip_prefix(PREFIX.as_bytes()) {
        Some(p) if !p.is_empty() => p,
        _ => return not_found(h),
    };
    let found = std::str::from_utf8(path)
        .ok()
        .and_then(|p| sn.resource(&r.host, p));
    let Some(res) = found else {
        return not_found(h);
    };
    let doc = Document {
        resource: res.url.clone(),
        authorization_servers: Slice::from_vec(vec![gate.file().issuer.clone()]),
        scopes_supported: Slice::from_vec(vec![res.scope.clone()]),
        bearer_methods_supported: Slice::from_vec(vec!["header".to_string()]),
        resource_name: format!("{} on Portcullis", res.label),
    };
    h.set(b"Content-Type", b"application/json");
    Answer {
        status: 200,
        header: h,
        body: Body::Plain(json::marshal(&doc)),
    }
}
