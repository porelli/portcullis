//! authz.go's `Target` and `FromHTTP`, and `config.NormalizeHost`.

use gocompat::http::server::Request as HttpRequest;
use zeroize::Zeroizing;

/// A request target that isn't one plain absolute path (authz.go
/// `Target`'s false): 400 `bad_target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadTarget;

/// `Target`: the request's path when the target is an absolute path with
/// nothing escaped and nothing that cleaning or decoding would change:
/// `RequestURI` starts with one `/`, `URL.RawPath` is empty, the path
/// re-escapes to itself and equals the target before `?`.
pub fn target(r: &HttpRequest) -> Result<Vec<u8>, BadTarget> {
    let uri = r.request_uri.as_slice();
    if !uri.starts_with(b"/") || uri.starts_with(b"//") {
        return Err(BadTarget);
    }
    let raw = match uri.iter().position(|c| *c == b'?') {
        Some(i) => uri.get(..i).unwrap_or_default(),
        None => uri,
    };
    if !r.url.raw_path.is_empty() || r.url.escaped_path() != r.url.path || raw != r.url.path {
        return Err(BadTarget);
    }
    Ok(r.url.path.clone())
}

/// `config.NormalizeHost` (the lookup's host form): lowercased as Go's
/// `strings.ToLower`, a numeric `:<port>` and trailing dots stripped;
/// anything else that isn't a hostname is "".
pub fn normalize_host(h: &str) -> String {
    crate::config::normalize_host(h.as_bytes())
}

/// What `Check` reads of a request (authz.go `Request` without `Now`,
/// which [`super::check`] takes on its own).
#[derive(Clone, Default)]
pub struct Request {
    /// `Request.Host` as sent.
    pub host: Vec<u8>,
    /// The path when the target is good (see [`target`]).
    pub path: Vec<u8>,
    /// The one `Authorization` header (empty when absent or repeated).
    pub authorization: Zeroizing<Vec<u8>>,
    /// The one `Origin` header; an empty or repeated one is `null`.
    pub origin: Vec<u8>,
    /// [`target`] refused the request target.
    pub bad_target: bool,
}

impl std::fmt::Debug for Request {
    // The bearer token never reaches Debug.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("host", &String::from_utf8_lossy(&self.host))
            .field("path", &String::from_utf8_lossy(&self.path))
            .field(
                "authorization",
                &format_args!("<{} bytes>", self.authorization.len()),
            )
            .field("origin", &String::from_utf8_lossy(&self.origin))
            .field("bad_target", &self.bad_target)
            .finish()
    }
}

/// `FromHTTP`.
pub fn from_http(r: &HttpRequest) -> Request {
    let (path, bad_target) = match target(r) {
        Ok(p) => (p, false),
        Err(BadTarget) => (Vec::new(), true),
    };
    let mut req = Request {
        host: r.host.clone(),
        path,
        bad_target,
        ..Request::default()
    };
    if let [one] = r.header.values(b"Authorization") {
        req.authorization = Zeroizing::new(one.clone());
    }
    match r.header.values(b"Origin") {
        [] => {}
        [one] if !one.is_empty() => req.origin = one.clone(),
        _ => req.origin = b"null".to_vec(),
    }
    req
}
