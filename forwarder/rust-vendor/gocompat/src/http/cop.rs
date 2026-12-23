//! cop — Go 1.27.4's `CrossOriginProtection` with no trusted origins and
//! no bypass patterns (enroll's `http.NewCrossOriginProtection()`,
//! main.go:583), ported from net/http/csrf.go.

use super::{error, Answer, Header};

/// Go `errCrossOriginRequest` (csrf.go:178).
pub const ERR_CROSS_ORIGIN_REQUEST: &str =
    "cross-origin request detected from Sec-Fetch-Site header";

/// Go `errCrossOriginRequestFromOldBrowser` (csrf.go:179).
pub const ERR_CROSS_ORIGIN_REQUEST_FROM_OLD_BROWSER: &str =
    "cross-origin request detected, and/or browser is out of date: Sec-Fetch-Site is missing, and Origin does not match Host";

/// Go `CrossOriginProtection.Check` (csrf.go:134) for a request with
/// `method`, `header` and `host` (`Request.Host`). With no trusted origin
/// and no bypass, `isRequestExempt` is always false.
pub fn check(method: &[u8], header: &Header, host: &[u8]) -> Result<(), &'static str> {
    match method {
        b"GET" | b"HEAD" | b"OPTIONS" => {
            // Safe methods are always allowed.
            return Ok(());
        }
        _ => {}
    }
    match header.get(b"Sec-Fetch-Site") {
        b"" => {
            // No Sec-Fetch-Site header is present.
            // Fallthrough to check the Origin header.
        }
        b"same-origin" | b"none" => return Ok(()),
        _ => return Err(ERR_CROSS_ORIGIN_REQUEST),
    }
    let origin = header.get(b"Origin");
    if origin.is_empty() {
        // Neither Sec-Fetch-Site nor Origin headers are present.
        // Either the request is same-origin or not a browser request.
        return Ok(());
    }
    if let Ok(o) = crate::url::parse(origin) {
        if o.host == host {
            // The Origin header matches the Host header.
            return Ok(());
        }
    }
    Err(ERR_CROSS_ORIGIN_REQUEST_FROM_OLD_BROWSER)
}

/// Go `CrossOriginProtection.Handler`'s refusal (csrf.go:213): `Error`
/// with the check's text and 403.
pub fn refusal(err: &str) -> Answer {
    error(Header::new(), err.as_bytes(), 403)
}
