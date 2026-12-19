//! What one request to the gate port is answered with (`Handler`'s
//! `send_response` / `send_header` / `wfile.write` calls, as data), and
//! the request as `BaseHTTPRequestHandler` reads it.
//!
//! The HTTP layer (`server.rs`) only serialises a `Decision`; every choice
//! is made by `handler::decide`.

/// One request as `http.server` hands it to `do_GET`: the method, the raw
/// request target (`self.path`) and every header line in order, value
/// bytes untouched (duplicates kept).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, Vec<u8>)>,
}

impl GateRequest {
    /// A GET of `path` with `headers` (tests and the harness).
    pub fn get(path: &str, headers: &[(&str, &str)]) -> GateRequest {
        GateRequest {
            method: "GET".to_string(),
            path: path.to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), latin1_encode(v).unwrap_or_default()))
                .collect(),
        }
    }

    /// `self.headers` as `http.client.parse_headers` builds it: every value
    /// decoded as ISO-8859-1 (each byte one code point), never UTF-8.
    pub fn decoded_headers(&self) -> Vec<(String, String)> {
        self.headers
            .iter()
            .map(|(k, v)| (k.clone(), latin1_decode(v)))
            .collect()
    }
}

/// `bytes.decode("iso-8859-1")`.
pub fn latin1_decode(raw: &[u8]) -> String {
    raw.iter().map(|&b| char::from(b)).collect()
}

/// `str.encode("latin-1", "strict")` (how `send_header` writes a header
/// line): None when a code point is above U+00FF (Python raises
/// UnicodeEncodeError there).
pub fn latin1_encode(s: &str) -> Option<Vec<u8>> {
    s.chars().map(|c| u8::try_from(u32::from(c)).ok()).collect()
}

/// The answer to one request.
///
/// Headers are listed in the order Python sends them, without `Server`,
/// `Date` (R7) and the framing headers (`Content-Length`): the server adds
/// the length of the body it sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// 200 with the listed headers and no body: forward-auth lets the
    /// request through (`_allow`, the public guard's and the sign-out
    /// guard's allow).
    Allow { headers: Vec<(String, String)> },
    /// An HTML page (`_deny`, `_signin_answer`, `_vpn_answer`, `_page`,
    /// the portal): any status, `Content-Type` among `headers`.
    Page {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
    /// `/healthz`, `/metrics`, the 501 of a method `do_GET` doesn't serve.
    Plain {
        status: u16,
        content_type: String,
        body: Vec<u8>,
    },
    /// R8: the handler panicked, or failed where Python's raises (the
    /// connection would be closed with no answer): 500 `internal error\n`.
    Internal { endpoint: &'static str },
}

/// R8's answer.
pub const INTERNAL_BODY: &str = "internal error\n";
/// R8's content type.
pub const INTERNAL_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// R8's log line for `endpoint` (never the panic message: it may hold input).
pub fn internal_log_line(endpoint: &str) -> String {
    format!("ERROR: request handler panicked ({endpoint})")
}

/// `BaseHTTPRequestHandler.send_error(501, "Unsupported method (%r)")`'s
/// body (Python 3.15's DEFAULT_ERROR_MESSAGE), for a method without a
/// `do_<METHOD>`; HEAD gets the headers only.
pub fn unsupported_method_body(method: &str) -> String {
    // html.escape(message, quote=False): & < > only.
    let message = format!("Unsupported method ({})", crate::pyfmt::py_repr_str(method))
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        \
         <style type=\"text/css\">\n            :root {{\n                color-scheme: light dark;\n            \
         }}\n        </style>\n        <title>Error response</title>\n    </head>\n    <body>\n        \
         <h1>Error response</h1>\n        <p>Error code: 501</p>\n        <p>Message: {message}.</p>\n        \
         <p>Error code explanation: 501 - Server does not support this operation.</p>\n    </body>\n</html>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latin1_round_trip() {
        let raw: Vec<u8> = (0u8..=255).collect();
        let s = latin1_decode(&raw);
        assert_eq!(s.chars().count(), 256);
        assert_eq!(latin1_encode(&s), Some(raw));
        assert_eq!(latin1_encode("\u{100}"), None);
    }

    #[test]
    fn unsupported_method_body_matches_python() {
        // Python 3.15.3's send_error(501) for POST: 482 bytes.
        let body = unsupported_method_body("POST");
        assert_eq!(body.len(), 482);
        assert!(body.contains("<p>Message: Unsupported method ('POST').</p>"));
    }
}
