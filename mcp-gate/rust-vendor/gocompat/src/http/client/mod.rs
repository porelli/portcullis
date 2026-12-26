//! Go's net/http HTTP/1.x client (feature `http-client`; design M23: moved
//! from enroll's goclient.rs, ruling E4a there: a line-by-line port, not
//! hyper, because the error texts and what is accepted are pinned by Go
//! oracles — enroll's vault_transcript vectors and mcp-gate's
//! `http_client_mcp`).
//!
//! Ported (Go 1.27.4 / 1.27.5): `Client.do` / `send` (client.go:609; the
//! Location check before CheckRedirect = `ErrUseLastResponse`,
//! `urlErrorOp`, `stripPassword` :1064, Basic auth from the URL's
//! userinfo), `Transport.roundTrip` (transport.go: `validateHeaders`, the
//! scheme / host checks, the idle pool with `MaxIdleConns`,
//! `MaxIdleConnsPerHost` and `IdleConnTimeout`, the reused-connection
//! retry `shouldRetryRequest`, `ResponseHeaderTimeout`,
//! `mapRoundTripError`), `persistConn.readLoop` / `readResponse` (:2454,
//! :2690: the 10 MiB response-header limit, 1xx answers skipped,
//! keep-alive rules, gzip unless `DisableCompression`), `Request.write`
//! (request.go) with transfer.go's Content-Length / chunked choice and the
//! GET / DELETE body probe, `ReadResponse` (response.go:158), textproto's
//! `readMIMEHeader` (reader.go:523), `readTransfer` (transfer.go:499), the
//! chunked reader (internal/chunked.go) and the body's trailer
//! (transfer.go), over a 4096-byte bufio port.
//!
//! [`ClientConfig::default()`] is enroll's transport (vault/api's
//! cleanhttp.DefaultPooledTransport, also used for Keycloak); mcp-gate sets
//! its transports' values (Proxy nil, a 5 s dialer, DisableCompression,
//! MaxIdleConns, IdleConnTimeout, ResponseHeaderTimeout).
//!
//! Not ported (refused, deny-side): https (TLS), unix sockets, non-ASCII
//! host names (Go would punycode them) and proxies (no environment is
//! read). A response body is read with [`BodyStream::read_all`] or chunk
//! by chunk with [`BodyStream::next_chunk`]; a gzip body (only when
//! compression is on) is decompressed as it streams, at most 32 KiB per
//! chunk, the raw body read only as the gzip reader needs it.

mod gunzip;
mod request;
mod resolve;
mod response;
mod transport;

use zeroize::Zeroizing;

pub use gunzip::gunzip_into;
pub use request::{strip_password, url_error, Body, Request, SecretHeader, SECRET_HEADER_KEYS};
pub use resolve::dial_tcp;
pub use response::{BodyStream, Response};
pub use transport::{Client, ClientConfig};

/// An error of the client: the request's context expired, or Go's
/// `err.Error()` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// `context deadline exceeded` (the caller's deadline passed; Go's
    /// `Client.Do` wraps it as `url_error(method, url, b"context deadline
    /// exceeded")`, [`Client::send`] leaves that to the caller).
    Deadline,
    /// The error text.
    Text(Vec<u8>),
}

impl ClientError {
    fn text_of(s: impl Into<Vec<u8>>) -> ClientError {
        ClientError::Text(s.into())
    }

    /// Go's `err.Error()`: the text, or `context deadline exceeded`.
    pub fn text(&self) -> Vec<u8> {
        match self {
            ClientError::Deadline => b"context deadline exceeded".to_vec(),
            ClientError::Text(t) => t.clone(),
        }
    }
}

/// Appends to a zeroizing buffer without leaving a copy behind on growth.
pub fn push_secret(buf: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    let need = buf.len().saturating_add(data.len());
    if need > buf.capacity() {
        let mut grown = Zeroizing::new(Vec::with_capacity(
            need.max(buf.capacity().saturating_mul(2)),
        ));
        grown.extend_from_slice(buf);
        *buf = grown;
    }
    buf.extend_from_slice(data);
}
