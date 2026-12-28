//! limits — Go 1.27.4's request-head limits on a `Server` with
//! `MaxHeaderBytes` and `MaxHeaderValueCount` unset (enroll's servers,
//! main.go:566 / :584), from net/http/server.go: the head may be
//! `DefaultMaxHeaderBytes` plus the 4096 bytes of slop the reader allows
//! (`initialReadLimitSize`, server.go:956), at most
//! `DefaultMaxHeaderValueCount` header lines, and a head over either
//! gets the fixed 431 answer (server.go:2091).
//!
//! The vectors (`http_header_limit.json`) are a real Go server's answers
//! at both boundaries.

/// Go `DefaultMaxHeaderBytes` (server.go:935): 1 MiB.
pub const DEFAULT_MAX_HEADER_BYTES: u64 = 1 << 20;

/// Go `initialReadLimitSize` (server.go:956): `DefaultMaxHeaderBytes`
/// plus 4096 bytes of slop: the largest request head (request line,
/// header lines and the blank line) the server reads.
pub const INITIAL_READ_LIMIT: u64 = DEFAULT_MAX_HEADER_BYTES + 4096;

/// Go `DefaultMaxHeaderValueCount` (server.go:940): header lines.
pub const DEFAULT_MAX_HEADER_VALUE_COUNT: u64 = 500;

/// The bytes Go's server writes for a head over a limit (server.go:2097,
/// `errTooLarge`), then closes the connection.
pub const REQUEST_HEADER_FIELDS_TOO_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n431 Request Header Fields Too Large";

/// Whether a request head of `head_len` bytes is within Go's read limit,
/// for a head that is the first thing on its connection. It is exact only
/// then: Go's `connReader` (server.go:819) counts socket reads, not head
/// bytes, so a pipelined head that is partly in the reader's buffer
/// already (read with the previous request) gets those bytes free, and a
/// background read's byte is never counted. The server
/// ([`super::server`]) models that limit itself and never calls this;
/// `http_server.json`'s `limit_pipelined_*` vectors pin it.
pub fn head_fits(head_len: u64) -> bool {
    head_len <= INITIAL_READ_LIMIT
}

/// Whether `lines` header lines are within Go's count limit.
pub fn header_count_fits(lines: u64) -> bool {
    lines <= DEFAULT_MAX_HEADER_VALUE_COUNT
}
