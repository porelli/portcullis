//! certapi — the action decoding, `actionUser`, `withDeadline`, `actionFailed`, `clipText` (certapi.go). Task 13.

/// Go `serialRe` (certapi.go:61). Proven on Go's answers by tests/regexp.rs.
pub const SERIAL_RE: &str = r"^[0-9a-f]{2}(:[0-9a-f]{2}){0,63}$";

/// Go `usernameRe` (certapi.go:266). Proven on Go's answers by
/// tests/regexp.rs.
pub const USERNAME_RE: &str = r"^[a-z0-9][a-z0-9._-]{0,63}$";
