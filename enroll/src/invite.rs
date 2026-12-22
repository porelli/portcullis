//! invite — the setup-link state machine, rate limit, OIDC token / JWKS, the invite API (invite.go). Task 10.

/// Go `inviteTokenPattern` / `inviteTokenRe` (invite.go:98, :101). Proven on
/// Go's answers by tests/regexp.rs.
pub const INVITE_TOKEN_RE: &str = r"^[A-Za-z0-9_-]{43}$";
