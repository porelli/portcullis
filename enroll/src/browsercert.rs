//! browsercert — `issueBrowserCert`, the password, the `.p12`, filename, chain, lock (browsercert.go). Task 15.

/// Go `vaultDurationRe` (browsercert.go:124), `FindStringSubmatch` on the
/// trimmed value. Proven on Go's answers by tests/regexp.rs.
pub const VAULT_DURATION_RE: &str = r"^([0-9]+)([smhd]?)$";

/// Go `filenameUnsafe` (browsercert.go:256) = `[^a-z0-9._-]+`, used with
/// `ReplaceAllString(…, "-")`. Go's negated class matches any rune outside
/// the set, an invalid byte included (U+FFFD); in bytes mode the same runs
/// are the bytes outside the set, so the class is `(?-u:…)` (gocompat
/// regexp). Proven on Go's answers by tests/regexp.rs.
pub const FILENAME_UNSAFE_RE: &str = r"(?-u:[^a-z0-9._-])+";
