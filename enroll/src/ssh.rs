//! ssh — the SSH grammars, `checkRole`, role write / read, the sign checks, the CA view (ssh.go). Task 17.

// The SSH grammars (ssh.go:65-71). Proven on Go's answers by
// tests/regexp.rs.

/// Go `sshHostGroupRE` (ssh.go:65).
pub const SSH_HOST_GROUP_RE: &str = r"^[a-z][a-z0-9-]{0,30}$";
/// Go `sshPrincipalRE` (ssh.go:68), `FindStringSubmatch`.
pub const SSH_PRINCIPAL_RE: &str = r"^([us])p?:([a-z_][a-z0-9._-]{0,31})@([a-z][a-z0-9-]{0,30})$";
/// Go `sshKeyIDRE` (ssh.go:69), `FindStringSubmatch`.
pub const SSH_KEY_ID_RE: &str =
    r"^pc:([a-z0-9][a-z0-9._-]{0,63}):([a-z][a-z0-9-]{0,30}):([0-9a-f]{16})$";
/// Go `sshHostIDRE` (ssh.go:70).
pub const SSH_HOST_ID_RE: &str = r"^[a-z0-9][a-z0-9-]{0,62}$";
/// Go `sshDNSLabelRE` (ssh.go:71).
pub const SSH_DNS_LABEL_RE: &str = r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$";
