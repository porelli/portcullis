//! The shadow's backend side (`ShadowBackend`): what Rust may reach while it
//! computes its own answer next to Go's.
//!
//! - The **process-wide guard** ([`install`]): once installed (shadow mode
//!   only, never removed), every Vault request other than the exact reads
//!   enroll makes (an allowlist: `<pki>/cert/*`, `<pki>/certs`, the SSH CA
//!   and role reads; never `crl/rotate`, a GET that mutates) or the AppRole
//!   login, and every Keycloak request other than a GET or
//!   the token endpoint, is refused with an internal "shadow" error BEFORE
//!   any network I/O (`vault::Vault::raw`, `keycloak::Keycloak::exchange`
//!   ask [`vault_refusal`] / [`keycloak_refusal`] first). Each refusal is
//!   counted ([`reached`]): the answer's classification knows Rust got past
//!   every pre-backend check.
//! - [`ShadowCrypto`]: the invite service's crypto with Go's random values
//!   adopted. The worker queues the bytes Go drew (the token of the 201
//!   `url`, the cookie of `Set-Cookie`, the code of `Location`, the access
//!   token of the token answer) and the next `fill_random` of that size
//!   takes them; anything else is the OS CSPRNG.
//! - [`ShadowKeycloak`]: the invite service's Keycloak actions
//!   (`requirePasskey` / `requireTotp`, Keycloak updates) never run: each
//!   returns Go's outcome for the request being compared (a 303 = done,
//!   anything else = failed), counted like a refusal.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use zeroize::Zeroizing;

use crate::invite::crypto::{InviteCrypto, RngError, RustCrypto, SignError};
use crate::keycloak::{BoxFut, KeycloakError, RequireActions};

/// The text every refused backend call fails with (never request data).
pub const REFUSED_VAULT: &str = "shadow: mutating Vault call refused";
pub const REFUSED_KEYCLOAK: &[u8] = b"shadow: mutating Keycloak call refused";
/// ShadowKeycloak's failure when Go's answer was not a success.
pub const ADOPTED_KEYCLOAK_FAILURE: &[u8] = b"shadow: Go's Keycloak outcome adopted (failed)";

struct Guard {
    /// `auth/<VAULT_APPROLE_MOUNT>/login`: the one Vault write allowed.
    login_path: Vec<u8>,
}

static GUARD: OnceLock<Guard> = OnceLock::new();
static REACHED: AtomicU64 = AtomicU64::new(0);

/// Installs the guard for this process (idempotent: the first mount wins;
/// there is no way to remove it).
pub fn install(approle_mount: &str) {
    let mut login_path = b"auth/".to_vec();
    login_path.extend_from_slice(approle_mount.as_bytes());
    login_path.extend_from_slice(b"/login");
    let _ = GUARD.set(Guard { login_path });
}

/// Whether the guard is installed (shadow mode).
pub fn installed() -> bool {
    GUARD.get().is_some()
}

/// How many mutating backend calls were refused (or adopted) so far.
pub fn reached() -> u64 {
    REACHED.load(Ordering::SeqCst)
}

fn count() {
    REACHED.fetch_add(1, Ordering::SeqCst);
}

/// `Some(text)` when the guard refuses this Vault request (`path` is the
/// part after `/v1/`, `list` the `?list=true` read). Only the exact reads
/// enroll makes ([`vault_read_allowed`]) and the AppRole login pass: every
/// other path, any method, is refused (a GET can mutate in Vault:
/// `<pki>/crl/rotate`, `<pki>/crl/rotate-delta`).
pub fn vault_refusal(method: &str, path: &[u8], list: bool) -> Option<&'static str> {
    let g = GUARD.get()?;
    if vault_allowed(method, path, list, &g.login_path) {
        return None;
    }
    count();
    Some(REFUSED_VAULT)
}

/// The PKI mounts enroll reads certificates from.
const PKI_MOUNTS: [&[u8]; 3] = [b"pki_int", b"pki_file", b"pki_node"];
/// The SSH mounts enroll reads its CAs from.
const SSH_MOUNTS: [&[u8]; 2] = [b"ssh_user", b"ssh_host"];

fn vault_allowed(method: &str, path: &[u8], list: bool, login: &[u8]) -> bool {
    match (method, list) {
        ("PUT", false) => path == login,
        ("GET", true) => {
            PKI_MOUNTS.iter().any(|m| is_join(path, &[m, b"/certs"]))
                || path == b"ssh_user/roles".as_slice()
        }
        ("GET", false) => vault_read_allowed(path),
        _ => false,
    }
}

/// The plain reads enroll makes (certapi.rs, self_renew.rs, ssh.rs):
/// `<pki>/cert/<serial or ca>`, `ssh_*/config/ca`,
/// `sys/mounts/ssh_*/tune`, `ssh_host/roles/host` and
/// `ssh_user/roles/hg-<group>`. One segment after each prefix, nothing else.
pub fn vault_read_allowed(path: &[u8]) -> bool {
    if let Some(serial) = PKI_MOUNTS.iter().find_map(|m| {
        path.strip_prefix(*m)
            .and_then(|r| r.strip_prefix(b"/cert/"))
    }) {
        return one_segment(serial);
    }
    if SSH_MOUNTS.iter().any(|m| {
        is_join(path, &[m, b"/config/ca"]) || is_join(path, &[b"sys/mounts/", m, b"/tune"])
    }) {
        return true;
    }
    if path == b"ssh_host/roles/host".as_slice() {
        return true;
    }
    path.strip_prefix(b"ssh_user/roles/hg-".as_slice())
        .is_some_and(one_segment)
}

/// `path` is exactly the concatenation of `parts`.
fn is_join(path: &[u8], parts: &[&[u8]]) -> bool {
    let mut rest = path;
    for p in parts {
        match rest.strip_prefix(*p) {
            Some(r) => rest = r,
            None => return false,
        }
    }
    rest.is_empty()
}

/// A non-empty path segment without `/`, `?`, `#`, `%` or `.`-only names.
fn one_segment(s: &[u8]) -> bool {
    !s.is_empty()
        && s != b".".as_slice()
        && s != b"..".as_slice()
        && !s
            .iter()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'%' | b'\\'))
}

/// `Some(text)` when the guard refuses this Keycloak request: only GETs
/// (reads) and the token endpoint (the service account's login) pass.
pub fn keycloak_refusal(method: &str, path: &[u8]) -> Option<&'static [u8]> {
    GUARD.get()?;
    if method == "GET" || (method == "POST" && path.ends_with(b"/protocol/openid-connect/token")) {
        return None;
    }
    count();
    Some(REFUSED_KEYCLOAK)
}

/// The invite crypto with Go's random values adopted (module doc).
pub struct ShadowCrypto {
    inner: RustCrypto,
    queue: Mutex<VecDeque<Zeroizing<Vec<u8>>>>,
}

impl ShadowCrypto {
    pub fn new(inner: RustCrypto) -> ShadowCrypto {
        ShadowCrypto {
            inner,
            queue: Mutex::new(VecDeque::new()),
        }
    }

    /// The next `fill_random` of `b.len()` bytes returns `b`.
    pub fn adopt(&self, b: Zeroizing<Vec<u8>>) {
        self.lock().push_back(b);
    }

    /// Forgets every adopted value not taken.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// How many adopted values wait (tests).
    pub fn queued(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Zeroizing<Vec<u8>>>> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl InviteCrypto for ShadowCrypto {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        self.inner.sha256(data)
    }

    fn fill_random(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let mut q = self.lock();
        if q.front().is_some_and(|b| b.len() == buf.len()) {
            if let Some(b) = q.pop_front() {
                buf.copy_from_slice(&b);
                return Ok(());
            }
        }
        drop(q);
        self.inner.fill_random(buf)
    }

    fn sign_es256(&self, signing_input: &[u8]) -> Result<[u8; 64], SignError> {
        self.inner.sign_es256(signing_input)
    }

    fn public_xy(&self) -> ([u8; 32], [u8; 32]) {
        self.inner.public_xy()
    }
}

/// The invite service's Keycloak actions in shadow mode (module doc).
#[derive(Default)]
pub struct ShadowKeycloak {
    /// Go's outcome for the request being compared: Some(true) = done.
    outcome: Mutex<Option<bool>>,
}

impl ShadowKeycloak {
    pub fn set_outcome(&self, ok: Option<bool>) {
        *self.outcome.lock().unwrap_or_else(|e| e.into_inner()) = ok;
    }

    /// Go's outcome now (tests).
    pub fn outcome(&self) -> Option<bool> {
        *self.outcome.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn result(&self) -> Result<(), KeycloakError> {
        count();
        match *self.outcome.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(true) => Ok(()),
            _ => Err(KeycloakError::Text(ADOPTED_KEYCLOAK_FAILURE.to_vec())),
        }
    }
}

impl RequireActions for ShadowKeycloak {
    fn require_passkey<'a>(&'a self, _username: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>> {
        let r = self.result();
        Box::pin(async move { r })
    }
    fn require_totp<'a>(&'a self, _username: &'a [u8]) -> BoxFut<'a, Result<(), KeycloakError>> {
        let r = self.result();
        Box::pin(async move { r })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGIN: &[u8] = b"auth/approle/login";

    #[test]
    fn vault_allowlist_is_exact() {
        let ok = |m: &str, p: &str, l: bool| vault_allowed(m, p.as_bytes(), l, LOGIN);
        for p in [
            "pki_int/cert/1a-2b",
            "pki_file/cert/ca",
            "pki_node/cert/00",
            "ssh_user/config/ca",
            "ssh_host/config/ca",
            "sys/mounts/ssh_user/tune",
            "sys/mounts/ssh_host/tune",
            "ssh_host/roles/host",
            "ssh_user/roles/hg-web",
        ] {
            assert!(ok("GET", p, false), "{p}");
            assert!(!ok("GET", p, true), "list {p}");
            assert!(!ok("PUT", p, false), "PUT {p}");
            assert!(!ok("DELETE", p, false), "DELETE {p}");
        }
        for p in [
            "pki_int/certs",
            "pki_file/certs",
            "pki_node/certs",
            "ssh_user/roles",
        ] {
            assert!(ok("GET", p, true), "{p}");
        }
        assert!(ok("PUT", "auth/approle/login", false));
        for (m, p, l) in [
            ("GET", "pki_int/crl/rotate", false),
            ("GET", "pki_file/crl/rotate", false),
            ("GET", "pki_int/crl/rotate-delta", false),
            ("GET", "pki_file/crl/rotate-delta", false),
            ("GET", "pki_node/crl/rotate", false),
            ("PUT", "pki_int/revoke", false),
            ("PUT", "pki_node/revoke", false),
            ("PUT", "pki_file/sign/browser-cert", false),
            ("PUT", "ssh_user/sign/hg-web", false),
            ("PUT", "ssh_host/sign/host", false),
            ("PUT", "ssh_user/roles/hg-web", false),
            ("DELETE", "ssh_user/roles/hg-web", false),
            ("GET", "pki_int/cert/", false),
            ("GET", "pki_int/cert/a/b", false),
            ("GET", "pki_int/cert/..", false),
            ("GET", "pki_int/cert/a%2fb", false),
            ("GET", "pki_other/cert/1", false),
            ("GET", "sys/mounts", false),
            ("GET", "sys/mounts/pki_int/tune", false),
            ("GET", "ssh_user/roles/other", false),
            ("GET", "ssh_user/roles", false),
            ("GET", "pki_int/certs", false),
            ("GET", "pki_int/certsx", true),
            ("GET", "auth/approle/login", false),
            ("PUT", "auth/approle/login/x", false),
            ("POST", "auth/approle/login", false),
            ("LIST", "pki_int/certs", false),
        ] {
            assert!(!ok(m, p, l), "{m} {p} list={l}");
        }
    }
}
