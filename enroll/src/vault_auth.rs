//! vault_auth — main.go's `vaultAuth` (main.go:174-291): enroll's
//! least-privilege AppRole login. There is no static token and no
//! fallback: VAULT_TOKEN and every other VAULT_* variable are never read
//! (D13). The token is cached and renewed `TOKEN_REFRESH_MARGIN` (5 min)
//! before it expires, at once when Vault answers 403 (`do_op`, one retry,
//! with Go's log line); the role-id / secret-id files are re-read at
//! every login, so rotating them needs no restart.
//!
//! Go's shape kept: `client(force)` makes a new client (its own
//! connection pool) on every call, before taking the lock; the lock is
//! held during the login; a failed login clears the cached token; the
//! lease is `time.Duration(lease_duration) * time.Second`, and a lease
//! <= 0 counts as one hour. Not Go (PORTING "Task 17", resource-side:
//! cache timing only): a lease is cached for at most
//! [`TOKEN_CACHE_MAX`] (24 h), and one whose nanoseconds overflow int64,
//! where Go wraps, caches the token for no time (fetched again on the
//! next use). The login uses no deadline (context.Background).

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gocompat::json::{Encoder, GoEncode, GoStr};

use crate::config::{self, SecretBytes};
use crate::vault::{Token, Vault, VaultError};

/// The clock (Go's `a.now`).
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Go `tokenRefreshMargin`.
pub const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);

/// The longest a Vault or Keycloak token is cached (not Go: Go caches a
/// token for whatever lease Vault or Keycloak gives, up to ~292 years). A
/// longer lease or `expires_in` is fetched again after 24 h; below it the
/// timing is Go's. Cache timing only: every use is still authorised by
/// Vault / Keycloak themselves.
pub const TOKEN_CACHE_MAX: Duration = Duration::from_secs(24 * 3600);

/// [`TOKEN_CACHE_MAX`] in nanoseconds.
pub const TOKEN_CACHE_MAX_NS: i64 = 24 * 3600 * 1_000_000_000;

/// The production clock: wall time at start plus the monotonic time since
/// (Go's time.Now carries a monotonic reading that Before compares, so a
/// wall-clock jump never expires or extends the cached token).
pub fn system_clock() -> Clock {
    let base = SystemTime::now();
    let start = Instant::now();
    Arc::new(move || base.checked_add(start.elapsed()).unwrap_or(base))
}

/// An error a `do_op` callback may return: whether it is (or wraps) a
/// Vault 403.
pub trait VaultStatus {
    /// `errors.As(err, &re) && re.StatusCode == http.StatusForbidden`.
    fn vault_forbidden(&self) -> bool;
}

impl VaultStatus for VaultError {
    fn vault_forbidden(&self) -> bool {
        self.is_forbidden()
    }
}

#[derive(Default)]
struct State {
    token: Token,
    /// `a.expires` as Unix nanoseconds (0 = Go's zero Time is never used
    /// while the token is empty).
    expires: i128,
}

/// Go `vaultAuth`.
pub struct VaultAuth {
    addr: String,
    mount: String,
    role_id_file: String,
    secret_id_file: String,
    clock: Clock,
    state: tokio::sync::Mutex<State>,
}

/// The login body: `map[string]interface{}{"role_id", "secret_id"}` as
/// json.Marshal writes it (keys sorted).
struct LoginBody<'a> {
    role_id: &'a SecretBytes,
    secret_id: &'a SecretBytes,
}

impl GoEncode for LoginBody<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        e.begin_object();
        let mut first = true;
        e.field(&mut first, "role_id", &GoStr(self.role_id.expose()));
        e.field(&mut first, "secret_id", &GoStr(self.secret_id.expose()));
        e.end_object();
    }
}

fn nanos(t: SystemTime) -> i128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i128::try_from(d.as_nanos()).unwrap_or(i128::MAX),
        Err(e) => i128::try_from(e.duration().as_nanos()).map_or(i128::MIN, |n| n.saturating_neg()),
    }
}

impl VaultAuth {
    /// `newVaultAuth(addr, mount, roleIDFile, secretIDFile)` with its clock.
    pub fn new(
        addr: &str,
        mount: &str,
        role_id_file: &str,
        secret_id_file: &str,
        clock: Clock,
    ) -> VaultAuth {
        VaultAuth {
            addr: addr.to_string(),
            mount: mount.to_string(),
            role_id_file: role_id_file.to_string(),
            secret_id_file: secret_id_file.to_string(),
            clock,
            state: tokio::sync::Mutex::new(State::default()),
        }
    }

    /// enroll's configured VaultAuth (main.go's `cfg.vault`).
    pub fn from_config(cfg: &config::Config) -> VaultAuth {
        VaultAuth::new(
            &cfg.vault_addr,
            &cfg.vault_approle_mount,
            &cfg.vault_role_id_file.to_string_lossy(),
            &cfg.vault_secret_id_file.to_string_lossy(),
            system_clock(),
        )
    }

    /// Test hook: the wired clock's reading.
    #[cfg(feature = "test-hooks")]
    pub fn clock_now(&self) -> SystemTime {
        (self.clock)()
    }

    fn now(&self) -> i128 {
        nanos((self.clock)())
    }

    /// login (the caller holds the lock).
    async fn login(&self, v: &Vault, st: &mut State) -> Result<(), VaultError> {
        let role_id =
            config::read_secret_file(&config::read_file, &self.role_id_file).map_err(|e| {
                VaultError::new(format!(
                    "vault approle role-id: {e} (run ./portcullis vault init)"
                ))
            })?;
        let secret_id = config::read_secret_file(&config::read_file, &self.secret_id_file)
            .map_err(|e| {
                VaultError::new(format!(
                    "vault approle secret-id: {e} (run ./portcullis vault init)"
                ))
            })?;
        let mut path = b"auth/".to_vec();
        path.extend_from_slice(self.mount.as_bytes());
        path.extend_from_slice(b"/login");
        let body = LoginBody {
            role_id: &role_id,
            secret_id: &secret_id,
        };
        let secret = v
            .write(&Token::empty(), &path, &body, None)
            .await
            .map_err(|e| e.wrap("vault approle login: "))?;
        let auth = secret
            .as_ref()
            .and_then(|s| s.auth.as_ref())
            .filter(|a| !a.client_token.is_empty());
        let Some(auth) = auth else {
            return Err(VaultError::new(
                "vault approle login: response has no token",
            ));
        };
        // Go's `time.Duration(lease_duration) * time.Second` wraps for a
        // lease past MaxInt64 ns (~292 years); here such a lease caches
        // the token for no time (it is fetched again on the next use),
        // and any other lease for at most TOKEN_CACHE_MAX (24 h): never a
        // wrapped or absurd span. A lease <= 0 stays Go's one hour.
        let ttl = match auth.lease_duration.checked_mul(1_000_000_000) {
            None => 0,
            Some(n) if n <= 0 => 3_600_000_000_000,
            Some(n) => i128::from(n.min(TOKEN_CACHE_MAX_NS)),
        };
        st.token = Token::new(auth.client_token.as_bytes().to_vec());
        st.expires = self.now().saturating_add(ttl);
        Ok(())
    }

    /// `client(force)`: a new client and a valid token, logging in first
    /// if there is none, it is inside the refresh margin, or `force`.
    pub async fn client(&self, force: bool) -> Result<(Vault, Token), VaultError> {
        let v = Vault::new(&self.addr)?;
        let mut st = self.state.lock().await;
        let margin = i128::try_from(TOKEN_REFRESH_MARGIN.as_nanos()).unwrap_or(i128::MAX);
        let renew_at = st.expires.saturating_sub(margin);
        if force || st.token.is_empty() || self.now() >= renew_at {
            if let Err(e) = self.login(&v, &mut st).await {
                st.token = Token::empty();
                return Err(e);
            }
        }
        let t = st.token.clone();
        Ok((v, t))
    }

    /// `do(fn)`: `f` with an authenticated client, once more after a fresh
    /// login when Vault refuses the cached token with 403.
    pub async fn do_op<T, E, F>(&self, mut f: F) -> Result<T, E>
    where
        F: AsyncFnMut(&Vault, &Token) -> Result<T, E>,
        E: From<VaultError> + VaultStatus,
    {
        let (v, t) = self.client(false).await?;
        let res = f(&v, &t).await;
        match res {
            Err(e) if e.vault_forbidden() => {
                gocompat::log::printf("vault: 403 with cached token, logging in again");
                let (v, t) = self.client(true).await?;
                f(&v, &t).await
            }
            r => r,
        }
    }

    /// main.go:574-578's start-up line (non-fatal: every request retries
    /// the login).
    pub async fn startup_line(&self) -> Vec<u8> {
        match self.client(false).await {
            Err(e) => {
                let mut l = b"WARNING: Vault AppRole login failed: ".to_vec();
                l.extend_from_slice(e.text_bytes());
                l
            }
            Ok(_) => {
                let mut l = b"Vault AppRole login OK (".to_vec();
                l.extend_from_slice(&crate::vault::addr_for_log(&self.addr));
                l.push(b')');
                l
            }
        }
    }
}
