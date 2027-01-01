//! main.go `keygen`: `age.GenerateX25519Identity()` and its three lines.

use std::fmt;
use std::time::SystemTime;

use gocompat::gotime::{format_rfc3339, Time};
use gocompat::rand_text::RngError;
use zeroize::Zeroizing;

use super::x25519::Identity;

/// A new identity's file text and its recipient.
pub struct KeygenOutput {
    text: Zeroizing<String>,
    public: String,
}

impl fmt::Debug for KeygenOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeygenOutput(<redacted>)")
    }
}

impl KeygenOutput {
    /// main.go's `fmt.Printf("# created: %s\n# public key: %s\n%s\n", …)`:
    /// `# created: <RFC 3339 UTC>`, `# public key: age1…`,
    /// `AGE-SECRET-KEY-1…`, each ending in `\n`.
    pub fn text(&self) -> Zeroizing<String> {
        self.text.clone()
    }

    /// The `# public key:` value (`age1…`, the Hub's recipient).
    pub fn public(&self) -> String {
        self.public.clone()
    }
}

/// `mcp-gate keygen` at `now`: 32 bytes from the OS RNG as the scalar (as
/// Go, unclamped in the file). An RNG failure is `RngError` (Go 1.24+
/// crashes instead: deny-side class E2, keygen exits 1).
pub fn keygen(now: SystemTime) -> Result<KeygenOutput, RngError> {
    let mut scalar = Zeroizing::new([0u8; 32]);
    getrandom::fill(scalar.as_mut_slice()).map_err(|_| RngError)?;
    let id = Identity::from_scalar(&scalar);
    let public = id.recipient();
    let secret = id.secret_string().ok_or(RngError)?;
    let created = format_rfc3339(Time::from_system_time(now));
    let parts: [&str; 7] = [
        "# created: ",
        &created,
        "\n# public key: ",
        &public,
        "\n",
        secret.as_str(),
        "\n",
    ];
    let len = parts.iter().fold(0usize, |n, p| n.saturating_add(p.len()));
    // Sized once: a grown String would leave an unzeroed copy of the key.
    let mut text = Zeroizing::new(String::with_capacity(len));
    for p in parts {
        text.push_str(p);
    }
    Ok(KeygenOutput { text, public })
}
