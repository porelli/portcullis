//! Secrets in zeroed buffers that print `<redacted>` (decrypted
//! credentials and caller secrets; plan "Secrets").

use std::fmt;

use zeroize::Zeroizing;

/// A secret string: zeroed on drop, never printed by `Debug` or
/// `Display`. The text is reached only through [`Secret::expose`].
#[derive(Clone, Default)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: Zeroizing<String>) -> Secret {
        Secret(s)
    }

    /// The secret text (for the one place that sends it).
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}
