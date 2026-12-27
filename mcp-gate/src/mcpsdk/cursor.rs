//! Pagination cursors.
//!
//! - [`encode`] / [`decode`]: go-sdk v1.9.1's `encodeCursor` /
//!   `decodeCursor` (`mcp/server.go:2498-2524`): `pageToken{LastUID}`
//!   gob-encoded by a new Encoder, then padded URL base64; the decode is
//!   Go's `base64.URLEncoding.DecodeString` (CR / LF skipped) and
//!   `gocompat::gob::decode_page_token` (bounded and total: Go's panics,
//!   stack overflows and spins are refusals here; R6 and the E1 gob
//!   panic, pinned by gocompat's gob vectors and
//!   `tests/vectors/accepted/gob_*.json`). go-sdk answers any cursor error
//!   with `ErrInvalidParams` and nothing of its text, so [`CursorError`]
//!   carries no cursor byte to a log or an answer (R8); Go's own text
//!   (which echoes the cursor) is rebuilt only for the vector tests.
//! - [`envelope`]: ruling R8's authenticated cursor envelope around every
//!   cursor the gate hands a client. `decode` is reached only after
//!   [`envelope::unwrap`] verified the MAC.

use gocompat::base64::URL_PADDED;
use gocompat::gob;

/// Why a cursor was refused. Its `Display` and `Debug` never show the
/// cursor (R8: no cursor byte in logs or error text).
#[derive(Clone, PartialEq, Eq)]
pub struct CursorError {
    kind: CursorErrorKind,
    #[cfg(feature = "test-hooks")]
    go_text: Vec<u8>,
}

/// The refusal's class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorErrorKind {
    /// Not padded URL base64.
    Base64,
    /// Not a gob `pageToken` Go accepts.
    Gob,
    /// Go's decoder panics on it (the gate process dies in Go; E1).
    GoPanic,
    /// Over the decode budget or nesting cap (R6: Go spins, recurses
    /// itself to death, or burns seconds of CPU).
    Budget,
}

impl CursorError {
    /// The class.
    pub fn kind(&self) -> CursorErrorKind {
        self.kind
    }

    /// Go's `decodeCursor` error text, byte for byte (it echoes the
    /// cursor; tests only).
    #[cfg(feature = "test-hooks")]
    pub fn go_text(&self) -> &[u8] {
        &self.go_text
    }
}

impl std::fmt::Debug for CursorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CursorError({:?})", self.kind)
    }
}

impl std::fmt::Display for CursorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid pagination cursor")
    }
}

impl std::error::Error for CursorError {}

/// `encodeCursor(uid)` (it never fails for a string; the uid is a Go
/// string: any bytes, e.g. a feature added under a byte-cut name).
pub fn encode<U: AsRef<[u8]> + ?Sized>(uid: &U) -> String {
    URL_PADDED.encode_to_string(&gob::encode_page_token(uid))
}

/// `decodeCursor(cursor)`: the page token's `LastUID` (a Go string: any
/// bytes).
pub fn decode(cursor: &str) -> Result<Vec<u8>, CursorError> {
    let raw = URL_PADDED
        .decode_string(cursor.as_bytes())
        .map_err(|_e| CursorError {
            kind: CursorErrorKind::Base64,
            #[cfg(feature = "test-hooks")]
            go_text: format!("failed to decode cursor: {_e}").into_bytes(),
        })?;
    gob::decode_page_token(&raw).map_err(|e| {
        let kind = if e.is_go_panic() {
            CursorErrorKind::GoPanic
        } else if e.is_budget() {
            CursorErrorKind::Budget
        } else {
            CursorErrorKind::Gob
        };
        CursorError {
            kind,
            #[cfg(feature = "test-hooks")]
            go_text: [
                &b"failed to decode page token: "[..],
                e.text_bytes(),
                b", cursor: ",
                cursor.as_bytes(),
            ]
            .concat(),
        }
    })
}

pub mod envelope {
    //! Ruling R8 (main session, 2026-12-25): every `nextCursor` the gate
    //! forwards (tools/list, resources/list, resources/templates/list,
    //! prompts/list; the bridge's upstream cursors and the aggregate's own
    //! gob cursor) goes to the client wrapped, and a client cursor is
    //! refused unless it verifies, before anything is forwarded or
    //! decoded (JSON-RPC invalid params, Tasks 17 / 18).
    //!
    //! - Envelope = unpadded base64url(`VERSION` ‖ tag ‖ inner).
    //! - tag = HMAC-SHA256 under a per-process 32-byte key ([`Key`]: from
    //!   getrandom, zeroed on drop, never printed) over `LABEL` then each
    //!   field as u32 big-endian length ‖ bytes: the method, the person,
    //!   the session, the upstream id, the inner cursor.
    //! - Verify: the length is capped ([`MAX_ENVELOPE_LEN`]) before any
    //!   decoding; then strict base64url (the alphabet only, canonical:
    //!   re-encoding gives the same text), the version, the tag compared
    //!   in constant time (`verify_slice`).
    //! - A refusal says nothing of the cursor ([`Refused`]'s texts are
    //!   fixed).
    //! - An empty cursor is no cursor (Go's `omitempty` `nextCursor`, a
    //!   first-page request): it passes through as it is, never wrapped or
    //!   checked ([`wrap_next`], [`unwrap_client`]; Tasks 17 / 18 call
    //!   these, never [`wrap`] / [`unwrap`] on a list's cursor directly).
    //!
    //! Cost (accepted by the ruling): a cursor dies with the process (a new
    //! key) and with the session; the client restarts the listing. And an
    //! upstream cursor of about 6 to 8 MiB, which Go's client could send
    //! back inside the 8 MiB request cap, wraps to more than that cap
    //! (base64 adds a third) and can't come back: deny-side (PORTING R8).

    use gocompat::base64::Encoding;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    use zeroize::Zeroizing;

    /// The envelope's version byte.
    pub const VERSION: u8 = 1;
    /// The MAC input's domain-separation label.
    pub const LABEL: &[u8] = b"pc-mcp-cursor-v1";
    /// The largest inner cursor wrapped: the gate's result cap (16 MiB,
    /// `config::FIXED_MAX_RESULT_BYTES`): any `nextCursor` of a result
    /// the gate relays fits.
    pub const MAX_INNER: usize = 16 << 20;
    const TAG_LEN: usize = 32;
    /// The version byte and the tag.
    pub const OVERHEAD: usize = 1 + TAG_LEN;
    /// The longest client cursor checked: the gate's request body cap
    /// (8 MiB, `config::FIXED_MAX_REQUEST_BYTES`), tested before any
    /// base64 decoding; a longer one can't arrive in a request anyway.
    pub const MAX_ENVELOPE_LEN: usize = 8 << 20;

    const B64: Encoding = Encoding::RAW_URL.strict();

    /// The per-process MAC key.
    pub struct Key(Zeroizing<[u8; 32]>);

    impl Key {
        /// A fresh key from the OS RNG (E2: an RNG failure is an error,
        /// never a weak key).
        pub fn generate() -> Result<Key, getrandom::Error> {
            let mut k = Zeroizing::new([0u8; 32]);
            getrandom::fill(k.as_mut_slice())?;
            Ok(Key(k))
        }

        /// A fixed key (tests only).
        #[cfg(feature = "test-hooks")]
        pub fn for_tests(bytes: [u8; 32]) -> Key {
            Key(Zeroizing::new(bytes))
        }
    }

    impl std::fmt::Debug for Key {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Key(<redacted>)")
        }
    }

    /// What a cursor is bound to.
    #[derive(Debug, Clone, Copy)]
    pub struct Scope<'a> {
        /// The list method (`tools/list`, `resources/list`,
        /// `resources/templates/list`, `prompts/list`).
        pub method: &'a str,
        /// The person (the token's user).
        pub person: &'a str,
        /// The downstream session id (empty when sessionless).
        pub session: &'a str,
        /// The upstream (a resource id, or the aggregate's own).
        pub upstream: &'a str,
    }

    /// Why a cursor was refused (fixed texts: nothing of the cursor).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refused {
        /// Longer than [`MAX_ENVELOPE_LEN`] (or, wrapping, an inner over
        /// [`MAX_INNER`]); refused before any decoding.
        Oversize,
        /// Not strict, canonical unpadded base64url, or too short.
        Encoding,
        /// An unknown version byte.
        Version,
        /// The tag doesn't verify (forged, tampered, another scope or an
        /// earlier process's key).
        Tag,
    }

    impl std::fmt::Display for Refused {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(match self {
                Refused::Oversize => "cursor too long",
                Refused::Encoding => "cursor not well-formed",
                Refused::Version => "cursor version unknown",
                Refused::Tag => "cursor not issued for this listing",
            })
        }
    }

    impl std::error::Error for Refused {}

    fn field(m: &mut Hmac<Sha256>, b: &[u8]) {
        // Every field is at most MAX_INNER (the inner) or a short name;
        // a length past u32 can't be framed and is refused by the callers.
        let n = u32::try_from(b.len()).unwrap_or(u32::MAX);
        m.update(&n.to_be_bytes());
        m.update(b);
    }

    /// HMAC takes a key of any length, so `new_from_slice` doesn't fail;
    /// if it ever did, the cursor is refused (fail closed).
    fn mac(key: &Key, scope: &Scope<'_>, inner: &[u8]) -> Result<Hmac<Sha256>, Refused> {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key.0.as_slice())
            .map_err(|_| Refused::Tag)?;
        m.update(LABEL);
        for f in [scope.method, scope.person, scope.session, scope.upstream] {
            field(&mut m, f.as_bytes());
        }
        field(&mut m, inner);
        Ok(m)
    }

    fn scope_ok(scope: &Scope<'_>) -> bool {
        [scope.method, scope.person, scope.session, scope.upstream]
            .iter()
            .all(|f| u32::try_from(f.len()).is_ok())
    }

    /// The envelope for `inner` (an upstream's `nextCursor` bytes, or the
    /// aggregate's own cursor).
    pub fn wrap(key: &Key, scope: &Scope<'_>, inner: &[u8]) -> Result<String, Refused> {
        if inner.len() > MAX_INNER || !scope_ok(scope) {
            return Err(Refused::Oversize);
        }
        let tag = mac(key, scope, inner)?.finalize().into_bytes();
        let mut raw = Vec::with_capacity(OVERHEAD.saturating_add(inner.len()));
        raw.push(VERSION);
        raw.extend_from_slice(&tag);
        raw.extend_from_slice(inner);
        Ok(B64.encode_to_string(&raw))
    }

    /// A client's cursor: the exact inner bytes once it verifies.
    pub fn unwrap(key: &Key, scope: &Scope<'_>, cursor: &str) -> Result<Vec<u8>, Refused> {
        if cursor.len() > MAX_ENVELOPE_LEN || !scope_ok(scope) {
            return Err(Refused::Oversize);
        }
        let text = cursor.as_bytes();
        if !text
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(Refused::Encoding);
        }
        let raw = B64.decode_string(text).map_err(|_| Refused::Encoding)?;
        if B64.encode_to_string(&raw).as_bytes() != text {
            return Err(Refused::Encoding);
        }
        let (version, rest) = raw.split_first().ok_or(Refused::Encoding)?;
        if *version != VERSION {
            return Err(Refused::Version);
        }
        if rest.len() < TAG_LEN {
            return Err(Refused::Encoding);
        }
        let (tag, inner) = rest.split_at(TAG_LEN);
        mac(key, scope, inner)?
            .verify_slice(tag)
            .map_err(|_| Refused::Tag)?;
        Ok(inner.to_vec())
    }

    /// A result's `nextCursor` as the client gets it: empty stays empty
    /// (the last page), anything else wrapped.
    pub fn wrap_next(key: &Key, scope: &Scope<'_>, next: &str) -> Result<String, Refused> {
        if next.is_empty() {
            return Ok(String::new());
        }
        wrap(key, scope, next.as_bytes())
    }

    /// A request's `cursor` as the upstream gets it: empty stays empty
    /// (the first page), anything else must verify; the inner is the
    /// upstream's own string.
    pub fn unwrap_client(key: &Key, scope: &Scope<'_>, cursor: &str) -> Result<String, Refused> {
        if cursor.is_empty() {
            return Ok(String::new());
        }
        // Only [`wrap_next`] made a verified inner, from a `&str`.
        String::from_utf8(unwrap(key, scope, cursor)?).map_err(|_| Refused::Encoding)
    }
}
