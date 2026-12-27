//! answer — the JSON answers every API handler writes (invite.go
//! `jsonError`, certapi.go `writeCreated`): status, header map and body as
//! the Go handler leaves them in its `ResponseWriter`
//! ([`gocompat::http::Answer`]; the server adds Date, Content-Length or
//! chunking as Go's does). Bodies holding a secret (a setup link, a
//! `.p12`, its password) are [`Body::Secret`]: zeroed when the answer is
//! dropped, after the write.

use gocompat::http::server::Reply;
use gocompat::http::{Answer, Body, Header};
use gocompat::json::{marshal, Encoder, GoEncode, GoStr};
use zeroize::Zeroizing;

/// Go `jsonError` (invite.go:746): `Content-Type: application/json`, the
/// status, then `json.NewEncoder(w).Encode(map[string]string{"error":
/// msg})` (one write, with the newline).
pub fn json_error(status: u16, msg: &[u8]) -> Reply {
    let mut header = Header::new();
    header.set(b"Content-Type", b"application/json");
    let mut b = b"{\"error\":".to_vec();
    b.extend_from_slice(&marshal(&GoStr(msg)));
    b.extend_from_slice(b"}\n");
    Answer {
        status,
        header,
        body: Body::Plain(b),
    }
    .into()
}

/// Go `writeCreated` (certapi.go:354): 201 with `json.Marshal(v)` (no
/// newline: one `w.Write(buf)`), `Content-Type: application/json` and
/// `Cache-Control: no-store`; the encoded bytes are zeroed after the
/// write. (Go's 500 "answer can't be encoded" has no Rust path: every
/// answer type here encodes.)
pub fn write_created<T: GoEncode + ?Sized>(v: &T) -> Reply {
    let buf = Zeroizing::new(marshal(v));
    let mut header = Header::new();
    header.set(b"Content-Type", b"application/json");
    header.set(b"Cache-Control", b"no-store");
    Answer {
        status: 201,
        header,
        body: Body::Secret(buf),
    }
    .into()
}

/// A secret Go `[]byte` field (the `.p12`): standard base64 in a string,
/// nil = `null`, its base64 text held only in a zeroing buffer.
pub struct SecretBytes<'a>(pub Option<&'a [u8]>);

impl GoEncode for SecretBytes<'_> {
    fn encode_go(&self, e: &mut Encoder) {
        match self.0 {
            None => e.null(),
            Some(b) => {
                let text = Zeroizing::new(gocompat::base64::std_encode(b));
                e.string(text.as_bytes());
            }
        }
    }
    fn is_empty_go(&self) -> bool {
        self.0.is_none_or(<[u8]>::is_empty)
    }
}
