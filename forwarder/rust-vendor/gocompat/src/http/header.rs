//! Go's outgoing header checks: `httpguts.ValidHeaderFieldName` and
//! `ValidHeaderFieldValue` (golang.org/x/net/http/httpguts/httplex.go:196,
//! :303, as Go 1.27.5 vendors it), which `http.Transport.roundTrip`
//! (transport.go:594 `validateHeaders`) runs over every request header
//! before anything is written. Byte-wise, as Go's loops are: a name is a
//! non-empty run of RFC 7230 `tchar`s; a value is any bytes but the
//! control characters (< 0x20 and 0x7f), tab allowed; bytes >= 0x80 pass.
//! Pinned for every byte 0x00-0xff by mcp-gate's `http_client_mcp` vector.

/// Go `httpguts.ValidHeaderFieldName`.
pub fn valid_field_name(v: &[u8]) -> bool {
    super::is_token(v)
}

/// Go `httpguts.ValidHeaderFieldValue`: no `isCTL` byte unless `isLWS`.
pub fn valid_field_value(v: &[u8]) -> bool {
    v.iter().all(|&b| {
        let ctl = b < b' ' || b == 0x7f;
        let lws = b == b' ' || b == b'\t';
        !ctl || lws
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte() {
        for b in 0u8..=255 {
            let tchar = b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
            assert_eq!(valid_field_name(&[b]), tchar, "name byte {b:#04x}");
            let value_ok = b == b'\t' || (b' '..0x7f).contains(&b) || b >= 0x80;
            assert_eq!(valid_field_value(&[b]), value_ok, "value byte {b:#04x}");
        }
        assert!(!valid_field_name(b""));
        assert!(valid_field_value(b""));
    }
}
