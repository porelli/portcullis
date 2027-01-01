//! read.go's `Cursor` (contract §20.10): right after the last line served
//! (exclusive): the log's generation token, the byte offset and the last
//! line's time (Unix seconds). Opaque form: base64url (no padding) of
//! `mg2|<gen>|<off>|<time>`; [`parse_cursor`] reads only that canonical
//! form. Pinned by read_pages.json.gz's `cursors`.

use gocompat::base64::Encoding;

const CURSOR_TAG: &[u8] = b"mg2";

/// `253402300799`: 9999-12-31T23:59:59Z, the largest cursor time.
const MAX_TIME: i64 = 253_402_300_799;

/// A position in the log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cursor {
    pub gen: String,
    pub off: i64,
    pub time: i64,
}

/// `ParseCursor`'s only error.
pub const ERR_MALFORMED_CURSOR: &str = "malformed cursor";

/// `genRe` = `^[0-9a-f]{32}$`.
pub fn valid_gen(b: &[u8]) -> bool {
    b.len() == 32 && b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

impl std::fmt::Display for Cursor {
    /// `String`: the opaque form (X-Portcullis-Next).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let plain = format!("mg2|{}|{}|{}", self.gen, self.off, self.time);
        f.write_str(&Encoding::RAW_URL.encode_to_string(plain.as_bytes()))
    }
}

/// `ParseCursor`: the canonical form only.
pub fn parse_cursor(s: &[u8]) -> Result<Cursor, &'static str> {
    let bad = Err(ERR_MALFORMED_CURSOR);
    if s.is_empty() || s.len() > 128 {
        return bad;
    }
    let Ok(b) = Encoding::RAW_URL.strict().decode_string(s) else {
        return bad;
    };
    let p: Vec<&[u8]> = b.split(|&c| c == b'|').collect();
    let [tag, gen, off, time] = p.as_slice() else {
        return bad;
    };
    if *tag != CURSOR_TAG || (!gen.is_empty() && !valid_gen(gen)) {
        return bad;
    }
    let off = gocompat::strconv::parse_int(off, 10, 64);
    let time = gocompat::strconv::parse_int(time, 10, 64);
    let (Ok(off), Ok(time)) = (off, time) else {
        return bad;
    };
    if off < 0 || !(0..=MAX_TIME).contains(&time) {
        return bad;
    }
    let c = Cursor {
        // valid_gen: ASCII.
        gen: String::from_utf8_lossy(gen).into_owned(),
        off,
        time,
    };
    if c.to_string().as_bytes() != s {
        return bad; // only the canonical form
    }
    Ok(c)
}
