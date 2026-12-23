//! gocompat::regexp's API. Go's semantics are proven per pattern by the
//! consumer (enroll/tests/regexp.rs on Go's vectors); these pin the
//! wrapper's own choices.

#![allow(clippy::unwrap_used)]

use gocompat::regexp::Pattern;

#[test]
fn pattern_defaults() {
    let p = Pattern::new(r"^[a-z]{2}$").unwrap();
    assert!(p.is_match(b"ab"));
    // $ is the end of the text, never before a final newline; no (?m).
    assert!(!p.is_match(b"ab\n"));
    assert!(!p.is_match(b"ab\ncd"));
    // An invalid byte never matches an ASCII class.
    assert!(!p.is_match(b"a\xff"));
    let s = Pattern::new(r"^(a)(b)?$").unwrap();
    assert_eq!(s.find_submatch(b"a").unwrap(), vec![&b"a"[..], b"a", b""]);
    assert!(s.find_submatch(b"c").is_none());
    let r = Pattern::new(r"(?-u:[^a-z])+").unwrap();
    assert_eq!(
        r.replace_all_literal(b"a\xff\xfeb\xc3\xa9c", b"-").unwrap(),
        b"a-b-c"
    );
    assert!(r.replace_all_literal(b"a", b"$1").is_none());
    assert!(Pattern::new("(").is_err());
}
