//! The request head's secrets are zeroed (enroll Task 10, carry 4): the
//! header map's values, the request target and URL, and the parsed query
//! and form values (codes, verifiers, client secrets) are cleared by the
//! same `Zeroize` their `Drop` runs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use gocompat::http::form;
use gocompat::http::io::SliceReader;
use gocompat::http::server::Request;
use gocompat::http::Header;
use gocompat::url::{self, Url, Values};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn zeroed_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn head_types_zeroize_on_drop() {
    zeroed_on_drop::<Header>();
    zeroed_on_drop::<Values>();
    zeroed_on_drop::<Request>();
}

#[test]
fn zeroing_reaches_parsed_values() {
    // The query and the urlencoded body of a token request.
    let mut h = Header::new();
    h.set(b"Content-Type", b"application/x-www-form-urlencoded");
    h.set(b"Authorization", b"Basic a2V5Y2xvYWs6UkRTRUNSRVQ=");
    let body = b"grant_type=authorization_code&code=RDSECRET-code&code_verifier=RDSECRET-v";
    let mut r = SliceReader::new(body);
    let (mut f, err) = form::parse_form(b"POST", &h, b"state=RDSECRET-s", &mut r, false);
    assert!(err.is_none());
    assert_eq!(url::values_get(&f.post_form, b"code"), b"RDSECRET-code");
    assert_eq!(url::values_get(&f.form, b"state"), b"RDSECRET-s");
    f.post_form.zeroize();
    f.form.zeroize();
    assert!(f.post_form.is_empty() && f.form.is_empty());

    // A header value replaced by Set is zeroed; the map's own Zeroize
    // clears every value.
    h.set(b"Authorization", b"Bearer RDSECRET-2");
    assert_eq!(h.get(b"Authorization"), b"Bearer RDSECRET-2");
    h.zeroize();
    assert!(h.is_empty());

    // A URL with the setup-link token in its path.
    let mut u: Url = url::parse_request_uri(b"/invite/RDSECRET?code=RDSECRET").unwrap();
    assert_eq!(u.path, b"/invite/RDSECRET");
    u.zeroize();
    assert!(u.path.is_empty() && u.raw_query.is_empty());
}
