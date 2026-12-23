//! csr — `validateCSR`, `supportedCSRKey`, `clientLeaf`, `revocationState`
//! (main.go:504-610), `sameKey` and `issuedBy` (browsercert.go:365-384), on
//! gocompat::x509 (crypto/x509's acceptance, Task 12).

use gocompat::json::Value;
use gocompat::x509::{
    marshal_pkix_public_key, parse_csr, AttrValue, Cert, Curve, PublicKey, EXT_KEY_USAGE_ANY,
    EXT_KEY_USAGE_CLIENT_AUTH, EXT_KEY_USAGE_SERVER_AUTH,
};

/// `clientLeaf` (main.go:504): what the client-cert and browser-cert roles
/// issue (client auth only, a CN, not a CA).
pub fn client_leaf(c: &Cert) -> bool {
    if c.is_ca || c.subject.common_name.is_empty() {
        return false;
    }
    let mut client = false;
    for &u in &c.ext_key_usage {
        if u == EXT_KEY_USAGE_CLIENT_AUTH {
            client = true;
        } else if u == EXT_KEY_USAGE_SERVER_AUTH || u == EXT_KEY_USAGE_ANY {
            return false;
        }
    }
    client
}

/// `revocationState` (main.go:522): Vault's `revocation_time` (0 = not
/// revoked); `None` is a missing key (Go's nil). Anything unreadable is an
/// error, never "not revoked".
pub fn revocation_state(v: Option<&Value>) -> Result<bool, String> {
    let t = match v {
        Some(Value::Number(n)) => {
            return match n.int64() {
                Ok(i) => Ok(i != 0),
                Err(_) => Err(format!(
                    "revocation_time {} unreadable",
                    gocompat::strconv::quote(n.as_str())
                )),
            };
        }
        None | Some(Value::Null) => "<nil>",
        Some(Value::Bool(_)) => "bool",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "[]interface {}",
        Some(Value::Object(_)) => "map[string]interface {}",
    };
    Err(format!("revocation_time missing or unreadable ({t})"))
}

/// `supportedCSRKey` (main.go:546): RSA, ECDSA P-256 / P-384 / P-521 and
/// Ed25519 (E10). P-224, ML-DSA, DSA and unknown keys are refused.
pub fn supported_csr_key(k: Option<&PublicKey>) -> bool {
    match k {
        Some(PublicKey::Rsa { .. }) | Some(PublicKey::Ed25519(_)) => true,
        Some(PublicKey::Ecdsa { curve, .. }) => {
            matches!(curve, Curve::P256 | Curve::P384 | Curve::P521)
        }
        _ => false,
    }
}

const OID_COMMON_NAME: &[u32] = &[2, 5, 4, 3];
const OID_EMAIL_ADDRESS: &[u32] = &[1, 2, 840, 113549, 1, 9, 1];

/// `validateCSR` (main.go:564): parses and verifies a PEM CSR (a key
/// [`supported_csr_key`] admits) and checks its identity is the enrolling
/// user's: Subject exactly CN=<username>, optionally emailAddress=<the
/// directory email>; SANs only that same email. The error is client-safe.
/// `email` is a Go string (any bytes: LLDAP's value as read).
pub fn validate_csr<E: AsRef<[u8]> + ?Sized>(
    csr_pem: &[u8],
    username: &str,
    email: &E,
) -> Result<(), String> {
    let email = email.as_ref();
    let block = match gocompat::pem::decode(csr_pem) {
        Some((b, _))
            if b.type_ == b"CERTIFICATE REQUEST" || b.type_ == b"NEW CERTIFICATE REQUEST" =>
        {
            b
        }
        _ => return Err("csr is not a PEM certificate request".into()),
    };
    let csr = parse_csr(&block.bytes).map_err(|_| "csr could not be parsed".to_owned())?;
    if !supported_csr_key(csr.public_key.as_ref()) {
        return Err("csr key type is not supported".into());
    }
    if csr.check_signature().is_err() {
        return Err("csr signature is invalid".into());
    }
    if csr.subject.common_name != username {
        return Err("csr common name does not match username".into());
    }
    let mut saw_cn = false;
    for n in &csr.subject.names {
        if n.typ.is(OID_COMMON_NAME) {
            if saw_cn {
                return Err("csr has multiple common names".into());
            }
            saw_cn = true;
        } else if n.typ.is(OID_EMAIL_ADDRESS) {
            let v = match &n.value {
                AttrValue::Str(s) => s.as_str(),
                _ => "",
            };
            if email.is_empty() || !gocompat::strings::equal_fold(v.as_bytes(), email) {
                return Err("csr emailAddress does not match the user's email".into());
            }
        } else {
            return Err(format!("csr subject has unexpected attribute {}", n.typ));
        }
    }
    if !csr.dns_names.is_empty() || !csr.ip_addresses.is_empty() || !csr.uris.is_empty() {
        return Err("csr must not contain DNS/IP/URI subject alternative names".into());
    }
    for e in &csr.email_addresses {
        if email.is_empty() || !gocompat::strings::equal_fold(e.as_bytes(), email) {
            return Err("csr email SAN does not match the user's email".into());
        }
    }
    Ok(())
}

/// `sameKey` (browsercert.go:365): whether `leaf` certifies the public key
/// of `csr_pem` (both keys marshal, to the same bytes).
pub fn same_key(csr_pem: &[u8], leaf: &Cert) -> bool {
    let Some((b, _)) = gocompat::pem::decode(csr_pem) else {
        return false;
    };
    let Ok(csr) = parse_csr(&b.bytes) else {
        return false;
    };
    match (
        marshal_pkix_public_key(csr.public_key.as_ref()),
        marshal_pkix_public_key(leaf.public_key.as_ref()),
    ) {
        (Ok(a), Ok(c)) => a == c,
        _ => false,
    }
}

/// `issuedBy` (browsercert.go:381): `c`'s issuer DN is `ca`'s subject and
/// `c`'s signature verifies with `ca`'s key.
pub fn issued_by(c: &Cert, ca: &Cert) -> bool {
    c.raw_issuer == ca.raw_subject && c.check_signature_from(ca).is_ok()
}
