//! self_renew — `vaultSerial`, `issuedCert`, `lookupIssued` and
//! `checkRenewal` (self.go; `self` is a Rust keyword). The Go code is the
//! spec; each item names its Go original.

use std::future::Future;

use gocompat::gotime::Time;
use gocompat::json::Value;
use gocompat::x509::{marshal_pkix_public_key, parse_csr, Cert};

use crate::certapi::{vault_read, OpCtx, OpError};
use crate::csr::validate_csr;
use crate::vault_auth::VaultAuth;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Go `vaultSerial(n)` (self.go:30) for a serial of `sign` (−1, 0, 1)
/// and big-endian magnitude: `n.Text(16)` (lowercase, no leading zeros,
/// `0` for zero, a leading `-` when negative), a `0` in front when its
/// length is odd, then its byte pairs joined by `:` (Vault's form).
pub fn vault_serial(sign: i32, magnitude: &[u8]) -> String {
    let mut h: Vec<u8> = Vec::with_capacity(magnitude.len().saturating_mul(2).saturating_add(2));
    if sign < 0 {
        h.push(b'-');
    }
    let mut digits: Vec<u8> = Vec::with_capacity(magnitude.len().saturating_mul(2));
    for &b in magnitude {
        digits.push(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'));
        digits.push(HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0'));
    }
    let start = digits
        .iter()
        .position(|&d| d != b'0')
        .unwrap_or(digits.len());
    let digits = digits.get(start..).unwrap_or_default();
    if digits.is_empty() || sign == 0 {
        h.clear();
        h.push(b'0');
    } else {
        h.extend_from_slice(digits);
    }
    if h.len() & 1 == 1 {
        h.insert(0, b'0');
    }
    let parts: Vec<&[u8]> = h.chunks(2).collect();
    String::from_utf8_lossy(&parts.join(&b':')).into_owned()
}

/// [`vault_serial`] of a certificate's serial number.
pub fn cert_serial(c: &Cert) -> String {
    vault_serial(c.serial_sign, &c.serial)
}

/// Go `issuedCert` (self.go:43): what Vault knows about a serial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCert {
    pub der: Vec<u8>,
    pub revoked: bool,
}

/// Go `(*Config).lookupIssued` (self.go:53): reads `<mount>/cert/<serial>`
/// (`vaultAuth.do`). `None` = the mount never issued that serial (no
/// secret, or no data). A certificate that doesn't parse or has another
/// serial is "<mount>/cert/<serial>: vault returned another certificate".
/// The revocation state fails closed: a missing or
/// unreadable `revocation_time` is an error, never "not revoked". A Vault
/// error is returned as it is (no prefix, as Go's).
pub async fn lookup_issued(
    auth: &VaultAuth,
    ctx: &OpCtx,
    mount: &str,
    serial: &str,
) -> Result<Option<IssuedCert>, OpError> {
    let path = format!("{mount}/cert/{serial}");
    let secret = vault_read(auth, ctx, path.as_bytes())
        .await
        .map_err(OpError::from)?;
    let Some(data) = secret.as_ref().and_then(|s| s.data.0.as_ref()) else {
        return Ok(None);
    };
    let cert_pem: &[u8] = match data.get("certificate") {
        Some(Value::String(s)) => s.as_bytes(),
        _ => b"",
    };
    let der = match gocompat::pem::decode(cert_pem) {
        Some((b, _)) if b.type_ == b"CERTIFICATE" => b.bytes,
        _ => return Err(OpError::failed("vault returned no certificate")),
    };
    if !gocompat::x509::parse_certificate(&der).is_ok_and(|c| cert_serial(&c) == serial) {
        return Err(OpError::failed(format!(
            "{mount}/cert/{serial}: vault returned another certificate"
        )));
    }
    let revoked = crate::csr::revocation_state(data.get("revocation_time"))
        .map_err(|e| OpError::failed(format!("{mount}/cert/{serial}: {e}")))?;
    Ok(Some(IssuedCert { der, revoked }))
}

/// Go `checkRenewal` (self.go:78): validates a self-service renewal.
/// `lookup` is called (at most once) with the presented certificate's
/// Vault serial; the error is Go's `err.Error()`, client-safe (it never
/// echoes the presented certificate). `parse_csr`'s own error text is
/// discarded, as Go does.
pub async fn check_renewal<F, Fut>(
    username: &str,
    cert: Option<&Cert>,
    csr_pem: &[u8],
    email: &[u8],
    now: Time,
    lookup: F,
) -> Result<(), Vec<u8>>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<Option<IssuedCert>, OpError>>,
{
    if username.is_empty() {
        return Err(b"not signed in".to_vec());
    }
    let Some(cert) = cert else {
        return Err(b"present your current YubiKey certificate to renew it".to_vec());
    };
    if cert.subject.common_name != username {
        return Err(b"the presented certificate belongs to another account".to_vec());
    }
    if now.after(cert.not_after) || now.before(cert.not_before) {
        return Err(
            b"the presented certificate is not valid now; ask an administrator to re-enroll"
                .to_vec(),
        );
    }
    let issued = match lookup(cert_serial(cert)).await {
        Ok(i) => i,
        Err(e) => {
            let mut t = b"cannot check the certificate with Vault: ".to_vec();
            t.extend_from_slice(&e.text());
            return Err(t);
        }
    };
    let Some(issued) = issued.filter(|i| i.der == cert.raw) else {
        return Err(b"the presented certificate was not issued by this Portcullis".to_vec());
    };
    if issued.revoked {
        return Err(
            b"the presented certificate is revoked; ask an administrator to re-enroll".to_vec(),
        );
    }
    validate_csr(csr_pem, username, email).map_err(String::into_bytes)?;
    // validateCSR decoded this block; Go's `block.Bytes` on a nil block
    // can't be reached.
    let Some((block, _)) = gocompat::pem::decode(csr_pem) else {
        return Err(b"csr could not be parsed".to_vec());
    };
    let Ok(csr) = parse_csr(&block.bytes) else {
        return Err(b"csr could not be parsed".to_vec());
    };
    match (
        marshal_pkix_public_key(csr.public_key.as_ref()),
        marshal_pkix_public_key(cert.public_key.as_ref()),
    ) {
        (Ok(a), Ok(b)) if a == b => Ok(()),
        _ => Err(b"the CSR is for a different key than the presented certificate (renewal keeps the key on your security key)".to_vec()),
    }
}
