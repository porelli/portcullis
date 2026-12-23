//! A test PKI: P-256 keys, certificates and CSRs built as DER by hand
//! (ECDSA with SHA-256 over p256), and `FakePki`, the Rust twin of
//! browsercert_test.go's `fakePKI`: a Vault with pki_int and pki_file
//! (AppRole login, sign refusing every parameter but csr / common_name /
//! ttl like enroll's policy, cert/ca, cert/<serial>, revoke and
//! crl/rotate, each answered in Vault 2.2.2's shape: the client roles'
//! CN SAN, `serial_number`, the revoke's `state`), recording "METHOD
//! mount/path" for everything but the login. `lies` replaces the answer
//! of one "METHOD /v1/path", `sign_lie` / `lie_serial` change what sign
//! makes (the hostile Vault answers).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enroll::gocompat::http::server::{self as gserver, Body, Handler, HandlerFuture, Request};
use enroll::gocompat::http::{Answer, Body as AnswerBody, Header};
use enroll::server::{bind, ServeOpts};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};

// ---------------------------------------------------------------- DER

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

pub fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut b = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &a in &arcs[2..] {
        let mut v = vec![(a & 0x7f) as u8];
        let mut x = a >> 7;
        while x > 0 {
            v.push(0x80 | (x & 0x7f) as u8);
            x >>= 7;
        }
        v.reverse();
        b.extend(v);
    }
    tlv(0x06, &b)
}

/// A non-negative INTEGER from big-endian magnitude.
pub fn uint(mag: &[u8]) -> Vec<u8> {
    let mut m: Vec<u8> = mag.iter().copied().skip_while(|&b| b == 0).collect();
    if m.is_empty() || m[0] & 0x80 != 0 {
        m.insert(0, 0);
    }
    tlv(0x02, &m)
}

pub fn name(cn: &str) -> Vec<u8> {
    let atv = seq(&[&oid(&[2, 5, 4, 3]), &tlv(0x0c, cn.as_bytes())]);
    seq(&[&tlv(0x31, &atv)])
}

fn civil(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// UTCTime (1950–2049) or GeneralizedTime of `t`, whole seconds.
pub fn time(t: SystemTime) -> Vec<u8> {
    let secs = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    let (y, m, d) = civil(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    let hms = format!("{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60);
    if (1950..2050).contains(&y) {
        tlv(0x17, format!("{:02}{m:02}{d:02}{hms}Z", y % 100).as_bytes())
    } else {
        tlv(0x18, format!("{y:04}{m:02}{d:02}{hms}Z").as_bytes())
    }
}

/// A fresh P-256 key.
pub fn key() -> SigningKey {
    loop {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).unwrap();
        if let Ok(k) = SigningKey::from_bytes(&b.into()) {
            return k;
        }
    }
}

/// The key's SubjectPublicKeyInfo.
pub fn spki(k: &SigningKey) -> Vec<u8> {
    let pt = k.verifying_key().to_encoded_point(false);
    let mut bits = vec![0u8];
    bits.extend_from_slice(pt.as_bytes());
    seq(&[
        &seq(&[
            &oid(&[1, 2, 840, 10045, 2, 1]),
            &oid(&[1, 2, 840, 10045, 3, 1, 7]),
        ]),
        &tlv(0x03, &bits),
    ])
}

fn ecdsa_sha256() -> Vec<u8> {
    seq(&[&oid(&[1, 2, 840, 10045, 4, 3, 2])])
}

fn signed(tbs: Vec<u8>, k: &SigningKey) -> Vec<u8> {
    let sig: Signature = k.sign(&tbs);
    let mut bits = vec![0u8];
    bits.extend_from_slice(sig.to_der().as_bytes());
    seq(&[&tbs, &ecdsa_sha256(), &tlv(0x03, &bits)])
}

fn ext(id: &[u64], critical: bool, value: &[u8]) -> Vec<u8> {
    if critical {
        seq(&[&oid(id), &tlv(0x01, &[0xff]), &tlv(0x04, value)])
    } else {
        seq(&[&oid(id), &tlv(0x04, value)])
    }
}

static SERIAL: AtomicU64 = AtomicU64::new(0x10000);

/// Go's `nextSerial`.
pub fn next_serial() -> u64 {
    SERIAL.fetch_add(1, Ordering::SeqCst) + 1
}

/// What a certificate is.
pub struct CertSpec<'a> {
    pub serial: u64,
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    pub spki: &'a [u8],
    pub ca: bool,
    pub dns: &'a [&'a str],
}

/// A leaf's shape beyond `CertSpec` (the hostile Vault's mutations).
#[derive(Clone)]
pub struct LeafOpts {
    /// The EKU OIDs; `None` = no EKU extension.
    pub eku: Option<Vec<Vec<u64>>>,
    /// basicConstraints CA:true on a client leaf.
    pub leaf_ca: bool,
    /// The SAN extension as (critical, raw value), replacing `dns`.
    pub san: Option<(bool, Vec<u8>)>,
    /// The key usage BIT STRING's contents; `None` = Vault's 0x15.
    pub key_usage: Option<Vec<u8>>,
    /// A basicConstraints extension as (critical, raw value).
    pub basic_constraints: Option<(bool, Vec<u8>)>,
}

pub const EKU_CLIENT: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 2];
pub const EKU_SERVER: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
pub const EKU_ANY: &[u64] = &[2, 5, 29, 37, 0];

impl Default for LeafOpts {
    fn default() -> Self {
        LeafOpts {
            eku: Some(vec![EKU_CLIENT.to_vec()]),
            leaf_ca: false,
            san: None,
            key_usage: None,
            basic_constraints: None,
        }
    }
}

/// GeneralNames of dNSNames.
pub fn dns_names(names: &[&str]) -> Vec<u8> {
    let parts: Vec<Vec<u8>> = names.iter().map(|d| tlv(0x82, d.as_bytes())).collect();
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

pub fn cert(c: &CertSpec, signer: &SigningKey) -> Vec<u8> {
    cert_with(c, signer, &LeafOpts::default())
}

pub fn cert_with(c: &CertSpec, signer: &SigningKey, o: &LeafOpts) -> Vec<u8> {
    let mut exts = Vec::new();
    if c.ca {
        exts.push(ext(&[2, 5, 29, 19], true, &seq(&[&tlv(0x01, &[0xff])])));
        exts.push(ext(&[2, 5, 29, 15], true, &tlv(0x03, &[0x01, 0x06])));
    } else {
        // Vault 2.2.2's 0x15: digitalSignature, keyEncipherment,
        // keyAgreement (the live tests measure it).
        let ku = o.key_usage.clone().unwrap_or_else(|| vec![0x03, 0xa8]);
        exts.push(ext(&[2, 5, 29, 15], true, &tlv(0x03, &ku)));
        if o.leaf_ca {
            exts.push(ext(&[2, 5, 29, 19], true, &seq(&[&tlv(0x01, &[0xff])])));
        }
        if let Some((critical, value)) = &o.basic_constraints {
            exts.push(ext(&[2, 5, 29, 19], *critical, value));
        }
        if let Some(ekus) = &o.eku {
            let oids: Vec<Vec<u8>> = ekus.iter().map(|e| oid(e)).collect();
            let refs: Vec<&[u8]> = oids.iter().map(Vec::as_slice).collect();
            exts.push(ext(&[2, 5, 29, 37], false, &seq(&refs)));
        }
        match &o.san {
            Some((critical, value)) => exts.push(ext(&[2, 5, 29, 17], *critical, value)),
            None if !c.dns.is_empty() => exts.push(ext(&[2, 5, 29, 17], false, &dns_names(c.dns))),
            None => {}
        }
    }
    let refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = seq(&[
        &tlv(0xa0, &uint(&[2])),
        &uint(&c.serial.to_be_bytes()),
        &ecdsa_sha256(),
        c.issuer,
        &seq(&[&time(c.not_before), &time(c.not_after)]),
        c.subject,
        c.spki,
        &tlv(0xa3, &seq(&refs)),
    ]);
    signed(tbs, signer)
}

/// A CSR for CN=`cn` with `k`.
pub fn csr_der(cn: &str, k: &SigningKey) -> Vec<u8> {
    let info = seq(&[&uint(&[0]), &name(cn), &spki(k), &tlv(0xa0, &[])]);
    signed(info, k)
}

/// Go's `csrOpts` (nodes_test.go): what a node CSR names besides its CN.
#[derive(Default, Clone)]
pub struct CsrOpts {
    pub cn: String,
    pub dns: Vec<String>,
    /// IPv4 addresses (4 bytes each).
    pub ips: Vec<[u8; 4]>,
    pub email: Vec<String>,
    pub uris: Vec<String>,
    /// An O=x attribute after the CN.
    pub org: bool,
}

impl CsrOpts {
    pub fn cn(cn: &str) -> CsrOpts {
        CsrOpts {
            cn: cn.into(),
            ..CsrOpts::default()
        }
    }
}

/// Go's `makeNodeCSR` (P-256 only: an RSA CSR comes from nodes.json).
pub fn node_csr_pem(o: &CsrOpts, k: &SigningKey) -> String {
    let mut rdns = vec![tlv(
        0x31,
        &seq(&[&oid(&[2, 5, 4, 3]), &tlv(0x0c, o.cn.as_bytes())]),
    )];
    if o.org {
        rdns.push(tlv(0x31, &seq(&[&oid(&[2, 5, 4, 10]), &tlv(0x0c, b"x")])));
    }
    let refs: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
    let subject = seq(&refs);
    let mut names: Vec<Vec<u8>> = Vec::new();
    names.extend(o.dns.iter().map(|d| tlv(0x82, d.as_bytes())));
    names.extend(o.email.iter().map(|e| tlv(0x81, e.as_bytes())));
    names.extend(o.ips.iter().map(|ip| tlv(0x87, ip)));
    names.extend(o.uris.iter().map(|u| tlv(0x86, u.as_bytes())));
    let attrs = if names.is_empty() {
        tlv(0xa0, &[])
    } else {
        let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        let san = seq(&[&oid(&[2, 5, 29, 17]), &tlv(0x04, &seq(&refs))]);
        let req = seq(&[
            &oid(&[1, 2, 840, 113549, 1, 9, 14]),
            &tlv(0x31, &seq(&[&san])),
        ]);
        tlv(0xa0, &req)
    };
    let info = seq(&[&uint(&[0]), &subject, &spki(k), &attrs]);
    pem("CERTIFICATE REQUEST", &signed(info, k))
}

pub fn pem(typ: &str, der: &[u8]) -> String {
    let b = enroll::gocompat::pem::Block {
        type_: typ.as_bytes().to_vec(),
        headers: Default::default(),
        bytes: der.to_vec(),
    };
    String::from_utf8(enroll::gocompat::pem::encode_to_memory(&b).unwrap()).unwrap()
}

/// Go's `csrFor`.
pub fn csr_pem(cn: &str, k: &SigningKey) -> String {
    pem("CERTIFICATE REQUEST", &csr_der(cn, k))
}

pub fn now() -> SystemTime {
    SystemTime::now()
}

pub fn hours(h: i64) -> SystemTime {
    if h >= 0 {
        now() + Duration::from_secs(h as u64 * 3600)
    } else {
        now() - Duration::from_secs((-h) as u64 * 3600)
    }
}

/// Go's `fakeCA`: a key and its certificate.
pub struct FakeCa {
    pub key: SigningKey,
    pub der: Vec<u8>,
    pub subject: Vec<u8>,
}

impl FakeCa {
    /// `newFakeCA(cn, parent)` (None = self-signed).
    pub fn new(cn: &str, parent: Option<&FakeCa>) -> FakeCa {
        let key = key();
        let subject = name(cn);
        let (issuer, signer) = match parent {
            Some(p) => (p.subject.clone(), &p.key),
            None => (subject.clone(), &key),
        };
        let der = cert(
            &CertSpec {
                serial: next_serial(),
                issuer: &issuer,
                subject: &subject,
                not_before: hours(-1),
                not_after: hours(365 * 24),
                spki: &spki(&key),
                ca: true,
                dns: &[],
            },
            signer,
        );
        FakeCa { key, der, subject }
    }

    /// `leaf(cn, pub, notBefore, notAfter)`: a client certificate.
    pub fn leaf(
        &self,
        cn: &str,
        spki: &[u8],
        not_before: SystemTime,
        not_after: SystemTime,
    ) -> Vec<u8> {
        self.leaf_serial(next_serial(), cn, spki, not_before, not_after, &[])
    }

    pub fn leaf_serial(
        &self,
        serial: u64,
        cn: &str,
        spki: &[u8],
        not_before: SystemTime,
        not_after: SystemTime,
        dns: &[&str],
    ) -> Vec<u8> {
        cert(
            &CertSpec {
                serial,
                issuer: &self.subject,
                subject: &name(cn),
                not_before,
                not_after,
                spki,
                ca: false,
                dns,
            },
            &self.key,
        )
    }
}

/// Go's `vaultSerial` of a serial built here.
pub fn serial_of(der: &[u8]) -> String {
    let c = enroll::gocompat::x509::parse_certificate(der).unwrap();
    enroll::self_renew::cert_serial(&c)
}

// ---------------------------------------------------------------- FakePki

/// What the fake's sign makes before it signs (Vault's shape by
/// default); a `sign_lie` changes it.
pub struct SignTmpl {
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    /// Vault's CN SAN: `[cn]` when the CN matches its hostnameRegex.
    pub dns: Vec<String>,
    pub opts: LeafOpts,
    /// Another issuer: (its subject, its key); `None` = the mount's CA.
    pub signer: Option<(Vec<u8>, SigningKey)>,
}

pub type SignLie = Arc<dyn Fn(&mut SignTmpl) + Send + Sync>;

/// vaultlies_test.go's client-shape lies beyond the first five (server
/// only, client and server, Any beside, no EKU, CA:true): what the
/// client roles must not take since a client leaf must be a non-CA leaf
/// with exactly client auth. Each is "the certificate isn't a client
/// certificate".
pub fn client_shape_lies() -> Vec<(&'static str, SignLie)> {
    fn l(f: impl Fn(&mut SignTmpl) + Send + Sync + 'static) -> SignLie {
        Arc::new(f)
    }
    let eku = |e: &[&[u64]]| Some(e.iter().map(|o| o.to_vec()).collect::<Vec<_>>());
    let (code, email, unknown, twice, any) = (
        eku(&[EKU_CLIENT, &[1, 3, 6, 1, 5, 5, 7, 3, 3]]),
        eku(&[EKU_CLIENT, &[1, 3, 6, 1, 5, 5, 7, 3, 4]]),
        eku(&[EKU_CLIENT, &[1, 2, 3, 4]]),
        eku(&[EKU_CLIENT, EKU_CLIENT]),
        eku(&[EKU_ANY]),
    );
    vec![
        // BIT STRING: digitalSignature | keyCertSign, | cRLSign.
        (
            "keyCertSign",
            l(|t| t.opts.key_usage = Some(vec![0x02, 0x84])),
        ),
        ("cRLSign", l(|t| t.opts.key_usage = Some(vec![0x01, 0x82]))),
        (
            "code signing beside client auth",
            l(move |t| t.opts.eku = code.clone()),
        ),
        (
            "email protection beside client auth",
            l(move |t| t.opts.eku = email.clone()),
        ),
        (
            "an unknown extended key usage",
            l(move |t| t.opts.eku = unknown.clone()),
        ),
        ("client auth twice", l(move |t| t.opts.eku = twice.clone())),
        (
            "any extended key usage only",
            l(move |t| t.opts.eku = any.clone()),
        ),
        (
            "an empty extended key usage",
            l(|t| t.opts.eku = Some(vec![])),
        ),
    ]
}

pub struct Issued {
    pub der: Vec<u8>,
    pub revoked: bool,
    pub unreadable: bool,
}

#[derive(Default)]
pub struct PkiState {
    pub certs: HashMap<String, HashMap<String, Issued>>,
    /// Each mount's serials in the order they were stored (Go's `order`:
    /// the certs LIST answers them so).
    pub order: HashMap<String, Vec<String>>,
    pub calls: Vec<String>,
    pub signs: Vec<Value>,
    pub fail_rotate: bool,
    pub swap_key: bool,
    pub sign_delay: Duration,
    /// Delays of the cert/<serial> lookup and of the revoke write.
    pub lookup_delay: Duration,
    pub revoke_delay: Duration,
    /// Changes what sign makes (`browsercert_test.go`'s `lie`).
    pub sign_lie: Option<SignLie>,
    /// The sign answer's serial_number instead of the leaf's ("-" = none).
    pub lie_serial: Option<String>,
    /// "METHOD /v1/path" → (status, body): a hostile answer.
    pub lies: HashMap<String, (u16, Vec<u8>)>,
}

pub struct FakePki {
    pub root: FakeCa,
    pub int: FakeCa,
    pub file: FakeCa,
    /// pki_node: its own self-signed root, never under `root` (ruling P1).
    pub node: FakeCa,
    pub st: Mutex<PkiState>,
}

pub const MOUNT_YUBIKEY: &str = "pki_int";
pub const MOUNT_BROWSER: &str = "pki_file";
pub const MOUNT_NODE: &str = "pki_node";

fn jbody(status: u16, v: Value) -> (u16, Vec<u8>) {
    let mut b = serde_json::to_vec(&v).unwrap();
    b.push(b'\n');
    (status, b)
}

impl FakePki {
    pub fn new() -> Arc<FakePki> {
        let root = FakeCa::new("example.org Root CA", None);
        let int = FakeCa::new("example.org Intermediate CA", Some(&root));
        let file = FakeCa::new("example.org Browser Certificate CA", Some(&root));
        let node = FakeCa::new("example.org Node CA", None);
        let mut st = PkiState::default();
        st.certs.insert(MOUNT_YUBIKEY.into(), HashMap::new());
        st.certs.insert(MOUNT_BROWSER.into(), HashMap::new());
        st.certs.insert(MOUNT_NODE.into(), HashMap::new());
        Arc::new(FakePki {
            root,
            int,
            file,
            node,
            st: Mutex::new(st),
        })
    }

    pub fn ca(&self, mount: &str) -> &FakeCa {
        match mount {
            MOUNT_YUBIKEY => &self.int,
            MOUNT_NODE => &self.node,
            _ => &self.file,
        }
    }

    /// `add`: stores a certificate as if Vault had issued it.
    pub fn add(&self, mount: &str, der: &[u8], revoked: bool) -> String {
        let s = serial_of(der);
        let mut st = self.st.lock().unwrap();
        st.order.entry(mount.into()).or_default().push(s.clone());
        st.certs.get_mut(mount).unwrap().insert(
            s.clone(),
            Issued {
                der: der.to_vec(),
                revoked,
                unreadable: false,
            },
        );
        s
    }

    /// `issue`: a mount leaf for `cn` (a fresh key unless `spki`).
    pub fn issue(
        &self,
        mount: &str,
        cn: &str,
        spki_der: Option<&[u8]>,
        not_after: SystemTime,
        revoked: bool,
    ) -> (Vec<u8>, String) {
        let fresh;
        let spki_der = match spki_der {
            Some(s) => s,
            None => {
                fresh = spki(&key());
                &fresh
            }
        };
        let der = self.ca(mount).leaf(cn, spki_der, hours(-48), not_after);
        let s = self.add(mount, &der, revoked);
        (der, s)
    }

    pub fn calls(&self) -> Vec<String> {
        self.st.lock().unwrap().calls.clone()
    }

    pub fn has(&self, c: &str) -> bool {
        self.calls().iter().any(|x| x == c)
    }

    pub fn count(&self, prefix: &str) -> usize {
        self.calls()
            .iter()
            .filter(|x| x.starts_with(prefix))
            .count()
    }

    pub fn revoked(&self, mount: &str, serial: &str) -> bool {
        self.st.lock().unwrap().certs[mount][serial].revoked
    }

    pub fn set_unreadable(&self, mount: &str, serial: &str) {
        self.st
            .lock()
            .unwrap()
            .certs
            .get_mut(mount)
            .unwrap()
            .get_mut(serial)
            .unwrap()
            .unreadable = true;
    }

    /// Starts it on loopback: the Vault address.
    pub fn serve(self: &Arc<Self>, rt: &tokio::runtime::Runtime) -> String {
        let l = rt.block_on(async { bind("127.0.0.1:0") }).unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let h: Arc<dyn Handler> = Arc::new(PkiHandler(self.clone()));
        rt.spawn(async move {
            let _ = enroll::server::serve(l, h, &ServeOpts::go()).await;
        });
        format!("http://{addr}")
    }

    fn answer(&self, method: &str, path: &str, query: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let method = if method == "GET" && query.split('&').any(|kv| kv == "list=true") {
            "LIST"
        } else {
            method
        };
        if path == "/v1/auth/approle/login" {
            return jbody(
                200,
                json!({"auth": {"client_token": "tok", "lease_duration": 3600}}),
            );
        }
        let p = path.strip_prefix("/v1/").unwrap_or(path);
        let (mount, rest) = p.split_once('/').unwrap_or((p, ""));
        let mut st = self.st.lock().unwrap();
        st.calls.push(format!("{method} {p}"));
        if let Some(a) = st.lies.get(&format!("{method} {path}")) {
            return a.clone();
        }
        if mount != MOUNT_YUBIKEY && mount != MOUNT_BROWSER && mount != MOUNT_NODE {
            return jbody(404, json!({"errors": []}));
        }
        let ca = self.ca(mount);
        if rest.starts_with("sign/") && (method == "PUT" || method == "POST") {
            let Ok(b) = serde_json::from_slice::<Value>(body) else {
                return jbody(400, json!({"errors": ["bad body"]}));
            };
            st.signs.push(b.clone());
            // enroll.hcl: node-nodeadm alone takes its one alt_names value
            // and exclude_cn_from_sans "true".
            let nodeadm_role = rest == "sign/node-nodeadm";
            for (k, v) in b.as_object().unwrap() {
                let ok = k == "csr"
                    || k == "common_name"
                    || k == "ttl"
                    || (nodeadm_role && k == "alt_names" && v == "nodeadm.portcullis-nodeadm.svc")
                    || (nodeadm_role && k == "exclude_cn_from_sans" && v == "true");
                if !ok {
                    return jbody(403, json!({"errors": [format!("permission denied: {k}")]}));
                }
            }
            let csr = b["csr"].as_str().unwrap_or("");
            let cn = b["common_name"].as_str().unwrap_or("");
            let ttl = b["ttl"].as_str().unwrap_or("");
            let Some(h) = ttl.strip_suffix('h').and_then(|n| n.parse::<u64>().ok()) else {
                return jbody(400, json!({"errors": ["bad csr or ttl"]}));
            };
            let parsed = enroll::gocompat::pem::decode(csr.as_bytes())
                .and_then(|(blk, _)| enroll::gocompat::x509::parse_csr(&blk.bytes).ok());
            let Some(c) = parsed.filter(|c| c.check_signature().is_ok()) else {
                return jbody(400, json!({"errors": ["bad csr"]}));
            };
            let key_der = if st.swap_key {
                spki(&key())
            } else {
                enroll::gocompat::x509::marshal_pkix_public_key(c.public_key.as_ref()).unwrap()
            };
            let delay = st.sign_delay;
            let lie = st.sign_lie.clone();
            let lie_serial = st.lie_serial.clone();
            drop(st);
            std::thread::sleep(delay);
            let hostname =
                enroll::gocompat::regexp::Pattern::new(enroll::browsercert::VAULT_HOSTNAME_RE)
                    .unwrap();
            let mut tmpl = SignTmpl {
                not_before: now() - Duration::from_secs(30),
                not_after: now() + Duration::from_secs(h * 3600),
                // Vault's own SANs: the CN when it is a hostname (unless the
                // request excludes it), then alt_names.
                dns: {
                    let mut d = Vec::new();
                    if b["exclude_cn_from_sans"] != "true" && hostname.is_match(cn.as_bytes()) {
                        d.push(cn.to_string());
                    }
                    if let Some(alt) = b["alt_names"].as_str().filter(|a| !a.is_empty()) {
                        d.push(alt.to_string());
                    }
                    d
                },
                // The roles' usages (scripts/lib/pki.sh): client auth only,
                // but server auth then client auth (Vault 2.2.2's order) for
                // the node roles with server_flag=true.
                opts: match (mount, rest) {
                    (
                        MOUNT_NODE,
                        "sign/node-worker" | "sign/node-cluster" | "sign/node-nodeadm",
                    ) => LeafOpts {
                        eku: Some(vec![EKU_SERVER.to_vec(), EKU_CLIENT.to_vec()]),
                        ..LeafOpts::default()
                    },
                    _ => LeafOpts::default(),
                },
                signer: None,
            };
            if let Some(l) = lie {
                l(&mut tmpl);
            }
            let (issuer, signer) = match &tmpl.signer {
                Some((subj, k)) => (subj.clone(), k),
                None => (ca.subject.clone(), &ca.key),
            };
            let dns: Vec<&str> = tmpl.dns.iter().map(String::as_str).collect();
            let der = cert_with(
                &CertSpec {
                    serial: next_serial(),
                    issuer: &issuer,
                    subject: &name(cn),
                    not_before: tmpl.not_before,
                    not_after: tmpl.not_after,
                    spki: &key_der,
                    ca: false,
                    dns: &dns,
                },
                signer,
                &tmpl.opts,
            );
            let s = self.add(mount, &der, false);
            let mut data = json!({
                "certificate": pem("CERTIFICATE", &der),
                "issuing_ca": pem("CERTIFICATE", &ca.der),
                "ca_chain": [pem("CERTIFICATE", &ca.der), pem("CERTIFICATE", &self.root.der)],
                "serial_number": s,
            });
            match lie_serial.as_deref() {
                Some("-") => {
                    data.as_object_mut().unwrap().remove("serial_number");
                }
                Some(x) => data["serial_number"] = json!(x),
                None => {}
            }
            return jbody(200, json!({ "data": data }));
        }
        if rest == "certs" && method == "LIST" {
            let keys = st.order.get(mount).cloned().unwrap_or_default();
            return jbody(200, json!({"data": {"keys": keys}}));
        }
        if rest == "cert/ca" && method == "GET" {
            return jbody(
                200,
                json!({"data": {"certificate": pem("CERTIFICATE", &ca.der)}}),
            );
        }
        if let Some(s) = rest.strip_prefix("cert/").filter(|_| method == "GET") {
            if !st.lookup_delay.is_zero() {
                let d = st.lookup_delay;
                drop(st);
                std::thread::sleep(d);
                st = self.st.lock().unwrap();
            }
            return match st.certs[mount].get(s) {
                None => jbody(404, json!({"errors": []})),
                Some(ic) if ic.unreadable => jbody(500, json!({"errors": ["internal error"]})),
                Some(ic) => jbody(
                    200,
                    json!({"data": {
                        "certificate": pem("CERTIFICATE", &ic.der),
                        "revocation_time": if ic.revoked { 1767225600 } else { 0 },
                    }}),
                ),
            };
        }
        if rest == "revoke" && (method == "PUT" || method == "POST") {
            if !st.revoke_delay.is_zero() {
                let d = st.revoke_delay;
                drop(st);
                std::thread::sleep(d);
                st = self.st.lock().unwrap();
            }
            let b: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let s = b["serial_number"].as_str().unwrap_or("").to_string();
            return match st.certs.get_mut(mount).unwrap().get_mut(&s) {
                None => jbody(400, json!({"errors": ["no such serial"]})),
                // Vault 2.2.2 refuses to revoke a certificate expired by its
                // clock: no data, one warning, not revoked (TestLiveCertVault).
                Some(ic)
                    if enroll::gocompat::x509::parse_certificate(&ic.der)
                        .map(|c| {
                            c.not_after
                                .before(enroll::gocompat::gotime::Time::from_system_time(now()))
                        })
                        .unwrap_or(false) =>
                {
                    jbody(
                        200,
                        json!({"data": null, "warnings": [format!(
                            "certificate with serial {s} already expired; refusing to add to CRL"
                        )]}),
                    )
                }
                Some(ic) => {
                    ic.revoked = true;
                    // Vault 2.2.2's answer (TestLiveCertVault).
                    jbody(
                        200,
                        json!({"data": {
                            "revocation_time": 1767225600,
                            "revocation_time_rfc3339": "2026-01-01T00:00:00Z",
                            "state": "revoked",
                        }}),
                    )
                }
            };
        }
        if rest == "crl/rotate" && method == "GET" {
            if st.fail_rotate {
                return jbody(500, json!({"errors": ["rotate failed"]}));
            }
            return jbody(200, json!({"data": {"success": true}}));
        }
        jbody(404, json!({"errors": []}))
    }
}

struct PkiHandler(Arc<FakePki>);

impl Handler for PkiHandler {
    fn serve<'a, 'c: 'a>(&'a self, req: &'a Request, body: &'a mut Body<'c>) -> HandlerFuture<'a> {
        Box::pin(async move {
            let (b, _) = gserver::read_all(&mut *body).await;
            let method = String::from_utf8_lossy(&req.method).into_owned();
            let path = String::from_utf8_lossy(&req.url.path).into_owned();
            let query = String::from_utf8_lossy(&req.url.raw_query).into_owned();
            let pki = self.0.clone();
            let (status, out) =
                tokio::task::spawn_blocking(move || pki.answer(&method, &path, &query, &b))
                    .await
                    .unwrap();
            let mut header = Header::new();
            header.set(b"Content-Type", b"application/json");
            Answer {
                status,
                header,
                body: AnswerBody::Plain(out),
            }
            .into()
        })
    }
}

// ---------------------------------------------------------------- node bearer proof

/// A node route's proof for a direct call of `check_node_request` /
/// `sign_node_cert` / `revoke_node_cert`: made the only way there is, by
/// `node_authorized` over a request carrying the invites' bearer
/// (`nodeadm` false) or nodeadm's (true).
pub fn node_proof(nodeadm: bool) -> enroll::certapi::Authorized<enroll::certapi::NodeBearer> {
    const API: &[u8] = b"proof-api-secret-0123456789abcdef";
    const NODEADM: &[u8] = b"proof-nodeadm-secret-0123456789abcdef";
    let mut header = Header::new();
    let mut bearer = b"Bearer ".to_vec();
    bearer.extend_from_slice(if nodeadm { NODEADM } else { API });
    header.set(b"Authorization", &bearer);
    let req = Request {
        method: b"POST".to_vec(),
        request_uri: b"/internal/nodes/sign".to_vec(),
        url: enroll::gocompat::url::parse(b"/internal/nodes/sign").unwrap(),
        proto: b"HTTP/1.1".to_vec(),
        proto_major: 1,
        proto_minor: 1,
        header,
        host: b"enroll.example.org".to_vec(),
        content_length: 0,
        transfer_encoding: Vec::new(),
        close: false,
        trailer: None,
        remote_addr: "127.0.0.1:1".into(),
        ctx: enroll::gocompat::http::server::Ctx::new(),
    };
    let Ok(p) = enroll::certapi::node_authorized(&req, API, NODEADM) else {
        panic!("node_authorized refused the test bearer");
    };
    assert_eq!(p.is_nodeadm(), nodeadm, "the proof's bearer");
    p
}
