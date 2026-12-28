//! The agent scrape's TLS client: Go's `AgentGatherer.tlsConfig`
//! (`tls.LoadX509KeyPair`, the node CA pool, `MinVersion: TLS13`) and
//! `crypto/tls`'s client as the scrape's Transport drives it, on rustls
//! 0.23 with ring (TLS 1.3 only, no session resumption, no ALPN, SNI
//! `<id>.node.portcullis.internal`).
//!
//! - The server certificate: [`super::x509`]'s gate (Go's `Verify`, or
//!   stricter) on the one chain it builds, then webpki on exactly that
//!   chain (signatures, and its own name and constraint checks): both
//!   must accept.
//! - The client certificate: Go's `getClientCertificate` (sent when the
//!   server names no CA, or when a certificate of the chain was issued by
//!   a CA it names).
//! - The connection's end: Go's `tls.Conn.Read` gives `io.EOF` when the
//!   server closes TCP at a record boundary without close_notify (a
//!   close-delimited body ends there), an error inside a record. rustls
//!   calls both an error, so [`TlsStream`] tracks the record framing and
//!   never tells rustls about the TCP end.
//!
//! Files are read on every gather (key material stays in memory only; no
//! path or byte of it reaches a log).

use std::io::{Read, Write};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer, ServerName, UnixTime,
};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::x509;
use crate::goport::http1::Source;
use crate::goport::pkcs8;

/// Go's texts of `tlsConfig`'s failures (never logged: Gather drops them).
pub const ERR_CERT: &str = "link: the link.control certificate is unreadable";
pub const ERR_CA_READ: &str = "link: the node CA is unreadable";
pub const ERR_CA_EMPTY: &str = "link: the node CA holds no certificate";

/// A byte stream to an agent (the link stack's TCP connection).
pub trait Conn: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Conn for T {}

/// rustls' ring provider (the plan's ring, no aws-lc-rs): X25519, P-256,
/// P-384 key exchange; deprecated upstream only for its missing ML-KEM
/// group (Go offers X25519MLKEM768: a server offering only ML-KEM is the
/// `agent-tls-groups` deny-side class).
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Go `pem.Decode` over `data`: every block.
fn pem_blocks(mut data: &[u8]) -> Vec<gocompat::pem::Block> {
    let mut out = Vec::new();
    while let Some((b, rest)) = gocompat::pem::decode(data) {
        out.push(b);
        data = rest;
    }
    out
}

/// Go `parsePrivateKey` (PKCS#1, then PKCS#8, then SEC1) for the keys
/// this client signs with: ECDSA P-256 / P-384 and Ed25519 that Go's
/// parsers accept (an RSA or P-521 key: refused, deny side).
fn load_key(der: &[u8]) -> Option<Arc<dyn rustls::sign::SigningKey>> {
    let p = pkcs8::parse(der);
    // The DER copy rustls parses is zeroed once it has (PORTING "Key file").
    let key = Zeroizing::new(match p {
        pkcs8::Parsed::P256(_) | pkcs8::Parsed::OtherKey => {
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec()))
        }
        pkcs8::Parsed::Invalid => match pkcs8::parse_sec1(der) {
            pkcs8::Parsed::P256(_) | pkcs8::Parsed::OtherKey => {
                PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der.to_vec()))
            }
            pkcs8::Parsed::Invalid => return None,
        },
    });
    let k = rustls::crypto::ring::sign::any_supported_type(&key).ok()?;
    drop(key);
    // pkcs8's OtherKey covers RSA envelopes whose PKCS#1 Go may refuse.
    (k.algorithm() != rustls::SignatureAlgorithm::RSA).then_some(k)
}

/// Go `tls.LoadX509KeyPair(certFile, keyFile)`: the chain and key, or
/// None (Go: an error) — or a refusal where Go would load (module doc).
fn load_key_pair(cert_file: &Path, key_file: &Path) -> Option<(Arc<CertifiedKey>, Vec<Vec<u8>>)> {
    let cert_pem = Zeroizing::new(std::fs::read(cert_file).ok()?);
    let key_pem = Zeroizing::new(std::fs::read(key_file).ok()?);
    let chain: Vec<Vec<u8>> = pem_blocks(&cert_pem)
        .into_iter()
        .filter(|b| b.type_ == b"CERTIFICATE")
        .map(|b| b.bytes)
        .collect();
    let leaf_der = chain.first()?;
    let leaf = x509::parse(leaf_der)?;
    // Every block's bytes are zeroed when dropped, the chosen key's and
    // the others' (a key file may hold more than one key).
    let mut key_der: Option<Zeroizing<Vec<u8>>> = None;
    for b in pem_blocks(&key_pem) {
        let bytes = Zeroizing::new(b.bytes);
        if key_der.is_none() && (b.type_ == b"PRIVATE KEY" || b.type_.ends_with(b" PRIVATE KEY")) {
            key_der = Some(bytes);
        }
    }
    let key = load_key(&key_der?)?;
    // The public keys match (Go compares N/E, X/Y or the Ed25519 bytes).
    let spki = key.public_key()?;
    let (kind, public) = x509::spki_key(spki.as_ref())?;
    if kind != leaf.key || public != leaf.public_key {
        return None;
    }
    let issuers = chain
        .iter()
        .map(|d| x509::parse(d).map(|c| c.issuer.to_vec()))
        .collect::<Vec<_>>();
    let ders: Vec<CertificateDer<'static>> = chain
        .iter()
        .map(|d| CertificateDer::from(d.clone()))
        .collect();
    let ck = CertifiedKey::new(ders, key);
    ck.keys_match().ok()?;
    // Go parses the chain's other certificates only when a server names
    // CAs (SupportsCertificate); None = unparsable.
    let issuers = issuers.into_iter().map(|o| o.unwrap_or_default()).collect();
    Some((Arc::new(ck), issuers))
}

/// Go `CertPool.AppendCertsFromPEM`: the CERTIFICATE blocks without
/// headers that parse (deduplicated).
fn load_anchors(pem: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for b in pem_blocks(pem) {
        if b.type_ != b"CERTIFICATE" || !b.headers.is_empty() {
            continue;
        }
        if x509::parse(&b.bytes).is_none() || out.contains(&b.bytes) {
            continue;
        }
        out.push(b.bytes);
    }
    out
}

/// `AgentGatherer.tlsConfig()`: the client configuration, or Go's text.
pub fn load(
    cert_file: &Path,
    key_file: &Path,
    ca_file: &Path,
) -> Result<Arc<ClientConfig>, &'static str> {
    let (ck, issuers) = load_key_pair(cert_file, key_file).ok_or(ERR_CERT)?;
    let ca = std::fs::read(ca_file).map_err(|_| ERR_CA_READ)?;
    let anchors = load_anchors(&ca);
    if anchors.is_empty() {
        return Err(ERR_CA_EMPTY);
    }
    let prov = provider();
    let verifier = Arc::new(GoVerifier {
        anchors,
        algs: prov.signature_verification_algorithms,
    });
    let resolver = Arc::new(GoClientCert { key: ck, issuers });
    let mut cfg = ClientConfig::builder_with_provider(prov)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| ERR_CERT)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(resolver);
    cfg.resumption = Resumption::disabled();
    cfg.enable_sni = true;
    cfg.alpn_protocols = Vec::new();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct GoVerifier {
    anchors: Vec<Vec<u8>>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

fn refused() -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
}

impl ServerCertVerifier for GoVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ServerName::DnsName(host) = server_name else {
            return Err(refused());
        };
        let mut sent = Vec::with_capacity(intermediates.len().saturating_add(1));
        for d in std::iter::once(end_entity).chain(intermediates.iter()) {
            sent.push(x509::parse(d.as_ref()).ok_or_else(refused)?);
        }
        let anchors: Vec<x509::Cert<'_>> =
            self.anchors.iter().filter_map(|d| x509::parse(d)).collect();
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX))
            .map_err(|_| refused())?;
        let (inters, anchor) =
            x509::chain(&sent, &anchors, host.as_ref(), now_ns).ok_or_else(refused)?;
        let root = anchors.get(anchor).ok_or_else(refused)?;
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(root.der.to_vec()))
            .map_err(|_| refused())?;
        let inters: Vec<CertificateDer<'_>> =
            inters.iter().map(|d| CertificateDer::from(*d)).collect();
        let parsed = ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &roots,
            &inters,
            now,
            self.algs.all,
        )?;
        rustls::client::verify_server_name(&parsed, server_name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Go `getClientCertificate` with one configured certificate.
#[derive(Debug)]
struct GoClientCert {
    key: Arc<CertifiedKey>,
    /// Each chain certificate's raw issuer (empty: unparsable).
    issuers: Vec<Vec<u8>>,
}

impl ResolvesClientCert for GoClientCert {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if root_hint_subjects.is_empty() {
            return Some(self.key.clone());
        }
        for iss in &self.issuers {
            if iss.is_empty() {
                // Go: "failed to parse certificate #j": not supported.
                return None;
            }
            if root_hint_subjects.contains(&iss.as_slice()) {
                return Some(self.key.clone());
            }
        }
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The server's TLS record framing: whether the bytes so far end at a
/// record boundary.
#[derive(Default)]
struct Records {
    hdr: [u8; 5],
    hdr_len: usize,
    body_left: usize,
}

impl Records {
    fn feed(&mut self, mut b: &[u8]) {
        while !b.is_empty() {
            if self.body_left > 0 {
                let n = self.body_left.min(b.len());
                self.body_left = self.body_left.saturating_sub(n);
                b = b.get(n..).unwrap_or_default();
                continue;
            }
            let need = 5usize.saturating_sub(self.hdr_len);
            let n = need.min(b.len());
            if let (Some(dst), Some(src)) = (
                self.hdr
                    .get_mut(self.hdr_len..self.hdr_len.saturating_add(n)),
                b.get(..n),
            ) {
                dst.copy_from_slice(src);
            }
            self.hdr_len = self.hdr_len.saturating_add(n);
            b = b.get(n..).unwrap_or_default();
            if self.hdr_len == 5 {
                let [_, _, _, hi, lo] = self.hdr;
                self.body_left = usize::from(u16::from_be_bytes([hi, lo]));
                self.hdr_len = 0;
            }
        }
    }

    fn at_boundary(&self) -> bool {
        self.hdr_len == 0 && self.body_left == 0
    }
}

/// A TLS 1.3 client connection over a [`Conn`].
pub struct TlsStream {
    io: Box<dyn Conn>,
    conn: ClientConnection,
    rec: Records,
    raw: Vec<u8>,
    raw_pos: usize,
    eof: bool,
}

fn io_err(e: std::io::Error) -> String {
    e.to_string()
}

impl TlsStream {
    /// The handshake (Go `tls.Conn.HandshakeContext`).
    pub async fn connect(
        io: Box<dyn Conn>,
        cfg: Arc<ClientConfig>,
        name: &str,
    ) -> Result<TlsStream, String> {
        let sn = ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
        let conn = ClientConnection::new(cfg, sn).map_err(|e| e.to_string())?;
        let mut s = TlsStream {
            io,
            conn,
            rec: Records::default(),
            raw: Vec::new(),
            raw_pos: 0,
            eof: false,
        };
        while s.conn.is_handshaking() {
            s.flush().await?;
            if !s.conn.is_handshaking() {
                break;
            }
            if s.conn.wants_read() && !s.feed().await? {
                return Err("EOF during the handshake".to_string());
            }
        }
        s.flush().await?;
        Ok(s)
    }

    async fn flush(&mut self) -> Result<(), String> {
        while self.conn.wants_write() {
            let mut out = Vec::new();
            self.conn.write_tls(&mut out).map_err(io_err)?;
            self.io.write_all(&out).await.map_err(io_err)?;
        }
        self.io.flush().await.map_err(io_err)
    }

    /// Hands rustls more of the server's bytes: false at the TCP end.
    async fn feed(&mut self) -> Result<bool, String> {
        if self.raw_pos >= self.raw.len() {
            if self.eof {
                return Ok(false);
            }
            let mut b = vec![0u8; 18 * 1024];
            let n = self.io.read(&mut b).await.map_err(io_err)?;
            if n == 0 {
                self.eof = true;
                return Ok(false);
            }
            b.truncate(n);
            self.rec.feed(&b);
            self.raw = b;
            self.raw_pos = 0;
        }
        let mut rest = self.raw.get(self.raw_pos..).unwrap_or_default();
        let before = rest.len();
        self.conn.read_tls(&mut rest).map_err(io_err)?;
        let used = before.saturating_sub(rest.len());
        self.raw_pos = self.raw_pos.saturating_add(used);
        if let Err(e) = self.conn.process_new_packets() {
            // The alert rustls queued goes out first, as Go's does.
            let _ = self.flush().await;
            return Err(e.to_string());
        }
        Ok(true)
    }

    /// `tls.Conn.Write` of the whole request.
    pub async fn write_all(&mut self, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            let n = self.conn.writer().write(data).map_err(io_err)?;
            if n == 0 {
                return Err("TLS write refused".to_string());
            }
            data = data.get(n..).unwrap_or_default();
            self.flush().await?;
        }
        self.flush().await
    }

    async fn read_plain(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        loop {
            match self.conn.reader().read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(io_err(e)),
            }
            if !self.feed().await? {
                // The TCP end: io.EOF at a record boundary (Go), else an
                // error.
                return if self.rec.at_boundary() {
                    Ok(0)
                } else {
                    Err("unexpected EOF inside a TLS record".to_string())
                };
            }
            // Key updates and alerts rustls answers.
            self.flush().await?;
        }
    }
}

impl Source for TlsStream {
    fn read<'a>(
        &'a mut self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<usize, String>> + Send + 'a>> {
        Box::pin(self.read_plain(buf))
    }
}
