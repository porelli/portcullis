//! The agent metrics (Task 16): `goport::expfmt` (common's TextParser),
//! `goport::http1` (Go Transport's response reading, identity bodies only) and
//! `link::agent` (AgentGatherer, its TLS client), against the Go oracle
//! vectors `expfmt_parse.json`, `agent_tls.json` and `agent_gather.json`
//! (wg/internal/link/oracle_test.go).
//!
//! A difference from Go is allowed only where Rust is stricter and the
//! case is pinned in `tests/vectors/accepted/` (`agent_*.json`,
//! `expfmt_*.json`); a looser answer always fails.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::arithmetic_side_effects,
    clippy::string_slice
)]

#[path = "support/vectors.rs"]
mod vector_files;

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{Acceptor, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig, ServerConnection,
    SignatureAlgorithm, SignatureScheme,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wg::gocompat::base64;
use wg::gocompat::http::Header;
use wg::gocompat::strconv::quote;
use wg::goport::expfmt;
use wg::goport::http1::{self, BufReader, SliceSource};
use wg::goport::prom::{self, Family, Gatherer, Gatherers, GaugeVec, Registry, Value as PValue};
use wg::governor::{Config as GovConfig, Governor, Role};
use wg::link::agent::gather::ScrapeGate;
use wg::link::agent::{self, AgentGatherer, AgentLink, Conn, DialFuture};
use wg::linkdoc::{self, Doc};

// ------------------------------------------------------------------ files

fn vectors(name: &str) -> Value {
    serde_json::from_slice(&vector_files::bytes(name)).unwrap()
}

/// Every pinned case of the accepted files `files` (each named whole,
/// `accepted/<file>`, so `vectors_manifest.rs` finds the pins a test
/// reads): case name → the pinned case.
fn pins(files: &[&str]) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    for &n in files {
        assert!(n.starts_with("accepted/"), "{n}");
        let v: Value = serde_json::from_slice(&vector_files::bytes(n)).unwrap();
        for c in v["cases"].as_array().unwrap() {
            let name = c["name"].as_str().unwrap().to_string();
            assert!(
                out.insert(name.clone(), c.clone()).is_none(),
                "{n}: {name} pinned twice"
            );
        }
    }
    out
}

fn b64(s: &str) -> Vec<u8> {
    base64::std_decode(s.as_bytes()).unwrap()
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn input_of(c: &Value) -> Vec<u8> {
    if let Some(s) = c.get("in_b64").and_then(Value::as_str) {
        b64(s)
    } else {
        c.get("in")
            .and_then(Value::as_str)
            .unwrap_or("")
            .as_bytes()
            .to_vec()
    }
}

// ----------------------------------------------------------------- expfmt

fn fb(v: Option<f64>) -> String {
    v.map_or("-".to_string(), |f| format!("{:016x}", f.to_bits()))
}

fn ub(v: Option<u64>) -> String {
    v.map_or("-".to_string(), |u| u.to_string())
}

/// The oracle's canonFams.
fn canon(fams: &BTreeMap<String, Family>) -> String {
    let mut b = String::new();
    for (n, f) in fams {
        let help = f.help.as_deref().map_or("-".to_string(), quote);
        b.push_str(&format!("F {} {} {}\n", quote(n), f.typ.name(), help));
        for m in &f.metric {
            b.push('M');
            for lp in &m.label {
                b.push_str(&format!(" {}={}", quote(&lp.name), quote(&lp.value)));
            }
            b.push_str(" |");
            match &m.value {
                PValue::Counter { value, .. } => b.push_str(&format!(" c={}", fb(*value))),
                PValue::Gauge { value } => b.push_str(&format!(" g={}", fb(*value))),
                PValue::Untyped { value } => b.push_str(&format!(" u={}", fb(*value))),
                PValue::Summary {
                    sample_count,
                    sample_sum,
                    quantile,
                } => {
                    b.push_str(&format!(
                        " s cnt={} sum={} q=",
                        ub(*sample_count),
                        fb(*sample_sum)
                    ));
                    for q in quantile {
                        b.push_str(&format!("({},{})", fb(q.quantile), fb(q.value)));
                    }
                }
                PValue::Histogram {
                    sample_count,
                    sample_count_float,
                    sample_sum,
                    bucket,
                } => {
                    b.push_str(&format!(
                        " h cnt={} cntf={} sum={} b=",
                        ub(*sample_count),
                        fb(*sample_count_float),
                        fb(*sample_sum)
                    ));
                    for k in bucket {
                        b.push_str(&format!(
                            "({},{},{})",
                            fb(k.upper_bound),
                            ub(k.cumulative_count),
                            fb(k.cumulative_count_float)
                        ));
                    }
                }
            }
            if let Some(ts) = m.timestamp_ms {
                b.push_str(&format!(" ts={ts}"));
            }
            b.push('\n');
        }
    }
    b
}

#[test]
fn expfmt_parse_vectors() {
    let v = vectors("expfmt_parse");
    let pinned = pins(&["accepted/expfmt_help_not_utf8"]);
    let mut seen = 0;
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let want = c["out"].as_str().unwrap();
        let got = match expfmt::parse_text(&input_of(c)) {
            Ok(f) => canon(&f),
            Err(e) if e == expfmt::PANIC => "P".to_string(),
            Err(e) => format!("E {e}"),
        };
        if got == want {
            assert!(!pinned.contains_key(name), "{name}: pinned but equal to Go");
            continue;
        }
        let p = pinned
            .get(name)
            .unwrap_or_else(|| panic!("{name}: Rust {got:?}\n   Go {want:?}"));
        // Rust refuses where Go answers (stricter), with the pinned text.
        assert_eq!(p["go"].as_str().unwrap(), want, "{name}: pin's Go answer");
        assert_eq!(
            p["rust"].as_str().unwrap(),
            got,
            "{name}: pin's Rust answer"
        );
        assert!(
            got.starts_with("E "),
            "{name}: a pinned Rust answer must be a refusal"
        );
        seen += 1;
    }
    assert_eq!(seen, pinned.len(), "a pinned expfmt case is stale");
}

// ---------------------------------------------------------------- framing

async fn agent_body(resp: &[u8], chunk: usize) -> Result<Vec<u8>, String> {
    let mut br = BufReader::new(SliceSource::new(resp.to_vec(), chunk));
    http1::read_agent_body(&mut br, agent::MAX_AGENT_BODY).await
}

#[tokio::test]
async fn agent_response_framing_vectors() {
    let v = vectors("agent_gather");
    // No framing case is pinned (the head cap's pins are gather cases).
    let pinned = pins(&[]);
    let mut seen = 0;
    for (i, c) in v["framing"].as_array().unwrap().iter().enumerate() {
        let input = input_of(c);
        let want = c["out"].as_str().unwrap();
        let mut outs = Vec::new();
        for chunk in [usize::MAX, 1, 7, 4096] {
            let got = match agent_body(&input, chunk).await {
                Ok(b) => format!("ok {}", sha_hex(&b)),
                Err(_) => "fail".to_string(),
            };
            outs.push(got);
        }
        assert!(
            outs.iter().all(|o| *o == outs[0]),
            "framing {i}: depends on read sizes: {outs:?}"
        );
        let name = format!("framing {i}");
        if outs[0] != want {
            assert!(
                pinned.contains_key(&name),
                "{name}: Rust {} Go {want}",
                outs[0]
            );
            assert_eq!(outs[0], "fail", "{name}: a pinned answer must be a refusal");
            seen += 1;
        }
    }
    assert_eq!(
        seen,
        pinned
            .iter()
            .filter(|(k, _)| k.starts_with("framing "))
            .count()
    );
}

// ------------------------------------------- linear time on big inputs

/// A generous wall bound for a debug build on a loaded runner; the
/// quadratic paths these replace took minutes to hours on such inputs,
/// so 20 s still catches them while parallel tests load the runner.
const LINEAR_BOUND: Duration = Duration::from_secs(20);

fn timed<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let t = std::time::Instant::now();
    let v = f();
    let took = t.elapsed();
    assert!(took < LINEAR_BOUND, "{what}: {took:?}");
    v
}

/// One series holding as many labels as a 4 MiB body fits: the parse is
/// linear (Go's duplicate check is quadratic), with and without the
/// agent's label cap.
#[test]
fn many_labels_parse_in_linear_time() {
    let mut body = b"portcullis_agent_x{".to_vec();
    let mut i = 0usize;
    while body.len() < agent::MAX_AGENT_BODY - 64 {
        body.extend_from_slice(format!("l{i}=\"\",").as_bytes());
        i += 1;
    }
    body.extend_from_slice(b"z=\"\"} 1\n");
    assert!(body.len() <= agent::MAX_AGENT_BODY);
    let fams = timed("unlimited parse", || expfmt::parse_text(&body)).unwrap();
    assert_eq!(fams["portcullis_agent_x"].metric[0].label.len(), i + 1);
    let err = timed("agent parse", || agent::gather::parse_agent(&body)).unwrap_err();
    assert_eq!(err, expfmt::TOO_MANY_LABELS);
    // A repeated name late in the list is found at once.
    let mut dup = body[..body.len() - 8].to_vec();
    dup.extend_from_slice(b"l7=\"\"} 1\n");
    let err = timed("duplicate", || expfmt::parse_text(&dup)).unwrap_err();
    assert!(err.contains("duplicate label names"), "{err}");
}

/// The label cap: 128 pairs pass, 129 are refused (`quantile` / `le`
/// aren't counted).
#[test]
fn agent_label_cap_128() {
    let line = |n: usize, extra: &str| {
        let ls: Vec<String> = (0..n).map(|i| format!("l{i}=\"v\"")).collect();
        format!("portcullis_agent_l{{{}{extra}}} 1\n", ls.join(","))
    };
    assert_eq!(agent::MAX_AGENT_LABELS, 128);
    // The cases of accepted/agent_labels_128.json (C-I1).
    let pin: Value =
        serde_json::from_slice(&vector_files::bytes("accepted/agent_labels_128")).unwrap();
    assert_eq!(pin["class"], "agent-labels-128");
    let mut n = 0;
    for key in ["cases", "not_refused"] {
        for c in pin[key].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let mut body = line(
                c["labels"].as_u64().unwrap() as usize,
                c["extra"].as_str().unwrap(),
            );
            if let Some(t) = c.get("type").and_then(Value::as_str) {
                body = format!("# TYPE portcullis_agent_l {t}\n{body}");
            }
            // Go has no cap: the unlimited parse reads every case.
            assert_eq!(c["go"]["outcome"], "ok", "{name}");
            assert!(expfmt::parse_text(body.as_bytes()).is_ok(), "{name}");
            let got = agent::gather::parse_agent(body.as_bytes());
            match c["rust"]["outcome"].as_str().unwrap() {
                "ok" => assert!(got.is_ok(), "{name}: {got:?}"),
                "refused" => {
                    assert_eq!(c["rust"]["error"], "too_many_labels", "{name}");
                    assert_eq!(got.unwrap_err(), expfmt::TOO_MANY_LABELS, "{name}");
                }
                o => panic!("{name}: {o}"),
            }
            assert_eq!(key == "cases", c["rust"]["outcome"] == "refused", "{name}");
            n += 1;
        }
    }
    assert_eq!(n, 4);
}

/// `agent-label-pairs` (accepted/agent_label_pairs.json, final review 2
/// A-M1): more than MAX_AGENT_LABEL_PAIRS label pairs over the body's
/// series refuse the scrape; Go parses them.
#[test]
fn agent_label_pair_cap() {
    assert_eq!(agent::MAX_AGENT_LABEL_PAIRS, 131072);
    let body = |series: usize, labels: usize| {
        let mut b = String::new();
        for s in 0..series {
            let mut ls = vec![format!("l0=\"{s}\"")];
            ls.extend((1..labels).map(|i| format!("l{i}=\"v\"")));
            b.push_str(&format!("portcullis_agent_p{{{}}} 1\n", ls.join(",")));
        }
        b
    };
    let pin: Value =
        serde_json::from_slice(&vector_files::bytes("accepted/agent_label_pairs")).unwrap();
    assert_eq!(pin["class"], "agent-label-pairs");
    let mut n = 0;
    for key in ["cases", "not_refused"] {
        for c in pin[key].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let b = body(
                c["series"].as_u64().unwrap() as usize,
                c["labels"].as_u64().unwrap() as usize,
            );
            assert!(
                b.len() <= agent::MAX_AGENT_BODY,
                "{name}: {} bytes",
                b.len()
            );
            assert_eq!(c["go"]["outcome"], "ok", "{name}");
            assert!(expfmt::parse_text(b.as_bytes()).is_ok(), "{name}");
            let got = agent::gather::parse_agent(b.as_bytes());
            match c["rust"]["outcome"].as_str().unwrap() {
                "ok" => assert!(got.is_ok(), "{name}: {:?}", got.err()),
                "refused" => {
                    assert_eq!(c["rust"]["error"], "too_many_label_pairs", "{name}");
                    assert_eq!(got.unwrap_err(), expfmt::TOO_MANY_LABEL_PAIRS, "{name}");
                }
                o => panic!("{name}: {o}"),
            }
            assert_eq!(key == "cases", c["rust"]["outcome"] == "refused", "{name}");
            n += 1;
        }
    }
    assert_eq!(n, 4);
    // A summary's lines reusing one series add no pairs.
    let mut s = String::from("# TYPE q summary\n");
    for _ in 0..140_000 {
        s.push_str("q{k=\"1\",quantile=\"1\"} 1\n");
    }
    assert!(s.len() <= agent::MAX_AGENT_BODY);
    assert!(agent::gather::parse_agent(s.as_bytes()).is_ok());
}

/// The caps stop the parse as soon as they are passed, with Go's
/// outcome: within them the answer is the unlimited parse's.
#[test]
fn caps_checked_while_parsing() {
    let series = |n: usize| {
        (0..n)
            .map(|i| format!("portcullis_agent_s{{i=\"{i}\"}} 1\n"))
            .collect::<String>()
    };
    assert!(agent::gather::parse_agent(series(20000).as_bytes()).is_ok());
    assert_eq!(
        agent::gather::parse_agent(series(20001).as_bytes()).unwrap_err(),
        expfmt::TOO_MANY_METRICS
    );
    let fams = |n: usize| {
        (0..n)
            .map(|i| format!("portcullis_agent_f{i} 1\n"))
            .collect::<String>()
    };
    assert!(agent::gather::parse_agent(fams(2000).as_bytes()).is_ok());
    assert_eq!(
        agent::gather::parse_agent(fams(2001).as_bytes()).unwrap_err(),
        expfmt::TOO_MANY_METRICS
    );
    // Families without a series don't count (Go drops them).
    let mut empty: String = (0..5000)
        .map(|i| format!("# TYPE portcullis_agent_e{i} gauge\n"))
        .collect();
    empty.push_str(&fams(2000));
    let got = agent::gather::parse_agent(empty.as_bytes()).unwrap();
    assert_eq!(got.len(), 2000);
    // Summary lines that reuse a series' labels aren't new series.
    let mut s = "# TYPE portcullis_agent_q summary\n".to_string();
    for _ in 0..30000 {
        s.push_str(
            "portcullis_agent_q{k=\"1\",quantile=\"0.5\"} 1\nportcullis_agent_q_count{k=\"1\"} 3\n",
        );
    }
    let got = agent::gather::parse_agent(s.as_bytes()).unwrap();
    assert_eq!(got["portcullis_agent_q"].metric.len(), 1);
    assert_eq!(expfmt::parse_text(s.as_bytes()).unwrap(), got);
    // A 4 MiB body of one-series lines is refused at series 20001, quickly.
    let mut big = Vec::new();
    while big.len() < agent::MAX_AGENT_BODY - 4 {
        big.extend_from_slice(b"a 1\n");
    }
    let err = timed("4 MiB of series", || agent::gather::parse_agent(&big)).unwrap_err();
    assert_eq!(err, expfmt::TOO_MANY_METRICS);
}

/// A 1 MiB response head of distinct header fields reads in linear time
/// (the fields are indexed by key; a linear search was quadratic).
#[tokio::test]
async fn big_head_reads_in_linear_time() {
    let mut resp = b"HTTP/1.1 200 OK\r\n".to_vec();
    let mut i = 0usize;
    while resp.len() < (1 << 20) - 64 {
        resp.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
        i += 1;
    }
    resp.extend_from_slice(b"Content-Length: 22\r\n\r\nportcullis_agent_up 1\n");
    assert!(i > 50_000);
    let t = std::time::Instant::now();
    let body = agent_body(&resp, 4096).await.unwrap();
    assert!(t.elapsed() < LINEAR_BOUND, "{:?}", t.elapsed());
    assert_eq!(body, b"portcullis_agent_up 1\n");
    // The same key many times: one entry, every value kept.
    let mut same = b"HTTP/1.1 200 OK\r\n".to_vec();
    while same.len() < (1 << 20) - 64 {
        same.extend_from_slice(b"X-A: v\r\n");
    }
    same.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    let t = std::time::Instant::now();
    assert_eq!(agent_body(&same, 4096).await.unwrap(), b"");
    assert!(t.elapsed() < LINEAR_BOUND, "{:?}", t.elapsed());
}

/// The indexed header keeps Go's view: canonical keys in arrival order,
/// repeats appended to the first key's values, a deleted key gone with the
/// index still right for the keys after it.
#[tokio::test]
async fn header_index_keeps_arrival_order() {
    let head = b"HTTP/1.1 200 OK\r\nx-b: 1\r\nX-A: 2\r\nTransfer-Encoding: chunked\r\nX-B: 3\r\nx-c: 4\r\nx-a: 5\r\n\r\n0\r\n\r\n";
    let mut br = BufReader::new(SliceSource::new(head.to_vec(), 3));
    let resp = http1::read_response(&mut br, "GET").await.unwrap();
    let keys: Vec<&[u8]> = resp.header.keys().collect();
    assert_eq!(keys, [&b"X-B"[..], b"X-A", b"X-C"]);
    assert_eq!(
        resp.header.values(b"X-B").unwrap(),
        &[b"1".to_vec(), b"3".to_vec()]
    );
    assert_eq!(
        resp.header.values(b"X-A").unwrap(),
        &[b"2".to_vec(), b"5".to_vec()]
    );
    assert_eq!(resp.header.get(b"X-C"), Some(&b"4"[..]));
    assert_eq!(resp.header.get(b"Transfer-Encoding"), None);
    assert_eq!(
        resp.header.get(b"x-b"),
        None,
        "lookups take the canonical key"
    );
}

/// Only an identity body is read (the scrape asks for no compression).
#[tokio::test]
async fn content_encoding_refused() {
    let r = |h: &str| {
        format!("HTTP/1.1 200 OK\r\n{h}Content-Length: 22\r\n\r\nportcullis_agent_up 1\n")
    };
    for ok in [
        "",
        "Content-Encoding: identity\r\n",
        "Content-Encoding:  IDENTITY \r\n",
    ] {
        assert!(agent_body(r(ok).as_bytes(), 4096).await.is_ok(), "{ok:?}");
    }
    for bad in [
        "Content-Encoding: gzip\r\n",
        "Content-Encoding: br\r\n",
        "Content-Encoding: \r\n",
        "Content-Encoding: identity, gzip\r\n",
        "Content-Encoding: identity\r\nContent-Encoding: gzip\r\n",
        "content-encoding: zstd\r\n",
    ] {
        assert!(
            agent_body(r(bad).as_bytes(), 4096).await.is_err(),
            "{bad:?}"
        );
    }
}

// ------------------------------------------------------------ PEM helpers

fn pem_ders(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = pem.as_bytes();
    while let Some((b, r)) = wg::gocompat::pem::decode(rest) {
        out.push(b.bytes);
        rest = r;
    }
    out
}

fn roots_of(pems: &[&str]) -> RootCertStore {
    let mut r = RootCertStore::empty();
    for p in pems {
        for d in pem_ders(p) {
            r.add(CertificateDer::from(d)).unwrap();
        }
    }
    r
}

#[allow(deprecated)]
fn ring() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

// ------------------------------------------------------------ test agents

/// A server key ring can't sign with (P-521, RSA-1024): its signatures are
/// garbage, so a client that gets that far refuses anyway.
#[derive(Debug)]
struct FakeKey(SignatureAlgorithm, SignatureScheme);

#[derive(Debug)]
struct FakeSigner(SignatureScheme);

impl Signer for FakeSigner {
    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])
    }
    fn scheme(&self) -> SignatureScheme {
        self.0
    }
}

impl SigningKey for FakeKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.1)
            .then(|| Box::new(FakeSigner(self.1)) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0
    }
}

fn server_key(pem: &str, kind: &str) -> Arc<dyn SigningKey> {
    let der = pem_ders(pem).remove(0);
    let k = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der));
    match rustls::crypto::ring::sign::any_supported_type(&k) {
        Ok(k) => k,
        Err(_) => match kind {
            "p521" => Arc::new(FakeKey(
                SignatureAlgorithm::ECDSA,
                SignatureScheme::ECDSA_NISTP521_SHA512,
            )),
            _ => Arc::new(FakeKey(
                SignatureAlgorithm::RSA,
                SignatureScheme::RSA_PSS_SHA256,
            )),
        },
    }
}

#[derive(Debug)]
struct OneCert(Arc<CertifiedKey>);

impl ResolvesServerCert for OneCert {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Go's RequireAnyClientCert: any certificate, no CA list.
#[derive(Debug)]
struct AnyClientCert(Vec<SignatureScheme>);

impl ClientCertVerifier for AnyClientCert {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls12".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &ring().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

#[derive(Clone)]
enum Mode {
    /// The response, then close_notify.
    Resp,
    /// The response, then the TCP end without close_notify.
    Eof,
    /// Never answers.
    Hang,
    /// Closes before the handshake.
    Close,
    /// Answers the ClientHello with this fatal alert (a TLS 1.2-only
    /// server: protocol_version; no common group: handshake_failure).
    Alert(u8),
}

#[derive(Default)]
struct Seen {
    request: Vec<u8>,
    sni: Option<String>,
    alpn: Vec<Vec<u8>>,
}

struct TestAgent {
    addr: SocketAddr,
    seen: Arc<Mutex<Seen>>,
}

async fn flush_server(c: &mut ServerConnection, s: &mut TcpStream) -> std::io::Result<()> {
    while c.wants_write() {
        let mut out = Vec::new();
        c.write_tls(&mut out)?;
        s.write_all(&out).await?;
    }
    Ok(())
}

async fn read_into_server(c: &mut ServerConnection, s: &mut TcpStream) -> std::io::Result<bool> {
    let mut b = vec![0u8; 16 * 1024];
    let n = s.read(&mut b).await?;
    if n == 0 {
        return Ok(false);
    }
    let mut rest = &b[..n];
    while !rest.is_empty() {
        c.read_tls(&mut rest)?;
        if let Err(e) = c.process_new_packets() {
            let _ = flush_server(c, s).await;
            return Err(std::io::Error::other(e));
        }
    }
    Ok(true)
}

async fn serve_conn(
    mut s: TcpStream,
    cfg: Arc<ServerConfig>,
    mode: Mode,
    resp: Arc<Vec<u8>>,
    seen: Arc<Mutex<Seen>>,
) -> std::io::Result<()> {
    if matches!(mode, Mode::Close) {
        return Ok(());
    }
    if let Mode::Alert(code) = mode {
        let mut b = vec![0u8; 16 * 1024];
        let _ = s.read(&mut b).await?;
        s.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, code])
            .await?;
        return Ok(());
    }
    let mut acc = Acceptor::default();
    let accepted = loop {
        let mut b = vec![0u8; 16 * 1024];
        let n = s.read(&mut b).await?;
        if n == 0 {
            return Ok(());
        }
        let mut rest = &b[..n];
        while !rest.is_empty() {
            acc.read_tls(&mut rest)?;
        }
        match acc.accept() {
            Ok(Some(a)) => break a,
            Ok(None) => continue,
            Err(_) => return Ok(()),
        }
    };
    {
        let h = accepted.client_hello();
        let mut st = seen.lock().unwrap();
        st.sni = h.server_name().map(str::to_string);
        st.alpn = h
            .alpn()
            .map(|i| i.map(<[u8]>::to_vec).collect())
            .unwrap_or_default();
    }
    let Ok(mut c) = accepted.into_connection(cfg) else {
        return Ok(());
    };
    while c.is_handshaking() {
        flush_server(&mut c, &mut s).await?;
        if c.is_handshaking() && !read_into_server(&mut c, &mut s).await? {
            return Ok(());
        }
    }
    flush_server(&mut c, &mut s).await?;
    // The request head.
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 4096];
        match c.reader().read(&mut b) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                head.extend_from_slice(&b[..n]);
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        if !read_into_server(&mut c, &mut s).await? {
            return Ok(());
        }
        flush_server(&mut c, &mut s).await?;
    }
    seen.lock().unwrap().request = head;
    if matches!(mode, Mode::Hang) {
        tokio::time::sleep(Duration::from_secs(20)).await;
        return Ok(());
    }
    // rustls buffers a bounded amount of plaintext: write and flush in turns.
    let mut rest: &[u8] = &resp;
    while !rest.is_empty() {
        let n = c.writer().write(rest)?;
        rest = &rest[n..];
        flush_server(&mut c, &mut s).await?;
    }
    match mode {
        Mode::Eof => {
            flush_server(&mut c, &mut s).await?;
            s.shutdown().await
        }
        _ => {
            c.send_close_notify();
            flush_server(&mut c, &mut s).await?;
            s.shutdown().await
        }
    }
}

async fn serve_agent(cfg: Arc<ServerConfig>, mode: Mode, resp: Vec<u8>) -> TestAgent {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let resp = Arc::new(resp);
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = ln.accept().await else {
                return;
            };
            let (cfg, mode, resp, seen) = (cfg.clone(), mode.clone(), resp.clone(), s2.clone());
            tokio::spawn(async move {
                let _ = serve_conn(s, cfg, mode, resp, seen).await;
            });
        }
    });
    TestAgent { addr, seen }
}

/// A rustls server: the chain (DER), its key, the groups, client auth.
fn server_config(
    chain: Vec<Vec<u8>>,
    key: Arc<dyn SigningKey>,
    groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
    client_auth: &str,
    node_roots: RootCertStore,
    other_roots: RootCertStore,
) -> Arc<ServerConfig> {
    let mut prov = ring();
    if let Some(g) = groups {
        prov.kx_groups = g;
    }
    let schemes = prov.signature_verification_algorithms.supported_schemes();
    let prov = Arc::new(prov);
    let b = ServerConfig::builder_with_provider(prov.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap();
    let b = match client_auth {
        "verify" => b.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(node_roots), prov.clone())
                .build()
                .unwrap(),
        ),
        "verify_other" => b.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(other_roots), prov.clone())
                .build()
                .unwrap(),
        ),
        "if_given" => b.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(node_roots), prov.clone())
                .allow_unauthenticated()
                .build()
                .unwrap(),
        ),
        "any" => b.with_client_cert_verifier(Arc::new(AnyClientCert(schemes))),
        "none" => b.with_no_client_auth(),
        other => panic!("client_auth {other}"),
    };
    let ders = chain.into_iter().map(CertificateDer::from).collect();
    let mut cfg = b.with_cert_resolver(Arc::new(OneCert(Arc::new(CertifiedKey::new(ders, key)))));
    cfg.alpn_protocols = Vec::new();
    Arc::new(cfg)
}

/// The link: documents and a dial to the test agents by tunnel address.
struct TestLink {
    live: Mutex<Option<Arc<Doc>>>,
    cur: Mutex<Option<Arc<Doc>>>,
    addrs: HashMap<Ipv4Addr, SocketAddr>,
}

impl AgentLink for TestLink {
    fn docs(&self) -> (Option<Arc<Doc>>, Option<Arc<Doc>>) {
        (
            self.live.lock().unwrap().clone(),
            self.cur.lock().unwrap().clone(),
        )
    }
    fn dial(&self, to: SocketAddrV4) -> DialFuture {
        let a = self.addrs.get(to.ip()).copied();
        let port_ok = to.port() == agent::CONTROL_PORT;
        Box::pin(async move {
            let Some(a) = a.filter(|_| port_ok) else {
                return Err("refused".to_string());
            };
            let s = TcpStream::connect(a).await.map_err(|e| e.to_string())?;
            Ok(Box::new(s) as Box<dyn Conn>)
        })
    }
}

fn write_file(dir: &Path, name: &str, s: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, s).unwrap();
    p
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "wg-agent-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// --------------------------------------------------------------- agent_tls

fn rank(o: &str) -> u8 {
    match o {
        "no_config" => 0,
        "fail" => 1,
        "ok" => 2,
        other => panic!("outcome {other}"),
    }
}

fn tls_case_config(v: &Value, c: &Value) -> (Arc<ServerConfig>, Mode) {
    let mut chain: Vec<Vec<u8>> = c["chain"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|p| pem_ders(p.as_str().unwrap()))
        .collect();
    if c.get("garbage_intermediate").and_then(Value::as_bool) == Some(true) {
        chain.push(vec![0x30, 0x03, 0x02, 0x01, 0x01]);
    }
    let kind = c.get("key_kind").and_then(Value::as_str).unwrap_or("p256");
    let key = server_key(c["key"].as_str().unwrap(), kind);
    let ca = v["ca"].as_str().unwrap();
    let mut node = vec![ca];
    // Go adds the intermediate to the node pool when the case has its own
    // client certificate (it may be issued by the intermediate).
    let inter;
    if c.get("client_cert").is_some() {
        inter = v["intermediate"].as_str().map(str::to_string);
        if let Some(i) = &inter {
            node.push(i);
        }
    }
    let node_roots = roots_of(&node);
    let other_roots = roots_of(&[v["other_ca"].as_str().unwrap()]);
    use rustls::crypto::ring::kx_group;
    let (groups, mode) = match c.get("params").and_then(Value::as_str).unwrap_or("") {
        "" => (None, Mode::Resp),
        "tls12" => (None, Mode::Alert(70)),
        "p521" | "mlkem" => (None, Mode::Alert(40)),
        "p256" => (Some(vec![kx_group::SECP256R1]), Mode::Resp),
        "p384" => (Some(vec![kx_group::SECP384R1]), Mode::Resp),
        "x25519" => (Some(vec![kx_group::X25519]), Mode::Resp),
        other => panic!("params {other}"),
    };
    let cfg = server_config(
        chain,
        key,
        groups,
        c["client_auth"].as_str().unwrap(),
        node_roots,
        other_roots,
    );
    (cfg, mode)
}

fn one_link(ip: Ipv4Addr, addr: SocketAddr) -> TestLink {
    TestLink {
        live: Mutex::new(None),
        cur: Mutex::new(None),
        addrs: HashMap::from([(ip, addr)]),
    }
}

/// One TLS case: Rust's outcome and what the agent saw.
async fn run_tls_case(v: &Value, c: &Value) -> (String, Arc<Mutex<Seen>>) {
    let (cfg, mode) = tls_case_config(v, c);
    let ok_body = v["body"].as_str().unwrap();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\r\n{ok_body}",
        ok_body.len()
    );
    let a = serve_agent(cfg, mode, resp.into_bytes()).await;
    let dir = TempDir::new("tls");
    let file = |name: &str, key: &str| -> PathBuf {
        match c.get(key).and_then(Value::as_str) {
            Some("missing") => dir.0.join(name),
            Some(s) => write_file(&dir.0, name, s),
            None => write_file(&dir.0, name, v[key].as_str().unwrap()),
        }
    };
    let (ca, cert, key) = (
        file("ca.crt", "ca"),
        file("link.crt", "client_cert"),
        file("link.key", "client_key"),
    );
    let out = match agent::tls::load(&cert, &key, &ca) {
        Err(_) => "no_config".to_string(),
        Ok(cfg) => {
            let ip = Ipv4Addr::new(10, 214, 0, 10);
            let link = one_link(ip, a.addr);
            match agent::scrape(cfg, &link, "a", ip, Duration::from_secs(10)).await {
                Ok(f) => {
                    assert!(
                        f.contains_key("portcullis_agent_up"),
                        "{}: no agent family",
                        c["name"]
                    );
                    "ok".to_string()
                }
                Err(_) => "fail".to_string(),
            }
        }
    };
    (out, a.seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_tls_vectors() {
    let v = vectors("agent_tls");
    let pinned = pins(&[
        "accepted/agent_tls_algorithms",
        "accepted/agent_tls_chain_extra",
        "accepted/agent_tls_client_key",
        "accepted/agent_tls_eku_any",
        "accepted/agent_tls_kx_groups",
        "accepted/agent_tls_leaf_in_pool",
        "accepted/agent_tls_leaf_is_ca",
        "accepted/agent_tls_name_constraints",
    ]);
    let mut seen_pins = 0;
    let mut diffs = Vec::new();
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let want = c["go"].as_str().unwrap();
        let (got, _) = run_tls_case(&v, c).await;
        if got == want {
            assert!(!pinned.contains_key(name), "{name}: pinned but equal to Go");
            continue;
        }
        assert!(
            rank(&got) < rank(want),
            "{name}: Rust {got} is LOOSER than Go {want} (critical)"
        );
        match pinned.get(name) {
            Some(p) => {
                assert_eq!(p["go"], want, "{name}: pin's Go outcome");
                assert_eq!(p["rust"], got.as_str(), "{name}: pin's Rust outcome");
                seen_pins += 1;
            }
            None => diffs.push(format!("{name}: Rust {got} Go {want}")),
        }
    }
    assert!(
        diffs.is_empty(),
        "unpinned stricter cases:\n{}",
        diffs.join("\n")
    );
    assert_eq!(seen_pins, pinned.len(), "a pinned TLS case is stale");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_bytes_match_go_transport() {
    let v = vectors("agent_tls");
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "ok_p256")
        .unwrap();
    let (out, seen) = run_tls_case(&v, c).await;
    assert_eq!(out, "ok");
    // Go's request less exactly its Accept-Encoding line: the scrape asks
    // for no compression (fix round 1; Go with DisableCompression).
    let go = v["request"].as_str().unwrap();
    let line = "Accept-Encoding: gzip\r\n";
    assert_eq!(
        go.matches(line).count(),
        1,
        "Go's request has its gzip line"
    );
    let want = go.replacen(line, "", 1);
    assert!(!want.contains("Accept-Encoding"));
    let s = seen.lock().unwrap();
    assert_eq!(String::from_utf8_lossy(&s.request), want);
    assert_eq!(s.sni.as_deref(), v["sni"].as_str());
    assert_eq!(s.alpn.len(), v["alpn"].as_array().unwrap().len());
    assert_eq!(
        agent::gather::request_bytes("a.node.portcullis.internal"),
        want.as_bytes()
    );
}

// ------------------------------------------------------------ agent_gather

fn expand(segs: &Value) -> Vec<u8> {
    let mut b = Vec::new();
    for s in segs.as_array().unwrap() {
        if let Some(x) = s.get("b64") {
            b.extend_from_slice(&b64(x.as_str().unwrap()));
        } else if let Some(r) = s.get("rep") {
            b.extend_from_slice(
                r.as_str()
                    .unwrap()
                    .repeat(s["n"].as_u64().unwrap() as usize)
                    .as_bytes(),
            );
        } else if let Some(q) = s.get("seq") {
            let q = q.as_str().unwrap();
            let i = q.find('%').unwrap();
            let j = i + q[i..].find('d').unwrap();
            let width: usize = q[i + 1..j].trim_start_matches('0').parse().unwrap_or(0);
            let zero = q[i + 1..j].starts_with('0');
            for k in 0..s["n"].as_u64().unwrap() {
                let n = if zero {
                    format!("{k:0width$}")
                } else {
                    format!("{k:width$}")
                };
                b.extend_from_slice(format!("{}{n}{}", &q[..i], &q[j + 1..]).as_bytes());
            }
        } else {
            b.extend_from_slice(s.get("s").and_then(Value::as_str).unwrap_or("").as_bytes());
        }
    }
    b
}

/// The oracle's fixCL: "@@" becomes the length after the head.
fn fix_cl(b: Vec<u8>) -> Vec<u8> {
    let Some(i) = b.windows(2).position(|w| w == b"@@") else {
        return b;
    };
    let j = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let n = b.len() - (j + 4);
    let mut out = b[..i].to_vec();
    out.extend_from_slice(n.to_string().as_bytes());
    out.extend_from_slice(&b[i + 2..]);
    out
}

fn collapse_spaces(b: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    for &c in b {
        if c == b' ' && out.last() == Some(&b' ') {
            continue;
        }
        out.push(c);
    }
    out
}

struct GatherOut {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

fn role_registry() -> Arc<Registry> {
    let reg = Arc::new(Registry::new());
    let role = Arc::new(GaugeVec::new(
        "wg_role_up",
        "1 while the role is up.",
        &["role"],
    ));
    reg.register(role.clone()).unwrap();
    role.set(&["link"], 1.0);
    reg
}

const REQS: [&str; 3] = [
    "",
    "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;q=0.7,application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.6,application/openmetrics-text;version=0.0.1;q=0.5,text/plain;version=1.0.0;escaping=allow-utf-8;q=0.4,text/plain;version=0.0.4;q=0.3,*/*;q=0.2",
    "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=compact-text;escaping=allow-utf-8",
];

fn serve_metrics(g: &dyn Gatherer, accept: &str) -> GatherOut {
    let mut h = Header::new();
    if !accept.is_empty() {
        h.add(b"Accept", accept.as_bytes());
    }
    let r = prom::handler(g, &h, b"");
    let a = &r.answer;
    let ct = String::from_utf8(a.header.get(b"Content-Type").to_vec()).unwrap();
    let mut body = a.body.as_bytes().to_vec();
    if ct.contains("encoding=compact-text") {
        body = collapse_spaces(&body);
    }
    GatherOut {
        status: if a.status == 0 { 200 } else { a.status },
        content_type: ct,
        body,
    }
}

fn agent_server_config(v: &Value, id: &str, wrong: bool) -> Arc<ServerConfig> {
    let who = if wrong { "a" } else { id };
    let a = &v["agents"][who];
    let chain = pem_ders(a["cert"].as_str().unwrap());
    let key = server_key(a["key"].as_str().unwrap(), "p256");
    let roots = roots_of(&[v["ca"].as_str().unwrap()]);
    server_config(chain, key, None, "verify", roots, RootCertStore::empty())
}

/// Runs one gather case through `Gatherers{reg, AgentGatherer}`.
async fn run_gather_case(v: &Value, c: &Value) -> Vec<GatherOut> {
    let doc_text = c["doc"].as_str().unwrap();
    let d = Arc::new(linkdoc::parse(doc_text.as_bytes()).unwrap());
    let mut live = Some(d.clone());
    let mut cur = Some(d.clone());
    if c.get("live_differs").and_then(Value::as_bool) == Some(true) {
        live = Some(Arc::new(linkdoc::parse(doc_text.as_bytes()).unwrap()));
    }
    if c.get("live_nil").and_then(Value::as_bool) == Some(true) {
        live = None;
    }
    if c.get("cur_nil").and_then(Value::as_bool) == Some(true) {
        cur = None;
    }
    let mut addrs = HashMap::new();
    let agents = c["agents"].as_object().unwrap();
    for p in &d.peers {
        let Some(a) = agents.get(&p.id) else { continue };
        let mode = a.get("mode").and_then(Value::as_str).unwrap_or("");
        if mode == "refuse" {
            continue;
        }
        let cfg = agent_server_config(v, &p.id, mode == "wrong_cert");
        let m = match mode {
            "eof" => Mode::Eof,
            "hang" => Mode::Hang,
            "close" => Mode::Close,
            _ => Mode::Resp,
        };
        let resp = fix_cl(expand(a.get("resp").unwrap_or(&Value::Array(vec![]))));
        let s = serve_agent(cfg, m, resp).await;
        let ip: Ipv4Addr = p.ip.parse().unwrap();
        addrs.insert(ip, s.addr);
    }
    let dir = TempDir::new("gather");
    let ca = write_file(&dir.0, "ca.crt", v["ca"].as_str().unwrap());
    let mut cert = write_file(&dir.0, "link.crt", v["client_cert"].as_str().unwrap());
    let key = write_file(&dir.0, "link.key", v["client_key"].as_str().unwrap());
    if c.get("no_cert_file").and_then(Value::as_bool) == Some(true) {
        cert = dir.0.join("missing");
    }
    let link = Arc::new(TestLink {
        live: Mutex::new(live),
        cur: Mutex::new(cur),
        addrs,
    });
    let g: Arc<dyn Gatherer> = Arc::new(AgentGatherer {
        link,
        cert_file: cert,
        key_file: key,
        ca_file: ca,
        timeout: Duration::from_millis(c["timeout_ms"].as_u64().unwrap()),
        gate: ScrapeGate::ungoverned(),
    });
    let reg: Arc<dyn Gatherer> = role_registry();
    let gs = Gatherers(vec![reg, g]);
    let mut outs = Vec::new();
    for accept in REQS {
        let gs2 = Gatherers(gs.0.clone());
        outs.push(
            tokio::task::spawn_blocking(move || serve_metrics(&gs2, accept))
                .await
                .unwrap(),
        );
    }
    outs
}

fn want_body(o: &Value) -> Option<Vec<u8>> {
    if let Some(b) = o.get("body").and_then(Value::as_str) {
        return Some(b.as_bytes().to_vec());
    }
    if let Some(b) = o.get("body_b64").and_then(Value::as_str) {
        return Some(b64(b));
    }
    if o.get("body_sha256").is_some() {
        return None;
    }
    Some(Vec::new())
}

/// Whether Rust's text body is Go's with agents refused: every Rust line is
/// a Go line, except scrape_ok lines that say 0 where Go says 1.
fn stricter_text(rust: &[u8], go: &[u8]) -> bool {
    let go_lines: Vec<&[u8]> = go.split(|&c| c == b'\n').collect();
    rust.split(|&c| c == b'\n').all(|l| {
        go_lines.contains(&l)
            || (l.starts_with(b"wg_link_agent_scrape_ok{") && l.ends_with(b" 0") && {
                let mut one = l[..l.len() - 1].to_vec();
                one.push(b'1');
                go_lines.contains(&one.as_slice())
            })
    })
}

fn check_gather(name: &str, outs: &[GatherOut], want: &Value, pin: Option<&Value>) {
    let want = want.as_array().unwrap();
    if let Some(p) = pin {
        // Rust refuses an agent Go reads: the pinned text body, stricter.
        let go = want_body(&want[0]).unwrap();
        assert_eq!(
            sha_hex(&go),
            p["go_body_sha256"].as_str().unwrap(),
            "{name}: pinned Go body"
        );
        assert_eq!(
            String::from_utf8_lossy(&outs[0].body),
            p["rust_body"].as_str().unwrap(),
            "{name}: pinned Rust body"
        );
        assert!(
            stricter_text(&outs[0].body, &go),
            "{name}: not stricter than Go"
        );
        for o in outs {
            assert_eq!(o.status, 200, "{name}");
        }
        return;
    }
    for (o, w) in outs.iter().zip(want) {
        let ctx = format!(
            "{name} accept={:?}",
            w.get("accept").and_then(Value::as_str).unwrap_or("")
        );
        assert_eq!(
            u64::from(o.status),
            w["status"].as_u64().unwrap(),
            "{ctx}: status"
        );
        assert_eq!(
            o.content_type,
            w["content_type"].as_str().unwrap(),
            "{ctx}: content type"
        );
        match want_body(w) {
            Some(b) => assert!(
                o.body == b,
                "{ctx}: body\nRust: {:?}\n  Go: {:?}",
                String::from_utf8_lossy(&o.body),
                String::from_utf8_lossy(&b)
            ),
            None => {
                assert_eq!(
                    o.body.len() as u64,
                    w["body_len"].as_u64().unwrap(),
                    "{ctx}: body length"
                );
                assert_eq!(
                    sha_hex(&o.body),
                    w["body_sha256"].as_str().unwrap(),
                    "{ctx}: body sha256"
                );
            }
        }
    }
}

async fn gather_vectors(forgery: bool) {
    let v = vectors("agent_gather");
    let pinned = pins(&[
        "accepted/agent_body_content_encoding",
        "accepted/agent_body_help_not_utf8",
        "accepted/agent_body_http_head_1mib",
    ]);
    let mut ran = 0;
    let mut used = 0;
    let mut failures = Vec::new();
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        if name.starts_with("forgery_") != forgery {
            continue;
        }
        let outs = run_gather_case(&v, c).await;
        let pin = pinned.get(name);
        used += usize::from(pin.is_some());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if forgery {
                let doc = linkdoc::parse(c["doc"].as_str().unwrap().as_bytes()).unwrap();
                let ids: Vec<String> = doc.peers.iter().map(|p| p.id.clone()).collect();
                check_forgery_invariants(name, &outs[0].body, &ids);
            }
            check_gather(name, &outs, &c["out"], pin);
        }));
        if r.is_err() {
            failures.push(name.to_string());
        }
        ran += 1;
    }
    assert!(failures.is_empty(), "failed cases: {failures:?}");
    assert!(ran > 10);
    let total = pinned
        .keys()
        .filter(|k| k.starts_with("forgery_") == forgery)
        .count();
    assert_eq!(used, total, "a pinned gather case is stale");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_gather_vectors() {
    gather_vectors(false).await;
}

/// Review Focus 5: a forged agent's body never reaches /metrics except
/// as `portcullis_agent_*` series labelled with one peer's id.
fn check_forgery_invariants(name: &str, text: &[u8], ids: &[String]) {
    for l in String::from_utf8_lossy(text).lines() {
        if l.starts_with('#') || l.starts_with("wg_role_up") {
            continue;
        }
        let is_agent = l.starts_with(agent::AGENT_METRIC_PREFIX)
            || l.starts_with("{\"portcullis_agent_")
            || l.starts_with("wg_link_agent_scrape_ok{");
        assert!(is_agent, "{name}: {l:?} reached /metrics");
        assert_eq!(l.matches("server=").count(), 1, "{name}: {l:?}");
        assert!(
            ids.iter().any(|id| l.contains(&format!("server=\"{id}\""))),
            "{name}: {l:?} without a peer's server label"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_forgery_vectors() {
    gather_vectors(true).await;
}

// ------------------------------------------------------- named behaviours

/// Agents a and b (b presents a's certificate), the oracle's PKI.
async fn two_agents(
    v: &Value,
    a_body: &str,
) -> (Arc<TestLink>, TempDir, PathBuf, PathBuf, PathBuf) {
    let resp =
        |b: &str| format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{b}", b.len()).into_bytes();
    let sa = serve_agent(agent_server_config(v, "a", false), Mode::Resp, resp(a_body)).await;
    let sb = serve_agent(
        agent_server_config(v, "b", true),
        Mode::Resp,
        resp("# TYPE portcullis_agent_up gauge\nportcullis_agent_up 1\n"),
    )
    .await;
    let doc = format!(
        r#"{{"version":1,"written_at":"2026-12-01T00:00:00Z","subnet":"10.214.0.0/24","peers":[{{"id":"a","public_key":"{}","ip":"10.214.0.10","state":"ready"}},{{"id":"b","public_key":"{}","ip":"10.214.0.11","state":"ready"}}],"relays":[]}}"#,
        base64::std_encode(&[1u8; 32]),
        base64::std_encode(&[2u8; 32])
    );
    let d = Arc::new(linkdoc::parse(doc.as_bytes()).unwrap());
    let link = Arc::new(TestLink {
        live: Mutex::new(Some(d.clone())),
        cur: Mutex::new(Some(d)),
        addrs: HashMap::from([
            (Ipv4Addr::new(10, 214, 0, 10), sa.addr),
            (Ipv4Addr::new(10, 214, 0, 11), sb.addr),
        ]),
    });
    let dir = TempDir::new("named");
    let ca = write_file(&dir.0, "ca.crt", v["ca"].as_str().unwrap());
    let cert = write_file(&dir.0, "link.crt", v["client_cert"].as_str().unwrap());
    let key = write_file(&dir.0, "link.key", v["client_key"].as_str().unwrap());
    (link, dir, cert, key, ca)
}

fn lines_of(g: &dyn Gatherer) -> Vec<String> {
    let got = g.gather();
    let mut out = Vec::new();
    for f in &got.families {
        for m in &f.metric {
            let ls: Vec<String> = m
                .label
                .iter()
                .map(|l| format!("{}={}", l.name, l.value))
                .collect();
            let v = match &m.value {
                PValue::Gauge { value }
                | PValue::Counter { value, .. }
                | PValue::Untyped { value } => value.unwrap_or(0.0),
                _ => 0.0,
            };
            out.push(format!("{}{{{}}} {}", f.name, ls.join(","), v));
        }
    }
    out
}

/// The real `wg::link::Link` over a stack whose dial reaches the TCP test
/// agents (TestAgentMetricsRelabelled's `f.link`): a's tunnel has shaken
/// hands, b's never.
struct AgentStack {
    addrs: HashMap<Ipv4Addr, SocketAddr>,
}

impl wg::link::LinkStack for AgentStack {
    fn sync_peers(&self, _: &[wg::tunnel::PeerConfig]) -> Result<(), String> {
        Ok(())
    }
    fn peer_stats(&self) -> BTreeMap<String, wg::tunnel::PeerStat> {
        BTreeMap::from([(
            base64::std_encode(&[1u8; 32]),
            wg::tunnel::PeerStat {
                handshake: Some(std::time::SystemTime::now()),
                rx: 5,
                tx: 7,
            },
        )])
    }
    fn dial(self: Arc<Self>, to: SocketAddrV4, _: Duration) -> wg::link::UpDial {
        let a = self.addrs.get(to.ip()).copied();
        Box::pin(async move {
            let a = a.ok_or(wg::netstack::DialError::Refused)?;
            let s = TcpStream::connect(a)
                .await
                .map_err(|_| wg::netstack::DialError::Refused)?;
            let up: Box<dyn wg::link::UpStream> = Box::new(wg::link::BufferedUp::new(s, 4096));
            Ok(up)
        })
    }
}

/// TestAgentMetricsRelabelled (link_test.go): the gatherer on a real Link,
/// its collectors registered with the role's registry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_metrics_relabelled() {
    let v = vectors("agent_gather");
    let body = "# TYPE portcullis_agent_up gauge\nportcullis_agent_up 1\nportcullis_agent_up{server=\"forged\",x=\"1\"} 1\n\
        # TYPE portcullis_agent_info gauge\nportcullis_agent_info{server=\"a\",version=\"v1\"} 1\n\
        # TYPE wg_link_peer_rx_bytes_total counter\nwg_link_peer_rx_bytes_total{server=\"x\"} 9\n\
        # TYPE portcullis_status_ok gauge\nportcullis_status_ok 0\n\
        # TYPE portcullis_backup_last_success_timestamp_seconds gauge\nportcullis_backup_last_success_timestamp_seconds 1\n\
        # TYPE go_goroutines gauge\ngo_goroutines 3\n\
        # TYPE portcullis_host_info gauge\nportcullis_host_info{carrier=\"worker\"} 1\nportcullis_host_info{carrier=\"hostforged\",server=\"a\"} 1\n";
    let (test_link, _dir, cert, key, ca) = two_agents(&v, body).await;
    let doc = test_link.cur.lock().unwrap().clone();
    let d2 = doc.clone();
    let real = wg::link::Link::new(
        Arc::new(AgentStack {
            addrs: test_link.addrs.clone(),
        }),
        Arc::new(move || d2.clone()),
    );
    real.reload(doc);
    let link: Arc<dyn AgentLink> = Arc::new(real.clone());
    let mut g = AgentGatherer {
        link,
        cert_file: cert,
        key_file: key,
        ca_file: ca,
        timeout: Duration::from_secs(5),
        gate: ScrapeGate::ungoverned(),
    };
    let reg = role_registry();
    for c in real.collectors() {
        reg.register(c).unwrap();
    }
    let reg: Arc<dyn Gatherer> = reg;
    let all = {
        let g2: Arc<dyn Gatherer> = Arc::new(AgentGatherer {
            link: g.link.clone(),
            cert_file: g.cert_file.clone(),
            key_file: g.key_file.clone(),
            ca_file: g.ca_file.clone(),
            timeout: g.timeout,
            gate: ScrapeGate::ungoverned(),
        });
        let gs = Gatherers(vec![reg, g2]);
        tokio::task::spawn_blocking(move || lines_of(&gs))
            .await
            .unwrap()
            .join("\n")
    };
    for want in [
        "portcullis_agent_up{server=a} 1",
        "wg_link_agent_scrape_ok{server=a} 1",
        "wg_link_agent_scrape_ok{server=b} 0",
        "wg_link_peer_handshake_age_seconds{server=a}",
        "wg_link_peer_ready{server=a} 1",
        "wg_link_peer_rx_bytes_total{server=a} 5",
        // R19: host care's families on a worker, relabelled.
        "portcullis_host_info{carrier=worker,server=a} 1",
    ] {
        assert!(all.contains(want), "missing {want:?} in\n{all}");
    }
    assert!(
        all.contains("portcullis_agent_info{server=a,version=v1} 1"),
        "{all}"
    );
    for bad in [
        "forged",
        "x=1",
        "server=x",
        "portcullis_agent_up{server=b}",
        "portcullis_status_ok",
        "portcullis_backup_last_success",
        "go_goroutines",
        "hostforged",
    ] {
        assert!(!all.contains(bad), "{bad:?} in\n{all}");
    }
    // Without the certificate files nothing is scraped and nothing fails.
    g.cert_file = g.cert_file.with_file_name("missing");
    let got = tokio::task::spawn_blocking(move || g.gather())
        .await
        .unwrap();
    assert!(got.families.is_empty() && got.errors.is_empty());
}

/// Ruling R19 (host-care plan 04): host care's `portcullis_host_*` families
/// on a worker pass the merge like the agent's, relabelled `server=<id>`;
/// the agent renders them without a `server` label, so any one it sends
/// (another server's, its own id, an empty one) drops the series: it can
/// never pick its server. Other prefixes are still dropped, and the caps
/// count host families like any other.
#[test]
fn agent_host_families_relabelled() {
    let parse = |s: &str| agent::gather::parse_agent(s.as_bytes()).unwrap();
    let a = parse(
        "# TYPE portcullis_host_info gauge\nportcullis_host_info{carrier=\"worker\",os=\"ubuntu\"} 1\n\
         portcullis_host_info{carrier=\"worker\",server=\"primary\"} 1\n\
         # TYPE portcullis_host_reboot_required gauge\nportcullis_host_reboot_required 1\n\
         portcullis_host_reboot_required{server=\"a\"} 0\n\
         # TYPE portcullis_host_updates_pending gauge\nportcullis_host_updates_pending{kind=\"security\",server=\"\"} 9\n\
         # TYPE portcullis_hostx gauge\nportcullis_hostx 1\n\
         # TYPE portcullis_host gauge\nportcullis_host 1\n\
         # TYPE portcullis_status_ok gauge\nportcullis_status_ok 0\n\
         # TYPE wg_link_peer_ready gauge\nwg_link_peer_ready{server=\"x\"} 1\n\
         # TYPE portcullis_agent_up gauge\nportcullis_agent_up 1\nportcullis_agent_up{server=\"a\",x=\"1\"} 1\n",
    );
    let b =
        parse("# TYPE portcullis_host_info gauge\nportcullis_host_info{carrier=\"worker\"} 1\n");
    let out = agent::gather::merge(vec![("a".into(), Some(a)), ("b".into(), Some(b))]);
    let got: Vec<String> = out
        .iter()
        .flat_map(|f| {
            f.metric.iter().map(move |m| {
                let ls: Vec<String> = m
                    .label
                    .iter()
                    .map(|l| format!("{}={}", l.name, l.value))
                    .collect();
                format!("{}{{{}}}", f.name, ls.join(","))
            })
        })
        .collect();
    assert_eq!(
        got,
        [
            "wg_link_agent_scrape_ok{server=a}",
            "wg_link_agent_scrape_ok{server=b}",
            // The agent's own families keep Go's rule: its own id passes.
            "portcullis_agent_up{server=a}",
            "portcullis_agent_up{server=a,x=1}",
            "portcullis_host_info{carrier=worker,os=ubuntu,server=a}",
            "portcullis_host_info{carrier=worker,server=b}",
            "portcullis_host_reboot_required{server=a}",
        ],
        "{got:#?}"
    );
    // A family left with no series is not exposed at all.
    assert!(!out
        .iter()
        .any(|f| f.name == "portcullis_host_updates_pending"));
    // The same caps: 2001 host families are refused like 2001 agent ones.
    let fams = |n: usize| {
        (0..n)
            .map(|i| format!("portcullis_host_f{i} 1\n"))
            .collect::<String>()
    };
    assert!(agent::gather::parse_agent(fams(2000).as_bytes()).is_ok());
    assert_eq!(
        agent::gather::parse_agent(fams(2001).as_bytes()).unwrap_err(),
        expfmt::TOO_MANY_METRICS
    );
}

async fn scrape_ok_lines(g: Arc<AgentGatherer>) -> Vec<String> {
    tokio::task::spawn_blocking(move || {
        lines_of(&*g)
            .into_iter()
            .filter(|l| l.starts_with("wg_link_agent_scrape_ok"))
            .collect()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_reread_every_gather() {
    let v = vectors("agent_gather");
    let (link, dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    let g = Arc::new(AgentGatherer {
        link,
        cert_file: cert.clone(),
        key_file: key.clone(),
        ca_file: ca.clone(),
        timeout: Duration::from_secs(5),
        gate: ScrapeGate::ungoverned(),
    });
    let ok = vec![
        "wg_link_agent_scrape_ok{server=a} 1".to_string(),
        "wg_link_agent_scrape_ok{server=b} 0".to_string(),
    ];
    assert_eq!(scrape_ok_lines(g.clone()).await, ok);
    // The certificate replaced by garbage: nothing at all.
    write_file(&dir.0, "link.crt", "garbage");
    assert!(scrape_ok_lines(g.clone()).await.is_empty());
    write_file(&dir.0, "link.crt", v["client_cert"].as_str().unwrap());
    assert_eq!(scrape_ok_lines(g.clone()).await, ok);
    // The key replaced by another (a's server key): no key pair.
    write_file(
        &dir.0,
        "link.key",
        v["agents"]["a"]["key"].as_str().unwrap(),
    );
    assert!(scrape_ok_lines(g.clone()).await.is_empty());
    write_file(&dir.0, "link.key", v["client_key"].as_str().unwrap());
    assert_eq!(scrape_ok_lines(g.clone()).await, ok);
    // Another CA: every scrape refused.
    let other = vectors("agent_tls")["other_ca"]
        .as_str()
        .unwrap()
        .to_string();
    write_file(&dir.0, "ca.crt", &other);
    assert_eq!(
        scrape_ok_lines(g.clone()).await,
        vec![
            "wg_link_agent_scrape_ok{server=a} 0".to_string(),
            "wg_link_agent_scrape_ok{server=b} 0".to_string()
        ]
    );
    write_file(&dir.0, "ca.crt", v["ca"].as_str().unwrap());
    assert_eq!(scrape_ok_lines(g).await, ok);
}

/// A body Go's text parser panics on (expfmt_parse's "P" cases) kills the
/// whole Go process from the scrape goroutine, so the oracle can't record
/// it; Rust refuses that agent's scrape (class `agent-body-parser-panic`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parser_panic_body_refused() {
    // The case of accepted/agent_parser_panic.json (C-I1).
    let pin: Value =
        serde_json::from_slice(&vector_files::bytes("accepted/agent_parser_panic")).unwrap();
    assert_eq!(pin["class"], "agent-body-parser-panic");
    let cases = pin["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1);
    assert!(pin["not_refused"].as_array().unwrap().is_empty());
    let c = &cases[0];
    assert_eq!(c["go"]["outcome"], "process_killed");
    assert_eq!(c["rust"]["parse_error"], "panic");
    let body = c["body"].as_str().unwrap();
    assert_eq!(
        expfmt::parse_text(body.as_bytes()).unwrap_err(),
        expfmt::PANIC
    );
    let v = vectors("agent_gather");
    let (link, _dir, cert, key, ca) = two_agents(&v, body).await;
    let g = Arc::new(AgentGatherer {
        link,
        cert_file: cert,
        key_file: key,
        ca_file: ca,
        timeout: Duration::from_secs(5),
        gate: ScrapeGate::ungoverned(),
    });
    let all = tokio::task::spawn_blocking(move || lines_of(&*g))
        .await
        .unwrap();
    let want: Vec<String> = ["a", "b"]
        .iter()
        .map(|s| {
            format!(
                "wg_link_agent_scrape_ok{{server={s}}} {}",
                c["rust"]["scrape_ok"][s]
            )
        })
        .collect();
    assert_eq!(all, want);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_must_be_applied_doc_same_value() {
    let v = vectors("agent_gather");
    let (link, _dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    let applied = link.cur.lock().unwrap().clone().unwrap();
    let g = Arc::new(AgentGatherer {
        link: link.clone(),
        cert_file: cert,
        key_file: key,
        ca_file: ca,
        timeout: Duration::from_secs(5),
        gate: ScrapeGate::ungoverned(),
    });
    assert_eq!(scrape_ok_lines(g.clone()).await.len(), 2);
    // An equal document that isn't the applied one: nothing scraped.
    let copy = Arc::new((*applied).clone());
    *link.live.lock().unwrap() = Some(copy.clone());
    assert!(scrape_ok_lines(g.clone()).await.is_empty());
    // The applied document is the live one again.
    *link.cur.lock().unwrap() = Some(copy);
    assert_eq!(scrape_ok_lines(g.clone()).await.len(), 2);
    *link.live.lock().unwrap() = None;
    assert!(scrape_ok_lines(g).await.is_empty());
}

#[test]
fn gather_on_current_thread_runtime_fails_closed() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let d = Arc::new(linkdoc::parse(br#"{"version":1,"written_at":"2026-12-01T00:00:00Z","subnet":"10.214.0.0/24","peers":[{"id":"a","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","ip":"10.214.0.10","state":"ready"}],"relays":[]}"#).unwrap());
        let link = Arc::new(TestLink {
            live: Mutex::new(Some(d.clone())),
            cur: Mutex::new(Some(d)),
            addrs: HashMap::new(),
        });
        let g = AgentGatherer {
            link,
            cert_file: PathBuf::from("/nonexistent"),
            key_file: PathBuf::from("/nonexistent"),
            ca_file: PathBuf::from("/nonexistent"),
            timeout: Duration::ZERO,
            gate: ScrapeGate::ungoverned(),
        };
        assert!(g.gather().families.is_empty());
    });
}

// ------------------------------------------------ scrape memory (B-I1)

/// A link that counts its dials.
struct CountingLink {
    inner: Arc<dyn AgentLink>,
    dials: Arc<std::sync::atomic::AtomicUsize>,
}

impl AgentLink for CountingLink {
    fn docs(&self) -> (Option<Arc<Doc>>, Option<Arc<Doc>>) {
        self.inner.docs()
    }
    fn dial(&self, to: SocketAddrV4) -> DialFuture {
        self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.dial(to)
    }
}

fn counting(inner: Arc<dyn AgentLink>) -> (Arc<CountingLink>, Arc<std::sync::atomic::AtomicUsize>) {
    let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    (
        Arc::new(CountingLink {
            inner,
            dials: dials.clone(),
        }),
        dials,
    )
}

fn link_only(floor: usize, pool: usize) -> Arc<Governor> {
    Governor::with_config(GovConfig {
        floors: [floor, 0, 0],
        reserves: [0, 0, 0],
        pool,
        share: pool,
    })
}

/// A pin's agent body: the text itself, or `{"series": n, "bytes": b}`
/// (one `portcullis_agent_big` gauge family, n series, b bytes in all)
/// or `{"families": n, "bytes": b}` (n gauge families of one series,
/// their HELP texts filling b bytes in all).
fn pin_body(spec: &Value) -> String {
    if let Some(s) = spec.as_str() {
        return s.to_string();
    }
    let bytes = spec["bytes"].as_u64().unwrap() as usize;
    let (head, parts): (String, Vec<String>) = match spec["series"].as_u64() {
        Some(n) => (
            "# TYPE portcullis_agent_big gauge\n".to_string(),
            (0..n)
                .map(|i| format!("portcullis_agent_big{{i=\"{i}\",p=\"{{}}\"}} 1\n"))
                .collect(),
        ),
        None => (
            String::new(),
            (0..spec["families"].as_u64().unwrap())
                .map(|i| {
                    format!(
                        "# HELP portcullis_agent_f{i} {{}}\n# TYPE portcullis_agent_f{i} gauge\nportcullis_agent_f{i} 1\n"
                    )
                })
                .collect(),
        ),
    };
    // Each part's `{}` padded so that the body is `bytes` long.
    let fixed = head.len() + parts.iter().map(|p| p.len() - 2).sum::<usize>();
    let (left, open) = (bytes - fixed, parts.len());
    let mut out = head;
    for (i, p) in parts.iter().enumerate() {
        let pad = left / open + usize::from(i < left % open);
        out.push_str(&p.replacen("{}", &"x".repeat(pad), 1));
    }
    assert_eq!(out.len(), bytes, "{spec}");
    out
}

/// A link whose dials to some addresses start late.
struct DelayLink {
    inner: Arc<TestLink>,
    late: HashMap<Ipv4Addr, Duration>,
}

impl AgentLink for DelayLink {
    fn docs(&self) -> (Option<Arc<Doc>>, Option<Arc<Doc>>) {
        self.inner.docs()
    }
    fn dial(&self, to: SocketAddrV4) -> DialFuture {
        let late = self.late.get(to.ip()).copied();
        let dial = self.inner.dial(to);
        Box::pin(async move {
            if let Some(d) = late {
                tokio::time::sleep(d).await;
            }
            dial.await
        })
    }
}

/// A pin case's agents (`agents`: id → `mode` `resp` with its `body` or
/// `hang`, `dial_delay_ms`), each with its own certificate (a, b, c at
/// 10.214.0.30..).
async fn pin_agents(v: &Value, spec: &serde_json::Map<String, Value>) -> Arc<dyn AgentLink> {
    let mut addrs = HashMap::new();
    let mut late = HashMap::new();
    let mut peers = Vec::new();
    for (i, (id, a)) in spec.iter().enumerate() {
        let (mode, resp) = match a["mode"].as_str().unwrap() {
            "resp" => {
                let b = pin_body(&a["body"]);
                (
                    Mode::Resp,
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{b}", b.len())
                        .into_bytes(),
                )
            }
            "hang" => (Mode::Hang, Vec::new()),
            m => panic!("mode {m}"),
        };
        let s = serve_agent(agent_server_config(v, id, false), mode, resp).await;
        let ip = Ipv4Addr::new(10, 214, 0, 30 + i as u8);
        addrs.insert(ip, s.addr);
        if let Some(ms) = a["dial_delay_ms"].as_u64() {
            late.insert(ip, Duration::from_millis(ms));
        }
        peers.push(format!(
            r#"{{"id":"{id}","public_key":"{}","ip":"{ip}","state":"ready"}}"#,
            base64::std_encode(&[40 + i as u8; 32])
        ));
    }
    let doc = format!(
        r#"{{"version":1,"written_at":"2026-12-01T00:00:00Z","subnet":"10.214.0.0/24","peers":[{}],"relays":[]}}"#,
        peers.join(",")
    );
    let d = Arc::new(linkdoc::parse(doc.as_bytes()).unwrap());
    Arc::new(DelayLink {
        inner: Arc::new(TestLink {
            live: Mutex::new(Some(d.clone())),
            cur: Mutex::new(Some(d)),
            addrs,
        }),
        late,
    })
}

/// `agent-scrape-memory` (accepted/agent_scrape_memory.json): a refused
/// charge gives that agent scrape_ok 0, before the dial when the TLS
/// state's bytes don't fit, before the body is read when its bytes don't,
/// and after the parse when the merge and the hand-off don't (a busy
/// pool: `merge_free`); two workers stalling after the handshake hold
/// both places until the deadline; a legal 4 MiB body fits an idle pool;
/// every charge is back after the gather.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deny_side_agent_scrape_memory_pinned() {
    let pin: Value =
        serde_json::from_slice(&vector_files::bytes("accepted/agent_scrape_memory")).unwrap();
    assert_eq!(pin["class"], "agent-scrape-memory");
    assert_eq!(agent::gather::AGENT_PARSE_BOUND, 48 << 20);
    assert_eq!(agent::gather::AGENT_HANDSHAKE_CHARGE, 256 << 10);
    let v = vectors("agent_gather");
    let mut n = 0;
    for key in ["cases", "not_refused"] {
        for c in pin[key].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let (two, _dir, cert, key_file, ca) = two_agents(
                &v,
                &pin_body(
                    &c.get("a_body")
                        .cloned()
                        .unwrap_or("portcullis_agent_up 1\n".into()),
                ),
            )
            .await;
            let link: Arc<dyn AgentLink> = match c.get("agents") {
                Some(a) => pin_agents(&v, a.as_object().unwrap()).await,
                None => two,
            };
            let (link, dials) = counting(link);
            let gov = link_only(
                c["link_floor"].as_u64().unwrap() as usize,
                c["pool"].as_u64().unwrap() as usize,
            );
            let g = Arc::new(AgentGatherer::new(
                link,
                cert,
                key_file,
                ca,
                Duration::from_millis(c.get("timeout_ms").map_or(5000, |t| t.as_u64().unwrap())),
                ScrapeGate::new(Some(gov.clone())),
            ));
            if let Some(free) = c.get("merge_free") {
                g.gate
                    .set_merge_pressure(Some(free.as_u64().unwrap() as usize));
            }
            let got = scrape_ok_lines(g).await;
            let want: Vec<String> = c["rust"]["scrape_ok"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(s, ok)| format!("wg_link_agent_scrape_ok{{server={s}}} {ok}"))
                .collect();
            assert_eq!(got, want, "{name}");
            assert_eq!(
                dials.load(std::sync::atomic::Ordering::SeqCst) as u64,
                c["rust"]["dials"].as_u64().unwrap(),
                "{name}: dials"
            );
            assert_eq!(gov.used(Role::Link), 0, "{name}: a charge kept");
            let refuses = c.get("governor_refuses").and_then(Value::as_bool);
            if key == "not_refused" {
                assert_eq!(c["rust"]["scrape_ok"], c["go"]["scrape_ok"], "{name}");
                assert_eq!(gov.refused(Role::Link), 0, "{name}");
            } else {
                assert_ne!(c["rust"]["scrape_ok"], c["go"]["scrape_ok"], "{name}");
                if refuses == Some(false) {
                    assert_eq!(gov.refused(Role::Link), 0, "{name}");
                } else {
                    assert!(gov.refused(Role::Link) > 0, "{name}");
                }
            }
            n += 1;
        }
    }
    assert_eq!(n, 8);
}

/// A link whose dials never complete.
struct HangLink(Arc<Doc>);

impl AgentLink for HangLink {
    fn docs(&self) -> (Option<Arc<Doc>>, Option<Arc<Doc>>) {
        (Some(self.0.clone()), Some(self.0.clone()))
    }
    fn dial(&self, _: SocketAddrV4) -> DialFuture {
        Box::pin(std::future::pending())
    }
}

/// `n` ready peers at 10.214.0.20.. (ids h0..) whose dials hang.
fn hanging_agents(n: u8) -> Arc<HangLink> {
    let mut peers = Vec::new();
    for i in 0..n {
        let ip = Ipv4Addr::new(10, 214, 0, 20 + i);
        peers.push(format!(
            r#"{{"id":"h{i}","public_key":"{}","ip":"{ip}","state":"ready"}}"#,
            base64::std_encode(&[10 + i; 32])
        ));
    }
    let doc = format!(
        r#"{{"version":1,"written_at":"2026-12-01T00:00:00Z","subnet":"10.214.0.0/24","peers":[{}],"relays":[]}}"#,
        peers.join(",")
    );
    Arc::new(HangLink(Arc::new(linkdoc::parse(doc.as_bytes()).unwrap())))
}

/// B-I1: at most two scrapes at once, each charged (MAX_AGENT_BODY while
/// it reads) and every charge back on each path: success (a), a failed
/// handshake (b), a timeout (hanging agents), a panic in the parser.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scrape_charges_held_and_refunded_on_every_path() {
    let v = vectors("agent_gather");
    let gov = Governor::new();
    // Success and error.
    let (link, _dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    let mk = |link: Arc<dyn AgentLink>, t: Duration| {
        Arc::new(AgentGatherer::new(
            link,
            cert.clone(),
            key.clone(),
            ca.clone(),
            t,
            ScrapeGate::new(Some(gov.clone())),
        ))
    };
    let g = mk(link.clone(), Duration::from_secs(5));
    assert_eq!(
        scrape_ok_lines(g.clone()).await,
        vec![
            "wg_link_agent_scrape_ok{server=a} 1".to_string(),
            "wg_link_agent_scrape_ok{server=b} 0".to_string()
        ]
    );
    assert_eq!(gov.used(Role::Link), 0, "success / error path");
    // A panic in the parser.
    g.gate.set_parse_panic(true);
    let got = scrape_ok_lines(g.clone()).await;
    g.gate.set_parse_panic(false);
    assert_eq!(got[0], "wg_link_agent_scrape_ok{server=a} 0");
    assert_eq!(gov.used(Role::Link), 0, "panic path");
    let hs = agent::gather::AGENT_HANDSHAKE_CHARGE;
    // Timeouts: four agents whose dials never complete hold their TLS
    // charge only, no place, and all end at the one deadline.
    let g = mk(hanging_agents(4), Duration::from_millis(600));
    let (got, max, took) = sampled(&gov, g).await;
    assert_eq!(got.len(), 4);
    assert!(got.iter().all(|l| l.ends_with(" 0")), "{got:?}");
    assert_eq!(max, 4 * hs, "hanging dials: their TLS charges only");
    assert!(took < Duration::from_millis(1100), "one deadline: {took:?}");
    assert_eq!(gov.used(Role::Link), 0, "timeout path (dials)");
    // Three agents that complete the handshake and never answer: two hold
    // a place and their body's charge, the third waits for a place with
    // its TLS charge; all end at the one deadline (A-I2).
    let g = mk(
        hanging_after_handshake(&v).await,
        Duration::from_millis(600),
    );
    let (got, max, took) = sampled(&gov, g).await;
    assert_eq!(got.len(), 3);
    assert!(got.iter().all(|l| l.ends_with(" 0")), "{got:?}");
    assert_eq!(
        max,
        agent::gather::MAX_AGENT_SCRAPES * (hs + agent::MAX_AGENT_BODY) + hs,
        "places × (TLS + body) + the waiting TLS charge"
    );
    assert!(took < Duration::from_millis(1100), "one deadline: {took:?}");
    assert_eq!(gov.used(Role::Link), 0, "timeout path (bodies)");
}

/// The gather's scrape_ok lines, the most the link role had charged
/// meanwhile and how long it took.
async fn sampled(gov: &Arc<Governor>, g: Arc<AgentGatherer>) -> (Vec<String>, usize, Duration) {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let (gov, stop) = (gov.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut max = 0;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                max = max.max(gov.used(Role::Link));
                std::thread::sleep(Duration::from_millis(5));
            }
            max
        })
    };
    let t0 = std::time::Instant::now();
    let got = scrape_ok_lines(g).await;
    let took = t0.elapsed();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    (got, sampler.join().unwrap(), took)
}

/// Agents a, b and c (their own certificates) that complete the
/// handshake, read the request and never answer.
async fn hanging_after_handshake(v: &Value) -> Arc<TestLink> {
    let mut addrs = HashMap::new();
    let mut peers = Vec::new();
    for (i, id) in ["a", "b", "c"].into_iter().enumerate() {
        let s = serve_agent(agent_server_config(v, id, false), Mode::Hang, Vec::new()).await;
        let ip = Ipv4Addr::new(10, 214, 0, 30 + i as u8);
        addrs.insert(ip, s.addr);
        peers.push(format!(
            r#"{{"id":"{id}","public_key":"{}","ip":"{ip}","state":"ready"}}"#,
            base64::std_encode(&[40 + i as u8; 32])
        ));
    }
    let doc = format!(
        r#"{{"version":1,"written_at":"2026-12-01T00:00:00Z","subnet":"10.214.0.0/24","peers":[{}],"relays":[]}}"#,
        peers.join(",")
    );
    let d = Arc::new(linkdoc::parse(doc.as_bytes()).unwrap());
    Arc::new(TestLink {
        live: Mutex::new(Some(d.clone())),
        cur: Mutex::new(Some(d)),
        addrs,
    })
}

/// A link whose listed agents answer through `inner` and whose other
/// ready peers' dials never complete (powered-off workers).
struct SomeHang {
    inner: Arc<TestLink>,
    doc: Arc<Doc>,
}

impl AgentLink for SomeHang {
    fn docs(&self) -> (Option<Arc<Doc>>, Option<Arc<Doc>>) {
        (Some(self.doc.clone()), Some(self.doc.clone()))
    }
    fn dial(&self, to: SocketAddrV4) -> DialFuture {
        if self.inner.addrs.contains_key(to.ip()) {
            return self.inner.dial(to);
        }
        Box::pin(std::future::pending())
    }
}

/// Final review 2 A-I2 (parked P-FR5): five workers that never answer
/// the dial don't stall the gather past the timeout (Prometheus' scrape
/// timeout is 10 s): the gather ends at AGENT_TIMEOUT from its start and
/// the good agent's scrape_ok is 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hanging_workers_never_stall_the_gather() {
    let v = vectors("agent_gather");
    let (good, _dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    let mut peers = vec![format!(
        r#"{{"id":"a","public_key":"{}","ip":"10.214.0.10","state":"ready"}}"#,
        base64::std_encode(&[1u8; 32])
    )];
    for i in 0..5u8 {
        peers.push(format!(
            r#"{{"id":"h{i}","public_key":"{}","ip":"10.214.0.{}","state":"ready"}}"#,
            base64::std_encode(&[60 + i; 32]),
            20 + i
        ));
    }
    let doc = format!(
        r#"{{"version":1,"written_at":"2026-12-01T00:00:00Z","subnet":"10.214.0.0/24","peers":[{}],"relays":[]}}"#,
        peers.join(",")
    );
    let link = Arc::new(SomeHang {
        inner: good,
        doc: Arc::new(linkdoc::parse(doc.as_bytes()).unwrap()),
    });
    let gov = Governor::new();
    // Timeout zero: AGENT_TIMEOUT, the production value.
    let g = Arc::new(AgentGatherer::new(
        link,
        cert,
        key,
        ca,
        Duration::ZERO,
        ScrapeGate::new(Some(gov.clone())),
    ));
    let t0 = std::time::Instant::now();
    let got = scrape_ok_lines(g).await;
    let took = t0.elapsed();
    let mut want = vec!["wg_link_agent_scrape_ok{server=a} 1".to_string()];
    want.extend((0..5).map(|i| format!("wg_link_agent_scrape_ok{{server=h{i}}} 0")));
    assert_eq!(got, want);
    assert!(
        took >= agent::AGENT_TIMEOUT && took < agent::AGENT_TIMEOUT + Duration::from_millis(800),
        "the gather took {took:?} (AGENT_TIMEOUT {:?})",
        agent::AGENT_TIMEOUT
    );
    assert_eq!(gov.used(Role::Link), 0);
}

/// Final review 2 A-I1: the agent families stay charged to the link role
/// through `Gatherers`' merge and their encoding; the charge goes only
/// with the `Gathered` (prom::handler drops it once the body is encoded).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_charge_held_until_encoded() {
    let v = vectors("agent_gather");
    let (link, _dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    let gov = Governor::new();
    let agent_g: Arc<dyn Gatherer> = Arc::new(AgentGatherer::new(
        link,
        cert,
        key,
        ca,
        Duration::from_secs(5),
        ScrapeGate::new(Some(gov.clone())),
    ));
    let reg = Arc::new(Registry::new());
    let all = Arc::new(Gatherers(vec![reg, agent_g]));
    let gov2 = gov.clone();
    tokio::task::spawn_blocking(move || {
        let got = all.gather();
        assert!(!got.hold.is_empty(), "the merge kept the agent's hold");
        let held = gov2.used(Role::Link);
        assert!(held > 0, "families uncharged after the merge");
        let mut sink = prom::expose::Sink::default();
        for f in &got.families {
            prom::expose::encode("text/plain; version=0.0.4; charset=utf-8", f, &mut sink)
                .unwrap();
        }
        assert!(String::from_utf8_lossy(&sink.body)
            .contains("portcullis_agent_up{server=\"a\"} 1"));
        assert_eq!(gov2.used(Role::Link), held, "charged until the body exists");
        drop(got);
        assert_eq!(gov2.used(Role::Link), 0, "given back with the Gathered");
        // Through the handler: charged inside, nothing left once it has
        // the body.
        let r = prom::handler(&*all, &Header::new(), b"");
        assert_eq!(gov2.used(Role::Link), 0);
        let wg::gocompat::http::Body::Plain(body) = r.answer.body else {
            panic!("not a plain body")
        };
        assert!(String::from_utf8_lossy(&body).contains("wg_link_agent_scrape_ok{server=\"a\"} 1"));
    })
    .await
    .unwrap();
}

/// A-I1: a `/metrics` that joined the flight in the air gets a charged
/// copy (or the shared families themselves as their last holder), never
/// an uncharged one: both results hold a charge until dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joined_gathers_hold_their_own_charge() {
    let v = vectors("agent_gather");
    let (_l, _dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    let gov = Governor::new();
    let g = Arc::new(AgentGatherer::new(
        hanging_agents(2),
        cert,
        key,
        ca,
        Duration::from_millis(500),
        ScrapeGate::new(Some(gov.clone())),
    ));
    let g1 = g.clone();
    let first = tokio::task::spawn_blocking(move || g1.gather());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let g2 = g.clone();
    let second = tokio::task::spawn_blocking(move || g2.gather());
    let (a, b) = (first.await.unwrap(), second.await.unwrap());
    assert_eq!(a.families, b.families);
    assert!(
        !a.hold.is_empty() && !b.hold.is_empty(),
        "an uncharged copy"
    );
    let both = gov.used(Role::Link);
    drop(a);
    let one = gov.used(Role::Link);
    assert!(one > 0 && one < both, "{one} of {both}");
    drop(b);
    assert_eq!(gov.used(Role::Link), 0);
}

/// Re-review I1 (c): one agent answering a body at MAX_AGENT_BODY within
/// every cap (20 000 series of ~200 bytes; 2000 families with ~2 KiB of
/// HELP) is scraped with the production governor's pool idle, and
/// `/metrics` serves it in the largest format (prototext) gzipped, the
/// governor refusing nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_legal_body_scraped_with_an_idle_pool() {
    let v = vectors("agent_gather");
    let (_l, _dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    // The densest for prototext against the body: 20 000 series of six
    // short labels (prototext ~6 × the text).
    let mut dense = "# TYPE portcullis_agent_d gauge\n".to_string();
    for i in 0..20000 {
        dense.push_str(&format!(
            "portcullis_agent_d{{a=\"\",b=\"\",c=\"\",d=\"\",e=\"\",i=\"{i}\"}} 1\n"
        ));
    }
    for body in [
        serde_json::json!({"series": 20000, "bytes": agent::MAX_AGENT_BODY}),
        serde_json::json!({"families": 2000, "bytes": agent::MAX_AGENT_BODY}),
        Value::String(dense),
    ] {
        let spec = serde_json::json!({"a": {"mode": "resp", "body": body}});
        let link = pin_agents(&v, spec.as_object().unwrap()).await;
        let gov = Governor::new();
        let g = Arc::new(AgentGatherer::new(
            link,
            cert.clone(),
            key.clone(),
            ca.clone(),
            Duration::from_secs(5),
            ScrapeGate::new(Some(gov.clone())),
        ));
        let shape = if body.is_string() {
            "dense".to_string()
        } else {
            body.to_string()
        };
        let (got, peak, _) = sampled(&gov, g.clone()).await;
        assert_eq!(got, ["wg_link_agent_scrape_ok{server=a} 1"], "{shape}");
        eprintln!("{shape}: the link's charge peaked at {peak} bytes");
        let all: Arc<dyn Gatherer> = g;
        let gov2 = gov.clone();
        let len = tokio::task::spawn_blocking(move || {
            let got = all.gather();
            eprintln!("the families and their hand-off held {} bytes", gov2.used(Role::Link));
            drop(got);
            let mut h = Header::new();
            h.add(
                b"Accept",
                b"application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=text",
            );
            h.add(b"Accept-Encoding", b"gzip");
            let r = prom::handler(&*all, &h, b"");
            assert_eq!(gov2.used(Role::Link), 0);
            let wg::gocompat::http::Body::Plain(body) = r.answer.body else {
                panic!("not a plain body")
            };
            body.len()
        })
        .await
        .unwrap();
        assert!(len > 0);
        assert_eq!(gov.refused(Role::Link), 0, "{shape}");
        assert_eq!(gov.used(Role::Link), 0);
    }
}

/// Round 2 (found by `merge_refusal_fails_only_the_largest`): a parse
/// gives its place back only once its charge is down to its families, so
/// the next parse's 48 MiB bound fits beside it: three good agents with
/// the production governor all get scrape_ok 1, every time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parses_one_after_another_all_fit() {
    let v = vectors("agent_gather");
    let (_l, _dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    let up = "# TYPE portcullis_agent_up gauge\nportcullis_agent_up 1\n";
    let spec = serde_json::json!({
        "a": {"mode": "resp", "body": up},
        "b": {"mode": "resp", "body": up},
        "c": {"mode": "resp", "body": up},
    });
    let link = pin_agents(&v, spec.as_object().unwrap()).await;
    let gov = Governor::new();
    let g = Arc::new(AgentGatherer::new(
        link,
        cert,
        key,
        ca,
        Duration::from_secs(5),
        ScrapeGate::new(Some(gov.clone())),
    ));
    for _ in 0..10 {
        let got = scrape_ok_lines(g.clone()).await;
        assert_eq!(got.len(), 3);
        assert!(got.iter().all(|l| l.ends_with(" 1")), "{got:?}");
    }
    assert_eq!(gov.refused(Role::Link), 0);
    assert_eq!(gov.used(Role::Link), 0);
}

/// Re-review I1 (b): a merge that doesn't fit fails only the agents that
/// don't: under a busy pool (4 MiB left during the merge) the agent with
/// the 2 MiB body gets scrape_ok 0, the two small ones keep 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn merge_refusal_fails_only_the_largest() {
    let v = vectors("agent_gather");
    let (_l, _dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    let spec = serde_json::json!({
        "a": {"mode": "resp", "body": {"series": 10000, "bytes": 2 << 20}},
        "b": {"mode": "resp", "body": "# TYPE portcullis_agent_up gauge\nportcullis_agent_up 1\n"},
        "c": {"mode": "resp", "body": "# TYPE portcullis_agent_up gauge\nportcullis_agent_up 1\n"},
    });
    let link = pin_agents(&v, spec.as_object().unwrap()).await;
    let gov = Governor::new();
    let g = Arc::new(AgentGatherer::new(
        link,
        cert,
        key,
        ca,
        Duration::from_secs(5),
        ScrapeGate::new(Some(gov.clone())),
    ));
    g.gate.set_merge_pressure(Some(4 << 20));
    let all = {
        let g = g.clone();
        tokio::task::spawn_blocking(move || lines_of(&*g).join("\n"))
            .await
            .unwrap()
    };
    for want in [
        "wg_link_agent_scrape_ok{server=a} 0",
        "wg_link_agent_scrape_ok{server=b} 1",
        "wg_link_agent_scrape_ok{server=c} 1",
        "portcullis_agent_up{server=b} 1",
        "portcullis_agent_up{server=c} 1",
    ] {
        assert!(all.contains(want), "missing {want:?} in\n{all}");
    }
    assert!(!all.contains("portcullis_agent_big"), "a's series kept");
    assert!(gov.refused(Role::Link) > 0);
    assert_eq!(gov.used(Role::Link), 0);
    // Without the pressure all three fit.
    g.gate.set_merge_pressure(None);
    let got = scrape_ok_lines(g).await;
    assert!(got.iter().all(|l| l.ends_with(" 1")), "{got:?}");
}

/// B-I1 (a): a /metrics while a gather is in flight shares it: one
/// scrape per agent for both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_gathers_share_one_flight() {
    let v = vectors("agent_gather");
    let (_l, _dir, cert, key, ca) = two_agents(&v, "portcullis_agent_up 1\n").await;
    let (link, dials) = counting(hanging_agents(2));
    let g = Arc::new(AgentGatherer::new(
        link,
        cert,
        key,
        ca,
        Duration::from_millis(500),
        ScrapeGate::ungoverned(),
    ));
    let first = tokio::spawn(scrape_ok_lines(g.clone()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = tokio::spawn(scrape_ok_lines(g.clone()));
    let (a, b) = (first.await.unwrap(), second.await.unwrap());
    assert_eq!(a, b);
    assert_eq!(a.len(), 2);
    assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 2);
    // Once it ended, the next gather scrapes again.
    let _ = scrape_ok_lines(g).await;
    assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 4);
}
