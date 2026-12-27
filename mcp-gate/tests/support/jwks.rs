//! A fake Keycloak JWKS (the gate tests' `httptest` JWKS): one fixed
//! ES256 key served as a JWK set on loopback, every fetch counted, and
//! compact tokens signed with it (RFC 6979: deterministic, no RNG). The
//! key is a fixture: never a real one.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use tokio::net::TcpListener;

use gocompat::base64::url_nopad_encode;
use gocompat::http::server::{
    self as http_server, Body, Handler as HttpHandler, HandlerFuture, Request,
    ServerOptions as HttpOptions,
};
use gocompat::http::Answer;

/// The fixture's private scalar: these 32 ASCII bytes (RDSECRET30, a
/// test-only key).
const SCALAR: [u8; 32] = *b"RDSECRET30-jwks-fixture-p256-key";

pub const KID: &str = "fixture-es256";

pub struct Jwks {
    pub port: u16,
    pub fetches: Arc<AtomicUsize>,
    key: SigningKey,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Jwks {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Serve {
    doc: Vec<u8>,
    fetches: Arc<AtomicUsize>,
}

impl HttpHandler for Serve {
    fn serve<'a, 'c: 'a>(
        &'a self,
        _req: &'a Request,
        _body: &'a mut Body<'c>,
    ) -> HandlerFuture<'a> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let doc = self.doc.clone();
        Box::pin(async move {
            let mut a = Answer {
                status: 200,
                ..Answer::default()
            };
            a.header.set(b"Content-Type", b"application/json");
            a.body.write(&doc);
            a.into()
        })
    }
}

fn signing_key() -> SigningKey {
    SigningKey::from_slice(&SCALAR).expect("the fixture scalar is a valid key")
}

/// The JWK set document (`{"keys":[…]}`) of the fixture key.
pub fn document() -> Vec<u8> {
    // SEC1 uncompressed: 0x04 ‖ x ‖ y.
    let point = signing_key().verifying_key().to_sec1_bytes();
    assert_eq!(point.len(), 65, "an uncompressed point");
    let x = url_nopad_encode(point.get(1..33).expect("x"));
    let y = url_nopad_encode(point.get(33..65).expect("y"));
    format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"{KID}","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}]}}"#
    )
    .into_bytes()
}

impl Jwks {
    /// Serves [`document`] at every path of `http://127.0.0.1:<port>`.
    pub async fn start() -> Jwks {
        let fetches = Arc::new(AtomicUsize::new(0));
        let serve = Serve {
            doc: document(),
            fetches: fetches.clone(),
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let _ = http_server::serve(ln, Arc::new(serve), HttpOptions::default()).await;
        });
        Jwks {
            port,
            fetches,
            key: signing_key(),
            task,
        }
    }

    pub fn url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/realms/portcullis/protocol/openid-connect/certs",
            self.port
        )
    }

    /// A compact ES256 JWS of `claims` (raw JSON) under the fixture key.
    pub fn token(&self, claims: &str) -> String {
        sign(&self.key, claims)
    }
}

/// A compact ES256 JWS of `claims` under the fixture key, no server.
pub fn token(claims: &str) -> String {
    sign(&signing_key(), claims)
}

fn sign(key: &SigningKey, claims: &str) -> String {
    let header = format!(r#"{{"alg":"ES256","kid":"{KID}","typ":"JWT"}}"#);
    let input = format!(
        "{}.{}",
        url_nopad_encode(header.as_bytes()),
        url_nopad_encode(claims.as_bytes())
    );
    let sig: Signature = key.sign(input.as_bytes());
    format!("{input}.{}", url_nopad_encode(&sig.to_bytes()))
}
