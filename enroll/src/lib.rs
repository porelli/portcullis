//! enroll — Portcullis' setup links, the `portcullis-invite` OIDC provider
//! and the certificate API (the Go `enroll/` port; the Go code is the spec).

#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is only allowed in debug builds");
#[cfg(all(feature = "diffharness", not(debug_assertions)))]
compile_error!("diffharness is only allowed in debug builds");

/// Go's semantics (the vendored copy of rust-shared/gocompat).
pub use gocompat;

// The modules mirror the Go files (design "enroll → Modules").
pub mod answer;
pub mod ber;
pub mod browsercert;
pub mod certapi;
pub mod cli;
pub mod config;
pub mod csr;
pub mod goclient;
pub mod invite;
pub mod keycloak;
pub mod ldap;
pub mod nodes;
pub mod pages;
pub mod pkcs12;
pub mod rng;
pub mod self_renew;
pub mod server;
/// Shadow mode (branch shadow/enroll-rust only, never merged).
pub mod shadow;
pub mod ssh;
pub mod vault;
pub mod vault_auth;
