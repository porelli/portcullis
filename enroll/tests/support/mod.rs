//! Test helpers shared by the integration tests.

// Each test binary compiles its own copy and uses only part of it.
#[allow(dead_code)]
pub mod fake_ldap;
#[allow(dead_code)]
pub mod fake_vault;
#[allow(dead_code)]
pub mod p12;
#[allow(dead_code)]
pub mod pki;
#[allow(dead_code)]
pub mod world;
