// group_gate library crate
// Modules will be added by later tasks

// `test-hooks` (CrlCache::with_states) is enabled only by the tests' own
// dev-dependency on this crate; an optimised build with it is refused, so
// no release binary can carry a hook that marks a CA ready by hand.
#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("the test-hooks feature is for tests only (debug builds)");

pub mod attributes;
pub mod certs;
pub mod config;
pub mod crl;
pub mod decision;
pub mod handler;
pub mod hosts;
pub mod impersonation;
pub mod log_server;
pub mod metrics;
pub mod opened_log;
pub mod pages;
pub mod paths;
pub mod policy;
pub mod policy_error;
pub mod public_guard;
pub mod pydatetime;
pub mod pydict;
pub mod pyfmt;
pub mod pyhttp;
pub mod pyipaddress;
pub mod pyjson;
pub mod pynum;
pub mod pyprintable;
pub mod pyre;
pub mod pyunicode;
mod pyunicode_tables;
pub mod pyurl;
pub mod rules;
pub mod server;
pub mod session;
pub mod shadow;
pub mod vpn;
pub mod x509;
