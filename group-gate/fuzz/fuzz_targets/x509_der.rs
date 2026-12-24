#![no_main]
//! `group_gate_fuzz::harness::x509_der` (seeds: `fuzz/seeds/x509_der/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| group_gate_fuzz::harness::x509_der(data));
