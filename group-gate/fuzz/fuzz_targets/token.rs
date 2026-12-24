#![no_main]
//! `group_gate_fuzz::harness::token` (seeds: `fuzz/seeds/token/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| group_gate_fuzz::harness::token(data));
