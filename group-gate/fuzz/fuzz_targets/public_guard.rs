#![no_main]
//! `group_gate_fuzz::harness::public_guard` (seeds: `fuzz/seeds/public_guard/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| group_gate_fuzz::harness::public_guard(data));
