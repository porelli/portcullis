#![no_main]
//! `group_gate_fuzz::harness::rules` (seeds: `fuzz/seeds/rules/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| group_gate_fuzz::harness::rules(data));
