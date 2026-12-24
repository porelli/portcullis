#![no_main]
//! `wg_fuzz::harness::resolver_inbound` (seeds: `fuzz/seeds/resolver_inbound/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| wg_fuzz::harness::resolver_inbound(data));
