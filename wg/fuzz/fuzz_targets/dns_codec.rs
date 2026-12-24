#![no_main]
//! `wg_fuzz::harness::dns_codec` (seeds: `fuzz/seeds/dns_codec/`).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| wg_fuzz::harness::dns_codec(data));
