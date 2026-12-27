//! The fuzz harness (plan Task 20): `harness` holds one function per
//! target; `fuzz_targets/<name>.rs` hands libFuzzer's input to it.

pub mod harness;
