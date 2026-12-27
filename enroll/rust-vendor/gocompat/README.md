# gocompat

Go standard-library semantics for Portcullis' Rust security components. This is the canonical source, byte-copied into `<crate>/rust-vendor/gocompat/` by each consuming crate (forwarder, enroll), without `tests/`: the copies carry no tests, and the canonical tests and vectors run here (`.github/ci/rust-crate-check.sh rust-shared/gocompat`, CI forwarder-rust and enroll-rust). Refresh a copy after a change, from the repository root:

```sh
rsync -a --delete --exclude tests/ --exclude target/ --exclude Cargo.lock rust-shared/gocompat/ <crate>/rust-vendor/gocompat/
```

`.github/ci/gocompat-copies.sh` checks every copy is identical (tests/, target/ and Cargo.lock aside) and has no `tests/`. Every module is pinned by Go-oracle vectors (`tests/vectors/`), which are never regenerated once their Go code is deleted.

`tests/vectors/` are fixed expectations: the forwarder's and enroll's Go oracles are deleted (their vectors are never regenerated), wg's `oracle_test.go` still writes its own; `tests/vectors/OWNERS` names each file's owner, and `.github/ci/gocompat-vector-owners.sh` (run by `gocompat-copies.sh`) fails on a file without one. `src/unicode_tables.rs` is Go 1.27's Unicode data, generated once by enroll's oracle (see its header).

Dependabot doesn't track it (a Dependabot change here would break `.github/ci/gocompat-copies.sh`): bump a dependency by hand in `rust-shared/gocompat/` and copy the tree into every `<crate>/rust-vendor/gocompat/` in the same commit; each consuming crate's own `Cargo.lock` then follows.
