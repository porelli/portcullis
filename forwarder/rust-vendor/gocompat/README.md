# gocompat

Go standard-library semantics for Portcullis' Rust security components. This is the canonical source, byte-copied into `<crate>/rust-vendor/gocompat/` by each consuming crate. Every module is pinned by Go-oracle vectors (`tests/vectors/`), which are never regenerated once their Go code is deleted.

It has no `[dependencies]`, only dev-dependencies for its tests, so Dependabot doesn't track it (a Dependabot change here would break `.github/ci/gocompat-copies.sh`): bump a dev-dependency by hand in `rust-shared/gocompat/` and copy the tree into every `<crate>/rust-vendor/gocompat/` in the same commit. A normal dependency added later needs the same re-vendoring on every bump.
