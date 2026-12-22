# gocompat

Go standard-library semantics for Portcullis' Rust security components. This is the canonical source, byte-copied into `<crate>/vendor/gocompat/` by each consuming crate. Every module is pinned by Go-oracle vectors (`tests/vectors/`), which are never regenerated once their Go code is deleted.
