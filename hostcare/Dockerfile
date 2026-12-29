# Rust builder with pinned digest (a multi-arch index). It runs on the BUILD
# platform and builds BOTH static binaries, whatever the target platform: its
# own triple with the image's gcc, the other one cross-compiled (never under
# QEMU). The image carries the two files the installer copies onto a host.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-alpine3.25@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build

WORKDIR /build

# 1 = CI's VM jobs only: the test-only hooks, in the debug profile (lib.rs
# refuses them in a release build). The published image is 0.
ARG HOSTCARE_TEST_BUILD=0

# Both binaries must be static-pie with full RELRO.
# x86_64: rustc's default for the triple. Built natively it keeps the image's
# gcc; cross, rust-lld (shipped with the toolchain) links it against Rust's
# self-contained musl.
# aarch64: rustc's default is a non-PIE static executable (no dynamic section,
# so no BIND_NOW). It is linked the same way on every build platform: rust-lld,
# PIE, the toolchain's self-relocating rcrt1.o instead of crt1.o. In
# `rustflags`, which with --target never touch the host's build scripts and
# proc-macros (a `linker =` key would, on an aarch64 builder).
# No clang here: `cargo tree` shows no C-compiling crates.
RUN HOST="$(rustc -vV | sed -n 's/^host: //p')" && \
    case "$HOST" in \
      x86_64-unknown-linux-musl) rustup target add aarch64-unknown-linux-musl ;; \
      aarch64-unknown-linux-musl) rustup target add x86_64-unknown-linux-musl ;; \
      *) echo "Unsupported build platform: $HOST" && exit 1 ;; \
    esac && \
    SC="$(rustc --print sysroot)/lib/rustlib/aarch64-unknown-linux-musl/lib/self-contained" && \
    test -f "$SC/rcrt1.o" && test -f "$SC/crti.o" && test -f "$SC/crtn.o" && \
    mkdir -p .cargo && \
    { \
      echo '[target.aarch64-unknown-linux-musl]'; \
      echo 'rustflags = ["-Clinker=rust-lld", "-Clink-self-contained=no",'; \
      echo '  "-Clink-arg=-pie", "-Clink-arg=--no-dynamic-linker", "-Clink-arg=-znow", "-Clink-arg=-ztext",'; \
      printf '  "-Clink-arg=%s/rcrt1.o", "-Clink-arg=%s/crti.o", "-Clink-arg=%s/crtn.o", "-Lnative=%s"]\n' "$SC" "$SC" "$SC" "$SC"; \
      if [ "$HOST" != x86_64-unknown-linux-musl ]; then \
        printf '[target.x86_64-unknown-linux-musl]\nlinker = "rust-lld"\n'; \
      fi; \
    } > .cargo/config.toml

# The one place the cargo arguments are chosen: both builds below run it.
RUN case "$HOSTCARE_TEST_BUILD" in \
      0) ARGS="--release"; PROFILE=release ;; \
      1) ARGS="--features test-hooks"; PROFILE=debug ;; \
      *) echo "HOSTCARE_TEST_BUILD must be 0 or 1 (got: $HOSTCARE_TEST_BUILD)" && exit 1 ;; \
    esac && \
    printf '#!/bin/sh\nset -e\ncargo build --locked %s --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl\n' "$ARGS" > build.sh && \
    echo "$PROFILE" > profile

# Copy dependency manifests
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./

# The dependencies alone first, against an empty crate: a layer keyed on the
# manifests and Cargo.lock (CI's buildx cache scope is keyed on Cargo.lock),
# so a change in src/ rebuilds only hostcare.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && : > src/lib.rs && \
    sh build.sh && \
    rm -rf src

COPY src/ src/
# touch: COPY keeps the context's mtimes, which can be older than the
# empty crate's build above; cargo must rebuild hostcare from the real src.
RUN touch src/main.rs src/lib.rs && \
    sh build.sh && \
    PROFILE="$(cat profile)" && \
    mkdir /out && \
    install -m 0555 "target/x86_64-unknown-linux-musl/$PROFILE/hostcare" /out/hostcare-linux-amd64 && \
    install -m 0555 "target/aarch64-unknown-linux-musl/$PROFILE/hostcare" /out/hostcare-linux-arm64

# Never run as a service: `./portcullis host enable` and nodeagent `docker
# create` it and copy the host's binary out.
FROM scratch

# One COPY per file, to /: no directory entries, root-owned, mode 0555.
COPY --from=build /out/hostcare-linux-amd64 /hostcare-linux-amd64
COPY --from=build /out/hostcare-linux-arm64 /hostcare-linux-arm64

# Only so `docker create` works (it needs a command).
ENTRYPOINT ["/hostcare-linux-amd64"]
