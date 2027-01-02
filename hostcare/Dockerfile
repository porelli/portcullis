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

# The portcullis-hostcare packages (packaging/build.sh, packaging/nfpm.yaml)
# of the two binaries above: the same bytes the image carries, so a package's
# binary is always the image's /hostcare-linux-<arch> (what nodeagent runs).
# nfpm's own image, pinned by digest (a multi-arch index), on the build
# platform: its static nfpm and busybox. VERSION: hostcare's version
# (images.yml X.Y.Z~dev.<epoch>.g<tree12>, release.yml X.Y.Z; empty =
# X.Y.Z~local); SOURCE_DATE_EPOCH: every mtime and the build time (two builds
# give byte-equal packages). A stage of its own: a new version never rebuilds
# the binaries.
FROM --platform=$BUILDPLATFORM ghcr.io/goreleaser/nfpm:v2.49.2@sha256:e99e1949b642d2062086ad5d26e83259ff063ee5e05d7dfec2d031af6d3e9c61 AS packages
ARG VERSION=""
ARG SOURCE_DATE_EPOCH=""
WORKDIR /build
COPY --from=build /out/hostcare-linux-amd64 /out/hostcare-linux-arm64 /out/
COPY --from=build /build/profile ./
COPY Cargo.toml SECURITY.md ./
COPY packaging/ packaging/
# The test-hooks build is read from the binaries' own profile (debug =
# HOSTCARE_TEST_BUILD=1): its packages always carry +testhooks.
RUN case "$(cat profile)" in release) T=0 ;; debug) T=1 ;; *) exit 1 ;; esac && \
    VERSION="$VERSION" SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" HOSTCARE_TEST_BUILD="$T" \
      sh packaging/build.sh /out/pkg && \
    chmod 0444 /out/pkg/*

# Never run as a service: `./portcullis host enable` and nodeagent `docker
# create` it and copy the host's binary out; the packages are copied out by
# the workflows (release assets, the packages repo).
FROM scratch

# One COPY per file, to /: no directory entries, root-owned; the binaries
# 0555, the packages 0444.
COPY --from=build /out/hostcare-linux-amd64 /hostcare-linux-amd64
COPY --from=build /out/hostcare-linux-arm64 /hostcare-linux-arm64
COPY --from=packages /out/pkg/hostcare-linux-amd64.deb /hostcare-linux-amd64.deb
COPY --from=packages /out/pkg/hostcare-linux-arm64.deb /hostcare-linux-arm64.deb
COPY --from=packages /out/pkg/hostcare-linux-amd64.rpm /hostcare-linux-amd64.rpm
COPY --from=packages /out/pkg/hostcare-linux-arm64.rpm /hostcare-linux-arm64.rpm

# Only so `docker create` works (it needs a command).
ENTRYPOINT ["/hostcare-linux-amd64"]
