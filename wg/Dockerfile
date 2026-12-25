# The Rust wg (plan 2026-12-23-rust-wg) → portcullis-wg: compose, the chart,
# every CI / e2e job and the CLI build this one. (wg/Go.Dockerfile is the
# Go wg, kept only for the diff harness and the replay until Task 24.)
# Rust builder with pinned digest (a multi-arch index; group-gate's and the
# forwarder's). It runs on the BUILD platform and cross-compiles for
# the target: a linux/arm64 image is built natively on an amd64 runner (and
# the other way round), never under QEMU.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0 AS builder

WORKDIR /build

# Map TARGETARCH to Rust target triple. A native target (the build host's
# own) installs nothing and keeps the image's gcc (musl-dev, binutils and
# gcc come with the image). Only a cross target (the other triple) gets
# group-gate's cross tools: clang (pinned, alpine's clang23) for ring's C —
# wg links ring through gotatun and rustls, so the forwarder's shape
# without a C cross compiler fails there — and rust-lld (shipped with the
# toolchain) to link against Rust's self-contained musl, never the host's,
# whose proc-macros and build scripts link as host dylibs.
# TARGETARCH is set by BuildKit and buildah; a builder without platform ARGs
# (the legacy builder, DOCKER_BUILDKIT=0) leaves it empty and builds for its
# own machine, so `uname -m` (x86_64 / aarch64) names the target there.
ARG TARGETARCH
RUN ARCH="${TARGETARCH:-$(uname -m)}" && \
    case "$ARCH" in \
      amd64|x86_64) TARGET="x86_64-unknown-linux-musl" ;; \
      arm64|aarch64) TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: $ARCH" && exit 1 ;; \
    esac && \
    echo "$TARGET" > /build/target-triple && \
    HOST="$(rustc -vV | sed -n 's/^host: //p')" && \
    if [ "$TARGET" != "$HOST" ]; then \
      apk add --no-cache 'clang23~23.1' && \
      rustup target add "$TARGET" && \
      mkdir -p .cargo && \
      printf '[target.%s]\nlinker = "rust-lld"\n\n[env]\nCC_%s = "clang"\n' \
        "$TARGET" "$(echo "$TARGET" | tr - _)" > .cargo/config.toml; \
    fi

# /data (wg_data): status.json, 0640; its group 10001 (the Hub's) comes
# from the setgid directory (stack_prepare's volume_own makes the volume
# 10006:10001 2750, and Docker copies this mountpoint's owner / mode onto
# an EMPTY named volume): wg is in no other group. The scratch image gets
# it only by the COPY below. Neither `COPY --chown --chmod=2750` (BuildKit
# drops the setgid bit: drwxr-x---) nor copying the directory itself (COPY
# copies a directory's contents: the target is a fresh root 0755) keeps it,
# so the builder makes it as /rootfs/data and the COPY takes /rootfs/'s
# entries, which keep their owner and mode. CI checks the setgid bit
# survives on BuildKit and buildah (.github/ci/wg-image.sh).
RUN mkdir -p /rootfs/data && chown 10006:10001 /rootfs/data && chmod 2750 /rootfs/data

# Copy dependency manifests
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
# The vendored gocompat.
COPY rust-vendor/ rust-vendor/

# The dependencies alone first, against an empty crate: a layer keyed on
# the manifests, Cargo.lock and the vendored crate, so a change in src/
# rebuilds only wg.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && : > src/lib.rs && \
    cargo build --locked --release --target "$(cat /build/target-triple)" && \
    rm -rf src

COPY src/ src/
# touch: COPY keeps the context's mtimes, which can be older than the
# empty crate's build above; cargo must rebuild wg from the real src.
RUN TARGET="$(cat /build/target-triple)" && \
    touch src/main.rs src/lib.rs && \
    cargo build --locked --release --target "$TARGET" && \
    cp "target/$TARGET/release/wg" /wg

# Final minimal image, one per TARGETPLATFORM
FROM scratch

COPY --from=builder /rootfs/ /
COPY --from=builder /wg /wg

# Userspace WireGuard (the noise layer + smoltcp): no capability, no
# /dev/net/tun, an ordinary UDP socket. Reads /vpn-doc/vpn.json (the
# vpn_doc volume, read-only) and /run/portcullis/wg/people.key, writes only
# /data. No engine access (contract §16).
USER 10006:10006
VOLUME /data
ENTRYPOINT ["/wg"]
CMD ["run"]
