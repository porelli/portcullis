# Rust builder with pinned digest (a multi-arch index). It runs on the BUILD
# platform and cross-compiles for the target: a linux/arm64 image is built
# natively on an amd64 runner (and the other way round), never under QEMU.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-alpine3.25@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build

WORKDIR /build

# Map TARGETARCH to Rust target triple. A native target (the build host's
# own) installs nothing and keeps the image's gcc (musl-dev, binutils and
# gcc come with the image). Only a cross target (the other triple) gets
# rust-lld (shipped with the toolchain) to link against Rust's self-contained
# musl — never the host's, whose proc-macros and build scripts link as host
# dylibs. No clang here: `cargo tree` shows no C-compiling crates.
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
      rustup target add "$TARGET" && \
      mkdir -p .cargo && \
      printf '[target.%s]\nlinker = "rust-lld"\n' "$TARGET" > .cargo/config.toml; \
    fi

# Copy dependency manifests
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
# The vendored gocompat.
COPY rust-vendor/ rust-vendor/

# The dependencies alone first, against an empty crate: a layer keyed on
# the manifests, Cargo.lock and the vendored crate (CI's buildx cache
# scope is keyed on Cargo.lock), so a change in src/ rebuilds only the forwarder.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && : > src/lib.rs && \
    cargo build --locked --release --target "$(cat /build/target-triple)" && \
    rm -rf src

COPY src/ src/
# touch: COPY keeps the context's mtimes, which can be older than the
# empty crate's build above; cargo must rebuild the forwarder from the real src.
RUN TARGET="$(cat /build/target-triple)" && \
    touch src/main.rs src/lib.rs && \
    cargo build --locked --release --target "$TARGET" && \
    cp "target/$TARGET/release/forwarder" /usr/local/bin/forwarder

# Final minimal image, one per TARGETPLATFORM
FROM scratch

# Copy the binary
COPY --from=build /usr/local/bin/forwarder /forwarder

# Runs in a VPN client's network namespace (network_mode: service:<gateway>)
# and forwards :443 to PORTCULLIS_VPN_EDGE with a PROXY v2 header (contract
# §16). nobody; binding :443 needs net.ipv4.ip_unprivileged_port_start = 0
# (Docker's default in a container netns) or cap_add NET_BIND_SERVICE
# (templates add it for rootless Podman).
USER 65534:65534
ENTRYPOINT ["/forwarder"]
