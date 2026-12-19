# Rust builder with pinned digest (a multi-arch index). It runs on the BUILD
# platform and cross-compiles for the target: a linux/arm64 image is built
# natively on an amd64 runner (and the other way round), never under QEMU.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0 AS build

# Cross target only (the triple that isn't the build host's): clang
# compiles ring's C / assembly for it (cc-rs passes --target) and rust-lld
# (shipped with the toolchain) links against Rust's self-contained musl. Pinned to the exact package version: apk checks it
# against the signed APKINDEX of the image's Alpine release, and a version
# the release no longer carries fails the build instead of floating.
# musl-dev, binutils and gcc come with the image.
RUN apk add --no-cache clang23=23.1.6-r0

WORKDIR /build

# Map TARGETARCH to Rust target triple
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) TARGET="x86_64-unknown-linux-musl" ;; \
      arm64) TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: $TARGETARCH" && exit 1 ;; \
    esac && \
    echo "$TARGET" > /build/target-triple && \
    rustup target add "$TARGET" && \
    HOST="$(rustc -vV | sed -n 's/^host: //p')" && \
    if [ "$TARGET" != "$HOST" ]; then \
      mkdir -p .cargo && \
      printf '[target.%s]\nlinker = "rust-lld"\n\n[env]\nCC_%s = "clang"\n' \
        "$TARGET" "$(echo "$TARGET" | tr - _)" > .cargo/config.toml; \
    fi
# A native target (the build host's own) keeps the image's gcc: the
# cross settings above name only the other triple, never the host's,
# whose proc-macros and build scripts link as host dylibs.

# Copy dependency manifests
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
# The vendored cryptography-x509 (pyca/cryptography 51.0.1's parser).
COPY vendor/ vendor/

# The dependencies alone first, against an empty crate: a layer keyed on
# the manifests, Cargo.lock and the vendored crate (CI's buildx cache
# scope is keyed on Cargo.lock), so a change in src/ rebuilds only the gate.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && : > src/lib.rs && \
    cargo build --locked --release --target "$(cat /build/target-triple)" && \
    rm -rf src

COPY src/ src/
# touch: COPY keeps the context's mtimes, which can be older than the
# empty crate's build above; cargo must rebuild the gate from the real src.
RUN TARGET="$(cat /build/target-triple)" && \
    touch src/main.rs src/lib.rs && \
    cargo build --locked --release --target "$TARGET" && \
    cp "target/$TARGET/release/group-gate" /usr/local/bin/group-gate

# Create empty data directory
RUN mkdir -p /empty-data

# Final minimal image, one per TARGETPLATFORM
FROM scratch

# Copy empty data directory with correct ownership and permissions
COPY --from=build --chown=10003:10001 --chmod=0750 /empty-data /data

# Copy the binary
COPY --from=build /usr/local/bin/group-gate /usr/local/bin/group-gate

USER 10003:10003
EXPOSE 8080

CMD ["/usr/local/bin/group-gate"]
