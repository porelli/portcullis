# Rust builder with pinned digest (a multi-arch index). It runs on the BUILD
# platform and cross-compiles for the target: a linux/arm64 image is built
# natively on an amd64 runner (and the other way round), never under QEMU.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.100.1-alpine3.25@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build

WORKDIR /build

# Map TARGETARCH to Rust target triple. A native target (the build host's
# own) installs nothing and keeps the image's gcc (musl-dev, binutils and
# gcc come with the image). Only a cross target (the other triple) gets:
# clang for ring's C / assembly (cc-rs passes --target) and rust-lld
# (shipped with the toolchain) to link against Rust's self-contained musl,
# both named for that triple alone — never the host's, whose proc-macros and
# build scripts link as host dylibs. clang is pinned by minor
# (clang23~23.1, apk's fuzzy match against the signed APKINDEX of the
# image's Alpine release): Alpine's point releases / rebuilds still install,
# another minor or major fails the build naming the package.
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

# The shared style sheets the pages inline (include_str!).
COPY assets/ assets/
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
