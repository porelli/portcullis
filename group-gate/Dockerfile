# Rust builder with pinned digest
FROM docker.io/library/rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0 AS build

# Install musl-dev for static linking
RUN apk add --no-cache musl-dev

WORKDIR /build

# Map TARGETARCH to Rust target triple
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) TARGET="x86_64-unknown-linux-musl" ;; \
      arm64) TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: $TARGETARCH" && exit 1 ;; \
    esac && \
    echo "$TARGET" > /build/target-triple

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

# Final minimal image
FROM scratch

# Copy empty data directory with correct ownership and permissions
COPY --from=build --chown=10003:10001 --chmod=0750 /empty-data /data

# Copy the binary
COPY --from=build /usr/local/bin/group-gate /usr/local/bin/group-gate

USER 10003:10003
EXPOSE 8080

CMD ["/usr/local/bin/group-gate"]
