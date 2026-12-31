# nodeadm (contract §20.1, §20.2). The nodeagent binaries it serves on
# /node/nodeagent-<arch> come from the named build context `nodeagent`:
# the Hub's portcullis-nodeagent image (its files /nodeagent-linux-amd64 and
# /nodeagent-linux-arm64), pinned by digest once the Hub publishes it (plan
# Task 36, ruling P20); before that CI passes a directory built from the
# sibling Hub checkout (`--build-context nodeagent=<dir>`). The hostcare
# binaries (/node/hostcare-<arch>, §20.3) come from the named build context
# `hostcare`: core's portcullis-hostcare image (hostcare/Dockerfile), by
# digest in images.yml, the locally built one in CI's HA jobs
# (`--build-context hostcare=docker-image://portcullis-hostcare:ci`).
# golang:1.27.4-alpine3.24
FROM docker.io/library/golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go join.sh ./
# CI-only: GO_TAGS=testprovider admits the documentation ranges as public
# node addresses (e2e-ha-k3d's TEST-NET nodes; never a published image).
ARG GO_TAGS=""
RUN CGO_ENABLED=0 go build -trimpath -tags "$GO_TAGS" -ldflags="-s -w" -o /nodeadm .

# alpine:3.24.3
FROM docker.io/library/alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache ca-certificates \
 && addgroup -S -g 10010 nodeadm \
 && adduser -S -D -H -u 10010 -G nodeadm nodeadm \
 && install -d -m 0755 /usr/local/lib/portcullis
COPY --from=builder /nodeadm /usr/local/bin/nodeadm
COPY --from=nodeagent --chmod=0444 /nodeagent-linux-amd64 /usr/local/lib/portcullis/nodeagent-amd64
COPY --from=nodeagent --chmod=0444 /nodeagent-linux-arm64 /usr/local/lib/portcullis/nodeagent-arm64
COPY --from=hostcare --chmod=0444 /hostcare-linux-amd64 /usr/local/lib/portcullis/hostcare-amd64
COPY --from=hostcare --chmod=0444 /hostcare-linux-arm64 /usr/local/lib/portcullis/hostcare-arm64
# Non-root, restricted. Reads the enroll bearer (group 10010), writes
# nothing on disk: its state is the Secret nodeadm-state, its own key stays
# in memory. No etcd key (an etcd member removal is a nodeagent op).
USER 10010:10010
EXPOSE 8080 8443 9105
ENTRYPOINT ["nodeadm"]
CMD ["serve"]
