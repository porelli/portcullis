# golang:1.27.4-alpine3.24
FROM docker.io/library/golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder
WORKDIR /app
COPY go.mod ./
COPY *.go ./
COPY internal/ ./internal/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /mail-fake .

# alpine:3.24.3
FROM docker.io/library/alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# CI only (tests/e2e/apps/mail-fake): never published.
RUN addgroup -S -g 10011 mailfake \
 && adduser -S -D -H -u 10011 -G mailfake mailfake \
 && mkdir -p /data && chown 10011:10011 /data && chmod 0700 /data
COPY --from=builder /mail-fake /usr/local/bin/mail-fake
USER 10011:10011
VOLUME /data
EXPOSE 8080 8081 9100 10025 10465 10587 10993
ENTRYPOINT ["mail-fake"]
