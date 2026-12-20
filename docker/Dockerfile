# syntax=docker/dockerfile:1.7
#
# One image with both binaries: `proxyx` (gateway, warmer, control, limiter, migrate)
# and `proxyx-intercept` (the session proxy). Build from the repository root:
#
#   docker build -f docker/Dockerfile -t proxyx:dev .
#
# Pass the commit so `--version` and the control API's `GET /source` report it (the build
# context has no .git): --build-arg PROXYX_BUILD_COMMIT=$(git rev-parse HEAD)
#
# Select a role with the command, for example `proxyx gateway` or `proxyx-intercept`.

# Base images are pinned by manifest-list digest; Dependabot proposes the digests (.github/dependabot.yml).
# The builder tag matches rust-toolchain.toml: cargo installs the version that file names, so
# change the file and the tag together.
FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS builder
# cmake, clang and perl build BoringSSL (the session proxy's upstream TLS stack);
# librdkafka needs libssl-dev, libsasl2-dev and zlib; protoc is vendored by the workspace.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential cmake clang libclang-dev perl pkg-config protobuf-compiler \
        libssl-dev libsasl2-dev zlib1g-dev libzstd-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY vendor ./vendor
ARG PROXYX_BUILD_COMMIT=
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p proxyx -p proxyx-intercept \
    && install -D -m 0755 target/release/proxyx /out/proxyx \
    && install -D -m 0755 target/release/proxyx-intercept /out/proxyx-intercept

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime
# openssl and curl are used by the dev compose stack (CA generation, health checks);
# libssl3 is linked by the control plane's Kafka client.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 libsasl2-2 openssl curl tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 proxyx \
    && useradd --system --uid 10001 --gid proxyx --home-dir /var/lib/proxyx --create-home --shell /usr/sbin/nologin proxyx \
    && mkdir -p /etc/proxyx/data /etc/proxyx/secrets /var/lib/proxyx/sqlite \
    && chown -R proxyx:proxyx /etc/proxyx /var/lib/proxyx
COPY --from=builder /out/proxyx /out/proxyx-intercept /usr/local/bin/
LABEL org.opencontainers.image.title="ProxyX" \
      org.opencontainers.image.description="Proxy gateway, session proxy, control plane and rate-limit service" \
      org.opencontainers.image.source="https://github.com/noxred-research/proxyx" \
      org.opencontainers.image.url="https://proxyx.dev" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
USER proxyx:proxyx
WORKDIR /var/lib/proxyx
# Gateway: CONNECT 8080, SOCKS5 1080, probe 8082, control API 8081, ops 8888.
# Session proxy: CONNECT 8443, SOCKS5 1080, admin 8888. Control plane: API 9000, ingester health 9001.
# Limiter: 39091.
EXPOSE 8080 8081 8082 8443 8888 9000 9001 1080 39091
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["proxyx", "--help"]
