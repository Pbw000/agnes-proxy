# syntax=docker/dockerfile:1
#
# AgnesProxy — single static-ish binary (rusqlite bundled, rustls), web console
# embedded via include_str!, so the runtime image needs nothing but the binary,
# ca-certificates and a writable /data volume.

# ---------- build ----------
FROM rust:1-slim-bookworm AS builder

ARG CARGO_BUILD_JOBS=default
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} \
    CARGO_NET_RETRY=5 \
    CARGO_TERM_COLOR=never

WORKDIR /build

# Dependency layer first: a stub main + stub assets let cargo compile every
# dependency (rusqlite bundled SQLite is the slow one) before source changes.
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
RUN mkdir -p src web \
    && echo 'fn main() {}' > src/main.rs \
    && : > src/lib.rs \
    && printf '<!doctype html>\n' > web/index.html \
    && printf '\n' > web/app.js \
    && printf '\n' > web/style.css \
    && cargo build --release --locked \
    && rm -rf src web \
    && rm -f target/release/agnes-proxy \
    && rm -rf target/release/deps/agnes_proxy-* target/release/.fingerprint/agnes-proxy-*

COPY src ./src
COPY web ./web
RUN cargo build --release --locked

# ---------- runtime ----------
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --home-dir /app --shell /usr/sbin/nologin agnes \
    && mkdir -p /data \
    && chown 10001:10001 /data

WORKDIR /app
COPY --from=builder /build/target/release/agnes-proxy /usr/local/bin/agnes-proxy

# Config file is optional: a missing AGNES_PROXY_CONFIG means "defaults + env".
# Put a real config.toml (with [[slots]]) in /data only for one-shot seeding;
# upstream keys live encrypted in the DB after the first import.
ENV AGNES_PROXY_LISTEN=0.0.0.0:8090 \
    AGNES_PROXY_DB=/data/agnes_proxy.db \
    AGNES_PROXY_DATA_DIR=/data \
    AGNES_PROXY_CONFIG=/data/config.toml \
    AGNES_PROXY_UPSTREAM=https://api.agnes-ai.cn \
    RUST_LOG=info

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8090/healthz || exit 1

ENTRYPOINT ["agnes-proxy"]
