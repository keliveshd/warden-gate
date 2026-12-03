# Build stage: plain Debian + OpenSSL dev headers keeps native-tls happy
# without dragging in a musl toolchain.
FROM rust:1-bookworm AS build

WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl3 ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data gate \
    && mkdir -p /data \
    && chown gate /data

COPY --from=build /src/target/release/warden-gate /usr/local/bin/warden-gate

USER gate
WORKDIR /data
ENV GATE_DB=/data/requests.jsonl \
    PORT=3200 \
    RUST_LOG=info

EXPOSE 3200
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD curl -fsS http://127.0.0.1:3200/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/warden-gate"]
