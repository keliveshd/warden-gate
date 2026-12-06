# Build stage. The official rust image is buildpack-deps based, so pkg-config,
# gcc and the OpenSSL 3 headers native-tls needs are already there — no apt step,
# which also keeps `docker build` from pulling Debian mirrors on slow networks.
FROM rust:1-bookworm AS build

# Optional crates.io mirror for slow or filtered networks, e.g.
#   docker compose build --build-arg CARGO_MIRROR=sparse+https://rsproxy.cn/index/
# Left empty the build uses crates.io directly.
ARG CARGO_MIRROR=""

WORKDIR /src
RUN if [ -n "$CARGO_MIRROR" ]; then \
      printf '[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "%s"\n[net]\nretry = 5\n' \
        "$CARGO_MIRROR" > "$CARGO_HOME/config.toml"; \
    fi

# Dependencies get their own layer: a stub main compiles the whole dependency
# graph once, so editing a .rs file later reuses it instead of re-downloading
# and recompiling ~200 crates (that step dominated every rebuild).
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && cargo build --release \
    && rm -rf src

COPY src ./src
COPY static ./static
# Templates are compiled in (askama), so they must exist at build time.
COPY templates ./templates
# `touch` is load-bearing: the stub above left a newer artefact than these
# copied files, and cargo compares mtimes — without this the final image would
# ship the empty stub binary, which exits 0 immediately and looks like a crash
# loop under `restart: unless-stopped`.
RUN find src -name '*.rs' -exec touch {} + \
    && cargo build --release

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
