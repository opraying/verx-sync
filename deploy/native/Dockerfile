# syntax=docker/dockerfile:1.7
# Multi-stage native build for verx_sync_server (Blood 0.0.25)

FROM debian:bookworm-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git build-essential pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="/root/.blood/bin:${PATH}"
WORKDIR /src
COPY . .

RUN BLOOD_PKG_ALLOW_LOCAL=1 blood build --opt 3 verx_sync_server \
    && install -D -m 0755 .blood/bin/verx_sync_server /out/verx_sync_server

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10002 --home /data --shell /usr/sbin/nologin verxsync \
    && install -d -o verxsync -g verxsync -m 0750 /data /data/db

COPY --from=builder /out/verx_sync_server /usr/local/bin/verx_sync_server

USER verxsync
WORKDIR /data

ENV VERX_SYNC_HOST=0.0.0.0 \
    VERX_SYNC_PORT=8788 \
    VERX_SYNC_ENV=production \
    VERX_SYNC_DB_PATH=/data/db/verx-sync.db

VOLUME ["/data/db"]
EXPOSE 8788

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8788/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/verx_sync_server"]
