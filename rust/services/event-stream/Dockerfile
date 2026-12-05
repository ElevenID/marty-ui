# syntax=docker/dockerfile:1.7
FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS chef

RUN cargo install cargo-chef --locked --version 0.1.78

WORKDIR /build/rust

FROM chef AS planner

COPY rust /build/rust
COPY proto /build/proto
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder

COPY --from=planner /build/rust/recipe.json recipe.json
# Excluded vendored path dependencies are not reconstructed by the chef recipe.
COPY rust/vendor /build/rust/vendor
COPY proto /build/proto
RUN cargo chef cook --locked --release --workspace --recipe-path recipe.json

COPY contracts /build/contracts
COPY rust /build/rust
COPY proto /build/proto
RUN cargo build --locked --release -p marty-event-stream --bin marty-event-stream

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

ARG MARTY_RELEASE_VERSION=development
ARG MARTY_UI_SHA=unknown
LABEL org.opencontainers.image.source="https://github.com/ElevenID/marty-ui" \
      org.opencontainers.image.revision="${MARTY_UI_SHA}" \
      org.opencontainers.image.version="${MARTY_RELEASE_VERSION}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 marty \
    && useradd --system --uid 10001 --gid marty --no-create-home --shell /usr/sbin/nologin marty

COPY --from=builder /build/rust/target/release/marty-event-stream /usr/local/bin/marty-event-stream

ENV EVENT_STREAM_SERVICE_PORT=8015 \
    EVENT_STREAM_GRPC_ENABLED=true \
    EVENT_STREAM_GRPC_PORT=9015 \
    RUST_LOG=info

USER 10001:10001
EXPOSE 8015 9015
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=5 \
    CMD ["curl", "--fail", "http://127.0.0.1:8015/health"]
ENTRYPOINT ["/usr/local/bin/marty-event-stream"]

