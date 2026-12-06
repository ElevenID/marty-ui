# syntax=docker/dockerfile:1.7
FROM ghcr.io/elevenid/marty-ui-oss/rust-build-base@sha256:cea17e4a5da9241a75b5b84de42e01dad2da8068edc5349c1efe81d3d253dcaa AS builder
WORKDIR /build/rust
COPY rust /build/rust
COPY proto /build/proto
COPY contracts /build/contracts
ARG CARGO_BUILD_JOBS=1
RUN CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS}" cargo build --locked --release -p marty-signing-keys --bin marty-signing-keys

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
COPY --from=builder /build/rust/target/release/marty-signing-keys /usr/local/bin/marty-signing-keys
ENV SIGNING_KEYS_SERVICE_PORT=8017 \
    MARTY_RELEASE_VERSION=${MARTY_RELEASE_VERSION} \
    MARTY_UI_SHA=${MARTY_UI_SHA} \
    RUST_LOG=info
USER 10001:10001
EXPOSE 8017
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=5 \
    CMD ["curl", "--fail", "http://127.0.0.1:8017/health"]
ENTRYPOINT ["/usr/local/bin/marty-signing-keys"]
