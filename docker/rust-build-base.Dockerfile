# syntax=docker/dockerfile:1.7
FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS official-rust

FROM scratch AS build-tools
ADD --checksum=sha256:aca691abfbfbbe00d482e0ed2249eec3091b65e96a0ce92947fb5b254d48b16d https://github.com/LukeMathWalker/cargo-chef/releases/download/v0.1.78/cargo-chef-x86_64-unknown-linux-musl.tar.xz /cargo-chef.tar.xz
ADD --checksum=sha256:a3696680d99e692970590a178bc3a33d78d60d1c6dc9db7a11b557b02b751f5d https://github.com/rui314/mold/releases/download/v2.41.0/mold-2.41.0-x86_64-linux.tar.gz /mold.tar.gz
ADD --checksum=sha256:aec995a83ad3dff3d14b6314e08858b7b73d35ca85a5bcf3d3a9ec07dee35588 https://github.com/mozilla/sccache/releases/download/v0.16.0/sccache-v0.16.0-x86_64-unknown-linux-musl.tar.gz /sccache.tar.gz

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

RUN apt-get --error-on=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl g++ gcc git libc6-dev libssl-dev make pkg-config python3 xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Preserve the exact toolchain already used for release compilation.
COPY --from=official-rust /usr/local/rustup /usr/local/rustup
COPY --from=official-rust /usr/local/cargo/bin /usr/local/cargo/bin
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup RUST_VERSION=1.95.0
ENV PATH=/usr/local/cargo/bin:$PATH

RUN --mount=type=bind,from=build-tools,target=/archives,readonly \
    set -eu; \
    tar -xJf /archives/cargo-chef.tar.xz -C /usr/local/bin --strip-components=1 cargo-chef-x86_64-unknown-linux-musl/cargo-chef; \
    tar -xzf /archives/mold.tar.gz -C /usr/local/bin --strip-components=2 mold-2.41.0-x86_64-linux/bin/mold; \
    ln -s mold /usr/local/bin/ld.mold; \
    tar -xzf /archives/sccache.tar.gz -C /usr/local/bin --strip-components=1 sccache-v0.16.0-x86_64-unknown-linux-musl/sccache
ARG APPLICATION_SOURCE_REPOSITORY=ElevenID/marty-ui
ARG APPLICATION_SOURCE_SHA
LABEL org.opencontainers.image.source="https://github.com/${APPLICATION_SOURCE_REPOSITORY}" \
      org.opencontainers.image.revision="${APPLICATION_SOURCE_SHA}"
