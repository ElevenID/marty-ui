# syntax=docker/dockerfile:1.7
FROM scratch AS rust-toolchain
ADD --checksum=sha256:8426a3d170a5879f5682f5fbdd024a1779b3951e7baba685af2d6dc32a6dfc15 https://static.rust-lang.org/dist/rustc-1.95.0-x86_64-unknown-linux-gnu.tar.xz /rustc.tar.xz
ADD --checksum=sha256:e74edd2cf7d0f1f1383b4f00eb90c843750bc489e2ccf7214e6476678a907425 https://static.rust-lang.org/dist/cargo-1.95.0-x86_64-unknown-linux-gnu.tar.xz /cargo.tar.xz
ADD --checksum=sha256:047ea7098803d3500fa1072e9cee5392697e21525559e4458128a2bf874aa382 https://static.rust-lang.org/dist/rust-std-1.95.0-x86_64-unknown-linux-gnu.tar.xz /rust-std.tar.xz

FROM scratch AS build-tools
ADD --checksum=sha256:aca691abfbfbbe00d482e0ed2249eec3091b65e96a0ce92947fb5b254d48b16d https://github.com/LukeMathWalker/cargo-chef/releases/download/v0.1.78/cargo-chef-x86_64-unknown-linux-musl.tar.xz /cargo-chef.tar.xz
ADD --checksum=sha256:a3696680d99e692970590a178bc3a33d78d60d1c6dc9db7a11b557b02b751f5d https://github.com/rui314/mold/releases/download/v2.41.0/mold-2.41.0-x86_64-linux.tar.gz /mold.tar.gz
ADD --checksum=sha256:aec995a83ad3dff3d14b6314e08858b7b73d35ca85a5bcf3d3a9ec07dee35588 https://github.com/mozilla/sccache/releases/download/v0.16.0/sccache-v0.16.0-x86_64-unknown-linux-musl.tar.gz /sccache.tar.gz

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

RUN apt-get --error-on=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl g++ gcc git libc6-dev libssl-dev make pkg-config python3 xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Install the same locked compiler directly on the Ubuntu build base.
RUN --mount=type=bind,from=rust-toolchain,target=/rust-archives,readonly \
    set -eu; \
    for component in rustc cargo rust-std; do \
        mkdir -p /tmp/rust-component; \
        tar -xJf "/rust-archives/$component.tar.xz" -C /tmp/rust-component --strip-components=1; \
        /tmp/rust-component/install.sh --prefix=/usr/local --disable-ldconfig; \
        rm -rf /tmp/rust-component; \
    done; \
    install -d /usr/local/cargo/bin
ENV CARGO_HOME=/usr/local/cargo RUST_VERSION=1.95.0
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
