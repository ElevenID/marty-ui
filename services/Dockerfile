# syntax=docker/dockerfile:1.7
# Public Marty service image. Build context: marty-ui repository root.
FROM ghcr.io/elevenid/marty-ui-oss/rust-build-base@sha256:30680ec6e6db4ded6d44e34f00951327a9395128bca3a20dfe33e4a36844fa06 AS rust-service-base

ARG PRIVATE_FORKS_ENABLED=false
# The reader is never a build argument or image environment variable.
COPY .github/scripts/private-forks.py /usr/local/lib/marty-private-forks.py

ENV RUSTFLAGS="-C link-arg=-fuse-ld=mold"

WORKDIR /build/rust

FROM rust-service-base AS rust-service-planner

COPY rust /build/rust
COPY proto /build/proto
RUN cargo chef prepare --recipe-path recipe.json

FROM rust-service-base AS rust-service-cache

COPY --chmod=755 scripts/ci/run-public-rust-build.sh /usr/local/bin/run-public-rust-build
COPY --chmod=644 scripts/ci/public-sccache-stats.awk /usr/local/bin/public-sccache-stats.awk

FROM scratch AS marty-release-compiler-seed

FROM rust-service-cache AS rust-service-dependencies

# Populate only the two reviewed public Git databases without the reader secret.
# Keep this separately cacheable on the lock and exact helper code.
COPY scripts/ci/ci_seed_public_pki.py /usr/local/lib/marty-public-pki-seed.py
COPY scripts/ci/seed-container-public-pki.py /usr/local/bin/seed-container-public-pki.py
COPY rust/Cargo.lock /tmp/marty-public-pki-Cargo.lock
RUN if [ "$PRIVATE_FORKS_ENABLED" = true ]; then \
      python3 -I /usr/local/bin/seed-container-public-pki.py; \
    fi \
    && rm /tmp/marty-public-pki-Cargo.lock
COPY --from=rust-service-planner /build/rust/recipe.json recipe.json
# Excluded vendored path dependencies are not reconstructed by the chef recipe.
COPY rust/vendor /build/rust/vendor
COPY proto /build/proto
# Materialize manifests without compiling or running package build scripts.
# This is the only instruction with access to the private source-reader mount.
RUN --mount=type=secret,id=private_forks_read_token \
    if [ "$PRIVATE_FORKS_ENABLED" = true ]; then \
      cargo chef cook --no-build --recipe-path recipe.json \
      && CARGO_HOME=/opt/private-cargo python3 /usr/local/lib/marty-private-forks.py \
        fetch --container --token-file /run/secrets/private_forks_read_token; \
    fi
# A private cold CI runner cannot import a shared dependency layer.
ARG MARTY_COLD_CI_BUILD=false
RUN --mount=type=cache,id=marty-public-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=marty-public-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=secret,id=sccache_token \
    --mount=type=secret,id=sccache_url \
    --mount=type=secret,id=sccache_mode \
    if [ "$PRIVATE_FORKS_ENABLED" = true ] && [ "$MARTY_COLD_CI_BUILD" = true ]; then \
      printf '%s\n' 'Compiling dependencies in the source build on this private cold CI runner.'; \
    else \
      run-public-rust-build cargo chef cook --locked --release --workspace --recipe-path recipe.json; \
    fi

FROM rust-service-dependencies AS rust-service-source

COPY rust /build/rust
COPY proto /build/proto
COPY contracts /build/contracts
COPY services/auth/assets /build/services/auth/assets
COPY --chmod=755 scripts/build-rust-service-binaries.sh /usr/local/bin/build-rust-service-binaries

FROM rust-service-source AS rust-service-primary-libraries
RUN --mount=type=cache,id=marty-public-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=marty-public-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=secret,id=sccache_token \
    --mount=type=secret,id=sccache_url \
    --mount=type=secret,id=sccache_mode \
    --mount=type=bind,from=marty-release-compiler-seed,source=/,target=/run/marty-release-seed,ro \
    --mount=type=tmpfs,target=/run/marty-release-sccache \
    run-public-rust-build build-rust-service-binaries primary-libraries

# These three compiler stages inherit the same exact primary library target.
# Keep their Cargo feature selections independent and let them run in parallel.
FROM rust-service-primary-libraries AS rust-service-acceptance-builder
RUN --mount=type=cache,id=marty-public-cargo-registry,target=/usr/local/cargo/registry,sharing=private \
    --mount=type=cache,id=marty-public-cargo-git,target=/usr/local/cargo/git,sharing=private \
    --mount=type=secret,id=sccache_token \
    --mount=type=secret,id=sccache_url \
    --mount=type=secret,id=sccache_mode \
    run-public-rust-build build-rust-service-binaries primary

FROM rust-service-primary-libraries AS rust-service-approval-builder
RUN --mount=type=cache,id=marty-public-cargo-registry,target=/usr/local/cargo/registry,sharing=private \
    --mount=type=cache,id=marty-public-cargo-git,target=/usr/local/cargo/git,sharing=private \
    --mount=type=secret,id=sccache_token \
    --mount=type=secret,id=sccache_url \
    --mount=type=secret,id=sccache_mode \
    --mount=type=bind,from=marty-release-compiler-seed,source=/,target=/run/marty-release-seed,ro \
    --mount=type=tmpfs,target=/run/marty-release-sccache \
    run-public-rust-build build-rust-service-binaries approval

FROM rust-service-primary-libraries AS rust-service-delegated-use-builder
RUN --mount=type=cache,id=marty-public-cargo-registry,target=/usr/local/cargo/registry,sharing=private \
    --mount=type=cache,id=marty-public-cargo-git,target=/usr/local/cargo/git,sharing=private \
    --mount=type=secret,id=sccache_token \
    --mount=type=secret,id=sccache_url \
    --mount=type=secret,id=sccache_mode \
    run-public-rust-build build-rust-service-binaries delegated-use

FROM rust-service-acceptance-builder AS rust-service-builder
COPY --from=rust-service-approval-builder \
    /build/rust/target/release/marty-delegation-approval \
    /build/rust/target/release/marty-delegation-commands \
    /build/rust/target/release/
COPY --from=rust-service-delegated-use-builder \
    /build/rust/target/release/marty-delegated-use /build/rust/target/release/marty-delegated-use

FROM rust-service-source AS rust-service-ci-primary-builder
RUN --mount=type=cache,id=marty-public-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=marty-public-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=secret,id=sccache_token \
    --mount=type=secret,id=sccache_url \
    --mount=type=secret,id=sccache_mode \
    --mount=type=bind,from=marty-release-compiler-seed,source=/,target=/run/marty-release-seed,ro \
    --mount=type=tmpfs,target=/run/marty-release-sccache \
    run-public-rust-build build-rust-service-binaries primary-export

FROM scratch AS rust-service-ci-primary-export
# Ordinary CI exports the binaries used by Gateway, the runtime smokes and self-host acceptance.
# Export these executables without carrying the private compiler checkout.
COPY --from=rust-service-ci-primary-builder \
    /build/rust/target/release/marty-issuance-service \
    /build/rust/target/release/marty-passport-beta-bureau \
    /build/rust/target/release/marty-passport-provider-ingress \
    /build/rust/target/release/marty-gateway \
    /build/rust/target/release/marty-signing-keys \
    /build/rust/target/release/marty-passport-callback-signer \
    /build/rust/target/release/marty-passport-callback-signer-supported \
    /build/rust/target/release/marty-organization \
    /build/rust/target/release/marty-credential-template \
    /build/rust/target/release/marty-verification-service \
    /usr/local/bin/

# Build the private issuer worker independently of the Rust compiler/cache.
FROM --platform=$BUILDPLATFORM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS oid4vcgo_issuer_builder
ARG BUILDARCH
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/install-oid4vcgo-go-toolchain.sh /usr/local/bin/install-oid4vcgo-go-toolchain
RUN sh /usr/local/bin/install-oid4vcgo-go-toolchain "$BUILDARCH"
ENV GOPATH=/go GOTOOLCHAIN=local
ENV PATH="/usr/local/go/bin:$PATH"
WORKDIR /src/integrations/oid4vcgo
COPY integrations/oid4vcgo/go.mod integrations/oid4vcgo/go.sum ./
RUN go mod download && go mod verify
COPY integrations/oid4vcgo/cmd/issuer/main.go ./cmd/issuer/main.go
RUN mkdir -p /out && GOOS=linux GOARCH="$TARGETARCH" CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o /out/marty-oid4vcgo-issuer ./cmd/issuer

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS rust-service-runtime

ARG MARTY_RELEASE_VERSION=development
ARG MARTY_UI_SHA=unknown

ARG APPLICATION_SOURCE_REPOSITORY=ElevenID/marty-ui
LABEL org.opencontainers.image.source="https://github.com/${APPLICATION_SOURCE_REPOSITORY}" \
      org.opencontainers.image.revision="${MARTY_UI_SHA}" \
      org.opencontainers.image.version="${MARTY_RELEASE_VERSION}"

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid appuser --no-create-home --shell /usr/sbin/nologin appuser \
    && install -d -o appuser -g appuser -m 0700 /app/data

ENV MARTY_RELEASE_VERSION=${MARTY_RELEASE_VERSION} \
    MARTY_UI_SHA=${MARTY_UI_SHA}

COPY services/entrypoint.sh /app/services/entrypoint.sh
COPY scripts/load-secrets-env.sh /app/load-secrets-env.sh
RUN chmod +x /app/services/entrypoint.sh /app/load-secrets-env.sh

USER 10001:10001
WORKDIR /app/services
CMD ["/app/services/entrypoint.sh"]

# This image is only used by instrumented no-push PR acceptance. Keep the
# same runtime and compiler configuration as the default service image.
FROM rust-service-runtime AS selfhost-issuance-acceptance
COPY --from=rust-service-acceptance-builder /build/rust/target/release/marty-issuance-service /usr/local/bin/marty-issuance-service
COPY --from=oid4vcgo_issuer_builder --chmod=0555 /out/marty-oid4vcgo-issuer /usr/local/bin/marty-oid4vcgo-issuer
ENV SERVICE_NAME=issuance_native

FROM rust-service-runtime AS rust-service-runtime-full
COPY --from=rust-service-builder /build/rust/target/release/marty-event-stream /usr/local/bin/marty-event-stream
COPY --from=rust-service-builder /build/rust/target/release/marty-gateway /usr/local/bin/marty-gateway
COPY --from=rust-service-builder /build/rust/target/release/marty-revocation-profile /usr/local/bin/marty-revocation-profile
COPY --from=rust-service-builder /build/rust/target/release/marty-signing-keys /usr/local/bin/marty-signing-keys
COPY --from=rust-service-builder /build/rust/target/release/marty-delegated-use /usr/local/bin/marty-delegated-use
COPY --from=rust-service-builder /build/rust/target/release/marty-delegation-approval /usr/local/bin/marty-delegation-approval
COPY --from=rust-service-builder /build/rust/target/release/marty-delegation-commands /usr/local/bin/marty-delegation-commands
COPY --from=rust-service-builder /build/rust/target/release/marty-passport-callback-signer /usr/local/bin/marty-passport-callback-signer
COPY --from=rust-service-builder /build/rust/target/release/marty-passport-callback-signer-supported /usr/local/bin/marty-passport-callback-signer-supported
COPY --from=rust-service-builder /build/rust/target/release/marty-notification /usr/local/bin/marty-notification
COPY --from=rust-service-builder /build/rust/target/release/marty-flow /usr/local/bin/marty-flow
COPY --from=rust-service-builder /build/rust/target/release/marty-organization /usr/local/bin/marty-organization
COPY --from=rust-service-builder /build/rust/target/release/marty-passport-acceptance-api-key /usr/local/bin/marty-passport-acceptance-api-key
COPY --from=rust-service-builder /build/rust/target/release/marty-installer-organization-api-key /usr/local/bin/marty-installer-organization-api-key
COPY --from=rust-service-builder /build/rust/target/release/marty-auth /usr/local/bin/marty-auth
COPY --from=rust-service-builder /build/rust/target/release/marty-credential-template /usr/local/bin/marty-credential-template
COPY --from=rust-service-builder /build/rust/target/release/marty-presentation-policy /usr/local/bin/marty-presentation-policy
COPY --from=rust-service-builder /build/rust/target/release/marty-verifier-positive-gate /usr/local/bin/marty-verifier-positive-gate
COPY --from=rust-service-builder /build/rust/target/release/marty-trust-profile /usr/local/bin/marty-trust-profile
COPY --from=rust-service-builder /build/rust/target/release/marty-applicant /usr/local/bin/marty-applicant
COPY --from=rust-service-builder /build/rust/target/release/marty-device-registration /usr/local/bin/marty-device-registration
COPY --from=rust-service-builder /build/rust/target/release/marty-verification-service /usr/local/bin/marty-verification-service
COPY --from=rust-service-builder /build/rust/target/release/marty-issuance-service /usr/local/bin/marty-issuance-service
COPY --from=oid4vcgo_issuer_builder --chmod=0555 /out/marty-oid4vcgo-issuer /usr/local/bin/marty-oid4vcgo-issuer
COPY --from=rust-service-builder /build/rust/target/release/marty-passport-beta-bureau /usr/local/bin/marty-passport-beta-bureau
COPY --from=rust-service-builder /build/rust/target/release/marty-passport-provider-ingress /usr/local/bin/marty-passport-provider-ingress
COPY --from=rust-service-builder /build/rust/target/release/marty-passport-keyless-edge /usr/local/bin/marty-passport-keyless-edge
COPY --from=rust-service-builder /build/rust/target/release/marty-oidf-keyless-edge /usr/local/bin/marty-oidf-keyless-edge
COPY --from=rust-service-builder /build/rust/target/release/marty-acme-http01 /usr/local/bin/marty-acme-http01
COPY --from=rust-service-builder /build/rust/target/release/marty-keyless-grpc-bridge /usr/local/bin/marty-keyless-grpc-bridge
COPY --from=rust-service-builder /build/rust/target/release/marty-passport-tls-bootstrap /usr/local/bin/marty-passport-tls-bootstrap
COPY --from=rust-service-builder /build/rust/target/release/marty-feature-identity-bootstrap /usr/local/bin/marty-feature-identity-bootstrap
COPY --from=rust-service-builder /build/rust/target/release/marty-deployment-profile /usr/local/bin/marty-deployment-profile
COPY --from=rust-service-builder /build/rust/target/release/marty-compliance-profile /usr/local/bin/marty-compliance-profile
# Keep the only service-specific build argument after every filesystem layer.
# All service images contain the same binaries and select their entrypoint at
# runtime, so this preserves immutable per-service metadata without rebuilding
# or duplicating the shared Rust runtime for each Compose target.
ARG SERVICE_NAME
ENV SERVICE_NAME=${SERVICE_NAME}
