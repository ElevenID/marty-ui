# syntax=docker/dockerfile:1.7
# Marty UI web application image
# Private producers may replace this empty stage with a named BuildKit context.
# The default customer/public build never receives private commerce sources.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS commerce_extension
RUN mkdir /extension

FROM scratch AS bun-archive
ADD --checksum=sha256:bf8ccbfb2b0b80159e0f9a6d15c55317add8077534dbc6130a3edb52fccb395c https://github.com/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip /bun.zip

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS builder
RUN apt-get --error-on=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates libstdc++6 unzip wget \
    && rm -rf /var/lib/apt/lists/*
RUN --mount=type=bind,from=bun-archive,source=/bun.zip,target=/tmp/bun.zip,readonly \
    set -eu; \
    unzip -p /tmp/bun.zip bun-linux-x64/bun > /usr/local/bin/bun; \
    chmod 0755 /usr/local/bin/bun; \
    ln -s bun /usr/local/bin/bunx; \
    mkdir -p /usr/local/bun-node-fallback-bin; \
    ln -s /usr/local/bin/bun /usr/local/bun-node-fallback-bin/node; \
    test "$(bun --version)" = 1.4.4
ENV BUN_INSTALL_BIN=/usr/local/bin BUN_RUNTIME_TRANSPILER_CACHE_PATH=0
ENV PATH="$PATH:/usr/local/bun-node-fallback-bin"

# Only the frozen SDK identity affects the shared dependency layer.
ARG MARTY_API_CORE_VERSION
ARG MARTY_API_CORE_URI
ARG MARTY_API_CORE_DIGEST

WORKDIR /workspace/marty-ui/ui

COPY ui/profiles/application/package.json ui/profiles/application/bun.lock ./profiles/application/
COPY ui/scripts/application-dependency-profile.mjs ./scripts/
COPY ui/scripts/checker-worker-cleanup.mjs ui/scripts/patch-checker-worker-cleanup.mjs ./scripts/
COPY scripts/ci/install-release-ui-dependencies.sh ./scripts/install-release-dependencies.sh
RUN sh ./scripts/install-release-dependencies.sh

ARG UI_VARIANT=public
ARG UI_SURFACE=application
ARG SELFHOST_PUBLIC_PROFILE=full
ARG MARTY_RELEASE_VERSION=development
ARG MARTY_UI_SHA=unknown
ARG MARTY_PRODUCTION_PAGES=public
ARG MARTY_COMMERCE_SOURCE_SHA

# Set environment variables
ENV NODE_ENV=production
ENV VITE_UI_VARIANT=${UI_VARIANT}
ENV MARTY_UI_SURFACE=${UI_SURFACE}
ENV MARTY_UI_SHA=${MARTY_UI_SHA}
ENV VITE_SELFHOST_PUBLIC_PROFILE=${SELFHOST_PUBLIC_PROFILE}
ENV MARTY_PRODUCTION_PAGES=${MARTY_PRODUCTION_PAGES}
ENV MARTY_COMMERCE_SOURCE_SHA=${MARTY_COMMERCE_SOURCE_SHA}
ENV VITE_ISSUER_API=http://localhost:8080
ENV VITE_VERIFIER_API=http://localhost:8081
ENV VITE_WALLET_API=http://localhost:8082
ENV PUPPETEER_SKIP_DOWNLOAD=true

# Copy application code
COPY ui/ .
COPY contracts/web-surface-routes.json contracts/protocol-support-catalog.json contracts/website-source-ownership.json /workspace/marty-ui/contracts/
COPY --from=commerce_extension /extension /workspace/commerce-extension

# Build the application
RUN { [ "$SELFHOST_PUBLIC_PROFILE" = "full" ] || [ "$SELFHOST_PUBLIC_PROFILE" = "tester" ]; } \
    && { [ "$UI_VARIANT" = "public" ] || [ "$UI_VARIANT" = "selfhost" ]; } \
    && { [ "$MARTY_PRODUCTION_PAGES" = public ] || [ "$MARTY_PRODUCTION_PAGES" = full ]; } \
    && if [ "$MARTY_PRODUCTION_PAGES" = full ]; then export MARTY_COMMERCE_EXTENSION_PATH=/workspace/commerce-extension/src/extension.jsx; fi \
    && test "$UI_SURFACE" = application \
    && if [ "$UI_VARIANT" = "selfhost" ]; then bun run build:selfhost && mv dist-selfhost dist-final; \
       else bun run build:application && mv dist-application dist-final; fi \
    && if [ "$UI_VARIANT" = "public" ]; then \
      test -s dist-final/index.html \
      && grep -q 'ElevenID' dist-final/index.html \
      && ! grep -q 'Welcome to nginx' dist-final/index.html; \
    fi \
    && if [ "$UI_VARIANT" = public ]; then audience=production; else audience=customer; fi \
    && printf '{"component":"ui","release_version":"%s","marty_ui_sha":"%s","audience":"%s","ui_variant":"%s"}\n' \
      "$MARTY_RELEASE_VERSION" "$MARTY_UI_SHA" "$audience" "$UI_VARIANT" > dist-final/marty-ui-release.json \
    && if [ "$MARTY_PRODUCTION_PAGES" = full ]; then \
      bun -e 'const p="dist-final/marty-ui-release.json"; const m=await Bun.file(p).json(); m.production_pages="full"; m.commerce_extension={repository:"ElevenID/marty-subscriptions",source_sha:process.env.MARTY_COMMERCE_SOURCE_SHA}; await Bun.write(p,JSON.stringify(m)+"\n");'; \
    fi

# Use nginx to serve the built application
FROM ghcr.io/elevenid/marty-ui-oss/ui-runtime-base@sha256:bc712587c44297c1420e65e71ca6c38d18a08cf850123323b1e7769658ef4aef AS runtime-base

ARG MARTY_RELEASE_VERSION=development
ARG MARTY_UI_SHA=unknown

ARG APPLICATION_SOURCE_REPOSITORY=ElevenID/marty-ui
LABEL org.opencontainers.image.source="https://github.com/${APPLICATION_SOURCE_REPOSITORY}" \
      org.opencontainers.image.revision="${MARTY_UI_SHA}" \
      org.opencontainers.image.version="${MARTY_RELEASE_VERSION}"

# Copy both nginx configs - use build arg to select which one
# Default to PROD for safety - must explicitly opt-in to dev config
ARG NGINX_CONFIG=nginx.prod.conf
COPY ui/${NGINX_CONFIG} /etc/nginx/conf.d/default.conf

# Expose port
EXPOSE 80

# Health check (use 127.0.0.1 instead of localhost for IPv6 compatibility)
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:80/ || exit 1

# Start nginx
CMD ["nginx", "-g", "daemon off;"]

# The self-host image must keep the static source separate from the served
# directory because the existing startup hook injects deployment-specific
# runtime metadata before Nginx starts. The customer bundle removes source
# checkout bind mounts, so both scripts and the source assets belong here.
FROM runtime-base AS selfhost
ARG UI_VARIANT=public
ARG NGINX_CONFIG=nginx.prod.conf
ARG SELFHOST_PUBLIC_PROFILE=full
ARG UI_SURFACE=application
RUN test "$UI_SURFACE" = application && test "$UI_VARIANT" = selfhost && test "$NGINX_CONFIG" = nginx.spa.conf
LABEL io.elevenid.selfhost.public-profile="${SELFHOST_PUBLIC_PROFILE}" \
      io.elevenid.ui.audience="customer"
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:80/healthz || exit 1
COPY --from=builder /workspace/marty-ui/ui/dist-final /opt/marty-ui-static
COPY scripts/load-secrets-env.sh /scripts/load-secrets-env.sh
COPY scripts/ui-selfhost-start.sh /docker-entrypoint.d/40-ui-selfhost.sh
RUN chmod +x /scripts/load-secrets-env.sh /docker-entrypoint.d/40-ui-selfhost.sh

# The independently versioned console reaches one configured public server
# origin. It does not require backend images or a shared Docker network.
FROM selfhost AS console
COPY docker/nginx-console.conf.template /etc/nginx/marty-console.conf.template
COPY scripts/console-api-start.sh /docker-entrypoint.d/45-console-api.sh
RUN chmod +x /docker-entrypoint.d/45-console-api.sh

# The default public build is the application. Marketing builds and releases
# are owned by ElevenID/website; the retired public/website targets stay absent.
FROM runtime-base AS application
ARG UI_VARIANT=public
ARG UI_SURFACE=application
RUN test "$UI_VARIANT" = public && test "$UI_SURFACE" = application
LABEL io.elevenid.ui.audience="production" io.elevenid.ui.surface="application"
COPY --from=builder /workspace/marty-ui/ui/dist-final /usr/share/nginx/html
COPY scripts/ui-production-start.sh /docker-entrypoint.d/40-ui-production.sh
COPY scripts/load-secrets-env.sh /scripts/load-secrets-env.sh
RUN chmod +x /docker-entrypoint.d/40-ui-production.sh /scripts/load-secrets-env.sh
