FROM ghcr.io/elevenid/marty-ui-oss/ui-runtime-base@sha256:bc712587c44297c1420e65e71ca6c38d18a08cf850123323b1e7769658ef4aef

ARG APPLICATION_CONTEXT_SHA
ARG APPLICATION_SOURCE_SHA
LABEL org.opencontainers.image.revision="${APPLICATION_SOURCE_SHA}" \
      io.elevenid.application-runtime.scope="diagnostic" \
      io.elevenid.application-runtime.context-sha256="${APPLICATION_CONTEXT_SHA}"

RUN rm -rf /usr/share/nginx/html && mkdir -p /usr/share/nginx/html /scripts
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY html/ /usr/share/nginx/html/
COPY scripts/load-secrets-env.sh /scripts/load-secrets-env.sh
COPY scripts/ui-production-start.sh /docker-entrypoint.d/40-ui-production.sh

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
