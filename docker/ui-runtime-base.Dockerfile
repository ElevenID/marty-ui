# syntax=docker/dockerfile:1.7
# The build host fetches only this checksum-pinned TLS bootstrap package.
# Its digest also appears in the signed Ubuntu archive package index.
FROM scratch AS archive-trust
ADD --checksum=sha256:58af3bdb701e0f75da14635ac1442629c4f8ec4183e63995a005f9b365186a6a https://snapshot.ubuntu.com/ubuntu/20261206T000000Z/pool/main/c/ca-certificates/ca-certificates_20261130ubuntu0.26.04.1_all.deb /ca-certificates.deb

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

RUN --mount=type=bind,from=archive-trust,target=/archive-trust,readonly \
    set -eu; \
    snapshot=20261206T000000Z; \
    trust=$(mktemp -d); \
    dpkg-deb -x /archive-trust/ca-certificates.deb "$trust"; \
    cat "$trust"/usr/share/ca-certificates/mozilla/*.crt > "$trust/trust.pem"; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get -S "$snapshot" -o "Acquire::https::CaInfo=$trust/trust.pem" --error-on=any update; \
    apt-get -S "$snapshot" -o "Acquire::https::CaInfo=$trust/trust.pem" install -y --no-install-recommends \
        ca-certificates=20261130ubuntu0.26.04.1 \
        gettext-base=0.23.2-1 \
        nginx=1.28.3-2ubuntu1.14 \
        wget=1.25.0-2ubuntu4.4; \
    rm -rf "$trust" /var/lib/apt/lists/*; \
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin nginx; \
    sed -i 's/^user www-data;$/user nginx;/' /etc/nginx/nginx.conf; \
    grep -Fx 'user nginx;' /etc/nginx/nginx.conf; \
    rm -f /etc/nginx/sites-enabled/default; \
    printf '%s\n' \
        'client_body_temp_path /var/cache/nginx/client_temp;' \
        'proxy_temp_path /var/cache/nginx/proxy_temp;' \
        'fastcgi_temp_path /var/cache/nginx/fastcgi_temp;' \
        'uwsgi_temp_path /var/cache/nginx/uwsgi_temp;' \
        'scgi_temp_path /var/cache/nginx/scgi_temp;' > /etc/nginx/marty-runtime-paths.conf; \
    sed -i '/^http {/a\    include /etc/nginx/marty-runtime-paths.conf;' /etc/nginx/nginx.conf; \
    grep -Fx '    include /etc/nginx/marty-runtime-paths.conf;' /etc/nginx/nginx.conf; \
    install -d /docker-entrypoint.d /scripts /usr/share/nginx/html /var/cache/nginx; \
    ln -sf /dev/stdout /var/log/nginx/access.log; \
    ln -sf /dev/stderr /var/log/nginx/error.log; \
    ln -s /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem

COPY --chmod=755 scripts/ui-nginx-entrypoint.sh /usr/local/bin/marty-nginx-entrypoint

# Source labels follow the reusable package and startup layers.
ARG APPLICATION_SOURCE_REPOSITORY=ElevenID/marty-ui
ARG APPLICATION_SOURCE_SHA
LABEL org.opencontainers.image.source="https://github.com/${APPLICATION_SOURCE_REPOSITORY}" \
      org.opencontainers.image.revision="${APPLICATION_SOURCE_SHA}" \
      io.elevenid.runtime="ui-nginx"

EXPOSE 80
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/local/bin/marty-nginx-entrypoint"]
CMD ["nginx", "-g", "daemon off;"]
