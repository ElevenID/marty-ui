#!/usr/bin/env bash
set -euo pipefail

image=$1
expected_source=$2
[[ "$expected_source" =~ ^[a-f0-9]{40}$ ]]
image_id=$(docker image inspect --format '{{.Id}}' "$image")
[[ "$image_id" =~ ^sha256:[a-f0-9]{64}$ ]]
metadata=$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}} {{index .Config.Labels "io.elevenid.runtime"}}' "$image_id")
[[ "$metadata" == "linux/amd64 $expected_source ui-nginx" ]]

docker run --rm --network none --entrypoint /bin/sh "$image_id" -ec '
    . /etc/os-release
    test "$ID" = ubuntu
    test "$VERSION_ID" = 26.04
    test -s /etc/ssl/certs/ca-certificates.crt
    test /etc/ssl/certs/ca-certificates.crt = "$(readlink -f /etc/ssl/cert.pem)"
    dpkg-query -s nginx | grep -Fx "Version: 1.28.3-2ubuntu1.14"
    command -v wget
    command -v envsubst
    id nginx
'

fixture=$(mktemp -d)
container=
cleanup() {
    if [[ -n "$container" ]]; then
        docker rm --force "$container" >/dev/null
    fi
    rm -rf -- "$fixture"
}
trap cleanup EXIT
chmod 755 "$fixture"
mkdir -m 755 "$fixture/hooks"
cat > "$fixture/loopback.conf" <<'CONF'
server {
    listen 127.0.0.1:80;
    root /usr/share/nginx/html;
    location = /healthz { return 200 "healthy\n"; }
}
CONF
chmod 644 "$fixture/loopback.conf"
cat > "$fixture/hooks/10-prepare.sh" <<'HOOK'
#!/bin/sh
set -eu
printf '%s\n' prepared-runtime > /tmp/marty-runtime-state
HOOK
cat > "$fixture/hooks/20-serve.sh" <<'HOOK'
#!/bin/sh
set -eu
test "$(cat /tmp/marty-runtime-state)" = prepared-runtime
printf '%s\n' qualified-runtime > /usr/share/nginx/html/index.html
HOOK
chmod 755 "$fixture/hooks/"*.sh
container=$(docker run --detach --network none --read-only \
    --tmpfs /var/run:rw,nosuid,size=1m \
    --tmpfs /var/cache/nginx:rw,nosuid,size=8m \
    --tmpfs /tmp:rw,nosuid,size=1m \
    --tmpfs /usr/share/nginx/html:rw,nosuid,size=1m \
    --mount "type=bind,src=$fixture/loopback.conf,dst=/etc/nginx/conf.d/default.conf,readonly" \
    --mount "type=bind,src=$fixture/hooks,dst=/docker-entrypoint.d,readonly" \
    "$image_id")
[[ "$container" =~ ^[a-f0-9]{64}$ ]]
ready=
for _ in {1..20}; do
    if ready=$(docker exec --user nginx "$container" wget -qO- http://127.0.0.1/healthz 2>/dev/null); then
        break
    fi
    sleep 0.25
done
if [[ "$ready" != healthy ]]; then
    docker logs "$container" >&2
    exit 1
fi
[[ "$(docker exec --user nginx "$container" wget -qO- http://127.0.0.1/)" == qualified-runtime ]]
printf 'Qualified Ubuntu 26.04 Nginx runtime %s from %s\n' "$image_id" "$expected_source"
