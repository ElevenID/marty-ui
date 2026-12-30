#!/usr/bin/env bash
# Start only the test's in-memory loopback server, never a configured instance.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
db=
profiles=
cleanup() {
    if [[ -n "$profiles" ]]; then docker rm -f "$profiles" >/dev/null || true; fi
    if [[ -n "$db" ]]; then docker rm -f "$db" >/dev/null || true; fi
    rm -rf "$work"
}
trap cleanup EXIT
mkdir "$work/plugins"
(
    cd ../../openbao/didcomm-authcrypt
    go test -mod=readonly -count=1 -run "^TestHaip" ./backend
    go build -mod=readonly -o "$work/plugins/marty" ./cmd/openbao-didcomm-authcrypt
)
go test -mod=readonly -race -tags=openbao_live -c -o "$work/test" .
if [[ $# == 0 ]]; then
    env -i PATH="$PATH" HOME="$work" "$work/test" -test.v -test.timeout=90s
    exit
fi
# Only the dedicated lane needs PostgreSQL. Discard any configured database
# or OpenBao settings and use a new loopback-only container for this run.
test "$#" -eq 1 && test -x "$1" || exit 2
# Use an isolated Redis instance for the Signing Keys profile store.
profile_password=$(openssl rand -hex 24)
profiles=$(docker run -d --rm -p 127.0.0.1::6379 \
    redis:7.4-alpine@sha256:6ab0b6e7381779332f97b8ca76193e45b0756f38d4c0dcda72dbb3c32061ab99 \
    redis-server --save "" --appendonly no --requirepass "$profile_password")
profile_address=$(docker port "$profiles" 6379/tcp)
[[ $profile_address =~ ^127[.]0[.]0[.]1:[0-9]+$ ]]
export POSTGRES_PASSWORD
POSTGRES_PASSWORD=$(openssl rand -hex 24)
db=$(docker run -d --rm -p 127.0.0.1::5432 -e POSTGRES_PASSWORD \
    -e POSTGRES_DB=marty_haip_http_test \
    postgres:15-alpine@sha256:fceb6f86328c36f2438fae3b851b0cc57c4a7e69a58c866d9ce24281f2cf0c9c)
for attempt in {1..60}; do
    if docker exec "$db" pg_isready -h 127.0.0.1 -U postgres -d marty_haip_http_test >/dev/null; then break; fi
    sleep 1
done
docker exec "$db" pg_isready -h 127.0.0.1 -U postgres -d marty_haip_http_test
address=$(docker port "$db" 5432/tcp)
[[ $address =~ ^127[.]0[.]0[.]1:[0-9]+$ ]]
env -i PATH="$PATH" HOME="$work" MARTY_TEST_GATEWAY="$1" \
    HAIP_PROFILE_REDIS_URL="redis://:$profile_password@$profile_address/0" \
    HAIP_FLOW_POSTGRES_TEST_URL="postgres://postgres:$POSTGRES_PASSWORD@$address/marty_haip_http_test" \
    "$work/test" -test.v -test.run '^TestLiveResponse$' -test.timeout=150s

# The dedicated gateway job also installs Policy's OID4VCgo proof worker.
bash mdoc-status.sh "$work/test"
