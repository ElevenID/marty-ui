#!/usr/bin/env bash
# Start only the test's in-memory loopback server, never a configured instance.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/plugins"
(
    cd ../../openbao/didcomm-authcrypt
    go test -mod=readonly -count=1 -run "^TestHaip" ./backend
    go build -mod=readonly -o "$work/plugins/marty" ./cmd/openbao-didcomm-authcrypt
)
go test -mod=readonly -race -tags=openbao_live -c -o "$work/test" .
env -i PATH="$PATH" HOME="$work" "$work/test" -test.v -test.timeout=90s
