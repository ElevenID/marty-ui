#!/bin/sh
set -eu

if [ "${1:-}" = nginx ]; then
    for hook in /docker-entrypoint.d/*.sh; do
        [ -f "$hook" ] || continue
        "$hook"
    done
fi

exec "$@"
