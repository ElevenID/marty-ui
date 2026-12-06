#!/bin/sh
set -eu
[ "${XDG_RUNTIME_DIR-}" = /run/user/1000 ]
[ "${DBUS_SESSION_BUS_ADDRESS-}" = unix:path=/run/user/1000/bus ]
[ -z "${DOCKER_HOST-}${GH_HOST-}" ]
# The runner puts each command in its own directory under the test's parent.
IFS= read -r state < ../systemd-fixture-state
[ "$*" = 'show-user 1000 --property=Linger --value' ]
case "$state" in
    active) printf 'yes\n' ;;
    inactive|failed|oversized) printf 'no\n' ;;
    *) exit 9 ;;
esac
