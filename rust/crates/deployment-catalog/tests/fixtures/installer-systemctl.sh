#!/bin/sh
set -eu
[ "${XDG_RUNTIME_DIR-}" = /run/user/1000 ]
[ "${DBUS_SESSION_BUS_ADDRESS-}" = unix:path=/run/user/1000/bus ]
[ -z "${DOCKER_HOST-}${GH_HOST-}" ]
# The runner puts each command in its own directory under the test's parent.
IFS= read -r state < ../systemd-fixture-state
[ "$*" = '--user show docker.service --property=LoadState --property=UnitFileState --property=ActiveState' ]
case "$state" in
    active) printf 'LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n' ;;
    inactive) printf 'LoadState=loaded\nUnitFileState=enabled-runtime\nActiveState=inactive\n' ;;
    failed) printf 'sensitive stderr must not escape' >&2; exit 1 ;;
    oversized) printf '%5000s' 'oversized private diagnostic' >&2 ;;
    *) exit 9 ;;
esac
