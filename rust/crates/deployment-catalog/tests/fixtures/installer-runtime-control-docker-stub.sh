#!/bin/sh
# Fixed executable fixture. The command runner supplies a private trace directory.
set -eu
case "$(basename "$PWD")" in
    .installer-command-*) ;;
    *) exit 73 ;;
esac
case "$1" in
    info)
        printf '%s\n' '{"id":"test-engine","os":"linux","architecture":"x86_64","server_version":"28.0.0","security_options":["name=seccomp,profile=builtin"]}'
        ;;
    exec|kill)
        printf '%s\n' "$@" >> "$(dirname "$PWD")/control-arguments"
        if [ "$1" = kill ]; then
            printf '%s\n' "$3"
        elif [ "$7" != /run/feature-profile-operator ]; then
            printf '{}\n'
        fi
        ;;
    *) exit 72 ;;
esac
