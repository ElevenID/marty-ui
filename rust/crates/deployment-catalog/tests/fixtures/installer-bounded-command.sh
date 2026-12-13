#!/bin/sh
# Keep executable text in the checkout so concurrent test forks cannot retain a writer.
case "${1-}" in
    '') sleep 60 & printf 'done'; exit 0 ;;
    stdout) printf '%065d' 0 ;;
    stderr) printf '%065d' 0 >&2 ;;
    timeout) sleep 60 & wait ;;
    failure) printf 'credential-secret' >&2; exit 7 ;;
    *) exit 2 ;;
esac
