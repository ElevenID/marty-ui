#!/usr/bin/env bash
set -euo pipefail

test_path="$(realpath -e -- "$1")"
if [[ "$test_path" == "${MARTY_CONCURRENT_TEST_EXECUTABLE:?}" ]]; then
  printf '%s\n' "$test_path" >> "${MARTY_CONCURRENT_TEST_HANDOFF:?}"
  exit 0
fi
exec "$@"
