#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?Dependency installation scratch directory is required}"
[[ ! -e node_modules && ! -L node_modules ]]
dependency_dir="$(mktemp -d "$RUNNER_TEMP/application-ui-dependencies.XXXXXXXX")"
trap 'rm -rf -- "$dependency_dir"' EXIT
for attempt in 1 2 3; do
  attempt_dir="$(mktemp -d "$dependency_dir/attempt.XXXXXXXX")"
  mkdir "$attempt_dir/scripts"
  cp profiles/application/package.json profiles/application/bun.lock "$attempt_dir/"
  cp scripts/checker-worker-cleanup.mjs scripts/patch-checker-worker-cleanup.mjs "$attempt_dir/scripts/"
  if (
    cd -- "$attempt_dir" || exit
    NODE_ENV=development PUPPETEER_SKIP_DOWNLOAD=true timeout --kill-after=5s 120s \
      "${1:-bun}" install --frozen-lockfile --linker=hoisted --no-env-file
  ); then
    [[ -d "$attempt_dir/node_modules" && ! -L "$attempt_dir/node_modules" ]]
    mv -T --no-clobber -- "$attempt_dir/node_modules" node_modules
    if [[ -e "$attempt_dir/node_modules" ]]; then
      echo 'Another install already supplied node_modules' >&2
      exit 1
    fi
    exit 0
  else
    status=$?
  fi
  if [[ "$status" -ne 124 || "$attempt" -eq 3 ]]; then
    exit "$status"
  fi
  printf 'Frozen application dependency install timed out on attempt %s. Retrying with clean inputs.\n' "$attempt" >&2
  rm -rf -- "$attempt_dir"
done
