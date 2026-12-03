#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?GitHub runner temporary directory is required}"
dependency_dir="$(mktemp -d "$RUNNER_TEMP/application-ui-dependencies.XXXXXXXX")"
trap 'rm -rf -- "$dependency_dir"' EXIT
mkdir "$dependency_dir/scripts"
cp profiles/application/package.json profiles/application/bun.lock "$dependency_dir/"
cp scripts/checker-worker-cleanup.mjs scripts/patch-checker-worker-cleanup.mjs "$dependency_dir/scripts/"
(
  cd "$dependency_dir"
  NODE_ENV=development PUPPETEER_SKIP_DOWNLOAD=true bun install --frozen-lockfile --linker=hoisted --no-env-file
)
[[ ! -e node_modules && ! -L node_modules ]]
mv -T -- "$dependency_dir/node_modules" node_modules
