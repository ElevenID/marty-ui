#!/usr/bin/env bash
set -euo pipefail

: "${RUNNER_TEMP:?}"
: "${MARTY_API_CORE_URI:?}"
: "${MARTY_API_CORE_DIGEST:?}"
: "${MARTY_BLOG_URI:?}"
: "${MARTY_BLOG_DIGEST:?}"

scratch=$(mktemp -d "$RUNNER_TEMP/ui-release-assets.XXXXXXXX")
trap 'rm -f -- "$scratch/marty-api-core.tgz" "$scratch/marty-blog.tgz"; rmdir -- "$scratch"' EXIT

download_verified() {
  local url="$1" digest="$2" api_url="$3" output="$4"
  local -a options=(--fail --location --silent --show-error
    --retry 3 --retry-all-errors --retry-delay 2 --retry-max-time 90
    --connect-timeout 10 --max-time 30)
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
  if ! curl -q "${options[@]}" --output "$output" "$url"; then
    [[ "$api_url" =~ ^https://api\.github\.com/repos/ElevenID/(marty-cli|marty-blog)/releases/assets/[1-9][0-9]*$ ]] || return 1
    printf 'Retrying %s via the pinned GitHub release asset API\n' "${output##*/}" >&2
    curl -q "${options[@]}" --proto '=https' --proto-redir '=https' \
      --header 'Accept: application/octet-stream' --output "$output" "$api_url"
  fi
  printf '%s  %s\n' "${digest#sha256:}" "$output" | sha256sum --check --strict
}

download_verified "$MARTY_API_CORE_URI" "$MARTY_API_CORE_DIGEST" "${MARTY_API_CORE_ASSET_API:-}" "$scratch/marty-api-core.tgz"
download_verified "$MARTY_BLOG_URI" "$MARTY_BLOG_DIGEST" "${MARTY_BLOG_ASSET_API:-}" "$scratch/marty-blog.tgz"
mv -fT -- "$scratch/marty-api-core.tgz" "$RUNNER_TEMP/marty-api-core.tgz"
mv -fT -- "$scratch/marty-blog.tgz" "$RUNNER_TEMP/marty-blog.tgz"
