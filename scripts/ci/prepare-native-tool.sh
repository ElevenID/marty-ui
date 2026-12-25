#!/usr/bin/env bash
# Source-identified read-only model policy for CI; this is not a release attestation.
set -euo pipefail
: "${GITHUB_ENV:?GitHub step environment file is required}"
: "${RUNNER_TEMP:?GitHub runner temporary directory is required}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "${1:-}" in
  model) package=marty-deployment-catalog; binary_name=marty-deploy; prefix=MARTY_DEPLOY ;;
  execution) package=marty-ci-execution; binary_name=marty-ci-execution; prefix=MARTY_CI_EXECUTION ;;
  *) echo "Expected model or execution native helper" >&2; exit 2 ;;
esac
source_sha="$(git -C "$root" rev-parse HEAD)"
export "${prefix}_SOURCE_SHA=$source_sha" "${prefix}_RELEASE_TAG=v0.0.0"
# Keep the published, source-identified helper outside the workspace target.
# Most lanes also compile separately to protect clean container artifacts.
isolated_target="$RUNNER_TEMP/marty-native-tools"
target="$isolated_target"
case "${2:-}" in
  "")
    [[ $# -eq 1 ]] || exit 2
    ;;
  --reuse-workspace-target)
    # Only the host-native OpenBao recovery model build opts into reuse.
    [[ $# -eq 2 && "$1" == model ]] || exit 2
    target="$root/rust/target"
    [[ ! -L "$target" && "${CARGO_TARGET_DIR:-$target}" == "$target" ]] || exit 2
    ;;
  *) echo "Unsupported native helper build option" >&2; exit 2 ;;
esac
cargo +1.95.0 build --locked --manifest-path "$root/rust/Cargo.toml" \
  --target-dir "$target" -p "$package" --bin "$binary_name"
built_binary="$target/debug/$binary_name"
[[ -f "$built_binary" && ! -L "$built_binary" && -x "$built_binary" ]]
[[ "$("$built_binary" --build-identity)" == "$source_sha:v0.0.0" ]]
digest="$(sha256sum "$built_binary" | cut -d ' ' -f 1)"
binary="$isolated_target/debug/$binary_name"
if [[ "$built_binary" != "$binary" ]]; then
  # Later Cargo builds may update their workspace executable. Keep an
  # independent verified copy for every downstream policy invocation.
  [[ ! -L "$isolated_target" && ! -L "$isolated_target/debug" && ! -L "$binary" ]]
  mkdir -p -- "$isolated_target/debug"
  install -m 0755 -- "$built_binary" "$binary"
  [[ "$(sha256sum "$binary" | cut -d ' ' -f 1)" == "$digest" ]]
fi
{
  printf '%s_BIN=%s\n' "$prefix" "$binary"
  printf '%s_BIN_SHA256=%s\n' "$prefix" "$digest"
  printf '%s_SOURCE_SHA=%s\n' "$prefix" "$source_sha"
  printf '%s_RELEASE_TAG=v0.0.0\n' "$prefix"
} >> "$GITHUB_ENV"
