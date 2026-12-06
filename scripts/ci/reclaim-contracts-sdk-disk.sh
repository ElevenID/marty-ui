#!/usr/bin/env bash
set -euo pipefail

[[ "$GITHUB_ACTIONS" == true && "$RUNNER_ENVIRONMENT" == github-hosted ]]
[[ "$RUNNER_OS" == Linux && "$CONTRACTS_LANE" == contracts ]]

# Retain the hosted SDKs when the workspace starts with at least 80 GiB.
# Revisit the existing 4 GiB floor before installing browser dependencies.
case "${1:-}" in
  initial) minimum_kib=$((80 * 1024 * 1024)) ;;
  browser) minimum_kib=$((4 * 1024 * 1024)) ;;
  *) echo "Expected the initial or browser disk check" >&2; exit 2 ;;
esac

available_kib="$(df -Pk "$GITHUB_WORKSPACE" | awk 'NR == 2 {print $4}')"
[[ "$available_kib" =~ ^[0-9]+$ ]]
if (( available_kib >= minimum_kib )); then
  printf 'Retaining hosted SDKs with %s KiB available in the workspace\n' "$available_kib"
  exit 0
fi

printf 'Reclaiming unused hosted SDKs with %s KiB available in the workspace\n' "$available_kib"
for sdk in /usr/local/lib/android /usr/share/dotnet; do
  if [[ -e "$sdk" || -L "$sdk" ]]; then
    [[ -d "$sdk" && ! -L "$sdk" && "$(realpath -e -- "$sdk")" == "$sdk" ]]
    sudo rm -rf -- "$sdk"
  fi
done
df -Pk "$GITHUB_WORKSPACE"
