#!/usr/bin/env bash
# Install the same mold linker as the self-host image, with digest verification.
set -euo pipefail

version=2.41.0
case "$(uname -m)" in
  x86_64) target=x86_64; checksum=a3696680d99e692970590a178bc3a33d78d60d1c6dc9db7a11b557b02b751f5d ;;
  aarch64) target=aarch64; checksum=946de2774b06a71346bd59b55fddba610b65b8d93c3a4a1559cc84e103472710 ;;
  *) echo 'Unsupported mold linker architecture' >&2; exit 1 ;;
esac

scratch="$(mktemp -d "$RUNNER_TEMP/mold.XXXXXX")"
trap 'rm -f -- "$scratch/archive.tar.gz" "$scratch/mold"; rmdir -- "$scratch"' EXIT
archive="$scratch/archive.tar.gz"
release="mold-$version-$target-linux"
url="https://github.com/rui314/mold/releases/download/v$version/$release.tar.gz"
verified=false
for attempt in 1 2 3; do
  # Start a fresh redirect chain when GitHub's cached signed URL or bytes fail.
  if curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
      --connect-timeout 15 --max-time 60 --retry 1 --retry-all-errors --retry-max-time 25 \
      --header 'Cache-Control: no-cache' "$url?ci=$(date +%s%N)-$attempt-$RANDOM" --output "$archive" &&
      printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --strict; then
    verified=true
    break
  fi
done
if [[ "$verified" != true ]]; then
  echo 'Pinned mold download or checksum failed' >&2
  exit 1
fi
tar -xzOf "$archive" "$release/bin/mold" > "$scratch/mold"
chmod 0755 "$scratch/mold"
"$scratch/mold" --version | grep -Eq '^mold 2[.]41[.]0 [(].*compatible with GNU ld[)]$'

sudo install -m 0755 "$scratch/mold" /usr/local/bin/mold
sudo ln -sfn /usr/local/bin/mold /usr/local/bin/ld.mold
linker="$(realpath /usr/bin/ld)"
if [[ "$linker" != /usr/local/bin/mold ]]; then
  sudo ln -sf /usr/local/bin/mold "$linker"
fi
