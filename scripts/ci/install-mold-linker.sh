#!/usr/bin/env bash
set -euo pipefail

version=2.41.0
architecture="$(uname -m)"
case "$architecture" in
  x86_64) checksum=a3696680d99e692970590a178bc3a33d78d60d1c6dc9db7a11b557b02b751f5d ;;
  aarch64) checksum=946de2774b06a71346bd59b55fddba610b65b8d93c3a4a1559cc84e103472710 ;;
  *) echo "Unsupported mold architecture: $architecture" >&2; exit 2 ;;
esac

directory="mold-$version-$architecture-linux"
url="https://github.com/rui314/mold/releases/download/v$version/$directory.tar.gz"
archive="$(mktemp "${RUNNER_TEMP:?missing runner scratch}/mold-archive.XXXXXXXX")"
binary="${archive}.bin"
trap 'rm -f -- "$archive" "$binary"' EXIT

verified=false
for attempt in 1 2 3; do
  # Each attempt starts at GitHub with a fresh URL, including after an expired signed redirect.
  url_with_nonce="$url?ci=$(date +%s%N)-$attempt-$RANDOM"
  if curl --proto '=https' --proto-redir '=https' --location --fail --silent --show-error \
      --connect-timeout 10 --max-time 60 --header 'Cache-Control: no-cache' \
      --output "$archive" "$url_with_nonce" &&
      printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --status; then
    verified=true
    break
  fi
  echo "Pinned mold download or checksum failed on attempt $attempt" >&2
done
if [[ "$verified" != true ]]; then
  exit 1
fi

tar -xOzf "$archive" "$directory/bin/mold" > "$binary"
chmod 0755 "$binary"
"$binary" --version | grep -E "^mold 2[.]41[.]0 [(].*compatible with GNU ld[)]$"

elevate=()
if [[ "$EUID" != 0 ]]; then
  elevate=(sudo -n)
fi
default_linker="$(realpath -e /usr/bin/ld)"
"${elevate[@]}" install -m 0755 "$binary" /usr/local/bin/mold
"${elevate[@]}" ln -sfn /usr/local/bin/mold /usr/local/bin/ld.mold
if [[ "$default_linker" != /usr/local/bin/mold ]]; then
  "${elevate[@]}" ln -sfn /usr/local/bin/mold "$default_linker"
fi
