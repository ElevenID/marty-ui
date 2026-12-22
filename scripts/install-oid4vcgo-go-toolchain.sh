#!/bin/sh
set -eu

# Match the existing OpenBao Go toolchain. Verify the official archive on
# either supported builder architecture before running the compiler.
case "${1:-}" in
  amd64) checksum=9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec ;;
  arm64) checksum=6c2f29b458b5add0835f18b776f69c8881a6d88428f1484a6da55755e620757e ;;
  *) echo "unsupported Go builder architecture" >&2; exit 2 ;;
esac
archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
curl --fail --silent --show-error --location --retry 2 --max-time 180 \
  "https://go.dev/dl/go1.26.11.linux-$1.tar.gz" -o "$archive"
printf '%s  %s\n' "$checksum" "$archive" | sha256sum -c -
tar -C /usr/local -xzf "$archive"
