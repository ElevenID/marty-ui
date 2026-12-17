#!/bin/sh
set -eu

# Only the already authenticated host context is mounted on the primary
# compiler step. Keep the seed and every compiler write in ephemeral storage.
restore_release_seed() {
  seed=/run/marty-release-seed
  cache=/run/marty-release-sccache
  [ -f "$seed/seed.json" ] && [ -d "$seed/objects" ] || return 1
  if command -v rustup >/dev/null; then
    compiler=$(rustup which rustc --toolchain 1.95.0) || return 1
  else
    compiler=$(command -v rustc) || return 1
  fi
  [ -x "$compiler" ] || return 1
  checksum=$(sha256sum "$compiler") || return 1
  python3 - "$seed/seed.json" "${checksum%% *}" <<'PY' || return 1
import json
import os
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    seed = json.load(stream)
expected = {
    "schema": 1,
    "rustc_sha256": sys.argv[2],
    "target_dir": "/build/rust/target",
    "cargo_home": "/opt/private-cargo",
    "cargo_term_color": "",
}
if not isinstance(seed, dict) or any(seed.get(key) != value for key, value in expected.items()):
    sys.exit(1)
if os.environ.get("CARGO_TERM_COLOR") or os.environ.get("CARGO_ENCODED_RUSTFLAGS"):
    sys.exit(1)
PY
  mkdir "$cache/objects" || return 1
  cp -R "$seed/objects/." "$cache/objects" || return 1
  cat > "$cache/registry-rustc" <<'BASH' || return 1
#!/bin/bash
set -eu
compiler=$1
shift
for arg do
  case "$arg" in
    /opt/private-cargo/registry/src/*/*.rs)
      exec /usr/local/bin/sccache "$compiler" "$@" ;;
  esac
done
exec "$compiler" "$@"
BASH
  chmod 755 "$cache/registry-rustc" || return 1
  export RUSTC_WRAPPER="$cache/registry-rustc" SCCACHE_DIR="$cache/objects"
  export SCCACHE_CACHE_SIZE=768M SCCACHE_IGNORE_SERVER_IO_ERROR=1
  # Private compilation and linking can outlast the idle timeout.
  # Stop this job-local daemon after reporting the complete build counters.
  export SCCACHE_IDLE_TIMEOUT=0
}

# The source reader is mounted only in an earlier fetch instruction. Native
# compilation uses those dependencies offline and never exports compiler data.
if [ "${PRIVATE_FORKS_ENABLED:-false}" = true ]; then
  export CARGO_HOME=/opt/private-cargo CARGO_NET_OFFLINE=true
  unset RUSTC_WRAPPER
  export SCCACHE_GHA_ENABLED=false
  if [ -f /run/marty-release-seed/seed.json ]; then
    if restore_release_seed; then
      report_release_seed() {
        sccache --show-stats 2>/dev/null |
          awk -v phase=release_binaries -f /usr/local/bin/public-sccache-stats.awk || true
        sccache --stop-server >/dev/null 2>&1 || true
      }
      trap report_release_seed EXIT
      "$@"
      exit
    fi
    printf '%s\n' 'Release compiler seed incompatible; compiling normally.' >&2
  fi
  exec "$@"
fi

# Local Docker builds work without GitHub cache credentials. CI supplies all
# three as ephemeral BuildKit secrets, never as ARG/ENV or image layers.
token=/run/secrets/sccache_token
url=/run/secrets/sccache_url
mode=/run/secrets/sccache_mode
if [ -s "$token" ] || [ -s "$url" ] || [ -s "$mode" ]; then
  if [ ! -s "$token" ] || [ ! -s "$url" ] || [ ! -s "$mode" ]; then
    echo "Incomplete sccache credentials" >&2
    exit 1
  fi
  export SCCACHE_GHA_ENABLED=true ACTIONS_CACHE_SERVICE_V2=true
  export ACTIONS_RUNTIME_TOKEN="$(cat "$token")"
  export ACTIONS_RESULTS_URL="$(cat "$url")"
  export SCCACHE_GHA_RW_MODE="$(cat "$mode")"
  case "$SCCACHE_GHA_RW_MODE" in
    READ_ONLY|READ_WRITE) ;;
    *) echo "Invalid sccache cache mode" >&2; exit 1 ;;
  esac
  export RUSTC_WRAPPER=sccache
  case "${1:-}" in
    build-rust-service-binaries) cache_phase=release_binaries ;;
    *) cache_phase=dependency_cook ;;
  esac
  report_cache_counters() {
    sccache --show-stats 2>/dev/null |
      awk -v phase="$cache_phase" -f /usr/local/bin/public-sccache-stats.awk || true
    sccache --stop-server >/dev/null 2>&1 || true
  }
  trap report_cache_counters EXIT
fi

"$@"
