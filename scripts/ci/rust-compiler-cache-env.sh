#!/bin/sh
# Source inside the network-isolated compiler container, never on the host.
# Only the local disk backend is available; no Actions token is forwarded.
unset RUSTC_WRAPPER SCCACHE_GHA_ENABLED SCCACHE_GHA_CACHE_URL SCCACHE_GHA_RUNTIME_TOKEN
unset ACTIONS_RUNTIME_TOKEN ACTIONS_RESULTS_URL SCCACHE_GHA_RW_MODE
if command -v rustup >/dev/null 2>&1; then
  RUSTC="$(rustup which rustc --toolchain 1.95.0)" || return 1
else
  RUSTC="$(command -v rustc)" || return 1
fi
export RUSTC
"$RUSTC" --version | grep -Eq '^rustc 1[.]95[.]0 '
offline_sccache="${MARTY_OFFLINE_SCCACHE:-/usr/local/bin/sccache}"
if [ -x "$offline_sccache" ] && [ -d "${SCCACHE_DIR:-/nonexistent}" ]; then
  export SCCACHE_CACHE_SIZE=5G
  export SCCACHE_IGNORE_SERVER_IO_ERROR=1
  if timeout 30 "$offline_sccache" "$RUSTC" -vV >/dev/null 2>&1; then
    RUSTC_WRAPPER="$offline_sccache"
    export RUSTC_WRAPPER
  else
    echo 'Offline compiler cache unavailable; compiling directly.' >&2
  fi
fi
