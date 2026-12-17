#!/usr/bin/env bash
# Qualify the live TLS bootstrap using the static operator from this CI job.
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root/rust"
source ../scripts/ci/rust_contract_execution.sh

source_sha="$(git rev-parse --verify 'HEAD^{commit}')"
[[ "${MARTY_DEPLOY_SOURCE_SHA:?}" == "$source_sha" && "${MARTY_DEPLOY_RELEASE_TAG:?}" == v0.0.0 ]]
[[ "$(sha256sum "${MARTY_DEPLOY_BIN:?}" | cut -d ' ' -f 1)" == "${MARTY_DEPLOY_BIN_SHA256:?}" ]]
[[ "$("$MARTY_DEPLOY_BIN" --build-identity)" == "$source_sha:$MARTY_DEPLOY_RELEASE_TAG" ]]

artifacts="${RUNNER_TEMP:?}/selfhost-tls-bootstrap-artifacts.json"
CARGO_PROFILE_TEST_DEBUG=0 run_timed selfhost_tls_contract cargo test --locked --offline \
  -p marty-passport-keyless-edge --bin marty-passport-tls-bootstrap
cargo build --locked --offline -p marty-passport-keyless-edge --bin marty-passport-tls-bootstrap \
  --message-format=json > "$artifacts"
bootstrap_executable="$(resolve_recorded_contract_executable \
  marty-passport-keyless-edge marty-passport-tls-bootstrap bin "$artifacts")"
python3 ../scripts/with_disposable_event_stream_kms.py \
  --image quay.io/openbao/openbao@sha256:6c75c97223873807260352f269640935a07db0c26b3dbf12a98a36ec43ad9878 \
  --profile selfhost-bootstrap -- "$bootstrap_executable"
