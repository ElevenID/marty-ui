#!/usr/bin/env bash
# Run against the exact Core checkout already resolved by the application.
# Compile both suites before generating the short-lived public status tokens.
set -euo pipefail
cd "$(dirname "$0")/../../rust"
test -x "$1"
core=$(cargo metadata --locked --offline --format-version 1 | jq -er '
    [.packages[] | select(.name == "marty-verification" and
        (.source | startswith("git+https://github.com/ElevenID/marty-core?rev="))) | .manifest_path]
    | if length == 1 then .[0] else error("expected one locked Core verifier") end')
core=$(dirname "$(dirname "$core")")
test -f "$core/scripts/test_remote_issuer_live_kms.sh"
policy=$(cargo test --locked --offline -p marty-presentation-policy --lib --no-run \
    --message-format=json-render-diagnostics | jq -er '
    select(.target.name == "marty_presentation_policy" and .executable != null) | .executable')
test -x "$policy"
"$policy" --ignored --exact --list | grep -Fx \
    'mdoc_external_status::tests::live_native_mdoc_https_status_and_owner_freshness: test'
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cd "$core"
cargo test --locked --no-run -p marty-verification --no-default-features \
    --features kms-only,mdoc-status-verification --lib
# Core runs with --pull=never. Preload its pinned disposable image.
docker pull quay.io/openbao/openbao@sha256:6150c4a6b62067db6141c8da7a6a6b5763f4f47c315343d0c848b40fecdfd452
env -i PATH="$PATH" HOME="$HOME" CARGO_TARGET_DIR="$CARGO_TARGET_DIR" \
    CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
    CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
    MARTY_MDOC_POLICY_TEST="$policy" "$1" -test.v -test.run '^TestLiveMdocStatus$' -test.timeout=180s
