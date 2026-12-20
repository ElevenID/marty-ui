#!/usr/bin/env bash
set -euo pipefail
umask 077

action=$1
base="$RUNNER_TEMP/managed-auth-stage-permit"
approval=$(jq -er '.request_sha256 | select(test("^[0-9a-f]{64}$"))' <<<"$MANAGED_AUTH_STAGE_APPROVAL")
if [[ "$action" == prepare ]]; then
  PYTHONPATH=scripts/ci python3 -B - "$base/request.json" <<'PY'
import os
from pathlib import Path
import sys
from build_managed_auth_stage_permit import authorizer, decode_input

authorizer.write_exclusive(Path(sys.argv[1]), decode_input(os.environ["MANAGED_AUTH_REQUEST_BASE64"]))
PY
fi

python3 -B scripts/ci/managed_auth_stage_rendezvous.py "$action" \
  --request "$base/request.json" --grant-dir "$base/output" \
  --gh "$base/tools/gh" --cosign "$base/tools/cosign" \
  --descriptor "$base/controller-transport.json" --approved-sha256 "$approval" \
  --signer-sha "$GITHUB_SHA" --signer-run "$GITHUB_RUN_ID" --signer-attempt "$GITHUB_RUN_ATTEMPT" \
  --controller-user-id "$MANAGED_AUTH_STAGE_CONTROLLER_USER_ID"
