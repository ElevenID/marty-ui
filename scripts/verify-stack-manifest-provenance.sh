#!/usr/bin/env bash
# Verify an original stack release attestation using the retained repository ID.
set -euo pipefail

if (( $# != 4 )); then
  echo "Expected a stack manifest, signer repository, source commit and run ID." >&2
  exit 2
fi
manifest=$1
signer=$2
source_sha=$3
run_id=$4
repository_id=1140864197
workflow=.github/workflows/cd.yml

case "$signer" in
  ElevenID/marty-ui|ElevenID/application) ;;
  *) exit 1 ;;
esac
[[ "$source_sha" =~ ^[0-9a-f]{40}$ && "$run_id" =~ ^[1-9][0-9]*$ ]]

digest=$(sha256sum -- "$manifest")
digest=$(cut -d ' ' -f 1 <<< "$digest")
proof=$(mktemp --suffix=.jsonl)
trap 'rm -f -- "$proof"' EXIT
gh api --paginate "repositories/$repository_id/attestations/sha256:$digest" \
  --jq '.attestations[].bundle' > "$proof"
test -s "$proof"

verified=$(gh attestation verify "$manifest" --bundle "$proof" \
  --repo "$signer" --signer-workflow "$signer/$workflow" \
  --source-ref refs/heads/main --source-digest "$source_sha" \
  --deny-self-hosted-runners --predicate-type https://slsa.dev/provenance/v1 --format json)
invocation="https://github.com/$signer/actions/runs/$run_id/attempts/"
attempts=$(jq -er --arg invocation "$invocation" --arg repository_id "$repository_id" '
  [.[].verificationResult.signature.certificate
   | select(.sourceRepositoryIdentifier == $repository_id)
   | .runInvocationURI
   | select(type == "string" and startswith($invocation))
   | ltrimstr($invocation)
   | select(test("^[1-9][0-9]*$"))]
  | unique | .[]
' <<< "$verified")

# A later rerun can leave an earlier successful attempt's original proof in use.
while IFS= read -r attempt; do
  run=$(gh api "repositories/$repository_id/actions/runs/$run_id/attempts/$attempt")
  if jq -e --arg id "$run_id" --arg attempt "$attempt" --arg sha "$source_sha" \
      --arg repository_id "$repository_id" --arg workflow "$workflow" '
      (.id | tostring) == $id and (.run_attempt | tostring) == $attempt and
      (.repository.id | tostring) == $repository_id and
      (.head_repository.id | tostring) == $repository_id and
      .head_sha == $sha and .head_branch == "main" and .path == $workflow and
      .status == "completed" and .conclusion == "success"
    ' <<< "$run" > /dev/null; then
    exit 0
  fi
done <<< "$attempts"

echo "The stack manifest has no proof from a successful attempt of the selected run." >&2
exit 1
