#!/usr/bin/env bash
# Install one exact signed Linux operator binary without requiring a Rust toolchain.
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
  echo "usage: $0 <release-tag> <source-sha> <destination-directory> [producer-repository]" >&2
  exit 2
fi

tag="$1"
source_sha="$2"
destination="$3"
repo="${4-ElevenID/marty-ui}"
case "$repo" in
  ElevenID/marty-ui|ElevenID/application) ;;
  *) echo "Unsupported operator producer repository" >&2; exit 2 ;;
esac
nightly=false
if [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-nightly\.20[0-9]{6}\.[1-9][0-9]*$ ]]; then
  nightly=true
elif [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Invalid release tag" >&2
  exit 2
fi
[[ "$source_sha" =~ ^[0-9a-f]{40}$ ]] || { echo "Invalid source SHA" >&2; exit 2; }

case "$(uname -s):$(uname -m)" in
  Linux:x86_64) asset=marty-deploy-linux-amd64 ;;
  Linux:aarch64) asset=marty-deploy-linux-arm64 ;;
  *) echo "Unsupported operator platform" >&2; exit 2 ;;
esac

for tool in gh jq cosign sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || { echo "Required verification tool is missing: $tool" >&2; exit 1; }
done

# Download from the repository currently holding the original numeric ID.
# Verify against the producer name recorded at signing time.
release_repo="$(gh api repositories/1140864197 | jq -er '
  select(.id == 1140864197)
  | .full_name | select(. == "ElevenID/marty-ui" or . == "ElevenID/application")
')" || { echo "Cannot resolve the retained operator release repository" >&2; exit 1; }
if [[ "$repo" == ElevenID/application && "$release_repo" != "$repo" ]]; then
  echo "The retained repository has not adopted the requested producer name" >&2
  exit 1
fi

source "$(dirname "$0")/operator-release-assets.sh"
checksum_file=SHA256SUMS
remote_check=operator_release_require_remote_allowlist
checksum_check=operator_release_require_checksum_names
signer_workflow=cd.yml
if [[ "$nightly" = true ]]; then
  test "$asset" = marty-deploy-linux-amd64 || { echo "Nightly installation testing requires Linux amd64" >&2; exit 2; }
  source "$(dirname "$0")/nightly-release-assets.sh"
  checksum_file=RELEASE-SHA256SUMS
  remote_check=nightly_release_require_remote_allowlist
  checksum_check=nightly_release_require_checksum_names
  signer_workflow=nightly-release.yml
fi

tag_ref="$(gh api "repos/$release_repo/git/ref/tags/$tag")"
test "$(jq -er '.object.type' <<<"$tag_ref")" = tag
tag_object="$(jq -er '.object.sha' <<<"$tag_ref")"
[[ "$tag_object" =~ ^[0-9a-f]{40}$ ]]
tag_doc="$(gh api "repos/$release_repo/git/tags/$tag_object")"
test "$(jq -er '.object.type' <<<"$tag_doc")" = commit
test "$(jq -er '.object.sha' <<<"$tag_doc")" = "$source_sha"
test "$(jq -er '.tag' <<<"$tag_doc")" = "$tag"

release_doc="$(gh api "repos/$release_repo/releases/tags/$tag")"
test "$(jq -er '.tag_name' <<<"$release_doc")" = "$tag"
test "$(jq -er '.draft' <<<"$release_doc")" = false
test "$(jq -r '.prerelease' <<<"$release_doc")" = "$nightly"
if [[ "$nightly" = false ]] && jq -e '
  any(.assets[]; .name == "operator-product-inventory.json" or .name == "operator-product-inventory.json.sigstore.json"
      or .name == "operator-product-inventory.json.provenance.jsonl")
' >/dev/null <<<"$release_doc"; then
  test "$(jq -er '.immutable == true' <<<"$release_doc")" = true
  if [[ "$asset" != marty-deploy-linux-amd64 ]]; then
    echo "This release requires Linux amd64" >&2
    exit 2
  fi
  operator_release_select_product_policy
elif [[ "$nightly" = false ]] && (
  jq -e '.immutable == true' >/dev/null <<<"$release_doc" &&
  operator_release_select_amd64_policy &&
  operator_release_require_remote_allowlist /dev/stdin 2>/dev/null <<<"$release_doc"
); then
  if [[ "$asset" != marty-deploy-linux-amd64 ]]; then
    echo "This release requires Linux amd64" >&2
    exit 2
  fi
  operator_release_select_amd64_policy
fi
if [[ "$nightly" = false ]] && ! operator_release_require_remote_allowlist /dev/stdin <<<"$release_doc" 2>/dev/null; then
  # Compatibility for historical operator-only releases, never an installer
  # admission fallback. The selector requires the complete exact legacy set;
  # binary signature, source provenance and embedded identity still apply.
  operator_release_select_legacy_consumer_policy /dev/stdin <<<"$release_doc"
fi
"$remote_check" /dev/stdin <<<"$release_doc"

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
gh release download "$tag" --repo "$release_repo" --dir "$stage" \
  --pattern "$asset" --pattern "$asset.sigstore.json" --pattern "$checksum_file"
test -f "$stage/$asset"
test -f "$stage/$asset.sigstore.json"
test -f "$stage/$checksum_file"
"$checksum_check" "$stage/$checksum_file"

expected_sha="$(awk -v name="$asset" '$2 == name {print $1}' "$stage/$checksum_file")"
[[ "$expected_sha" =~ ^[0-9a-f]{64}$ ]]
test "$(awk -v name="$asset" '$2 == name {count++} END {print count+0}' "$stage/$checksum_file")" = 1
test "$(sha256sum < "$stage/$asset" | cut -d ' ' -f 1)" = "$expected_sha"

cosign verify-blob "$stage/$asset" \
  --bundle "$stage/$asset.sigstore.json" \
  --certificate-identity "https://github.com/$repo/.github/workflows/$signer_workflow@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
(
  cd "$stage"
  gh attestation download "$asset" --repo "$release_repo" \
    --predicate-type https://slsa.dev/provenance/v1
)
attestation="$(gh attestation verify "$stage/$asset" --repo "$repo" \
  --bundle "$stage/sha256:$expected_sha.jsonl" \
  --signer-workflow "$repo/.github/workflows/$signer_workflow" \
  --source-digest "$source_sha" --source-ref refs/heads/main \
  --deny-self-hosted-runners --format json)"
if [[ "$repo" == ElevenID/application ]]; then
  jq -e 'any(.[]; .verificationResult.signature.certificate.sourceRepositoryIdentifier == "1140864197")' \
    <<<"$attestation" >/dev/null
fi

chmod 755 "$stage/$asset"
test "$("$stage/$asset" --build-identity)" = "$source_sha:$tag"
mkdir -p "$destination"
destination="$(cd "$destination" && pwd)"
install -m 0755 "$stage/$asset" "$destination/$asset"

receipt="$destination/marty-deploy.lock"
{
  printf 'export MARTY_DEPLOY_BIN=%q\n' "$destination/$asset"
  printf 'export MARTY_DEPLOY_BIN_SHA256=%q\n' "$expected_sha"
  printf 'export MARTY_DEPLOY_SOURCE_SHA=%q\n' "$source_sha"
  printf 'export MARTY_DEPLOY_RELEASE_TAG=%q\n' "$tag"
} > "$receipt"
echo "Verified $asset from $tag at $source_sha"
echo "Source $receipt before running operator commands."
