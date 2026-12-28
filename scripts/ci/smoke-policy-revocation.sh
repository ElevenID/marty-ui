#!/usr/bin/env bash
# Run against the full, already-built selfhost image and disposable PostgreSQL.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ "$(docker image inspect --format '{{.Id}}' marty-selfhost-public:contract)" == "${MARTY_SELFHOST_TEST_IMAGE:?}" ]]
[[ "${MARTY_PLATFORM_TEST_POSTGRES_IMAGE:?}" =~ @sha256:[a-f0-9]{64}$ ]]
work="$(mktemp -d "${RUNNER_TEMP:?}/policy-evidence.XXXXXXXX")"
project="policy-evidence-${GITHUB_RUN_ID:-local}-$$"
export SELFHOST_SECRET_DIR="$work"
compose=(docker compose --env-file /dev/null -p "$project" -f "$work/base.yaml"
  -f "$root/deploy-config/compose/selfhost-installer/compose.policy-revocation.yml")
cleanup() {
  "${compose[@]}" down --volumes --remove-orphans
  rm -rf -- "$work"
}
trap cleanup EXIT
cat > "$work/base.yaml" <<'YAML'
services:
  postgres:
    image: ${MARTY_PLATFORM_TEST_POSTGRES_IMAGE:?}
    environment:
      POSTGRES_USER: marty
      POSTGRES_PASSWORD: marty-test
      POSTGRES_DB: marty
    healthcheck:
      test: ["CMD", "pg_isready", "-h", "127.0.0.1", "-U", "marty", "-d", "marty"]
      interval: 1s
      timeout: 3s
      retries: 40
  presentation-policy:
    image: marty-selfhost-public:contract
    environment:
      SERVICE_NAME: presentation-policy
      ENVIRONMENT: test
      MARTY_MIGRATION_PROFILE: test
      DATABASE_URL: postgresql://marty:marty-test@postgres/marty
    depends_on:
      postgres:
        condition: service_healthy
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:8009/health/native-backend"]
      interval: 1s
      timeout: 3s
      retries: 45
networks:
  default:
    internal: true
YAML

file="$work/policy_certificate_revocation"
jq -ce '[{
  organization_id:"00000000-0000-0000-0000-000000000001",
  trust_profile_id:"00000000-0000-0000-0000-000000000002",
  crls:[.crl.crl], ocsp_responses:[.ocsp.good_response]
}]' "$root/rust/services/presentation-policy/tests/fixtures/certificate_revocation_public.json" > "$file"
export MARTY_POLICY_REVOCATION_SHA256
MARTY_POLICY_REVOCATION_SHA256="$(sha256sum "$file" | cut -d' ' -f1)"
# The JSON is still valid. A file-only loader would accept this change.
printf ' ' >> "$file"
chmod 0444 "$file"
"${compose[@]}" up -d --wait --wait-timeout 60 --pull never postgres
if timeout 40 "${compose[@]}" run --rm --no-deps --pull never -T presentation-policy > "$work/rejected" 2>&1; then
  echo 'Policy accepted a stale certificate evidence digest' >&2
  exit 1
fi
grep -qF PRESENTATION_POLICY_CERTIFICATE_REVOCATION_FILE "$work/rejected" || {
  cat "$work/rejected" >&2
  exit 1
}
echo 'Packaged Policy rejected changed certificate evidence'
MARTY_POLICY_REVOCATION_SHA256="$(sha256sum "$file" | cut -d' ' -f1)"
"${compose[@]}" up -d --wait --wait-timeout 75 --pull never presentation-policy || {
  "${compose[@]}" logs presentation-policy >&2
  exit 1
}
"${compose[@]}" exec -T presentation-policy curl -fsS http://127.0.0.1:8009/health/native-backend |
  jq -e '.backend == "marty-presentation-policy-rust"'
echo 'Packaged Policy started with matching certificate evidence'
