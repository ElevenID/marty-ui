#!/usr/bin/env bash
# Each invocation owns a new Compose project; never target existing volumes.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
export MIDPOINT_LAB_DB_PASSWORD="$(openssl rand -hex 32)"
export MIDPOINT_LAB_ADMIN_PASSWORD="Aa1!$(openssl rand -hex 24)"
export MIDPOINT_LAB_REVIEWER_PASSWORD="Aa1!$(openssl rand -hex 24)"
export MIDPOINT_LAB_OBSERVER_PASSWORD="Aa1!$(openssl rand -hex 24)"
export MIDPOINT_LAB_GATE_PASSWORD="Aa1!$(openssl rand -hex 24)"
export MIDPOINT_LAB_REQUESTER_PASSWORD="Aa1!$(openssl rand -hex 24)"
export MIDPOINT_LAB_CONSOLE_PASSWORD="Aa1!$(openssl rand -hex 24)"
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    for secret in "$MIDPOINT_LAB_DB_PASSWORD" "$MIDPOINT_LAB_ADMIN_PASSWORD"         "$MIDPOINT_LAB_REVIEWER_PASSWORD" "$MIDPOINT_LAB_OBSERVER_PASSWORD" "$MIDPOINT_LAB_GATE_PASSWORD" "$MIDPOINT_LAB_REQUESTER_PASSWORD" "$MIDPOINT_LAB_CONSOLE_PASSWORD"; do
        printf '::add-mask::%s\n' "$secret"
    done
fi
project="marty-midpoint-qualification-$(openssl rand -hex 8)"
compose=(docker compose -p "$project" -f compose.yml -f compose.qualification.yml)
cleanup() {
    "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 ||         echo "WARNING: disposable lab cleanup failed ($project)" >&2
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"${compose[@]}" config --quiet
echo "Pulling lab images"
"${compose[@]}" --profile initialize pull
echo "Starting disposable repository"
"${compose[@]}" up -d --wait repository
echo "Initializing native schema"
# Initialize may print configuration and credentials; never publish its output.
if ! "${compose[@]}" --profile initialize run --rm initialize >/dev/null 2>&1; then
    echo "FAIL: native repository initialization; inspect locally with synthetic credentials" >&2
    exit 1
fi
echo "Starting midPoint"
"${compose[@]}" up -d midpoint
MIDPOINT_LAB_CONTAINER="$("${compose[@]}" ps -q midpoint)" \
    "${MIDPOINT_LAB_PYTHON:-python3}" -u qualify-live.py

# Count the two fresh work item deliveries without exporting message bodies.
deliveries="$("${compose[@]}" exec -T midpoint grep -Fc 'invitee@example.invalid' /tmp/marty-lab-invitations.txt)"
[[ "$deliveries" == 2 ]] || { echo "FAIL: expected two invitation notices, observed $deliveries" >&2; exit 1; }
echo "PASS: one locally redirected invitee notice per work item, none on replay"
