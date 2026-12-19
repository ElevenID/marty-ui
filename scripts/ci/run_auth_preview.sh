#!/usr/bin/env bash
# Only disposable owners and the fixture issuer run on this hosted engine.
set -euo pipefail
umask 077

candidate=$1
work=$2
private="$work/runtime"
assets="$work/prepared"
bundle="$private/install/selfhost-prepared"
env_file="$private/runtime.env"
operator=$(command -v python3)
openbao="$private/openbao.json"
engine=$(docker info --format '{{.ID}}')
[[ -n "$engine" && "$engine" == "$(sudo -n docker info --format '{{.ID}}')" ]]

cleanup() {
    local status=$? project image port
    trap - EXIT
    if [[ -f "$openbao" ]]; then
        project=$(jq -er .project "$openbao") || exit 1
        image=$(jq -er .image "$openbao") || exit 1
        port=$(jq -er .host_port "$openbao") || exit 1
        [[ "$project" =~ ^marty-preview-[0-9a-f]{16}$ ]] || exit 1
        [[ "$engine" == "$(docker info --format '{{.ID}}')" ]] || exit 1
        SELFHOST_OPENBAO_STATE_DIR="$private/openbao-state" SELFHOST_SECRET_DIR="$private/secrets" \
            MARTY_OPENBAO_DIDCOMM_IMAGE="$image" SELFHOST_OPENBAO_HOST_PORT="$port" \
            docker compose --project-name "$project" -f "$bundle/docker-compose.selfhost.openbao.yml" \
            --profile kms-init down --remove-orphans >> "$work/openbao.log" 2>&1 || status=1
        if [[ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$project")" ||
              -n "$(docker network ls -q --filter "label=com.docker.compose.project=$project")" ||
              -n "$(docker volume ls -q --filter "label=com.docker.compose.project=$project")" ]]; then
            status=1
        fi
    fi
    if [[ "$status" == 0 ]]; then
        printf '%s\n' '{"preview_openbao_retired":true}' > "$work/openbao-retirement.json"
    fi
    exit "$status"
}
trap cleanup EXIT

"$operator" "$candidate/scripts/stage_selfhost_disposable_preview.py" --assets-dir "$assets" \
    --source-checkout "$candidate" --private-root "$private" --auth-preview-run-id "$GITHUB_RUN_ID"
"$operator" "$candidate/scripts/start_selfhost_disposable_openbao.py" --private-root "$private" --host-port 18200
project=$(jq -er .project "$openbao")
sudo -n env PYTHONDONTWRITEBYTECODE=1 "$operator" "$bundle/scripts/provision_selfhost_disposable_tls.py" \
    --secret-root "$private/secrets" --openbao-state-root "$private/openbao-state" --openbao-project "$project"

mkdir -m 700 "$private/state/postgres" "$private/state/redis"
# The rootful engine maps the installer's state group directly into Applicant.
# Keep the operator as owner and give only that group access to the bind mount.
applicant_gid=$(id -g)
[[ "$applicant_gid" =~ ^[1-9][0-9]*$ ]]
# Set the special mode bit after creation. Ubuntu's uutils mkdir can omit it.
mkdir -m 700 "$private/state/applicant"
chmod 2770 "$private/state/applicant"
if [[ "$(stat -c '%u:%g:%a' "$private/state/applicant")" != "$(id -u):$applicant_gid:2770" ]]; then
    printf '%s\n' 'Hosted Applicant state owner, group or mode differs from the rootful installer contract' >&2
    exit 1
fi
touch "$private/ingress.conf"
"$operator" - "$bundle" "$private" "$GITHUB_RUN_ID" "$applicant_gid" <<'PY'
import json
import re
import sys
from pathlib import Path

bundle, root = map(Path, sys.argv[1:3])
images = json.loads((bundle / ".marty-selfhost-images.json").read_bytes())
sample = (bundle / ".env.selfhost.production.example").read_text(encoding="utf-8")
base = {}
for line in sample.splitlines():
    if re.match(r"^[A-Z][A-Z0-9_]*=", line):
        key, value = line.split("=", 1)
        base[key] = value
for key in base.copy():
    if key.endswith("_TLS_KMS_ADDR"):
        base[key] = "https://openbao:8200"
for line in (root / "selfhost-tls-kms.env.fragment").read_text(encoding="utf-8").splitlines():
    if not line or line.startswith("#"):
        continue
    key, value = line.split("=", 1)
    if not re.fullmatch(r"[A-Z0-9_]+_TLS_KMS_(?:KEY_NAME|KEY_VERSION)", key):
        raise ValueError("Unexpected workload TLS input")
    base[key] = value
base.update({
    "SELFHOST_SECRET_DIR": str(root / "secrets"),
    "SELFHOST_STATE_DIR": str(root / "state"),
    "SELFHOST_OPENBAO_STATE_DIR": str(root / "openbao-state"),
    "SELFHOST_IMAGE_TAG": images["release"].split("@", 1)[1],
    "PUBLIC_DOMAIN": "auth-preview.invalid",
    "PUBLIC_API_URL": "https://auth-preview.invalid",
    "AUTH_PUBLIC_API_ORIGIN": "https://auth-preview.invalid",
    "AUTH_ORGANIZATION_ID": base["MARTY_ORG_ID"],
    "AUTH_APPLICATION_ID": "oidc-login",
    "BAO_ADDR": "https://openbao:8200",
    "MARTY_INSTALLATION_DIR": str(root),
    "MARTY_INSTALLER_ID": "auth-preview-" + sys.argv[3],
    "MARTY_INSTALLER_APPLICANT_CONTAINER_GID": sys.argv[4],
    "MARTY_INSTALLER_HTTPS_PORT": "8443",
    "MARTY_INSTALLER_INGRESS_CONNECT_TO": "auth-preview.invalid:443:127.0.0.1:8443",
    "MARTY_INSTALLER_NGINX_CONFIG": str(root / "ingress.conf"),
    "MARTY_INSTALLER_HELPER_IMAGE": images["services"]["gateway"],
    "MARTY_KEYCLOAK_KMS_IMAGE": images["services"]["keycloak"],
    "MARTY_OPENBAO_DIDCOMM_IMAGE": images["openbao_didcomm_image"],
    "MARTY_EXTERNAL_OIDC_ISSUER": "https://issuer.invalid",
    "MARTY_EXTERNAL_OIDC_CLIENT_ID": "auth-startup",
    "MARTY_EXTERNAL_OIDC_ALGORITHMS": "EdDSA",
})
(root / "runtime.env").write_text("".join(f"{key}={value}\n" for key, value in base.items()), encoding="utf-8")
PY

"$operator" "$candidate/scripts/stage_selfhost_disabled_optional_secrets.py" \
    --secret-root "$private/secrets" --install-root "$bundle" --env-file "$env_file" \
    --project-name "marty-selfhost-qual-$(openssl rand -hex 8)"
"$operator" "$candidate/scripts/smoke_auth_image.py" --assets-dir "$assets" --expected-source-sha "$AUTH_PREVIEW_SHA" \
    --auth-preview-run-id "$GITHUB_RUN_ID" --private-root "$private" --env-file "$env_file"
evidence="$private/auth-startup-evidence"
jq -e --arg revision "$AUTH_PREVIEW_SHA" '
    select(.source_sha == $revision and .packaged_startup_observed == true
           and .runtime_uid == 10001 and .installed_journey_qualified == false
           and .signed_bootstrap_qualified == false) |
    {source_sha, packaged_startup_observed, signed_bootstrap_qualified, installed_journey_qualified,
     runtime_uid, issuer_request_counts: .issuer.request_counts,
     required_health_components: (.health.components | length)}
' "$evidence/startup-observed.json" > "$work/auth-startup-result.json"
jq -e '.owned_containers_removed and .owned_volumes_removed and .owned_network_removed' \
    "$evidence/cleanup.json" >/dev/null
