#!/usr/bin/env bash
# Only the pinned BuildKit action builds images. This script never receives a reader token.
set -euo pipefail
umask 077

operation=$1
work=$2
[[ "$GITHUB_REPOSITORY" == ElevenID/marty-ui && "$GITHUB_REF" == refs/heads/main ]]
[[ "$GITHUB_REF_PROTECTED" == true && "$GITHUB_EVENT_NAME" == workflow_dispatch && "$GITHUB_RUN_ATTEMPT" == 1 ]]
[[ "$AUTH_PREVIEW_SHA" =~ ^[0-9a-f]{40}$ && "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ ]]
registry=localhost:5000

case "$operation" in
start)
    mkdir -m 700 "$work"
    registry_image=docker.io/library/registry@sha256:d0fc43ca211844e3b8a41aed0c6c5c98306d4766d550d105e75b76b4a3a7c684
    docker pull --platform linux/amd64 "$registry_image" > "$work/registry-pull.log" 2>&1
    storage=()
    if [[ "${AUTH_PREVIEW_STAGE_ROOTLESS:-false}" == true ]]; then
        [[ "${AUTH_PREVIEW_PR:-}" == 2253 && $(id -u) -ne 0 ]]
        mkdir -m 700 "$work/registry-data"
        storage=(--user "$(id -u):$(id -g)" --mount "type=bind,source=$work/registry-data,target=/var/lib/registry")
    fi
    docker run --detach --pull never --publish 127.0.0.1:5000:5000 "${storage[@]}" \
        --label "marty.auth-preview-run=$GITHUB_RUN_ID" "$registry_image" > "$work/registry-id"
    # A published Docker port can accept and reset a connection before the
    # registry process starts listening. Only probe the owned loopback port.
    curl --fail --silent --show-error --noproxy '*' \
        --retry 15 --retry-all-errors --retry-delay 1 --retry-max-time 25 --max-time 3 \
        http://127.0.0.1:5000/v2/ >/dev/null || {
        status=$?
        docker inspect --format 'Preview registry state: {{.State.Status}} (exit {{.State.ExitCode}})' \
            "$(cat "$work/registry-id")" >&2 || true
        exit "$status"
    }
    ;;
assemble)
    candidate=$3
    packager=$4
    renderer=$5
    [[ "$(git -C "$candidate" rev-parse HEAD)" == "$AUTH_PREVIEW_SHA" ]]
    [[ -z "$(git -C "$candidate" status --porcelain)" ]]
    [[ "$AUTH_PREVIEW_OPENBAO" =~ ^ghcr\.io/elevenid/marty-ui-oss/openbao-didcomm@sha256:[0-9a-f]{64}$ ]]
    jq -es 'select(length == 1) | .[0] |
        select(type == "object" and length > 0 and
            all(.[]; type == "string" and test("^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$")))' \
        <<<"$AUTH_PREVIEW_EXTERNAL_IMAGES" > "$work/external.json"
    for pair in "services:$AUTH_PREVIEW_SERVICES" "migrations:$AUTH_PREVIEW_MIGRATIONS" \
        "ui-selfhost:$AUTH_PREVIEW_UI" "keycloak:$AUTH_PREVIEW_KEYCLOAK"; do
        role=${pair%%:*}
        digest=${pair#*:}
        [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
        printf '%s' "$registry/marty-auth-preview/$role@$digest" > "$work/$role.ref"
    done
    jq -n --rawfile services "$work/services.ref" --rawfile migrations "$work/migrations.ref" \
        --rawfile ui "$work/ui-selfhost.ref" --rawfile keycloak "$work/keycloak.ref" \
        --arg openbao "$AUTH_PREVIEW_OPENBAO" \
        '{services:$services,migrations:$migrations,"ui-selfhost":$ui,keycloak:$keycloak,"openbao-didcomm":$openbao}' \
        > "$work/images.json"
    jq -r '.[]' "$work/images.json" "$work/external.json" | sort -u > "$work/all.refs"
    while IFS= read -r ref; do
        docker pull --platform linux/amd64 "$ref" >> "$work/image-pulls.log" 2>&1
    done < "$work/all.refs"
    python3 "$candidate/scripts/package_auth_preview.py" --source-checkout "$candidate" \
        --source-sha "$AUTH_PREVIEW_SHA" --run-id "$GITHUB_RUN_ID" --registry "$registry" \
        --built-images "$work/images.json" --external-images "$work/external.json" \
        --packager "$packager" --compose-executable "$renderer" --output "$work/prepared"
    ;;
close)
    if [[ -s "$work/registry-id" ]]; then
        registry_id=$(cat "$work/registry-id")
        [[ "$registry_id" =~ ^[0-9a-f]{64}$ ]]
        [[ "$(docker inspect --format '{{ index .Config.Labels "marty.auth-preview-run" }}' "$registry_id")" == "$GITHUB_RUN_ID" ]]
        docker rm --force --volumes "$registry_id" >/dev/null
        [[ -z "$(docker ps -aq --filter "label=marty.auth-preview-run=$GITHUB_RUN_ID")" ]]
        if [[ "${AUTH_PREVIEW_STAGE_ROOTLESS:-false}" == true ]]; then
            mv -- "$work/registry-id" "$work/retired-rootful-registry-id"
        fi
    fi
    ;;
*)
    exit 2
    ;;
esac
