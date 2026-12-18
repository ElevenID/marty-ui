#!/usr/bin/env bash
# Build and assemble the Auth preview entirely on the hosted runner.
set -euo pipefail
umask 077

candidate=$1
work=$2
packager=$3
renderer=$4
[[ "$GITHUB_REPOSITORY" == ElevenID/marty-ui && "$GITHUB_REF" == refs/heads/main ]]
[[ "$GITHUB_REF_PROTECTED" == true && "$GITHUB_EVENT_NAME" == workflow_dispatch && "$GITHUB_RUN_ATTEMPT" == 1 ]]
[[ "$AUTH_PREVIEW_SHA" =~ ^[0-9a-f]{40}$ && "$GITHUB_RUN_ID" =~ ^[1-9][0-9]*$ ]]
[[ "$(git -C "$candidate" rev-parse HEAD)" == "$AUTH_PREVIEW_SHA" ]]
[[ -z "$(git -C "$candidate" status --porcelain)" ]]
[[ "$AUTH_PREVIEW_OPENBAO" =~ ^ghcr\.io/elevenid/marty-ui-oss/openbao-didcomm@sha256:[0-9a-f]{64}$ ]]
jq -e 'type == "object" and length > 0 and all(.[]; type == "string" and test("^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$"))' \
    <<<"$AUTH_PREVIEW_EXTERNAL_IMAGES" > "$work/external.json"

version=$(jq -er '.release | capture("^marty-ui@(?<version>[0-9]+\\.[0-9]+\\.[0-9]+)$").version' "$candidate/release/stack-lock.json")
api_core=$(jq -ec '[.components[] | select(.name == "marty-api-core")] | if length == 1 then .[0] else error("API Core identity is ambiguous") end' "$candidate/release/stack-lock.json")
api_version=$(jq -er '.version' <<<"$api_core")
api_uri=$(jq -er '.artifacts[] | select(.type == "npm").uri' <<<"$api_core")
api_digest=$(jq -er '.artifacts[] | select(.type == "npm").digest' <<<"$api_core")
[[ "$api_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ "$api_uri" == "https://github.com/ElevenID/marty-cli/releases/download/v$api_version/elevenid-marty-api-core-$api_version.tgz" ]]
[[ "$api_digest" =~ ^sha256:[0-9a-f]{64}$ ]]
private=false
secret_args=()
if [[ "$AUTH_PREVIEW_PRIVATE_FORKS" == true ]]; then
    [[ -n "$PRIVATE_FORKS_READ_TOKEN" ]]
    private=true
    secret_args=(--secret id=private_forks_read_token,env=PRIVATE_FORKS_READ_TOKEN)
fi

registry_image=docker.io/library/registry@sha256:d0fc43ca211844e3b8a41aed0c6c5c98306d4766d550d105e75b76b4a3a7c684
buildkit_image=moby/buildkit:buildx-stable-1@sha256:cec9f139f45e93c5c69c60f8b07cfad9f43f4ef6b6a6cd917527fea5ff2e3dea
builder="auth-preview-$GITHUB_RUN_ID"
registry_id=
builder_created=false
cleanup() {
    local status=$?
    trap - EXIT
    if [[ "$builder_created" == true ]]; then
        docker buildx rm "$builder" >/dev/null || status=1
    fi
    if [[ -n "$registry_id" ]]; then
        if [[ "$(docker inspect --format '{{ index .Config.Labels "marty.auth-preview-run" }}' "$registry_id")" == "$GITHUB_RUN_ID" ]]; then
            docker rm --force --volumes "$registry_id" >/dev/null || status=1
        else
            status=1
        fi
    fi
    exit "$status"
}
trap cleanup EXIT

docker pull --platform linux/amd64 "$registry_image" > "$work/registry-pull.log" 2>&1
registry_id=$(docker run --detach --pull never --publish 127.0.0.1::5000 \
    --label "marty.auth-preview-run=$GITHUB_RUN_ID" "$registry_image")
[[ "$registry_id" =~ ^[0-9a-f]{64}$ ]]
endpoint=$(docker port "$registry_id" 5000/tcp)
[[ "$endpoint" =~ ^127\.0\.0\.1:([1-9][0-9]{0,4})$ ]]
registry="localhost:${BASH_REMATCH[1]}"
curl --fail --silent --show-error --retry 5 --retry-connrefused --max-time 5 "http://$registry/v2/" >/dev/null
printf '[registry."%s"]\n  http = true\n' "$registry" > "$work/buildkitd.toml"
docker buildx create --name "$builder" --driver docker-container --driver-opt "network=host,image=$buildkit_image" \
    --buildkitd-config "$work/buildkitd.toml" >/dev/null
builder_created=true
common=(--build-arg "MARTY_UI_SHA=$AUTH_PREVIEW_SHA" --build-arg "MARTY_RELEASE_VERSION=$version" \
        --build-arg "APPLICATION_SOURCE_REPOSITORY=$GITHUB_REPOSITORY")
build_role() {
    local role=$1 recipe=$2 repository digest
    shift 2
    repository="$registry/marty-auth-preview/$role"
    echo "Building disposable $role image"
    if ! docker buildx build --builder "$builder" --platform linux/amd64 --provenance=false --sbom=false \
        --file "$candidate/$recipe" --label "org.opencontainers.image.revision=$AUTH_PREVIEW_SHA" \
        --output "type=image,name=$repository,push-by-digest=true,name-canonical=true,push=true" \
        --metadata-file "$work/$role.metadata" "$@" "$candidate" > "$work/$role.log" 2>&1; then
        echo "::error::Disposable $role image build failed. Private build logs were kept on the runner."
        return 1
    fi
    digest=$(jq -er '."containerimage.digest" | select(test("^sha256:[0-9a-f]{64}$"))' "$work/$role.metadata")
    docker pull --platform linux/amd64 "$repository@$digest" >> "$work/$role.log" 2>&1
    printf '%s' "$repository@$digest" > "$work/$role.ref"
}
build_role services services/Dockerfile --target rust-service-runtime-full "${common[@]}" "${secret_args[@]}" \
    --build-arg "PRIVATE_FORKS_ENABLED=$private" --build-arg "MARTY_COLD_CI_BUILD=$private" --build-arg SERVICE_NAME=gateway
build_role migrations services/Dockerfile.migrations "${common[@]}" "${secret_args[@]}" \
    --build-arg "PRIVATE_FORKS_ENABLED=$private"
build_role ui-selfhost docker/ui.Dockerfile --target selfhost "${common[@]}" \
    --build-arg UI_VARIANT=selfhost --build-arg MARTY_PRODUCTION_PAGES=public \
    --build-arg SELFHOST_PUBLIC_PROFILE=tester --build-arg NGINX_CONFIG=nginx.spa.conf \
    --build-arg "MARTY_API_CORE_VERSION=$api_version" --build-arg "MARTY_API_CORE_URI=$api_uri" \
    --build-arg "MARTY_API_CORE_DIGEST=$api_digest"
build_role keycloak keycloak/openbao-provider/Dockerfile

jq -n --rawfile services "$work/services.ref" --rawfile migrations "$work/migrations.ref" \
    --rawfile ui "$work/ui-selfhost.ref" --rawfile keycloak "$work/keycloak.ref" \
    --arg openbao "$AUTH_PREVIEW_OPENBAO" \
    '{services:$services,migrations:$migrations,"ui-selfhost":$ui,keycloak:$keycloak,"openbao-didcomm":$openbao}' \
    > "$work/images.json"
jq -r '.[]' "$work/external.json" | sort -u > "$work/external.refs"
while IFS= read -r ref; do
    docker pull --platform linux/amd64 "$ref" >> "$work/infrastructure.log" 2>&1
done < "$work/external.refs"
docker pull --platform linux/amd64 "$AUTH_PREVIEW_OPENBAO" >> "$work/infrastructure.log" 2>&1

unset PRIVATE_FORKS_READ_TOKEN
python3 "$candidate/scripts/package_auth_preview.py" --source-checkout "$candidate" \
    --source-sha "$AUTH_PREVIEW_SHA" --run-id "$GITHUB_RUN_ID" --registry "$registry" \
    --built-images "$work/images.json" --external-images "$work/external.json" \
    --packager "$packager" --compose-executable "$renderer" --output "$work/prepared"
