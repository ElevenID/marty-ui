#!/usr/bin/env bash
# Verify that one pinned preview image survives a registry handoff between owned engines.
set -euo pipefail
umask 077

[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == ElevenID/marty-ui ]]
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && $(id -u) -ne 0 ]]
runtime="/run/user/$(id -u)/docker.sock"
[[ -S "$runtime" && -d "$DOCKER_CONFIG" && "${DOCKER_CONFIG%/*}" == "$RUNNER_TEMP" ]]
rootful=(/usr/bin/docker --host unix:///var/run/docker.sock --config "$DOCKER_CONFIG")
rootless=(/usr/bin/docker --host "unix://$runtime" --config "$DOCKER_CONFIG")
"${rootful[@]}" info --format '{{json .SecurityOptions}}' | jq -e 'index("name=rootless") == null' >/dev/null
"${rootless[@]}" info --format '{{json .SecurityOptions}}' | jq -e 'index("name=rootless") != null' >/dev/null

registry='docker.io/library/registry@sha256:d0fc43ca211844e3b8a41aed0c6c5c98306d4766d550d105e75b76b4a3a7c684'
image='docker.io/library/redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe'
reference=localhost:5000/marty-auth-preview/runtime-probe
transfer=$(mktemp -d "$RUNNER_TEMP/auth-preview-registry.XXXXXXXX")
rootful_registry=
rootless_registry=
rootful_image=
rootful_locked=
rootless_image=
prefix="${transfer##*/}"

retire() {
    status=$?
    cleanup=0
    trap - EXIT
    if [[ -n "$rootless_registry" ]]; then
        "${rootless[@]}" stop "$rootless_registry" >/dev/null || cleanup=1
        "${rootless[@]}" rm "$rootless_registry" >/dev/null || cleanup=1
        if "${rootless[@]}" container inspect "$rootless_registry" >/dev/null 2>&1; then
            cleanup=1
        fi
    fi
    if [[ -n "$rootful_registry" ]]; then
        "${rootful[@]}" stop "$rootful_registry" >/dev/null || cleanup=1
        "${rootful[@]}" rm "$rootful_registry" >/dev/null || cleanup=1
        if "${rootful[@]}" container inspect "$rootful_registry" >/dev/null 2>&1; then
            cleanup=1
        fi
    fi
    if [[ -n "$rootless_image" ]]; then
        "${rootless[@]}" image rm "$rootless_image" >/dev/null || cleanup=1
    fi
    if [[ -n "$rootful_locked" ]]; then
        "${rootful[@]}" image rm "$rootful_locked" >/dev/null || cleanup=1
    fi
    if [[ -n "$rootful_image" ]] && "${rootful[@]}" image inspect "$rootful_image" >/dev/null 2>&1; then
        "${rootful[@]}" image rm "$rootful_image" >/dev/null || cleanup=1
    fi
    if [[ $cleanup == 0 ]]; then
        [[ "$transfer" == "$RUNNER_TEMP"/auth-preview-registry.* ]] || exit 1
        rm -rf -- "$transfer"
        test ! -e "$transfer" || cleanup=1
        echo "Owned registry instances, test references and transfer storage retired"
    else
        echo "Registry handoff or retirement failed. The disposable runner owns any remaining state." >&2
    fi
    if [[ $cleanup != 0 ]]; then
        exit "$cleanup"
    fi
    exit "$status"
}
trap retire EXIT

"${rootful[@]}" pull --platform linux/amd64 "$registry" >/dev/null
"${rootless[@]}" pull --platform linux/amd64 "$registry" >/dev/null
"${rootful[@]}" pull --platform linux/amd64 "$image" >/dev/null
rootful_registry=$("${rootful[@]}" run --detach --pull never --network host --name "$prefix-rootful" \
    --user "$(id -u):$(id -g)" --mount "type=bind,source=$transfer,target=/var/lib/registry" \
    --env REGISTRY_HTTP_ADDR=127.0.0.1:5000 "$registry")
curl --fail --silent --show-error --noproxy '*' --retry 10 --retry-all-errors --retry-delay 1 \
    --retry-max-time 20 --max-time 3 http://127.0.0.1:5000/v2/ >/dev/null
"${rootful[@]}" tag "$image" "$reference:seed"
rootful_image="$reference:seed"
pushed=$("${rootful[@]}" push --platform linux/amd64 "$rootful_image")
digest=$(sed -nE 's/^.*digest: (sha256:[0-9a-f]{64}) size: [0-9]+.*$/\1/p' <<<"$pushed")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
locked="$reference@$digest"
"${rootful[@]}" pull --platform linux/amd64 "$locked" >/dev/null
rootful_locked="$locked"
image_identity() {
    "$@" image inspect --format '{{json .}}' "$locked" |
        jq -ce --arg locked "$locked" '
            select(.Os == "linux" and .Architecture == "amd64" and (.RepoDigests | index($locked) != null)) |
            {id:.Id, os:.Os, architecture:.Architecture, layers:.RootFS.Layers}
        '
}
rootful_identity=$(image_identity "${rootful[@]}")
"${rootful[@]}" stop "$rootful_registry" >/dev/null
"${rootful[@]}" rm "$rootful_registry" >/dev/null
rootful_registry=
if curl --fail --silent --noproxy '*' --max-time 2 http://127.0.0.1:5000/v2/ >/dev/null; then
    echo "Rootful loopback registry is still available" >&2
    exit 1
fi

cat > "$transfer/rootless.yml" <<'REGISTRY_CONFIG'
version: 0.1
storage:
  filesystem:
    rootdirectory: /var/lib/registry
  maintenance:
    readonly:
      enabled: true
    uploadpurging:
      enabled: false
http:
  addr: "[::1]:5000"
REGISTRY_CONFIG
rootless_registry=$("${rootless[@]}" run --detach --pull never --network host --name "$prefix-rootless" \
    --mount "type=bind,source=$transfer,target=/var/lib/registry,readonly" \
    --mount "type=bind,source=$transfer/rootless.yml,target=/etc/distribution/config.yml,readonly" "$registry")
for attempt in 1 2 3 4 5; do
    if "${rootless[@]}" pull --platform linux/amd64 "$locked"; then
        rootless_image="$locked"
        break
    fi
    sleep 1
done
if [[ "$rootless_image" != "$locked" ]]; then
    "${rootless[@]}" logs --tail 20 "$rootless_registry" >&2 || true
    exit 1
fi

rootless_identity=$(image_identity "${rootless[@]}")
if [[ "$rootful_identity" != "$rootless_identity" ]]; then
    printf 'Rootful and rootless image observations differ: %s %s\n' "$rootful_identity" "$rootless_identity" >&2
    exit 1
fi
printf 'Observed identical Linux/amd64 manifest and image identity after handoff: %s %s\n' "$locked" "$rootless_identity"
