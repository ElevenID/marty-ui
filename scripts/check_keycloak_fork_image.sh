#!/usr/bin/env bash
# Bind the image's fork identity to the build input. Signed artifact
# provenance and runtime KMS tests remain separate mandatory checks.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
mapfile -t pins < <(sed -n 's/^ARG KEYCLOAK_FORK_REVISION=//p' "$root/keycloak/openbao-provider/Dockerfile")
if [[ ${#pins[@]} != 1 || ! "${pins[0]-}" =~ ^[0-9a-f]{40}$ ]]; then
    echo "Expected exactly one immutable Keycloak fork revision" >&2
    exit 1
fi
if [[ $# != 1 ]]; then
    echo "Usage: $0 IMAGE_OR_DIGEST | --pin" >&2
    exit 2
fi
if [[ "$1" != --pin ]]; then
    repository="$(docker image inspect --format '{{index .Config.Labels "io.elevenid.keycloak.fork.repository"}}' "$1")"
    revision="$(docker image inspect --format '{{index .Config.Labels "io.elevenid.keycloak.fork.revision"}}' "$1")"
    if [[ "$repository" != https://github.com/ElevenID/keycloak || "$revision" != "${pins[0]}" ]]; then
        echo "Keycloak image fork identity does not match the pinned source" >&2
        exit 1
    fi
fi
printf '%s\n' "${pins[0]}"
