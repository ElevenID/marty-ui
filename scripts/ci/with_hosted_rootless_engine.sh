#!/usr/bin/env bash
# Own a Linux qualification engine for the duration of a protected command.
set -euo pipefail

[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "$(uname -s):$(uname -m)" == Linux:x86_64 && "$(id -u)" != 0 ]]
probe=$1
shift
version=$(dpkg-query -W -f='${Version}' docker-ce)
if ! command -v dockerd-rootless-setuptool.sh >/dev/null || ! command -v newuidmap >/dev/null; then
    (
        apt_source=$(mktemp -d /tmp/managed-auth-apt.XXXXXXXX)
        trap 'rm -f -- "$apt_source/docker.list" "$apt_source/docker.asc"; rmdir -- "$apt_source"' EXIT
        chmod 755 "$apt_source"
        docker_repo=https://download.docker.com/linux/ubuntu
        curl -fsSL --retry 2 --max-time 20 "$docker_repo/gpg" -o "$apt_source/docker.asc"
        chmod 644 "$apt_source/docker.asc"
        fingerprint=$(gpg --batch --show-keys --with-colons "$apt_source/docker.asc" |
            awk -F: '$1 == "pub" { primary=1; next } primary && $1 == "fpr" { print $10; primary=0 }')
        test "$fingerprint" = 9DC858229FC7DD38854AE2D88D81803C0EBFCD88
        printf 'deb [arch=amd64 signed-by=%s] %s resolute stable\n' "$apt_source/docker.asc" "$docker_repo" > "$apt_source/docker.list"
        apt_options=(-o "Dir::Etc::sourcelist=$apt_source/docker.list" -o Dir::Etc::sourceparts=/etc/apt/sources.list.d)
        sudo apt-get "${apt_options[@]}" update -qq
        sudo apt-get "${apt_options[@]}" install -y -qq --no-install-recommends uidmap slirp4netns "docker-ce-rootless-extras=$version"
    )
fi

export XDG_RUNTIME_DIR="/run/user/$(id -u)"
export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d "$RUNNER_TEMP/rootless-docker-config.XXXXXXXX")
unset DOCKER_CONTEXT DOCKER_HOST
sudo systemctl start "user@$(id -u).service"
test ! -e "$XDG_RUNTIME_DIR/docker.sock"
test "$(systemctl --user show docker.service -p LoadState --value)" = not-found

retire() {
    status=$?
    trap - EXIT
    if ! dockerd-rootless-setuptool.sh uninstall --force; then
        systemctl --user stop docker.service || true
        status=1
    fi
    if systemctl --user is-active --quiet docker.service || test -S "$XDG_RUNTIME_DIR/docker.sock"; then
        echo "Disposable rootless daemon still running" >&2
        status=1
    else
        echo "Disposable rootless daemon stopped and its socket retired"
    fi
    exit "$status"
}
trap retire EXIT
dockerd-rootless-setuptool.sh install --force
observation=$(python3 -B "$probe" --docker-bin /usr/bin/docker)
jq -e '
    .runtime.profile == "rootless" and
    .rootless_resource_controls == {"cgroup_version":"2","cgroup_driver":"systemd","memory_limit":true} and
    .predicates.initial_docker_clean and
    .docker_data_filesystem.free_bytes >= 21474836480 and
    .docker_memory_bytes >= 7516192768 and .guest_memory_bytes >= 7516192768
' <<<"$observation" >/dev/null
jq '{
    engine_id, runtime, rootless_resource_controls, docker_version, compose_version,
    docker_memory_bytes, guest_memory_bytes, docker_data_filesystem, resource_counts
}' <<<"$observation"
export AUTH_PREVIEW_ROOTLESS_ENGINE
AUTH_PREVIEW_ROOTLESS_ENGINE=$(jq -er '.engine_id' <<<"$observation")
"$@"
