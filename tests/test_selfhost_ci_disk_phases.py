from __future__ import annotations

import os
import re
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

ROOT = Path(__file__).parents[1]
WORKFLOW = ROOT / ".github/workflows/ci.yml"


def steps():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["test-rust-services"]["steps"]


def named(name):
    return next(step for step in steps() if step.get("name") == name)


def test_selfhost_build_cache_is_retired_before_any_host_acceptance_compilation():
    values = steps()
    builder = next(step for step in values if step.get("id") == "rust_contract_builder")
    assert builder["with"].get("driver", "docker-container") == "docker-container"
    assert "name" not in builder["with"] and "endpoint" not in builder["with"]
    image = named("Build public selfhost image")
    cleanup = named("Retire completed selfhost builder cache")
    assert values.index(builder) < values.index(image) < values.index(cleanup)
    assert values.index(cleanup) < values.index(named("Prepare source-matched Rust execution policy"))
    assert values.index(cleanup) < values.index(named("Compile reusable Rust test executables"))
    assert values.index(named("Compile reusable Rust test executables")) < values.index(named("Prepare public selfhost image loader acceptance"))
    for name in ["Record selfhost disk before public image", "Retire completed selfhost builder cache", "Record selfhost acceptance compile disk"]:
        assert named(name)["if"] == "matrix.lane == 'selfhost'"
    assert cleanup["env"] == {
        "SELFHOST_BUILDER": "${{ steps.rust_contract_builder.outputs.name }}",
        "EXPECTED_SELFHOST_IMAGE": "${{ steps.public_selfhost_reused.outputs.imageid || steps.public_selfhost_image.outputs.imageid }}",
    }
    assert image["with"]["builder"] == cleanup["env"]["SELFHOST_BUILDER"]
    assert "docker system prune" not in cleanup["run"]
    assert "rm " not in cleanup["run"]
    assert 'timeout 120s docker buildx prune --builder "$SELFHOST_BUILDER" --all --force' in cleanup["run"]


def test_public_image_and_acceptance_gates_remain_required():
    image = named("Build public selfhost image")
    assert image["if"] == "matrix.lane == 'selfhost' && steps.selfhost_service_build_input.outputs.donor == ''"
    assert image["with"]["context"] == "."
    assert image["with"]["file"] == "services/Dockerfile"
    assert image["with"]["load"] is True and image["with"]["push"] is False
    assert image["with"]["tags"] == "marty-selfhost-public:contract"
    assert image["with"]["build-args"].splitlines() == [
        "MARTY_RELEASE_VERSION=ci",
        "MARTY_COLD_CI_BUILD=true",
        "MARTY_UI_SHA=${{ github.event.pull_request.head.sha || github.sha }}",
        "SERVICE_NAME=issuance_native",
        "PRIVATE_FORKS_ENABLED=${{ vars.PRIVATE_FORKS_ENABLED == 'true' && 'true' || 'false' }}",
    ]
    assert "cargo test --locked --offline -p marty-selfhost-acceptance" in named("Compile reusable Rust test executables")["run"]
    packager = named("Prepare public selfhost image loader acceptance")["run"]
    assert 'cargo build --locked --manifest-path "$platform_source/rust/Cargo.toml"' in packager
    assert '--target-dir "$PWD/rust/target"' in packager
    assert named("Record selfhost disk before public image")["run"].count("timeout 20s du") == 1
    assert "timeout 30s docker buildx du" in named("Retire completed selfhost builder cache")["run"]
    assert "timeout 20s du" in named("Record selfhost acceptance compile disk")["run"]


def test_selfhost_reuses_only_verified_services_and_keeps_the_same_acceptance_image():
    qualify = named("Verify signed services binaries for selfhost CI")
    assert "matrix.lane == 'selfhost'" in qualify["if"]
    for event_guard in (
        "github.event_name == 'merge_group'",
        "github.event_name == 'pull_request'",
        "github.repository == 'ElevenID/marty-ui'",
        "github.event.pull_request.head.repo.full_name == github.repository",
        "github.event.pull_request.base.ref == 'main'",
    ):
        assert event_guard in qualify["if"]
    assert "--first-party-pr" in qualify["run"]
    assert '--source "$GITHUB_SHA"' in qualify["run"]
    assert "scripts/prepare_services_compiled_reuse.py" in qualify["run"]

    reused = named("Build public selfhost image from verified services binaries")
    cold = named("Build public selfhost image")
    cleanup = named("Retire completed selfhost builder cache")
    assert reused["if"] == "matrix.lane == 'selfhost' && steps.selfhost_service_build_input.outputs.donor != ''"
    assert reused["with"]["file"] == "${{ steps.selfhost_service_build_input.outputs.file }}"
    assert reused["with"]["platforms"] == "linux/amd64"
    assert set(reused["env"]) == {"DOCKER_BUILD_RECORD_UPLOAD"}
    for key in ("secrets", "secret-envs", "cache-from", "cache-to"):
        assert key not in reused["with"]
    for key in ("builder", "tags", "load", "push"):
        assert reused["with"][key] == cold["with"][key]
    assert "SERVICE_NAME=issuance_native" in reused["with"]["build-args"]
    values = steps()
    assert values.index(qualify) < values.index(cold) < values.index(reused) < values.index(cleanup)


@pytest.mark.parametrize(
    "private_forks,cold_build,cooks",
    [
        ("true", None, True),
        ("true", "false", True),
        ("true", "true", False),
        ("false", "true", True),
        ("false", "false", True),
    ],
)
def test_public_dependency_cook_skips_only_private_cold_ci(
    tmp_path, private_forks, cold_build, cooks
):
    source = (ROOT / "services/Dockerfile").read_text(encoding="utf-8")
    instructions = source.replace("\\\n", " ").splitlines()
    default_arg = next(
        line for line in instructions if line.startswith("ARG MARTY_COLD_CI_BUILD=")
    )
    assert default_arg == "ARG MARTY_COLD_CI_BUILD=false"
    instruction, = [
        line for line in instructions
        if line.startswith("RUN ") and "run-public-rust-build cargo chef cook" in line
    ]
    assert "private_forks_read_token" not in instruction
    command = re.sub(r"^RUN (?:--mount=\S+\s+)*", "", instruction)
    script = (
        "set -eu\n"
        "run-public-rust-build() { printf '%s\\n' \"$*\" > \"$CALLS\"; return 31; }\n"
        + command + "\n"
    )
    shell = (
        Path("C:/Program Files/Git/bin/bash.exe")
        if os.name == "nt" else Path(shutil.which("bash") or "/bin/bash")
    )
    if not shell.is_file():
        pytest.skip("Bash is required for the Docker instruction control")
    calls = tmp_path / "calls"
    env = {
        **os.environ,
        "PRIVATE_FORKS_ENABLED": private_forks,
        "MARTY_COLD_CI_BUILD": cold_build or default_arg.split("=", 1)[1],
        "CALLS": calls.as_posix(),
    }
    result = subprocess.run(
        [str(shell), "-c", script], env=env, capture_output=True, timeout=10
    )
    assert result.returncode == (31 if cooks else 0), result.stderr.decode()
    if cooks:
        assert (
            calls.read_text(encoding="utf-8").strip()
            == "cargo chef cook --locked --release --workspace --recipe-path recipe.json"
        )
    else:
        assert not calls.exists()


@pytest.mark.parametrize("mode,success,pruned", [
    ("valid", True, True),
    ("wrong-before", False, False),
    ("wrong-after", False, True),
    ("prune-fails", False, True),
    ("empty-builder", False, False),
    ("shared-builder", False, False),
    ("invalid-expected-image", False, False),
    ("du-unavailable", True, True),
])
def test_actual_cleanup_shell_keeps_image_and_only_prunes_exact_owned_builder(tmp_path, mode, success, pruned):
    # Synthetic command implementations: never invoke a Docker executable.
    bash = Path("C:/Program Files/Git/bin/bash.exe") if os.name == "nt" else Path(shutil.which("bash") or "/bin/bash")
    if not bash.is_file():
        pytest.skip("Bash is required for the workflow shell control")
    (tmp_path / "rust-build-evidence").mkdir()
    log = tmp_path / "calls.txt"
    prelude = r'''set -eu
      docker() {
        printf '%s\n' "$*" >> "$CALLS"
        if [[ "$1 $2" == "image inspect" ]]; then
          n=0; [[ ! -f "$RUNNER_TEMP/reads" ]] || n=$(cat "$RUNNER_TEMP/reads")
          n=$((n+1)); printf '%s' "$n" > "$RUNNER_TEMP/reads"
          if [[ "$MODE" == wrong-before || ( "$MODE" == wrong-after && "$n" == 2 ) ]]; then
            printf 'sha256:%064d\n' 2
          else
            printf '%s\n' "$EXPECTED_SELFHOST_IMAGE"
          fi
        elif [[ "$1 $2" == "buildx prune" ]]; then
          [[ "$MODE" != prune-fails ]]
        elif [[ "$1 $2" == "buildx du" ]]; then
          [[ "$MODE" != du-unavailable ]] || return 7
          printf 'synthetic-owned-cache 1024\n'
        else
          return 99
        fi
      }
      timeout() { shift; "$@"; }
      df() { printf 'synthetic-filesystem 1 1 1\n'; }
    '''
    script = tmp_path / "control.sh"
    script.write_text(prelude + named("Retire completed selfhost builder cache")["run"], encoding="utf-8", newline="\n")
    env = {**os.environ, "RUNNER_TEMP": tmp_path.as_posix(), "GITHUB_WORKSPACE": tmp_path.as_posix(),
           "CALLS": log.as_posix(), "MODE": mode,
           "SELFHOST_BUILDER": "" if mode == "empty-builder" else "default" if mode == "shared-builder" else "builder-11111111-1111-4111-8111-111111111111",
           "EXPECTED_SELFHOST_IMAGE": "bad" if mode == "invalid-expected-image" else "sha256:" + "1" * 64}
    result = subprocess.run([str(bash), script.as_posix()], env=env, capture_output=True, timeout=10)
    assert (result.returncode == 0) is success
    calls = log.read_text().splitlines() if log.exists() else []
    assert any(call.startswith("buildx prune") for call in calls) is pruned
    assert all(call.startswith(("image inspect ", "buildx du --builder builder-11111111-1111-4111-8111-111111111111", "buildx prune --builder builder-11111111-1111-4111-8111-111111111111 --all --force")) for call in calls)
    if success:
        assert sum(call.startswith("image inspect ") for call in calls) == 2
