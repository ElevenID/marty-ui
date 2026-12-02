from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "verification-candidate-build.yml"
CONSUMER_WORKFLOW = (
    ROOT / ".github" / "workflows" / "verification-candidate-consumer.yml"
)
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
VERIFICATION_FLOOR = "b2b2953f9fe00d848761830623935773419bdf60"
INTEGRATION_HARNESS = "463c35ec7b11b5329843e55de8136fa13b31f9c0"
PRODUCER_WORKFLOW_ID = "346930832"
SETUP_DOCKER = "docker/setup-docker-action@3f1ab1ab0e29231562e4db4ca600c1a49653bac6"
SETUP_BUILDX = "docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069"
BUILDKIT_IMAGE = "moby/buildkit@sha256:28a898719c18a33f4e8000685287fa36fd0dd9560c6440227d3a732d79bb41d8"


def workflow() -> tuple[str, dict[str, object]]:
    source = WORKFLOW.read_text(encoding="utf-8")
    return source, yaml.safe_load(source)


def consumer_workflow() -> tuple[str, dict[str, object]]:
    source = CONSUMER_WORKFLOW.read_text(encoding="utf-8")
    return source, yaml.safe_load(source)


def assert_supported_containerd_store(
    job: dict[str, object], *, ci_mirror: bool = False
) -> None:
    steps = job["steps"]
    assert isinstance(steps, list)
    setup_docker = next(step for step in steps if step.get("uses") == SETUP_DOCKER)
    assert setup_docker["with"]["version"] == "v29.7.2"
    expected_config: dict[str, object] = {
        "features": {"containerd-snapshotter": True}
    }
    if ci_mirror:
        expected_config["registry-mirrors"] = ["https://mirror.gcr.io"]
    assert json.loads(setup_docker["with"]["daemon-config"]) == expected_config


def assert_supported_backend(job: dict[str, object], *, ci_mirror: bool = False) -> None:
    assert_supported_containerd_store(job, ci_mirror=ci_mirror)
    steps = job["steps"]
    assert isinstance(steps, list)
    setup_buildx = next(step for step in steps if step.get("uses") == SETUP_BUILDX)
    assert setup_buildx["id"] == "buildx"
    expected_buildx: dict[str, object] = {
        "version": "v0.36.1",
        "driver": "docker-container",
        "driver-opts": f"image={BUILDKIT_IMAGE}",
    }
    if ci_mirror:
        expected_buildx["buildkitd-config"] = ".github/buildkit-ci-mirror.toml"
    assert setup_buildx["with"] == expected_buildx
    probe = next(
        step
        for step in steps
        if step.get("name") == "Require the exact supported OCI backend"
    )
    assert probe["env"] == {
        "MARTY_BUILDX_DRIVER": "${{ steps.buildx.outputs.driver }}",
        "MARTY_BUILDX_NODES_JSON": "${{ steps.buildx.outputs.nodes }}",
    }
    assert probe["run"] == "python scripts/check_verification_candidate_backend.py"


def test_candidate_workflow_is_manual_nonpublishing_and_least_privilege() -> None:
    source, document = workflow()

    assert document[True] == {"workflow_dispatch": None}
    assert document["permissions"] == {"contents": "read"}
    build = document["jobs"]["build"]
    assert build["runs-on"] == "ubuntu-latest"
    assert build["env"] == {
        "DOCKER_BUILD_RECORD_UPLOAD": "false",
        "PRIVATE_FORKS_ENABLED": "${{ vars.PRIVATE_FORKS_ENABLED }}",
    }
    assert build["permissions"] == {
        "contents": "read",
        "id-token": "write",
        "attestations": "write",
        "artifact-metadata": "write",
    }
    assert "environment:" not in source
    assert "packages:" not in source
    assert "deployments:" not in source
    steps = build["steps"]
    authorize = next(step for step in steps if step.get("name") == "Authorize private fork access")
    image = next(step for step in steps if step.get("name") == "Build one local Linux amd64 OCI archive")
    assert authorize == {
        "name": "Authorize private fork access",
        "if": "vars.PRIVATE_FORKS_ENABLED == 'true'",
        "shell": "bash",
        "working-directory": "${{ github.workspace }}",
        "run": 'python3 ".github/scripts/private-forks.py" check\n',
    }
    assert steps.index(authorize) < steps.index(image)
    assert image["env"] == {
        "PRIVATE_FORKS_READ_TOKEN": "${{ vars.PRIVATE_FORKS_ENABLED == 'true' && secrets.PRIVATE_FORKS_READ_TOKEN || '' }}",
    }
    assert image["with"]["secret-envs"] == "private_forks_read_token=PRIVATE_FORKS_READ_TOKEN\n"
    assert "PRIVATE_FORKS_READ_TOKEN" not in image["with"]["build-args"]
    assert "cache-from" not in image["with"] and "cache-to" not in image["with"]
    assert source.count("secrets.") == 1
    assert "docker/login-action" not in source
    assert "softprops/action-gh-release" not in source


def test_candidate_workflow_builds_only_a_local_bound_archive() -> None:
    source, _document = workflow()

    assert "push: false" in source
    assert "platforms: linux/amd64" in source
    assert "outputs: type=oci,dest=" in source
    assert "compression=gzip,force-compression=true" in source
    assert "SERVICE_NAME=verification" in source
    assert (
        'echo "version=0.0.0-candidate.${GITHUB_SHA:0:12}" >> "$GITHUB_OUTPUT"'
        in source
    )
    assert "MARTY_RELEASE_VERSION=${{ steps.source.outputs.version }}" in source
    assert "MARTY_UI_SHA=${{ github.sha }}" in source
    assert (
        "tags: docker.io/elevenid/marty-ui-verification-candidate:candidate-${{ github.sha }}"
        in source
    )
    assert 'test "$GITHUB_SHA" = "$(git rev-parse origin/main)"' in source
    assert f"git merge-base --is-ancestor {VERIFICATION_FLOOR}" in source


def test_candidate_floor_matches_roadmap_and_is_ancestor_when_available() -> None:
    roadmap = (ROOT / "docs" / "CONSOLIDATED_RUST_MIGRATION_ROADMAP.md").read_text(
        encoding="utf-8"
    )
    assert VERIFICATION_FLOOR in roadmap
    shallow = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--is-shallow-repository"],
        check=True,
        capture_output=True,
        text=True,
    )
    if shallow.stdout.strip() == "true":
        # Another worktree may have the floor object while this checkout still
        # lacks the connecting history; only the full-fetch workflow can prove it.
        return
    assert shallow.stdout.strip() == "false"
    subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "-e", f"{VERIFICATION_FLOOR}^{{commit}}"],
        check=True,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(ROOT),
            "merge-base",
            "--is-ancestor",
            VERIFICATION_FLOOR,
            "HEAD",
        ],
        check=True,
    )


@pytest.mark.parametrize("ancestor_exit", [0, 1])
def test_candidate_floor_requires_ancestor_with_complete_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ancestor_exit: int
) -> None:
    roadmap = tmp_path / "docs" / "CONSOLIDATED_RUST_MIGRATION_ROADMAP.md"
    roadmap.parent.mkdir()
    roadmap.write_text(VERIFICATION_FLOOR, encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    calls: list[list[str]] = []

    def fake_run(
        command: list[str], *, check: bool = False, **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        if "rev-parse" in command:
            return subprocess.CompletedProcess(command, 0, stdout="false\n")
        if "merge-base" in command and ancestor_exit and check:
            raise subprocess.CalledProcessError(ancestor_exit, command)
        return subprocess.CompletedProcess(
            command, ancestor_exit if "merge-base" in command else 0
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    if ancestor_exit:
        with pytest.raises(subprocess.CalledProcessError):
            test_candidate_floor_matches_roadmap_and_is_ancestor_when_available()
    else:
        test_candidate_floor_matches_roadmap_and_is_ancestor_when_available()
    assert [command[3] for command in calls] == [
        "rev-parse",
        "cat-file",
        "merge-base",
    ]


def test_candidate_floor_cached_object_does_not_prove_shallow_ancestry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    roadmap = tmp_path / "docs" / "CONSOLIDATED_RUST_MIGRATION_ROADMAP.md"
    roadmap.parent.mkdir()
    roadmap.write_text(VERIFICATION_FLOOR, encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    calls: list[list[str]] = []

    def fake_run(
        command: list[str], **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        if "rev-parse" in command:
            return subprocess.CompletedProcess(command, 0, stdout="true\n")
        if "cat-file" in command:
            return subprocess.CompletedProcess(command, 0)
        raise AssertionError("shallow history cannot prove floor ancestry")

    monkeypatch.setattr(subprocess, "run", fake_run)
    test_candidate_floor_matches_roadmap_and_is_ancestor_when_available()
    assert [command[3] for command in calls] == ["rev-parse"]


def test_candidate_workflow_uses_fixed_actions_and_exact_five_file_bundle() -> None:
    source, _document = workflow()

    for action in (
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        SETUP_DOCKER,
        "docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069",
        "docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc",
        "anchore/sbom-action@66cbf4bc1f1c0d2edc94016e65bc221b6bb0ad6c",
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    ):
        assert source.count(action) == 1
    assert (
        source.count(
            "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"
        )
        == 2
    )
    assert "upload-artifact: false" in source
    assert "upload-release-assets: false" in source
    for asset in (
        "verification-candidate.json",
        "marty-ui-services.oci.tar",
        "marty-ui-services-sbom.cdx.json",
        "marty-ui-services-build-metadata.json",
        "marty-ui-services-provenance.json",
    ):
        assert asset in source
    assert "retention-days: 3" in source


def test_manual_candidate_uses_the_exact_supported_oci_backend() -> None:
    _source, document = workflow()

    assert_supported_backend(document["jobs"]["build"])


def test_consumer_runs_only_for_the_authenticated_successful_producer() -> None:
    source, document = consumer_workflow()

    assert document[True] == {
        "workflow_run": {
            "workflows": ["Verification candidate build"],
            "types": ["completed"],
        }
    }
    assert document["permissions"] == {"contents": "read"}
    verify = document["jobs"]["verify"]
    assert verify["permissions"] == {
        "actions": "read",
        "attestations": "read",
        "contents": "read",
        "packages": "read",
    }
    for condition in (
        "workflow_run.conclusion == 'success'",
        "workflow_run.event == 'workflow_dispatch'",
        "workflow_run.head_branch == 'main'",
        "workflow_run.head_repository.full_name == 'ElevenID/marty-ui'",
        "workflow_run.head_repository.full_name == 'ElevenID/application'",
        "workflow_run.head_repository.id == 1140864197",
        "workflow_run.repository.id == 1140864197",
    ):
        assert condition in verify["if"]
    steps = verify["steps"]
    gate = next(
        step
        for step in steps
        if step.get("name") == "Authenticate the triggering producer run"
    )["run"]
    expected_api_bindings = {
        ".id": "$TRIGGER_RUN_ID",
        ".run_attempt": "$TRIGGER_RUN_ATTEMPT",
        ".workflow_id": PRODUCER_WORKFLOW_ID,
        ".name": "Verification candidate build",
        ".path": ".github/workflows/verification-candidate-build.yml",
        ".event": "workflow_dispatch",
        ".status": "completed",
        ".conclusion": "success",
        ".repository.id": "1140864197",
        ".head_repository.id": "1140864197",
        ".head_repository.full_name": "$GITHUB_REPOSITORY",
        ".head_branch": "main",
        ".head_sha": "$TRIGGER_SHA",
    }
    for field, expected in expected_api_bindings.items():
        assert f"jq -er '{field}' trigger-run.json" in gate
        assert f'= "{expected}"' in gate or f"= {expected}" in gate
    assert 'git merge-base --is-ancestor "$TRIGGER_SHA" origin/main' in gate
    assert "environment:" not in source
    assert "secrets." not in source
    assert "id-token: write" not in source
    assert "attestations: write" not in source
    assert "deployments:" not in source


def test_consumer_downloads_and_authenticates_the_exact_five_file_bundle() -> None:
    source, _document = consumer_workflow()

    assert (
        source.count(
            "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
        )
        == 1
    )
    assert (
        "name: verification-candidate-${{ github.event.workflow_run.id }}-"
        "${{ github.event.workflow_run.run_attempt }}" in source
    )
    assert "run-id: ${{ github.event.workflow_run.id }}" in source
    assert "github-token: ${{ github.token }}" in source
    for asset in (
        "marty-ui-services-build-metadata.json:f",
        "marty-ui-services-provenance.json:f",
        "marty-ui-services-sbom.cdx.json:f",
        "marty-ui-services.oci.tar:f",
        "verification-candidate.json:f",
    ):
        assert source.count(asset) == 1
    for field, expected in (
        (".commit", "$TRIGGER_SHA"),
        (".source_ref", "refs/heads/main"),
        (".run.id", "$TRIGGER_RUN_ID"),
        (".run.attempt", "$TRIGGER_RUN_ATTEMPT"),
    ):
        assert f"jq -er '{field}'" in source
        assert expected in source
    assert source.count("gh attestation verify") == 4
    assert (
        source.count(
            '--signer-workflow "github.com/$signer/.github/workflows/verification-candidate-build.yml"'
        )
        == 2
    )
    producer_gate = source.index("name: Authenticate the triggering producer run")
    download = source.index("name: Download the exact triggering-run candidate")
    candidate_gate = source.index("name: Authenticate the exact candidate bundle")
    harness = source.index("name: Check out immutable public verification harness")
    execute = source.index(
        "name: Run candidate and oracle then compare fail-closed evidence"
    )
    assert producer_gate < download < candidate_gate < harness < execute


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("jq")), reason="requires Bash and jq")
@pytest.mark.parametrize(("signer", "current", "valid"), [
    ("ElevenID/marty-ui", "ElevenID/marty-ui", True),
    ("ElevenID/marty-ui", "ElevenID/application", True),
    ("ElevenID/application", "ElevenID/application", True),
    ("ElevenID/application", "ElevenID/marty-ui", False),
    ("ElevenID/website", "ElevenID/application", False),
])
def test_consumer_attestation_selects_the_original_signer(tmp_path, signer, current, valid):
    _source, workflow_document = consumer_workflow()
    step = next(row for row in workflow_document["jobs"]["verify"]["steps"]
                if row.get("name") == "Authenticate the exact candidate bundle")
    bundle = tmp_path / "work" / "candidate"
    bundle.mkdir(parents=True)
    for asset in (
        "marty-ui-services-build-metadata.json", "marty-ui-services-provenance.json",
        "marty-ui-services-sbom.cdx.json", "marty-ui-services.oci.tar",
    ):
        (bundle / asset).touch()
    sha = "a" * 40
    (bundle / "verification-candidate.json").write_text(json.dumps({
        "repository": signer, "commit": sha, "source_ref": "refs/heads/main",
        "run": {
            "repository": signer, "workflow": ".github/workflows/verification-candidate-build.yml",
            "id": "123", "attempt": 2,
        },
    }))
    gh = tmp_path / "gh"
    gh.write_text("#!/bin/sh\nprintf '%s\n' \"$*\" >> gh-calls\n")
    gh.chmod(0o755)
    env = {
        **os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "GITHUB_REPOSITORY": current, "TRIGGER_RUN_ID": "123", "TRIGGER_RUN_ATTEMPT": "2",
        "TRIGGER_SHA": sha,
    }
    result = subprocess.run(["bash", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True)
    assert (result.returncode == 0) == valid
    calls = tmp_path / "gh-calls"
    if valid:
        assert len(calls.read_text().splitlines()) == 2
        assert all(f"--repo {signer} --signer-workflow github.com/{signer}/" in line
                   for line in calls.read_text().splitlines())
    else:
        assert not calls.exists()


def test_consumer_uses_only_fixed_actions_and_drops_registry_credentials() -> None:
    source, document = consumer_workflow()

    expected_actions = {
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1": 2,
        "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333": 1,
        "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0": 1,
        "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9": 1,
        SETUP_DOCKER: 1,
    }
    assert {
        action: source.count(action) for action in expected_actions
    } == expected_actions
    uses = [
        step["uses"] for step in document["jobs"]["verify"]["steps"] if "uses" in step
    ]
    assert len(uses) == sum(expected_actions.values())
    assert "docker logout ghcr.io" in source
    execute = next(
        step
        for step in document["jobs"]["verify"]["steps"]
        if step.get("name")
        == "Run candidate and oracle then compare fail-closed evidence"
    )
    assert execute["env"] == {"GH_TOKEN": "${{ github.token }}"}
    assert document["jobs"]["verify"]["permissions"]["attestations"] == "read"


def test_consumer_requires_the_exact_containerd_runtime_before_image_use() -> None:
    source, document = consumer_workflow()
    job = document["jobs"]["verify"]

    assert_supported_containerd_store(job)
    probe = next(
        step
        for step in job["steps"]
        if step.get("name") == "Require the exact supported candidate runtime"
    )
    assert probe["run"] == (
        "python scripts/check_verification_candidate_backend.py --runtime-only"
    )
    configure = source.index("name: Configure the pinned candidate runtime")
    require = source.index("name: Require the exact supported candidate runtime")
    oracle = source.index("name: Resolve and verify the immutable public oracle")
    execute = source.index(
        "name: Run candidate and oracle then compare fail-closed evidence"
    )
    assert configure < require < oracle < execute


def test_consumer_containerd_runtime_contract_rejects_single_field_drift() -> None:
    _source, document = consumer_workflow()
    job = document["jobs"]["verify"]
    mutations = [
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_DOCKER
        ).update(uses="docker/setup-docker-action@main"),
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_DOCKER
        )["with"].update(version="latest"),
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_DOCKER
        )["with"].__setitem__("daemon-config", "{}"),
        lambda value: next(
            step
            for step in value["steps"]
            if step.get("name") == "Require the exact supported candidate runtime"
        ).update(run="true"),
    ]
    for mutation in mutations:
        mutated = copy.deepcopy(job)
        mutation(mutated)
        with pytest.raises((AssertionError, StopIteration)):
            assert_supported_containerd_store(mutated)
            probe = next(
                step
                for step in mutated["steps"]
                if step.get("name") == "Require the exact supported candidate runtime"
            )
            assert probe["run"] == (
                "python scripts/check_verification_candidate_backend.py --runtime-only"
            )


def test_consumer_uses_exact_public_harness_and_remains_fail_closed() -> None:
    source, document = consumer_workflow()

    assert "repository: ElevenID/marty-integration-tests" in source
    assert f"ref: {INTEGRATION_HARNESS}" in source
    harness_checkout = next(
        step
        for step in document["jobs"]["verify"]["steps"]
        if step.get("with", {}).get("repository") == "ElevenID/marty-integration-tests"
    )
    assert harness_checkout["with"] == {
        "repository": "ElevenID/marty-integration-tests",
        "ref": INTEGRATION_HARNESS,
        "fetch-depth": 0,
        "path": "integration-harness",
        "persist-credentials": False,
    }
    assert "requirements/official-py312.lock" in source
    assert "--require-hashes --only-binary=:all:" in source
    assert "run-candidate" in source
    assert "compare-candidate-evidence" in source
    assert "--oracle-pin config/credentials-verifier-oracle.json" in source
    assert (
        "test \"$(jq -er '.release_clearance' ../work/evidence/comparison.json)\" = blocked"
        in source
    )
    assert "retention-days: 3" in source


def test_manual_candidate_backend_contract_rejects_single_field_drift() -> None:
    _source, document = workflow()
    job = document["jobs"]["build"]
    mutations = [
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_DOCKER
        ).update(uses="docker/setup-docker-action@main"),
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_DOCKER
        )["with"].update(version="latest"),
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_DOCKER
        )["with"].__setitem__("daemon-config", "{}"),
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_BUILDX
        ).update(uses="docker/setup-buildx-action@main"),
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_BUILDX
        )["with"].update(version="latest"),
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_BUILDX
        )["with"].update(driver="docker"),
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_BUILDX
        )["with"].__setitem__("driver-opts", "image=moby/buildkit:latest"),
        lambda value: next(
            step for step in value["steps"] if step.get("uses") == SETUP_BUILDX
        ).update(id="other"),
        lambda value: next(
            step
            for step in value["steps"]
            if step.get("name") == "Require the exact supported OCI backend"
        )["env"].update(MARTY_BUILDX_NODES_JSON="[]"),
        lambda value: next(
            step
            for step in value["steps"]
            if step.get("name") == "Require the exact supported OCI backend"
        ).update(run="true"),
    ]
    for mutation in mutations:
        mutated = copy.deepcopy(job)
        mutation(mutated)
        with pytest.raises((AssertionError, StopIteration)):
            assert_supported_backend(mutated)


def test_bundle_is_finalized_before_both_attestations_and_upload() -> None:
    source, _document = workflow()

    finalize = source.index("python scripts/build_verification_candidate.py")
    pin_attestation = source.index("name: Attest exact candidate pin")
    archive_attestation = source.index("name: Attest exact candidate OCI archive")
    upload = source.index("name: Upload short-lived nonpublishing candidate bundle")
    assert finalize < pin_attestation < archive_attestation < upload
    assert (
        "subject-path: ${{ runner.temp }}/verification-candidate/verification-candidate.json"
        in source
    )
    assert (
        "subject-path: ${{ runner.temp }}/verification-candidate/marty-ui-services.oci.tar"
        in source
    )


def test_candidate_bundle_root_uses_an_exact_regular_file_allowlist() -> None:
    source, _document = workflow()

    assert "-maxdepth 1 -type f | wc -l" not in source
    assert "-mindepth 1 -maxdepth 1 -printf '%f:%y\\n'" in source
    for asset in (
        "marty-ui-services-build-metadata.json:f",
        "marty-ui-services-provenance.json:f",
        "marty-ui-services-sbom.cdx.json:f",
        "marty-ui-services.oci.tar:f",
        "verification-candidate.json:f",
    ):
        assert source.count(asset) == 1
    assert 'test "${candidate_entries[*]}" = "${expected_entries[*]}"' in source


def test_supported_containerd_candidate_contract_is_a_required_ci_lane() -> None:
    source = CI_WORKFLOW.read_text(encoding="utf-8")
    document = yaml.safe_load(source)
    job = document["jobs"]["test-release-contracts"]

    assert job["name"] == "Release Contract Tests"
    assert job["runs-on"] == "ubuntu-24.04"
    setup_python = next(
        step
        for step in job["steps"]
        if str(step.get("uses", "")).startswith("actions/setup-python@")
    )
    assert setup_python["with"]["python-version"] == "3.12.10"
    assert_supported_backend(job, ci_mirror=True)
    steps = job["steps"]
    commands = "\n".join(str(step.get("run", "")) for step in steps)
    candidate_step = next(
        step
        for step in steps
        if step.get("name") == "Prove the same OCI archive through the future consumer path"
    )
    assert candidate_step["env"] == {
        "MARTY_RUN_VERIFICATION_CANDIDATE_DOCKER_TESTS": "1"
    }
    assert (
        "python -m pytest -q tests/test_verification_candidate_build.py "
        "tests/test_verification_candidate_backend.py "
        "tests/test_verification_candidate_workflow.py"
    ) in commands
    assert "test-release-contracts" in document["jobs"]["ci-gate"]["needs"]
    assert "verification-candidate-oci-contract" not in document["jobs"]
