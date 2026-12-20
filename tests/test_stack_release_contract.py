from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import yaml
import pytest

from scripts import stack_tag_gate
from scripts.selfhost_handoff_contract import PINNED_INTEGRATION_SHA
from scripts.kms_core_release import (
    CORE_RELEASE_URI,
    CORE_REVISION,
    CORE_VERSION,
    CORE_WHEEL_PREFIXES,
)

ROOT = Path(__file__).resolve().parents[1]
FULL_SHA_ACTION = re.compile(r"^\s*(?:-\s*)?uses:\s*[^\s]+@[0-9a-f]{40}\s*$")
GH_RUN_DOWNLOAD = re.compile(r"gh run download\b(?:[^\n]*\\\n)*[^\n]*")


def _text(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def test_stack_lock_bytes_are_platform_stable() -> None:
    assert "release/stack-lock*.json text eol=lf" in _text(".gitattributes")


def test_ci_retries_transient_public_wheel_errors_without_skipping_digests() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/ci.yml"))["jobs"]
    for job_id in ("test-services", "test-release-contracts"):
        install = next(
            step["run"] for step in jobs[job_id]["steps"]
            if step.get("name") in {"Install dependencies", "Install released test dependencies"}
        )
        assert "set -euo pipefail" in install
        # A single bounded parallel transfer must fail if any wheel cannot be
        # downloaded, and each independently locked digest must still match.
        command = next(
            line for line in install.replace("\\\n", " ").splitlines()
            if line.startswith("curl ")
        )
        assert "curl --parallel --parallel-immediate --parallel-max 3 --fail-early --fail --location --silent --show-error" in command
        assert "--connect-timeout 15 --max-time 60 --retry 5 --retry-all-errors --retry-delay 2 --retry-max-time 120" in command
        for name in ("marty_rs", "verification", "iso18013"):
            assert f'"${name}_uri" --output "${name}_wheel"' in command
            digest_check = f'echo "${{{name}_digest#sha256:}}  ${name}_wheel" | sha256sum --check --strict'
            assert install.index("curl ") < install.index(digest_check) < install.index("uv pip install")

def test_every_workflow_run_download_binds_the_repository_explicitly() -> None:
    commands: list[tuple[Path, str]] = []
    for workflow_path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        workflow = workflow_path.read_text(encoding="utf-8")
        commands.extend(
            (workflow_path, match.group(0))
            for match in GH_RUN_DOWNLOAD.finditer(workflow)
        )

    assert commands
    for workflow_path, command in commands:
        if workflow_path.name == "e2e-tests.yml" and '"$DEMO_QUALIFICATION_RUN_ID"' in command:
            assert '--repo ElevenID/marty-demo-recorder' in command, workflow_path
            assert '--name "demo-release-qualification-$RELEASE_VERSION"' in command
        else:
            assert '--repo "$GITHUB_REPOSITORY"' in command, workflow_path


def test_stack_release_consumes_only_immutable_public_components() -> None:
    workflow = _text(".github/workflows/cd.yml")

    required_components = {
        "marty-api-core",
        "marty-cli",
        "marty-core-python",
        "marty-verification-python",
        "marty-iso18013-python",
        "marty-integration-tests",
    }
    for component in required_components:
        assert f'select(.name == "{component}")' in workflow

    assert 'select(.name == "marty-blog")' not in workflow
    assert "MARTY_BLOG_" not in workflow

    assert "gh attestation verify" in workflow
    assert 'gh attestation verify "oci://ghcr.io/elevenid/marty-ui-oss/services@$SERVICES_DIGEST"' in workflow
    assert "repository: ElevenID/marty-integration-tests" not in workflow
    assert '--history integration-history' in workflow
    assert '--expected-commit "$INTEGRATION_COMMIT"' in workflow
    assert 'read-tree "$INTEGRATION_COMMIT"' in workflow
    integration_stage = workflow.split(
        "- name: Stage the exact verified integration harness source", 1
    )[1].split("- uses: actions/upload-artifact@", 1)[0]
    assert 'select(.name == "marty-integration-tests") | .version' in integration_stage
    assert '[[ "$version" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+$ ]]' in integration_stage
    assert 'source_ref="refs/tags/v${version}"' in integration_stage
    assert '--source-ref "$source_ref" --deny-self-hosted-runners' in integration_stage
    assert "refs/heads/main" not in integration_stage
    assert "stack-release-integration-source-${{ github.run_id }}" in workflow
    assert "scripts/extract_verified_source.py" in workflow
    assert "--expected-sha256 \"$INTEGRATION_DIGEST\"" in workflow
    assert "CLIENT_VERSION: ${{ needs.validate-stack.outputs.cli_version }}" in workflow
    assert "scripts/admit_client_packages.py --lock release/stack-lock.json" in workflow
    assert workflow.count("name: stack-release-client-packages-${{ github.run_id }}") == 2
    assert '--offline --ignore-scripts --omit=dev --no-audit --no-fund' in workflow
    assert 'test ! -e "$RUNNER_TEMP/client-install"' in workflow
    assert 'test ! -e "$RUNNER_TEMP/client-npm-cache"' in workflow
    assert 'elevenid-marty-cli-linux-x64-$CLIENT_VERSION.tgz' in workflow
    assert 'test "$("$client_bin/marty" --version)" = "$CLIENT_VERSION"' in workflow
    assert '"$client_bin/marty" api-keys create --help' in workflow
    assert "requireInstalled.resolve('@elevenid/marty-api-core')" in workflow
    assert "Render the exact Rust-only public stack images" in workflow
    assert "--previous-manifest" not in workflow
    assert "marty-subscriptions" not in workflow
    assert "runs-on: self-hosted" not in workflow
    jobs = yaml.safe_load(workflow)["jobs"]
    for name, job in jobs.items():
        if "runs-on" not in job:
            continue
        if job["runs-on"] == "${{ matrix.runner }}":
            assert {row["runner"] for row in job["strategy"]["matrix"]["include"]} == {"ubuntu-26.04"}, name
        else:
            assert job["runs-on"] == "ubuntu-26.04", name
        for step in job.get("steps", []):
            if step.get("uses", "").startswith("docker/build-push-action@"):
                assert step["with"]["platforms"] == "linux/amd64", name


def test_ci_verifies_the_pinned_mdoc_binding_evidence_contract() -> None:
    workflow = _text(".github/workflows/ci.yml")

    assert 'select(.name == "marty-core-python")' in workflow
    assert 'select(.type == "python") | .uri' in workflow
    assert 'select(.type == "python") | .digest' in workflow
    assert "sha256sum --check --strict" in workflow
    assert '"$marty_rs_wheel" "$verification_wheel" "$iso18013_wheel"' in workflow
    assert "Verify released mdoc binding evidence contract" in workflow
    assert "from marty_rs import _marty_rs" in workflow
    assert "import marty_verification" in workflow
    assert "import marty_iso18013" in workflow
    assert "_marty_rs.MdocDocumentVerificationEvidence" in workflow
    assert '"issuer_certificate_sha256"' in workflow
    assert '"valid_at_verification_time"' in workflow
    assert "result.document_evidence == []" in workflow
    assert "result.revocation_checked is False" in workflow
    assert "result.not_revoked is None" in workflow


def test_ci_and_stack_lock_exclude_retired_marty_common_wheel() -> None:
    workflow_text = _text(".github/workflows/ci.yml")
    workflow = yaml.safe_load(workflow_text)
    lock = json.loads(_text("release/stack-lock.json"))
    assert all(item["name"] != "marty-common" for item in lock["components"])
    assert "MARTY_COMMON_URI" not in workflow["env"]
    assert "MARTY_COMMON_DIGEST" not in workflow["env"]
    assert 'marty_common_wheel=' not in workflow_text


def test_ci_and_stack_lock_pin_the_same_npm_releases() -> None:
    workflow = yaml.safe_load(_text(".github/workflows/ci.yml"))
    lock = json.loads(_text("release/stack-lock.json"))
    components = {component["name"]: component for component in lock["components"]}

    for component_name, env_prefix in (
        ("marty-api-core", "MARTY_API_CORE"),
        ("marty-blog", "MARTY_BLOG"),
    ):
        artifact = next(
            item
            for item in components[component_name]["artifacts"]
            if item["type"] == "npm"
        )
        assert workflow["env"][f"{env_prefix}_URI"] == artifact["uri"]
        assert workflow["env"][f"{env_prefix}_DIGEST"] == artifact["digest"]

    blog = components["marty-blog"]
    assert blog["version"] == "0.1.9"
    assert blog["commit"] == "587274a4e1d4281f8fa4d71cea212141759f0435"
    assert blog["artifacts"][0]["digest"] == (
        "sha256:1dda635bd284d9cb254e3c2c51fc09890cfae21b48a4c2095985621ad86cb358"
    )


def test_cli_and_api_core_use_the_same_monorepo_release() -> None:
    lock = json.loads(_text("release/stack-lock.json"))
    components = {component["name"]: component for component in lock["components"]}

    api_core = components["marty-api-core"]
    cli = components["marty-cli"]
    assert api_core["repository"] == cli["repository"] == "ElevenID/marty-cli"
    assert api_core["version"] == cli["version"]
    assert api_core["commit"] == cli["commit"]


def test_stack_artifacts_use_immutable_sha256_digests() -> None:
    lock = json.loads(_text("release/stack-lock.json"))

    for component in lock["components"]:
        for artifact in component["artifacts"]:
            assert re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["digest"]), (
                f"{component['name']} has an invalid artifact digest"
            )


def test_ui_package_locks_match_stack_npm_artifacts() -> None:
    lock = json.loads(_text("release/stack-lock.json"))
    components = {component["name"]: component for component in lock["components"]}
    package = json.loads(_text("ui/package.json"))
    package_lock = json.loads(_text("ui/package-lock.json"))
    bun_lock = _text("ui/bun.lock")

    for component_name, package_name in (
        ("marty-api-core", "@elevenid/marty-api-core"),
        ("marty-blog", "@elevenid/marty-blog"),
    ):
        component = components[component_name]
        artifact = next(
            item for item in component["artifacts"] if item["type"] == "npm"
        )
        uri = artifact["uri"]

        assert package["dependencies"][package_name] == uri
        locked_package = package_lock["packages"][f"node_modules/{package_name}"]
        assert locked_package["version"] == component["version"]
        assert locked_package["resolved"] == uri
        assert f'"{package_name}": "{uri}"' in bun_lock
        assert f'"{package_name}": ["{package_name}@{uri}"' in bun_lock


def test_stack_release_publishes_signed_evidence() -> None:
    workflow = _text(".github/workflows/cd.yml")

    assert "stack-manifest.json" in workflow
    assert "cosign sign --yes" in workflow
    assert "cosign sign-blob --yes" in workflow
    assert "for attempt in 1 2 3 4" in workflow
    assert 'rm -f "${file}.sigstore.json"' in workflow
    assert 'if [ "$signature_created" != true ]' in workflow
    assert "Failed to sign $file after 4 attempts" in workflow
    assert "actions/attest-build-provenance" in workflow
    assert "sbom: true" in workflow
    assert "SHA256SUMS" in workflow
    assert "softprops/action-gh-release" not in workflow
    assert 'gh release create "$TAG" --verify-tag --generate-notes "${OPERATOR_RELEASE_ASSETS[@]}"' in workflow
    assert "source scripts/operator-release-assets.sh" in workflow
    assert "operator_release_require_remote_allowlist" in workflow
    assert 'release_id="$(gh api' in workflow
    assert 'echo "id=$release_id" >> "$GITHUB_OUTPUT"' in workflow
    assert "pytest tests/oss_stack" in workflow


def test_release_checksums_cover_every_published_asset_once(tmp_path: Path) -> None:
    """Execute the producer's actual checksum/asset expressions, without publishing."""
    workflow = yaml.safe_load(_text(".github/workflows/cd.yml"))
    steps = workflow["jobs"]["publish-manifest"]["steps"]
    signing = next(
        step["run"] for step in steps
        if step.get("name") == "Sign and checksum manifest evidence"
    )
    assert 'sha256sum "${OPERATOR_CHECKSUM_INPUTS[@]}" > SHA256SUMS' in signing
    assert "operator_release_require_pre_provenance_assets" in signing

    subjects = {
        "stack-manifest.json",
        "release-transaction.json",
        "marty-ui-sbom.cdx.json",
        "marty-ui-services-sbom.cdx.json",
        "marty-ui-migrations-sbom.cdx.json",
        "marty-deploy-linux-amd64",
        "marty-ui-openbao-didcomm-sbom.cdx.json",
        "marty-ui-keycloak-sbom.cdx.json",
        "install.sh", "installer-inventory.json",
        "prepared-selfhost-bundle.zip", "prepared-selfhost-images.json",
    }
    proofs = {name + ".provenance.jsonl" for name in (
        "install.sh", "installer-inventory.json", "marty-deploy-linux-amd64",
        "prepared-selfhost-bundle.zip", "prepared-selfhost-images.json",
    )}
    expected_assets = subjects | {f"{name}.sigstore.json" for name in subjects}
    for name in expected_assets | proofs:
        (tmp_path / name).write_bytes(f"fixture:{name}\n".encode())

    # Windows' system bash can be an unconfigured WSL launcher; use Git Bash.
    if os.name == "nt":
        git = shutil.which("git")
        assert git is not None, "Git Bash is required for release shell contracts"
        bash = str(Path(git).resolve().parents[1] / "bin" / "bash.exe")
    else:
        bash = shutil.which("bash")
    assert bash is not None and Path(bash).is_file(), "Bash is required"

    result = subprocess.run(
        [
            bash, "--noprofile", "--norc", "-euo", "pipefail", "-c",
            'source "$ASSET_SCRIPT"\noperator_release_select_amd64_policy\nsha256sum "${OPERATOR_CHECKSUM_INPUTS[@]}" > SHA256SUMS\n'
            'operator_release_require_local_assets\nprintf "%s\\n" "${OPERATOR_RELEASE_ASSETS[@]}"',
        ],
        cwd=tmp_path,
        env={**os.environ, "ASSET_SCRIPT": str(ROOT / "scripts/operator-release-assets.sh")},
        capture_output=True, text=True, check=True, timeout=30,
    )

    def flat_name(value: str) -> str:
        name = value.removeprefix("./")
        assert name and "/" not in name and "\\" not in name
        assert name not in {".", ".."}
        return name

    published = [flat_name(line) for line in result.stdout.splitlines()]
    assert len(published) == len(set(published))
    assert set(published) == expected_assets | proofs | {"SHA256SUMS"}
    checksummed = []
    for line in (tmp_path / "SHA256SUMS").read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        assert match is not None
        digest, name = match.groups()
        name = flat_name(name)
        assert name in expected_assets
        assert digest == hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
        checksummed.append(name)
    assert len(checksummed) == len(set(checksummed))
    assert set(checksummed) == set(published) - proofs - {"SHA256SUMS"}

    def verify() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [bash, "--noprofile", "--norc", "-c", "sha256sum --check --strict SHA256SUMS"],
            cwd=tmp_path, check=False, capture_output=True, text=True,
            timeout=30,
        )

    assert verify().returncode == 0
    (tmp_path / "release-transaction.json").write_bytes(b"changed transaction\n")
    corrupted = verify()
    assert corrupted.returncode != 0
    assert "release-transaction.json: FAILED" in corrupted.stdout

    (tmp_path / "release-transaction.json").write_bytes(
        b"fixture:release-transaction.json\n"
    )
    with (tmp_path / "SHA256SUMS").open("a", encoding="utf-8") as handle:
        handle.write(f"{'0' * 64}  unexpected-asset\n")
    unexpected = subprocess.run(
        [bash, "--noprofile", "--norc", "-c",
         'source "$ASSET_SCRIPT"; operator_release_select_amd64_policy; '
         'operator_release_require_checksum_names SHA256SUMS'],
        cwd=tmp_path,
        env={**os.environ, "ASSET_SCRIPT": str(ROOT / "scripts/operator-release-assets.sh")},
        capture_output=True, text=True, timeout=30,
    )
    assert unexpected.returncode != 0
    assert "exact release assets" in unexpected.stderr


@pytest.mark.skipif(os.name == "nt", reason="real jq/Bash policy qualification runs on Linux")
def test_legacy_operator_policy_requires_explicit_exact_remote_set(tmp_path: Path) -> None:
    assert shutil.which("jq"), "jq is required for actual release policy execution"
    bash = shutil.which("bash")
    assert bash
    legacy_subjects = {
        "stack-manifest.json", "release-transaction.json", "marty-ui-sbom.cdx.json",
        "marty-ui-services-sbom.cdx.json", "marty-ui-migrations-sbom.cdx.json",
        "marty-ui-openbao-didcomm-sbom.cdx.json", "marty-ui-keycloak-sbom.cdx.json",
        "marty-deploy-linux-amd64", "marty-deploy-linux-arm64",
    }
    added = {"install.sh", "installer-inventory.json", "prepared-selfhost-bundle.zip",
             "prepared-selfhost-images.json"}
    proofs = {name + ".provenance.jsonl" for name in added | {"marty-deploy-linux-amd64"}}
    legacy = legacy_subjects | {name + ".sigstore.json" for name in legacy_subjects} | {"SHA256SUMS"}
    modern = legacy | added | {name + ".sigstore.json" for name in added} | proofs
    assert len(legacy) == 19 and len(modern) == 32
    def run(document, command):
        path = tmp_path / "response.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return subprocess.run([bash, "--noprofile", "--norc", "-euo", "pipefail", "-c",
                               'source "$ASSET_SCRIPT"\n' + command],
                              env={**os.environ, "ASSET_SCRIPT": str(ROOT / "scripts/operator-release-assets.sh"),
                                   "RESPONSE": str(path)}, capture_output=True, text=True, timeout=30)
    def response(names):
        return {"assets": [{"name": name, "state": "uploaded", "size": 1} for name in sorted(names)]}
    result = run(response(modern), 'operator_release_require_remote_allowlist "$RESPONSE"\n'
                 'if operator_release_select_legacy_consumer_policy "$RESPONSE"; then exit 9; fi\n'
                 'test "${#OPERATOR_RELEASE_ASSETS[@]}" = 32')
    assert result.returncode == 0, result.stderr
    result = run(response(legacy), 'if operator_release_require_remote_allowlist "$RESPONSE"; then exit 9; fi\n'
                 'operator_release_select_legacy_consumer_policy "$RESPONSE"\n'
                 'operator_release_require_remote_allowlist "$RESPONSE"\n'
                 'test "${#OPERATOR_RELEASE_ASSETS[@]}" = 19\n'
                 'test "${#OPERATOR_PROVENANCE_INPUTS[@]}" = 0')
    assert result.returncode == 0, result.stderr
    amd64 = modern - {"marty-deploy-linux-arm64", "marty-deploy-linux-arm64.sigstore.json"}
    publication = 'operator_release_select_amd64_policy; operator_release_require_publication_assets "$RESPONSE" false'
    published = dict(response(amd64), draft=False, prerelease=False, immutable=True)
    assert run(published, publication).returncode == 0
    for names in (amd64 | {"marty-deploy-linux-arm64"}, amd64 - {"install.sh.sigstore.json"}):
        assert run(dict(published, assets=response(names)["assets"]), publication).returncode != 0
    assert run(dict(published, immutable=False), publication).returncode != 0
    malformed = response(legacy)
    malformed["assets"][0]["state"] = "new"
    duplicate = response(legacy)
    duplicate["assets"].append(duplicate["assets"][0])
    invalid_size = response(legacy)
    invalid_size["assets"][0]["size"] = "not-a-size"
    for document in (response(legacy | {"install.sh"}), response(legacy - {"SHA256SUMS"}),
                     malformed, duplicate, invalid_size, {"assets": None}):
        result = run(document, 'if operator_release_select_legacy_consumer_policy "$RESPONSE"; then exit 9; fi\n'
                     'test "${#OPERATOR_RELEASE_ASSETS[@]}" = 32\n'
                     'test "${#OPERATOR_PROVENANCE_INPUTS[@]}" = 5')
        assert result.returncode == 0, result.stderr
    installer = _text("scripts/install-marty-deploy.sh")
    assert 'operator_release_select_legacy_consumer_policy /dev/stdin' in installer
    publisher = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]["publish-manifest"]
    assert "select_legacy" not in str(publisher)


@pytest.mark.parametrize(
    ("repository_id", "repository", "producer", "lookup"),
    [
        (1140864197, "ElevenID/marty-ui", [], "ElevenID/marty-ui"),
        (1140864197, "ElevenID/application", [], "ElevenID/application"),
        (1140864197, "ElevenID/application", ["ElevenID/application"], "ElevenID/application"),
        (1140864197, "ElevenID/marty-ui", ["ElevenID/application"], None),
        (99, "ElevenID/application", [], None),
        (1140864197, "ElevenID/other", [], None),
        (1140864197, "ElevenID/application", ["ElevenID/other"], None),
    ],
)
def test_operator_installer_routes_through_the_retained_repository(
    tmp_path: Path, repository_id: int, repository: str, producer: list[str], lookup: str | None
) -> None:
    if any(shutil.which(tool) is None for tool in ("bash", "jq")):
        pytest.skip("bash and jq are needed for the operator installer")
    gh = tmp_path / "gh"
    gh.write_text(
        '#!/bin/bash\n'
        'if [[ "$2" = repositories/1140864197 ]]; then\n'
        '  printf "%s\\n" "$REPOSITORY_RESPONSE"\n'
        'else\n'
        '  printf "%s\\n" "$2" > "$LOOKUP_LOG"\n'
        '  exit 17\n'
        'fi\n',
        encoding="utf-8",
    )
    gh.chmod(0o755)
    cosign = tmp_path / "cosign"
    cosign.write_text("#!/bin/bash\nexit 99\n", encoding="utf-8")
    cosign.chmod(0o755)
    log = tmp_path / "lookup"
    result = subprocess.run(
        ["bash", ROOT / "scripts/install-marty-deploy.sh", "v1.2.3", "a" * 40, tmp_path / "output", *producer],
        env={
            **os.environ,
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "REPOSITORY_RESPONSE": json.dumps({"id": repository_id, "full_name": repository}),
            "LOOKUP_LOG": str(log),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    if lookup:
        assert result.returncode == 17, result.stderr
        assert log.read_text().strip() == f"repos/{lookup}/git/ref/tags/v1.2.3"
    else:
        assert result.returncode in (1, 2), result.stderr
        assert not log.exists()
    assert not (tmp_path / "output").exists()


def test_stable_installer_publication_closes_payload_proofs_and_remote_bytes() -> None:
    steps = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]["publish-manifest"]["steps"]
    names = {step.get("name"): i for i, step in enumerate(steps)}
    checks = names["Revalidate exact installer inputs before any publication signing"]
    signing = names["Sign and checksum manifest evidence"]
    attest = next(i for i, step in enumerate(steps) if step.get("id") == "stable_installer_publication_provenance")
    export = names["Export and verify offline stable installer proofs"]
    seal = names["Seal all signed publication bytes for the bounded tag handoff"]
    checkpoint = names["Preserve the exact publication checkpoint before the tag wait"]
    late_tag = names["Wait for the exact operator tag handoff"]
    publish = names["Publish the qualified GitHub release and exact assets"]
    assert checks < signing < attest < export < seal < checkpoint < late_tag < publish
    assert "operator_release_verify_published_assets" in steps[seal]["run"]
    assert "stable_publication_checkpoint.py prepare --product-inventory" in steps[seal]["run"]
    assert steps[checkpoint]["with"]["name"] == (
        "stack-release-publication-inputs-${{ github.run_id }}-${{ github.run_attempt }}"
    )
    assert "release_tag_handoff.py wait" in steps[late_tag]["run"]
    subjects = steps[attest]["with"]["subject-path"].splitlines()
    assert len(subjects) == len(set(subjects)) == 27
    assert not any("linux-arm64" in name for name in subjects)
    assert "stable_publication_checkpoint.py prepare --product-inventory" in steps[seal]["run"]
    assert {"operator-product-inventory.json", "operator-product-inventory.json.sigstore.json"} <= set(subjects)
    assert not any(name.endswith(".provenance.jsonl") for name in subjects)
    assert "SHA256SUMS" in subjects
    for asset in ("install.sh", "installer-inventory.json", "marty-deploy-linux-amd64",
                  "prepared-selfhost-bundle.zip", "prepared-selfhost-images.json"):
        assert asset in subjects and asset + ".sigstore.json" in subjects
    source = steps[checks]["run"]
    assert '--phase verify-inputs' in source
    assert '--run-attempt "$GITHUB_RUN_ATTEMPT"' in source
    source = steps[export]["run"]
    assert '--phase export-provenance --product-inventory' in source
    assert '--phase verify-published --product-inventory' in source
    assert source.index('--phase export-provenance') < source.index('operator_release_require_local_assets')
    fresh = steps[publish]["run"]
    assert 'gh release download "$TAG" --dir published-release-assets' in fresh
    assert 'operator_release_verify_published_assets published-release-assets' in fresh
    assert 'for asset in "${OPERATOR_RELEASE_ASSETS[@]}"' in fresh
    assert 'cmp --silent "$RUNNER_TEMP/stable-publication-checkpoint/assets/$asset" "published-release-assets/$asset"' in fresh
    assert "stable_publication_checkpoint.py verify" in fresh
    assert 'cmp --silent "$RUNNER_TEMP/stable-publication-checkpoint/assets/$asset" "$asset"' in fresh
    assert fresh.index("stable_publication_checkpoint.py verify") < fresh.index("check_stack_pre_promotion.py") < fresh.index('gh release create "$TAG"')
    assert fresh.index("check_stack_pre_promotion.py") < fresh.rindex("stable_publication_checkpoint.py verify") < fresh.index('gh release create "$TAG"')
    existing = steps[names["Require the release coordinate to remain absent"]]["run"]
    assert "200)" in existing and "first-attempt coordinate" in existing
    assert "exit 1" in existing.split("200)", 1)[1].split(";;", 1)[0]
    assert "gh release download" not in existing
    assert steps[publish]["if"] == "inputs.publication_contract == 'v1'"
    candidate = steps[names["Seal the immutable v2 publication candidate"]]
    assert candidate["if"] == "inputs.publication_contract == 'v2'"
    assert late_tag < names["Seal the immutable v2 publication candidate"] < publish
    # The prospective v2 branch still uses all original qualification and
    # signing gates; only its final release mutation moves to a fresh publisher.
    assert all("if" not in steps[i] for i in (checks, signing, attest, export, seal, late_tag))
    assert all("continue-on-error" not in steps[i] for i in (checks, signing, attest, export, publish))


def test_operator_release_builds_native_linux_amd64_and_verifies_provenance() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    build = jobs["build-operator-catalog"]
    publisher = jobs["publish-manifest"]
    matrix = build["strategy"]["matrix"]["include"]
    assert {(item["runner"], item["arch"]) for item in matrix} == {
        ("ubuntu-26.04", "amd64")
    }
    assert {item["target"] for item in matrix} == {
        "x86_64-unknown-linux-musl"
    }
    assert build["permissions"]["attestations"] == "write"
    assert "build-operator-catalog" in publisher["needs"]
    tests = jobs["test-operator-catalog"]
    assert build["needs"] == tests["needs"] == ["resolve-transaction", "validate-stack"]
    assert tests["runs-on"] == "ubuntu-26.04"
    assert tests["permissions"] == {"contents": "read"}
    assert any('test "$GITHUB_SHA" = "$SOURCE_SHA"' in step.get("run", "") for step in tests["steps"])
    operator_jobs = {"build-operator-catalog", "test-operator-catalog"}
    assert operator_jobs <= set(jobs["didcomm-plugin-image-qualification"]["needs"])
    assert {"test-operator-catalog", "didcomm-plugin-image-qualification", "official-gate-evidence"} <= set(
        jobs["qualify-release"]["needs"]
    )
    official = jobs["official-interoperability"]
    assert set(official["needs"]) == {"resolve-transaction", "prepare-official-candidate"}
    assert official["with"]["candidate_manifest_sha256"] == (
        "${{ needs.prepare-official-candidate.outputs.manifest_sha256 }}"
    )
    assert "official-interoperability" in jobs["official-gate-evidence"]["needs"]
    assert "qualify-release" in publisher["needs"]
    build_steps = "\n".join(step.get("run", "") for step in build["steps"])
    publish_steps = "\n".join(step.get("run", "") for step in publisher["steps"])
    assert 'test "$GITHUB_SHA" = "$SOURCE_SHA"' in build_steps
    assert 'if readelf -l "$asset" | grep -q INTERP' in build_steps
    assert 'test "$(./"$asset" --build-identity)" = "$MARTY_DEPLOY_SOURCE_SHA:$MARTY_DEPLOY_RELEASE_TAG"' in build_steps
    assert 'test "$(./"$asset" --build-identity)" = "$SOURCE_SHA:$RELEASE_TAG"' in publish_steps
    assert publish_steps.index('gh attestation verify "$asset"') < publish_steps.index(
        'test "$(./"$asset" --build-identity)" = "$SOURCE_SHA:$RELEASE_TAG"'
    )
    assert '--source-digest "$SOURCE_SHA" --source-ref refs/heads/main' in publish_steps
    assert "operator_release_require_remote_allowlist" in publish_steps
    assert "operator_release_select_product_policy" in publish_steps
    assert "operator-catalog-arm64" not in _text(".github/workflows/cd.yml")

    installer = _text("scripts/install-marty-deploy.sh")
    for condition in (
        "operator_release_require_remote_allowlist",
        "operator_release_require_checksum_names",
        "cosign verify-blob",
        'signer_workflow=cd.yml',
        '--certificate-identity "https://github.com/$repo/.github/workflows/$signer_workflow@refs/heads/main"',
        '--source-digest "$source_sha" --source-ref refs/heads/main',
        'gh attestation download "$asset" --repo "$release_repo"',
        '--bundle "$stage/sha256:$expected_sha.jsonl"',
        '--signer-workflow "$repo/.github/workflows/$signer_workflow"',
        'test "$("$stage/$asset" --build-identity)" = "$source_sha:$tag"',
    ):
        assert condition in installer


def test_original_publication_verifies_all_proofs_and_rejects_altered_payloads(
    tmp_path: Path,
) -> None:
    """The retained verifier checks every subject; the new path never adopts a retry."""
    workflow = yaml.safe_load(_text(".github/workflows/cd.yml"))
    step = next(
        step["run"] for step in workflow["jobs"]["publish-manifest"]["steps"]
        if step.get("name") == "Require the release coordinate to remain absent"
    )
    assert "first-attempt coordinate" in step
    assert "exit 1" in step.split("200)", 1)[1].split(";;", 1)[0]
    assert "existing-release" not in step

    old = tmp_path / "published"
    new = tmp_path / "regenerated"
    for directory, signature in ((old, b"original"), (new, b"retry")):
        directory.mkdir()
        subjects = (
            "stack-manifest.json", "release-transaction.json",
            "marty-ui-sbom.cdx.json", "marty-ui-services-sbom.cdx.json",
            "marty-ui-migrations-sbom.cdx.json", "marty-ui-openbao-didcomm-sbom.cdx.json",
            "marty-ui-keycloak-sbom.cdx.json",
            "marty-deploy-linux-amd64",
            "marty-deploy-linux-arm64",
            "install.sh", "installer-inventory.json",
            "prepared-selfhost-bundle.zip", "prepared-selfhost-images.json",
        )
        for name in subjects:
            (directory / name).write_bytes(f"qualified:{name}\n".encode())
            (directory / f"{name}.sigstore.json").write_bytes(signature + name.encode())
        checksums = "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in directory.iterdir()
        )
        (directory / "SHA256SUMS").write_bytes(checksums.encode())
        for name in ("install.sh", "installer-inventory.json", "marty-deploy-linux-amd64",
                     "prepared-selfhost-bundle.zip", "prepared-selfhost-images.json"):
            (directory / (name + ".provenance.jsonl")).write_bytes(b"fixture-proof")

    assert (old / "SHA256SUMS").read_bytes() != (new / "SHA256SUMS").read_bytes()
    if os.name == "nt":
        git = shutil.which("git")
        assert git is not None
        bash = str(Path(git).resolve().parents[1] / "bin" / "bash.exe")
    else:
        bash = shutil.which("bash")
    assert bash is not None
    script = (
        'source "$ASSET_SCRIPT"\n'
        'cosign() { printf "cosign:%s\\n" "$3" >> "$VERIFY_LOG"; }\n'
        'gh() { printf "gh:%s\\n" "$3" >> "$VERIFY_LOG"; }\n'
        'python() { printf "installer:offline-proof-verification\\n" >> "$VERIFY_LOG"; }\n'
        'operator_release_verify_published_assets "$PUBLISHED" '
        '"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ElevenID/marty-ui '
        '/test-only/helper.py v1.2.3 /test-only/gh\n'
    )
    log = tmp_path / "verification.log"
    result = subprocess.run(
        [bash, "--noprofile", "--norc", "-euo", "pipefail", "-c", script],
        env={**os.environ, "ASSET_SCRIPT": str(ROOT / "scripts/operator-release-assets.sh"),
             "PUBLISHED": str(old), "VERIFY_LOG": str(log)},
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert len(calls) == 27  # Thirteen signature/source pairs, then offline installer verification.
    assert sum(call.startswith("cosign:") for call in calls) == 13
    assert sum(call.startswith("gh:") for call in calls) == 13

    (old / "marty-deploy-linux-arm64").write_bytes(b"tampered")
    tampered = subprocess.run(
        [bash, "--noprofile", "--norc", "-euo", "pipefail", "-c", script],
        env={**os.environ, "ASSET_SCRIPT": str(ROOT / "scripts/operator-release-assets.sh"),
             "PUBLISHED": str(old), "VERIFY_LOG": str(log)},
        capture_output=True, text=True, timeout=30,
    )
    assert tampered.returncode != 0


def test_beta_lifecycle_binds_the_deployed_sha_to_stack_release_evidence() -> None:
    workflow = _text(".github/workflows/e2e-tests.yml")
    document = yaml.safe_load(workflow)
    inputs = document[True]["workflow_dispatch"]["inputs"]
    permissions = document["permissions"]

    assert inputs["marty_ui_release_sha"]["required"] is True
    assert inputs["stack_release_repository"]["options"] == ["ElevenID/marty-ui", "ElevenID/application"]
    assert inputs["stack_release_repository"]["default"] == "ElevenID/marty-ui"
    assert 'test "$GITHUB_REPOSITORY_ID" = 1140864197' in workflow
    assert '--repo "$GITHUB_REPOSITORY"' in workflow
    assert '.repository == $repository' in workflow
    assert inputs["stack_release_run_id"]["required"] is True
    assert "cd_run_id" not in inputs
    assert inputs["beta_source_id"]["required"] is True
    assert inputs["marty_protocol_sha"]["required"] is True
    assert permissions["actions"] == "read"
    assert permissions["attestations"] == "read"
    assert permissions["contents"] == "read"
    assert "ref: ${{ env.MARTY_UI_RELEASE_SHA }}" not in workflow
    assert 'test "$(git rev-parse HEAD)" = "$EVIDENCE_TOOLING_SHA"' in workflow
    assert 'git cat-file -e "$MARTY_UI_RELEASE_SHA^{commit}"' in workflow
    assert "BETA_SOURCE_ID must be a full 40-character source-snapshot ID" in workflow
    assert '-p marty-release-evidence --bin validate-stack-release-run --' in workflow
    assert '"$STACK_RELEASE_RUN_ID" "$RELEASE_VERSION" "$MARTY_UI_RELEASE_SHA" <<<"$run"' in workflow
    assert 'gh release download "v$RELEASE_VERSION"' in workflow
    assert "--pattern stack-manifest.json" in workflow
    assert "sha256sum --check --ignore-missing SHA256SUMS" in workflow
    assert (
        "bash scripts/verify-stack-manifest-provenance.sh tests/artifacts/build-evidence/stack-manifest.json"
        in workflow
    )
    assert '.schema == "marty.stack/v1"' in workflow
    assert '.repository == "ElevenID/marty-core"' in workflow
    assert '--arg source_id "$BETA_SOURCE_ID"' in workflow
    assert "beta_source_id: $beta_source_id" in workflow
    assert "marty_protocol_sha: $marty_protocol_sha" in workflow
    assert "evidence_tooling_sha: $evidence_tooling_sha" in workflow
    assert "stack_manifest_sha256: $stack_manifest_sha256" in workflow
    assert "MARTY_PROTOCOL_SHA must be a full 40-character commit SHA" in workflow
    assert "CI must pin exactly one full MARTY_PROTOCOL_REF" not in workflow
    assert "test -f marty-core/Cargo.lock" in workflow
    assert "test -f marty-core/marty-test-wallet/Cargo.toml" in workflow
    assert "cargo metadata --locked --no-deps" in workflow
    assert "vendor/core2" not in workflow
    assert "${{ vars.MARTY_CORE_REF }}" not in workflow
    assert "${{ vars.MARTY_PROTOCOL_REF }}" not in workflow
    assert 'workflowName\' <<<"$run")" = "CD"' not in workflow
    assert "build-ready-manifest-$RELEASE_VERSION" not in workflow


def test_beta_browser_contracts_run_after_chromium_and_system_dependencies() -> None:
    workflow = yaml.safe_load(_text(".github/workflows/e2e-tests.yml"))
    steps = workflow["jobs"]["full-stack-credential-lifecycle"]["steps"]
    names = [step.get("name") for step in steps]
    required_order = [
        "Install browser test dependencies",
        "Cache Chromium",
        "Install Chromium",
        "Install Chromium system dependencies",
        "Test beta evidence and recording contracts",
        "Require release-bound public demos on beta",
    ]
    assert all(names.count(name) == 1 for name in required_order)
    positions = [names.index(name) for name in required_order]
    assert positions == sorted(positions)
    contracts = steps[names.index("Test beta evidence and recording contracts")]
    assert contracts["run"] == "node --test scripts/*.test.js"
    assert contracts["working-directory"] == "tests"
    assert "if" not in contracts
    assert not contracts.get("continue-on-error", False)
    install = steps[names.index("Install Chromium")]
    dependencies = steps[names.index("Install Chromium system dependencies")]
    assert install["run"] == "npx playwright install --with-deps chromium"
    assert install["if"] == "steps.playwright-cache.outputs.cache-hit != 'true'"
    assert dependencies["run"] == "npx playwright install-deps chromium"
    assert dependencies["if"] == "steps.playwright-cache.outputs.cache-hit == 'true'"


def test_passport_publication_installs_pinned_chromium_before_verification() -> None:
    workflow = yaml.safe_load(
        _text(".github/workflows/passport-beta-demo-publication.yml")
    )
    steps = workflow["jobs"]["publish-evidence"]["steps"]
    install_index = next(
        index for index, step in enumerate(steps)
        if step.get("name") == "Install pinned publication verifier dependencies"
    )
    verification_index = next(
        index for index, step in enumerate(steps)
        if step.get("name")
        == "Authenticate preliminary and release, then verify live publication"
    )
    install = steps[install_index]
    commands = [line.strip() for line in install["run"].splitlines()]
    assert install_index < verification_index
    assert commands.index("npm ci") < commands.index(
        "npx playwright install --with-deps chromium"
    ) < commands.index("node --test test/passportPublicationEvidence.test.js")


def test_every_rust_toolchain_action_pins_the_workspace_toolchain() -> None:
    action = "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8"
    matched_steps: list[tuple[str, dict[str, object]]] = []

    for workflow_path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        for job in workflow.get("jobs", {}).values():
            for step in job.get("steps", []):
                if step.get("uses") == action:
                    matched_steps.append((workflow_path.name, step))

    assert matched_steps
    for workflow_name, step in matched_steps:
        assert step.get("with", {}).get("toolchain") == "1.95.0", workflow_name


def test_both_acceptance_lanes_use_the_same_rust_release_run_validator() -> None:
    lanes = (
        (
            ".github/workflows/e2e-tests.yml",
            "bash scripts/verify-stack-manifest-provenance.sh tests/artifacts/build-evidence/stack-manifest.json",
            "$MARTY_UI_RELEASE_SHA",
        ),
        (
            ".github/workflows/wallet-conformance.yml",
            'bash "$RUNNER_TEMP/verify-stack-manifest-provenance.sh" stack-evidence/stack-manifest.json',
            "$STACK_SOURCE_SHA",
        ),
    )
    for path, command, source in lanes:
        workflow = _text(path)
        assert 'gh api "repositories/1140864197/actions/runs/$STACK_RELEASE_RUN_ID"' in workflow
        assert "cargo run --locked --quiet --manifest-path rust/Cargo.toml" in workflow
        assert "-p marty-release-evidence --bin validate-stack-release-run --" in workflow
        assert workflow.index("toolchain: 1.95.0") < workflow.index("--bin validate-stack-release-run")
        assert '.headBranch\' <<<"$stack_run")' not in workflow
        assert '.event\' <<<"$run")" = "push"' not in workflow
        match, = re.finditer(re.escape(command) + r" \\\s+([^\n]+)", workflow)
        assert match[1] == f'"$STACK_RELEASE_REPOSITORY" "{source}" "$STACK_RELEASE_RUN_ID"'
        assert workflow.index("sha256sum --check") < match.start()
        assert '="$(sha256sum ' in workflow[match.end():]

    verifier = _text("scripts/verify-stack-manifest-provenance.sh")
    assert 'repository_id=1140864197' in verifier
    assert 'gh api --paginate "repositories/$repository_id/attestations/sha256:$digest"' in verifier
    assert 'gh attestation verify "$manifest" --bundle "$proof"' in verifier
    assert '--repo "$signer" --signer-workflow "$signer/$workflow"' in verifier
    assert '--source-ref refs/heads/main --source-digest "$source_sha"' in verifier
    assert '--deny-self-hosted-runners' in verifier


def test_wallet_promotion_uses_signed_stack_and_distinct_release_source_lineage() -> (
    None
):
    workflow = _text(".github/workflows/wallet-conformance.yml")
    document = yaml.safe_load(workflow)
    inputs = document[True]["workflow_dispatch"]["inputs"]
    permissions = document["permissions"]

    assert inputs["stack_release_run_id"]["required"] is True
    assert inputs["beta_lifecycle_run_id"]["required"] is True
    assert inputs["stack_release_repository"]["options"] == ["ElevenID/marty-ui", "ElevenID/application"]
    assert inputs["stack_release_repository"]["default"] == "ElevenID/marty-ui"
    assert 'gh api "repositories/1140864197/actions/runs/$BETA_LIFECYCLE_RUN_ID"' in workflow
    assert '--repo "$GITHUB_REPOSITORY"' in workflow
    assert 'if [[ "$STACK_RELEASE_REPOSITORY" != ElevenID/marty-ui ]]' in workflow
    assert "cd_run_id" not in inputs
    assert "marty_ui_sha" not in inputs
    assert permissions["actions"] == "read"
    assert permissions["attestations"] == "read"
    assert permissions["contents"] == "read"
    assert '-p marty-release-evidence --bin validate-stack-release-run --' in workflow
    assert '"$STACK_RELEASE_RUN_ID" "$RELEASE_VERSION" <<<"$stack_run"' in workflow
    assert 'gh release download "v$RELEASE_VERSION"' in workflow
    assert "--pattern stack-manifest.json" in workflow
    assert "sha256sum --check --strict stack-manifest.SHA256" in workflow
    assert 'bash "$RUNNER_TEMP/verify-stack-manifest-provenance.sh" stack-evidence/stack-manifest.json' in workflow
    assert workflow.index("cp scripts/verify-stack-manifest-provenance.sh") < workflow.index("Require exact evidence tooling checkout")
    assert "ref: ${{ steps.source_runs.outputs.tooling_sha }}" in workflow
    assert "--stack-manifest-sha256" in workflow
    assert "--marty-ui-release-sha" in workflow
    assert "--stack-release-run-id" in workflow
    assert "--build-manifest" not in workflow
    assert '"CD"' not in workflow


def test_beta_lifecycle_installs_each_playwright_browser_revision() -> None:
    workflow = _text(".github/workflows/e2e-tests.yml")

    assert "playwright==1.56.0" in workflow
    assert "-python-1.56.0" in workflow
    assert "npx playwright install --with-deps chromium" in workflow
    assert "python -m playwright install chromium" in workflow


def test_stack_release_ui_smoke_checks_customer_audience_and_disabled_web() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    image = next(step["with"] for step in jobs["build-ui"]["steps"] if step.get("id") == "build")
    assert image["target"] == "selfhost"
    assert "UI_VARIANT=selfhost" in image["build-args"]
    assert "NGINX_CONFIG=nginx.spa.conf" in image["build-args"]
    smoke = next(step for step in jobs["public-stack-smoke"]["steps"]
                 if step.get("name") == "Smoke-test UI image")
    assert smoke["working-directory"] == "marty-ui"
    assert "check-image --audience customer" in smoke["run"]
    assert "UI_ENABLED_SECTIONS=none" in smoke["run"]
    assert "http://127.0.0.1:18080/healthz" in smoke["run"]
    assert "--retry-all-errors" in smoke["run"]
    assert smoke["run"].count("= 404") == 2


def test_public_ui_build_requires_application_assets_without_marketing_prerender() -> None:
    dockerfile = _text("docker/ui.Dockerfile")
    assert "test -s dist-final/index.html" in dockerfile
    assert "grep -q 'ElevenID' dist-final/index.html" in dockerfile
    assert "! grep -q 'Welcome to nginx' dist-final/index.html" in dockerfile
    assert "ARG UI_SURFACE=application" in dockerfile
    assert "bun run build:application" in dockerfile
    assert "render-website-nginx" not in dockerfile
    assert "build:website" not in dockerfile
    assert "AS website" not in dockerfile
    assert "AS public" not in dockerfile
    assert "apk add --no-cache chromium" not in dockerfile


def _assert_final_application_ui_runtime_stage(dockerfile: str) -> None:
    stages = list(re.finditer(r"^[ \t]*FROM[ \t]+[^\r\n]+$", dockerfile, re.MULTILINE | re.IGNORECASE))
    assert stages and stages[-1].group(0).strip() == "FROM runtime-base AS application", (
        "application UI must remain the default final Docker stage"
    )
    public_lines = dockerfile[stages[-1].end():].splitlines()
    for required in (
        'RUN test "$UI_VARIANT" = public && test "$UI_SURFACE" = application',
        'LABEL io.elevenid.ui.audience="production" io.elevenid.ui.surface="application"',
        "COPY --from=builder /workspace/marty-ui/ui/dist-final /usr/share/nginx/html",
        "COPY scripts/ui-production-start.sh /docker-entrypoint.d/40-ui-production.sh",
        "COPY scripts/load-secrets-env.sh /scripts/load-secrets-env.sh",
        "RUN chmod +x /docker-entrypoint.d/40-ui-production.sh /scripts/load-secrets-env.sh",
    ):
        assert required in public_lines, f"application UI stage is missing runtime contract: {required}"


def test_selfhost_ui_image_carries_its_runtime_assets() -> None:
    dockerfile = _text("docker/ui.Dockerfile")
    registry_builder = _text("scripts/build-push-registry.sh")
    selfhost_stage = dockerfile.split("FROM runtime-base AS selfhost", maxsplit=1)[1].split(
        "FROM runtime-base AS application", maxsplit=1
    )[0]
    selfhost_build = registry_builder.split('"ui-selfhost"', maxsplit=1)[1].split(
        '"ui"', maxsplit=1
    )[0]

    assert "COPY --from=builder /workspace/marty-ui/ui/dist-final /opt/marty-ui-static" in selfhost_stage
    assert "COPY scripts/load-secrets-env.sh /scripts/load-secrets-env.sh" in selfhost_stage
    assert (
        "COPY scripts/ui-selfhost-start.sh /docker-entrypoint.d/40-ui-selfhost.sh"
        in selfhost_stage
    )
    assert "--target selfhost" in selfhost_build
    assert "--build-arg UI_VARIANT=selfhost" in selfhost_build
    assert "--build-arg NGINX_CONFIG=nginx.spa.conf" in selfhost_build
    assert "http://127.0.0.1:80/healthz" in selfhost_stage
    assert 'io.elevenid.ui.audience="customer"' in selfhost_stage
    _assert_final_application_ui_runtime_stage(dockerfile)


@pytest.mark.parametrize("removed_line", [
    "COPY --from=builder /workspace/marty-ui/ui/dist-final /usr/share/nginx/html",
    "COPY scripts/ui-production-start.sh /docker-entrypoint.d/40-ui-production.sh",
    "COPY scripts/load-secrets-env.sh /scripts/load-secrets-env.sh",
    "RUN chmod +x /docker-entrypoint.d/40-ui-production.sh /scripts/load-secrets-env.sh",
])
def test_application_ui_stage_requires_compiled_assets_and_executable_runtime_hooks(
    removed_line: str,
) -> None:
    before, public_stage = _text("docker/ui.Dockerfile").rsplit("FROM runtime-base AS application", 1)
    assert removed_line in public_stage.splitlines()
    mutated = before + "FROM runtime-base AS application" + public_stage.replace(removed_line + "\n", "", 1)

    with pytest.raises(AssertionError, match="application UI stage is missing runtime contract"):
        _assert_final_application_ui_runtime_stage(mutated)


@pytest.mark.parametrize("later_stage", ["FROM runtime-base AS later", "from runtime-base as later"])
def test_application_ui_stage_must_remain_the_default_final_target(later_stage: str) -> None:
    dockerfile = _text("docker/ui.Dockerfile") + "\n" + later_stage + "\n"

    with pytest.raises(AssertionError, match="default final Docker stage"):
        _assert_final_application_ui_runtime_stage(dockerfile)


def test_stack_release_allows_only_successful_one_shot_exits() -> None:
    workflow = _text(".github/workflows/cd.yml")

    assert (
        "docker compose --env-file .env.stack ps --status exited --services" in workflow
    )
    assert "migrations|issuance-migrations|revocation-profile-migrations|" in workflow
    assert "docker inspect --format '{{.State.ExitCode}}'" in workflow
    assert "grep -v '^migrations$' || true" not in workflow


def test_deletion_release_uses_the_reviewed_integration_suite_and_rust_candidate_overlay() -> (
    None
):
    workflow = _text(".github/workflows/cd.yml")

    assert (
        "COMPOSE_FILE: docker-compose.yml:${{ github.workspace }}/marty-ui/"
        "scripts/ci/public-stack-managed-auth.compose.yml:docker-compose.rust-revocation.yml"
        in workflow
    )
    assert "repository: ElevenID/marty-integration-tests" not in workflow
    assert "scripts/extract_verified_source.py" in workflow

    lock = json.loads(_text("release/stack-lock.json"))
    integration = next(
        component
        for component in lock["components"]
        if component["name"] == "marty-integration-tests"
    )
    assert integration["version"] == "1.2.122"
    assert integration["commit"] == "78eea605e39a659cfa70f0b45134d4a77006c9db"
    assert PINNED_INTEGRATION_SHA == integration["commit"]
    jobs = yaml.safe_load(workflow)["jobs"]
    official = jobs["official-interoperability"]
    assert official["uses"] == (
        "ElevenID/marty-integration-tests/.github/workflows/official-interoperability.yml@"
        + integration["commit"]
    )
    assert official["with"]["harness_revision"] == integration["commit"]
    assert jobs["official-gate-evidence"]["env"]["HARNESS_SHA"] == integration["commit"]
    assert integration["artifacts"][0]["digest"] == (
            "sha256:67c4374db8ce754882fe8b9ee77f40baf085bc0af3526596b76a316251104621"
    )

    assert all(component["name"] != "marty-credentials-issuance"
               for component in lock["components"])
    assert all(artifact["type"] != "oci"
               for component in lock["components"]
               for artifact in component["artifacts"])


def test_verifier_release_lineage_uses_hardened_core_and_native_issuance() -> None:
    lock = json.loads(_text("release/stack-lock.json"))
    components = {component["name"]: component for component in lock["components"]}

    release_tag = "v" + lock["release"].removeprefix("marty-ui@")
    assert lock["release_state"] == "eligible"
    stack_tag_gate.require_release_eligible(ROOT, release_tag)
    workflow = _text(".github/workflows/cd.yml")
    assert 'manifest_timestamp="$(git show -s --format=%cI "$SOURCE_SHA")"' in workflow
    assert '--generated-at "$manifest_timestamp" --output stack-manifest.json' in workflow
    assert 'mandatory installer inputs' in _text("docs/selfhost-disposable-qualification-runbook.md")
    release_tag = "v" + lock["release"].removeprefix("marty-ui@")
    cutover_guide = _text("docs/keycloak-kms-installed-cutover.md")
    assert "release/stack-lock.json" in cutover_guide
    kms_tracker = _text("docs/remote-kms-hardening-plan.md")
    assert "release/stack-lock.json" in kms_tracker
    with pytest.raises(stack_tag_gate.StackTagGateError, match="release"):
        stack_tag_gate.require_release_eligible(ROOT, "v1.1.244")
    assert "marty-credentials-issuance" not in components
    assert components["marty-integration-tests"]["version"] == "1.2.122"

    # Detailed producer incident history belongs in the incident/runbook owners,
    # rather than being duplicated in the current migration requirements.
    documents = (
        _text("docs/rust-migrations/verification-image-consolidation-plan.md"),
        _text("docs/rust-migrations/verifier-release-incident-2026-08-31.md"),
    )
    for document in documents:
        normalized = " ".join(document.split())
        assert (
            "`v0.1.72` is a valid issuance component, not a failed verifier "
            "artifact" in normalized
        )
        assert (
            "`v1.2.76` is retained held evidence only and grants no cutover "
            "authorization" in normalized
        )
        assert "`v1.2.77` is intermediate evidence only" in normalized
        assert "`v1.2.78` is preliminary, non-activating evidence" in normalized
        assert (
            "PR `#737` introduced the candidate producer; its first dispatch "
            "occurred only after the later hardening described below" in normalized
        )
        assert (
            "PR `#741` hardened the producer but retained raw tar-header "
            "offset defects" in normalized
        )
        assert "PR `#744` corrected those specific defects" in normalized
        assert (
            "Producer run `33465702948`, attempt `1`, was dispatched from exact "
            "protected-main commit "
            "`2fa1ffa3b36a0c978a41377dd64ab084bc8fc204` before the trusted "
            "consumer landed" in normalized
        )
        assert (
            "It failed bundle validation with `OCI layer tar is empty` before "
            "attestation or artifact upload, so it supplies no admissible "
            "candidate-gate acceptance" in normalized
        )
        assert "`7a1e2d6f31a563b33832b46921ec3376cd124113`" in normalized
        assert "producer run `33490549237`, attempt `1`" in normalized
        assert "consumer run `33491836719`, attempt `1`" in normalized
        assert "all 19 language-neutral checks matched" in normalized.lower()
        assert "`canonical.oid4vp-positive-runtime-not-exercised`" in normalized
        assert "`4e817b32f6d65f88c763af79e2f07df1eb8a1ce7`" in normalized
        assert "`v1.1.211`" in document
        assert "`v1.1.212`" in document
        assert "`v1.1.213`" in document
        assert "`v1.1.214`" in document
        assert "`33926833221`" in document
        assert "`9957092310`" in document


def test_stack_release_is_claim_only_digest_first_and_publishes_last() -> None:
    workflow = _text(".github/workflows/cd.yml")

    assert "workflow_dispatch:" in workflow
    assert "push:\n    tags:" not in workflow
    assert "claim_run_id:" in workflow
    assert "resume_run_id:" in workflow
    assert "resume_artifact:" in workflow
    assert "push-by-digest=true" in workflow
    assert "name-canonical=true" in workflow
    assert "scripts/release_transaction.py record-digests" in workflow
    assert "scripts/release_transaction.py qualify" in workflow
    assert "scripts/release_transaction.py record-promotion" in workflow
    assert "scripts/release_transaction.py publish" in workflow
    assert "create-transaction-pin" in workflow
    assert "run-transaction" in workflow
    assert "TAG: ${{ needs.resolve-transaction.outputs.tag }}" in workflow
    assert 'gh release create "$TAG" --verify-tag --generate-notes "${OPERATOR_RELEASE_ASSETS[@]}"' in workflow
    assert "overwrite_files:" not in workflow
    assert "draft: true" not in workflow
    assert 'gh release edit "$RELEASE_TAG"' not in workflow
    assert "--draft=false" not in workflow
    assert "inputs.lock_file" not in workflow
    assert workflow.index("pytest tests/oss_stack -v") < workflow.index(
        "docker buildx imagetools create --tag"
    )
    assert "compare-transaction-evidence" in workflow
    assert "--oracle-pin config/credentials-verifier-oracle.json" in workflow
    assert "--transaction-pin work/transaction-pin.json" in workflow
    assert '.status == "matched"' in workflow
    assert ".comparison_status" not in workflow
    assert ".release_blockers" not in workflow
    assert workflow.index("compare-transaction-evidence") < workflow.index(
        "docker buildx imagetools create --tag"
    )
    assert workflow.index("docker buildx imagetools create --tag") < workflow.index(
        'gh release create "$TAG"'
    )


def test_verifier_scans_request_the_frozen_cyclonedx_schema() -> None:
    release = yaml.safe_load(_text(".github/workflows/cd.yml"))
    candidate = yaml.safe_load(_text(".github/workflows/verification-candidate-build.yml"))

    for job in (release["jobs"]["verifier-differential"], candidate["jobs"]["build"]):
        scans = [step for step in job["steps"] if str(step.get("uses", "")).startswith("anchore/sbom-action@")]
        assert len(scans) == 1
        assert scans[0]["with"]["format"] == "cyclonedx-json@1.6"

    verifier = next(
        step for step in release["jobs"]["verifier-differential"]["steps"]
        if step.get("name") == "Verify and exercise the exact services digest against the immutable oracle"
    )
    assert "create-transaction-pin" in verifier["run"]
    assert '--repository "$GITHUB_REPOSITORY"' in verifier["run"]
    assert "validate-sbom" in verifier["run"]


def test_verifier_transaction_uses_attested_core_source_and_disposable_kms() -> None:
    release = yaml.safe_load(_text(".github/workflows/cd.yml"))
    steps = release["jobs"]["verifier-differential"]["steps"]
    prepare = next(step for step in steps if step.get("name") == "Prepare the exact attested Core KMS verifier source")
    fetch = next(step for step in steps if step.get("name") == "Fetch the attested Core private fork dependencies")
    producer = next(step for step in steps if step.get("name") == "Build the exact attested Core KMS verifier producer")
    assert steps.index(prepare) < steps.index(fetch) < steps.index(producer)
    for step in (prepare, producer):
        assert "if" not in step
        assert not step.get("continue-on-error", False)
        assert "PRIVATE_FORKS_READ_TOKEN" not in str(step)
    assert fetch == {
        "name": "Fetch the attested Core private fork dependencies",
        "if": "vars.PRIVATE_FORKS_ENABLED == 'true'",
        "shell": "bash",
        "env": {"PRIVATE_FORKS_READ_TOKEN": "${{ secrets.PRIVATE_FORKS_READ_TOKEN }}"},
        "run": "python3 marty-ui/.github/scripts/private-forks.py fetch --manifest-path core-source/Cargo.toml",
    }
    assert "config/credentials-verifier-positive-producer.json" in prepare["run"]
    assert "gh attestation verify" in prepare["run"]
    assert "--source-ref \"refs/tags/$tag\"" in prepare["run"]
    assert "--source-digest \"$commit\"" in prepare["run"]
    assert "--deny-self-hosted-runners" in prepare["run"]
    assert "extract_verified_source.py" in prepare["run"]
    assert "--expected-sha256 \"$digest\"" in prepare["run"]
    assert "--expected-commit \"$commit\"" in prepare["run"]
    assert "cargo +1.97.1 build --locked" in producer["run"]
    verifier = next(
        step for step in steps
        if step.get("name") == "Verify and exercise the exact services digest against the immutable oracle"
    )
    assert "scripts/with_disposable_verifier_kms.py" in verifier["run"]
    assert "--bin marty-test-signer-agent" in producer["run"]
    assert "--agent \"$GITHUB_WORKSPACE/core-source/target/debug/marty-test-signer-agent\"" in verifier["run"]
    assert "compare-transaction-evidence" in verifier["run"]


def test_exercised_public_kms_helper_is_attested_only_for_prepared_selfhost() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    verifier = jobs["verifier-differential"]
    assert verifier["runs-on"] == "ubuntu-26.04"
    assert verifier["permissions"]["attestations"] == "write"
    assert verifier["permissions"]["id-token"] == "write"
    steps = verifier["steps"]
    named = {step.get("name"): i for i, step in enumerate(steps)}
    build = named["Build the Rust public-key fixture converter"]
    exercise = named["Verify and exercise the exact services digest against the immutable oracle"]
    record = named["Record the exercised self-host public-key helper"]
    verify = named["Verify the just-attested helper source"]
    attest = [i for i, step in enumerate(steps)
              if step.get("uses", "").startswith("actions/attest-build-provenance@")]
    bundles = named["Preserve exact public-key helper SLSA bundles"]
    upload = next(i for i, step in enumerate(steps)
                  if step.get("with", {}).get("name", "").startswith("selfhost-public-kms-jwk-unqualified-"))
    assert len(attest) == 2
    assert build < exercise < record < attest[0] < attest[1] < bundles < verify < upload
    assert "PREPARE_SELFHOST_LOCK" not in steps[build]["env"]
    assert "PREPARE_SELFHOST_LOCK" not in steps[build]["run"]
    assert 'test "$GITHUB_SHA" = "$SOURCE_SHA"' in steps[build]["run"]
    assert "--bin public-kms-jwk" in steps[build]["run"]
    assert all("if" not in steps[i]
               for i in (record, *attest, verify, upload))
    assert [steps[i]["with"]["subject-path"] for i in attest] == [
        "public-kms-jwk", "selfhost-public-kms-jwk.json"]
    assert [steps[i]["id"] for i in attest] == [
        "attest-public-kms-binary", "attest-public-kms-receipt"]
    assert all("outputs.bundle-path" in value for value in steps[bundles]["env"].values())
    assert "test -s \"$BINARY_BUNDLE\"" in steps[bundles]["run"]
    assert "test -s \"$RECEIPT_BUNDLE\"" in steps[bundles]["run"]
    assert "install -m 0755 marty-ui/rust/target/release/public-kms-jwk public-kms-jwk" in steps[record]["run"]
    assert "cmp marty-ui/rust/target/release/public-kms-jwk public-kms-jwk" in steps[record]["run"]
    assert "verify_selfhost_public_kms_helper.py" in steps[verify]["run"]
    assert '--run-id "$GITHUB_RUN_ID"' in steps[verify]["run"]
    assert "selfhost-public-kms-jwk.json" in steps[upload]["with"]["path"]
    assert "public-kms-jwk" in steps[upload]["with"]["path"]
    assert "public-kms-jwk.slsa-bundle.json" in steps[upload]["with"]["path"]
    assert "selfhost-public-kms-jwk.slsa-bundle.json" in steps[upload]["with"]["path"]
    assert steps[upload]["with"]["retention-days"] == 7
    # Producer-only: no immutable release asset or tester-side bypass yet.
    assert "selfhost-public-kms-jwk" not in str(jobs["publish-manifest"])
    assert "build_public_kms_jwk_tool" in _text("scripts/run_selfhost_business_journey.py")


def test_stack_release_actions_are_pinned_by_full_commit_sha() -> None:
    workflow = _text(".github/workflows/cd.yml")
    uses_lines = [line for line in workflow.splitlines() if "uses:" in line]

    assert uses_lines
    assert all(
        FULL_SHA_ACTION.match(line) or "uses: ./.github/workflows/" in line
        for line in uses_lines
    )


def test_conflicting_or_unrecoverable_release_claims_have_a_tombstone_lane() -> None:
    workflow = _text(".github/workflows/tombstone-stack-release.yml")

    assert "workflow_dispatch:" in workflow
    assert "claim_run_id:" in workflow
    assert "source_run_id:" in workflow
    assert "source_artifact:" in workflow
    assert "reason:" in workflow
    assert "evidence_sha256:" in workflow
    assert "scripts/release_transaction.py validate" in workflow
    assert "scripts/release_transaction.py tombstone" in workflow
    assert "git merge-base --is-ancestor" in workflow
    assert 'git show "${SOURCE_SHA}:release/stack-lock.json"' in workflow
    assert "--stack-lock claimed-stack-lock.json" in workflow
    assert "stack-release-tombstone-${{ inputs.claim_run_id }}" in workflow
    assert "contents: write" not in workflow
    assert "packages: write" not in workflow
    assert "git push" not in workflow
    assert "gh release" not in workflow
    uses_lines = [line for line in workflow.splitlines() if "uses:" in line]
    assert uses_lines
    assert all(FULL_SHA_ACTION.match(line) for line in uses_lines)


def test_release_workflows_never_checkout_dispatch_or_transaction_data() -> None:
    workflows = (
        _text(".github/workflows/cd.yml"),
        _text(".github/workflows/prepare-stack-tag.yml"),
        _text(".github/workflows/tombstone-stack-release.yml"),
    )
    forbidden_refs = (
        "ref: ${{ inputs.source_sha }}",
        "ref: ${{ steps.identity.outputs.source_sha }}",
        "ref: ${{ steps.untrusted.outputs.source_sha }}",
        "ref: ${{ needs.resolve-transaction.outputs.source_sha }}",
        "ref: ${{ needs.validate-stack.outputs.integration_commit }}",
    )
    for workflow in workflows:
        assert all(reference not in workflow for reference in forbidden_refs)


def test_stack_release_uses_read_only_defaults_and_scoped_operator_dispatch() -> None:
    document = yaml.safe_load(_text(".github/workflows/cd.yml"))

    assert document["permissions"] == {"contents": "read"}
    for name, job in document["jobs"].items():
        permissions = job.get("permissions", {})
        if name == "publish-manifest":
            assert permissions.get("actions") == "write"
        else:
            assert permissions.get("actions") != "write"
        assert permissions.get("security-events") != "write"


def test_verifier_kms_producer_is_an_attested_release_locked_commit() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    verifier = jobs["verifier-differential"]
    prepare = next(step for step in verifier["steps"]
                   if step.get("name") == "Prepare the exact attested Core KMS verifier source")
    assert 'select(.repository == "ElevenID/marty-core")' in prepare["run"]
    assert 'all(.[]; . == [$commit, $version])' in prepare["run"]
    assert "gh attestation verify" in prepare["run"]
    assert "extract_verified_source.py" in prepare["run"]
    script = next(step["run"] for step in verifier["steps"]
                  if step.get("name") == "Verify and exercise the exact services digest against the immutable oracle")
    assert "--jwk-tool" in script
    assert "with_disposable_verifier_kms.py" in script


def test_fresh_native_schema_gate_binds_exact_release_images() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    native = jobs["native-schema-image-qualification"]
    release = jobs["qualify-release"]
    assert native["needs"] == [
        "resolve-transaction", "build-services", "build-migrations", "record-digests",
    ]
    assert "native-schema-image-qualification" in release["needs"]
    step = next(item for item in native["steps"]
                if item.get("name") == "Verify and qualify exact released Rust schema images")
    assert step["env"]["SERVICES_DIGEST"] == (
        "${{ needs.build-services.outputs.services_digest }}")
    assert step["env"]["MIGRATIONS_DIGEST"] == (
        "${{ needs.build-migrations.outputs.migrations_digest }}")
    assert step["env"]["SOURCE_SHA"] == (
        "${{ needs.resolve-transaction.outputs.source_sha }}")
    script = step["run"]
    assert "gh attestation verify" in script
    assert "--source-ref refs/heads/main --deny-self-hosted-runners" in script
    assert "python scripts/qualify_selfhost_migrations.py" in script
    assert "deploy-config/passport-supported-disposable-infra-images.json" in script
    assert "--services-image \"$services_image\"" in script
    assert "--migrations-image \"$migrations_image\"" in script
    assert 'marty.selfhost-migrations-qualification/v3' in script
    assert 'marty.selfhost-migrations-qualification/v3' in _text(
        "scripts/qualify_selfhost_migrations.py")
    assert 'reachable-unreachable-malformed-read-only' in script
    assert '.runs == "2"' in script
    assert any(item.get("with", {}).get("name") ==
               "stack-release-native-schema-gate-${{ github.run_id }}"
               for item in native["steps"])
    assert any(item.get("with", {}).get("name") ==
               "stack-release-native-schema-gate-${{ github.run_id }}"
               for item in release["steps"])
    persist = next(item["run"] for item in release["steps"]
                   if item.get("name") == "Persist exact gate evidence")
    assert "sha256sum gates/native/native-schema.json" in persist
    assert '--gate "native_schema=$GITHUB_RUN_ID:$native_digest"' in persist


def test_public_stack_smoke_binds_all_five_kms_images() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    smoke = jobs["public-stack-smoke"]
    plugin = jobs["didcomm-plugin-image-qualification"]
    release = jobs["qualify-release"]
    build = next(step for step in smoke["steps"]
                 if step.get("name") == "Build candidate stack manifest")
    script = build["run"]

    assert "build-openbao-didcomm" in smoke["needs"]
    assert build["env"]["OPENBAO_DIDCOMM_DIGEST"] == "${{ needs.build-openbao-didcomm.outputs.digest }}"
    assert script.count('{type: "oci"') == 5
    assert 'marty-ui-oss/keycloak' in script
    assert 'marty-ui-oss/openbao-didcomm' in script
    assert "build-openbao-didcomm" in plugin["needs"]
    assert "didcomm-plugin-image-qualification" in release["needs"]
    run = next(step["run"] for step in smoke["steps"]
               if step.get("name") == "Run the artifact-only public integration suite")
    for service in (
        "openbao-tls-init",
        "openbao-ca-export",
        "openbao-plugin-bootstrap",
        "signing-integration-tls-bootstrap",
    ):
        assert service in run
    assert "docker inspect --format '{{.State.ExitCode}}'" in run


@pytest.mark.parametrize("repository", ["ElevenID/marty-ui", "ElevenID/application"])
def test_smoke_manifest_step_keeps_exact_release_identity_and_image_coordinates(tmp_path, repository):
    if any(shutil.which(command) is None for command in ("bash", "jq", "python")):
        pytest.skip("workflow smoke rendering requires bash, jq and Python")
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    step = next(item for item in jobs["public-stack-smoke"]["steps"] if item.get("name") == "Build candidate stack manifest")
    app = tmp_path / "app"
    for directory in (app / "release", app / "scripts", tmp_path / "integration-tests"):
        directory.mkdir(parents=True)
    lock = app / "release/stack-lock.json"
    lock.write_text(json.dumps({"schema": "marty.stack-lock/v1", "release": "marty-ui@1.2.3", "components": []}))
    shutil.copyfile(ROOT / "scripts/build_stack_manifest.py", app / "scripts/build_stack_manifest.py")
    env = dict(os.environ, GITHUB_REPOSITORY=repository, GITHUB_SHA="a" * 40, VERSION="1.2.3",
               LOCK_FILE=str(lock), **{f"{role}_DIGEST": "sha256:" + str(index) * 64
               for index, role in enumerate(("UI", "SERVICES", "MIGRATIONS", "OPENBAO_DIDCOMM", "KEYCLOAK"), 1)})
    subprocess.run(["bash", "-e", "-c", step["run"]], cwd=app, env=env, check=True)
    manifest = json.loads((tmp_path / "integration-tests/stack-manifest.json").read_text())
    [product] = manifest["components"]
    assert manifest["release"] == "marty-ui@1.2.3"
    assert (product["name"], product["repository"], product["commit"]) == ("marty-ui", repository, "a" * 40)
    assert len(product["artifacts"]) == 5
    for artifact in product["artifacts"]:
        assert artifact["uri"].startswith("ghcr.io/elevenid/marty-ui-oss/")
        assert artifact["sbom"] == artifact["provenance"] == f"https://github.com/{repository}/attestations"


def test_release_qualifies_exact_keycloak_kms_image_before_promotion() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    gate = jobs["keycloak-kms-image-qualification"]
    assert set(gate["needs"]) == {"resolve-transaction", "build-keycloak", "build-openbao-didcomm"}
    proof = next(step["run"] for step in gate["steps"]
                 if step.get("name") == "Verify and exercise exact Keycloak and OpenBao image digests")
    assert 'gh attestation verify "oci://$image"' in proof
    assert 'bash scripts/check_keycloak_fork_image.sh "$keycloak"' in proof
    assert "keycloak_fork_revision:$fork_revision" in proof
    assert 'MARTY_PASSKEY_PACKAGED_IMAGE="$keycloak"' in proof
    assert 'MARTY_PASSKEY_PACKAGED_OPENBAO_IMAGE="$openbao"' in proof
    assert "google-chrome --version" in proof
    assert (
        "tests/test_keycloak_passkey_packaged.py::"
        "test_packaged_passkeys_keep_remote_custody_and_surviving_authentication_methods"
        in proof
    )
    packaged = _text("tests/test_keycloak_passkey_packaged.py")
    assert "kms.probe(KEYCLOAK_IMAGE, OPENBAO_IMAGE" in packaged
    assert "qualify_ready=qualify_passkeys" in packaged
    assert "keycloak-kms-image-qualification" in jobs["qualify-release"]["needs"]
    qualifier = next(step["run"] for step in jobs["qualify-release"]["steps"]
                     if step.get("name") == "Persist exact gate evidence")
    assert '--gate "keycloak_kms=$GITHUB_RUN_ID:$keycloak_digest"' in qualifier
    assert "record-digests" in jobs["qualify-release"]["needs"]

    steps = [step.get("name") for step in jobs["qualify-release"]["steps"]]
    assert steps.index("Bind product integration reports to the recorded images") < steps.index(
        "Persist exact gate evidence"
    )


@pytest.mark.parametrize(
    ("report", "field"),
    [
        (None, None),
        ("keycloak", "source_sha"),
        ("keycloak", "keycloak_fork_revision"),
        ("keycloak", "keycloak_image"),
        ("keycloak", "openbao_image"),
        ("didcomm", "source_sha"),
        ("didcomm", "image"),
    ],
)
def test_release_rejects_product_reports_from_other_sources_or_images(
    tmp_path: Path, report: str | None, field: str | None
) -> None:
    bash = shutil.which("bash")
    if not bash or not shutil.which("jq"):
        pytest.skip("release report binding requires Bash and jq")
    steps = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]["qualify-release"]["steps"]
    bind = next(
        step["run"] for step in steps
        if step.get("name") == "Bind product integration reports to the recorded images"
    )

    source = "a" * 40
    images = {
        "keycloak": {"uri": "example.org/keycloak", "digest": "sha256:" + "b" * 64},
        "openbao_didcomm": {"uri": "example.org/openbao-didcomm", "digest": "sha256:" + "c" * 64},
    }
    keycloak = "{uri}@{digest}".format(**images["keycloak"])
    openbao = "{uri}@{digest}".format(**images["openbao_didcomm"])
    for relative in ("scripts/check_keycloak_fork_image.sh", "keycloak/openbao-provider/Dockerfile"):
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    pin = subprocess.check_output([bash, str(ROOT / "scripts/check_keycloak_fork_image.sh"), "--pin"], text=True).strip()
    reports = {
        "keycloak": {"source_sha": source, "keycloak_image": keycloak, "openbao_image": openbao,
                     "keycloak_fork_revision": pin},
        "didcomm": {"source_sha": source, "image": openbao},
    }
    if report is not None:
        reports[report][field] = "unexpected"
    for name, data in (
        ("transaction/release-transaction.json", {"source_sha": source, "images": images}),
        ("gates/keycloak/keycloak-kms.json", reports["keycloak"]),
        ("gates/didcomm/didcomm-plugin.json", reports["didcomm"]),
    ):
        path = tmp_path / name
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    result = subprocess.run([bash, "-c", bind], cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == (0 if report is None else 1), result.stderr


def test_release_publishes_and_qualifies_the_exact_openbao_didcomm_image() -> None:
    workflow = _text(".github/workflows/cd.yml")
    jobs = yaml.safe_load(workflow)["jobs"]
    prepare = _text(".github/workflows/prepare-stack-tag.yml")
    image = "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm"

    assert f"OPENBAO_DIDCOMM_IMAGE: {image}" in workflow
    assert f"OPENBAO_DIDCOMM_IMAGE: {image}" in prepare
    assert '--image "openbao_didcomm=$OPENBAO_DIDCOMM_IMAGE"' in prepare
    build = jobs["build-openbao-didcomm"]
    build_step = next(step for step in build["steps"] if step.get("id") == "build")
    assert build_step["with"]["file"] == "openbao/didcomm-authcrypt/Dockerfile"
    assert "push-by-digest=true" in build_step["with"]["outputs"]
    assert any("actions/attest-build-provenance" in step.get("uses", "")
               for step in build["steps"])
    assert any('cosign sign --yes "$OPENBAO_DIDCOMM_IMAGE@$DIGEST"'
               in step.get("run", "") for step in build["steps"])

    assert "build-openbao-didcomm" in jobs["record-digests"]["needs"]
    recorded = next(step["run"] for step in jobs["record-digests"]["steps"]
                    if step.get("name") == "Persist the exact digest checkpoint")
    assert '--digest "openbao_didcomm=$OPENBAO_DIDCOMM_DIGEST"' in recorded
    gate = jobs["didcomm-plugin-image-qualification"]
    assert set(gate["needs"]) == {
        "resolve-transaction", "build-openbao-didcomm", "build-operator-catalog", "test-operator-catalog",
    }
    steps = gate["steps"]
    assert "PRIVATE_FORKS_READ_TOKEN" not in str(steps)
    assert not any("cargo build" in step.get("run", "") for step in steps)
    downloaded = {step.get("with", {}).get("name") for step in steps}
    assert {
        "operator-catalog-amd64-${{ github.run_id }}",
        "operator-installer-provenance-amd64-${{ github.run_id }}",
    } <= downloaded
    names = [step.get("name") for step in steps]
    verify = names.index("Authenticate the original release operator before OpenBao qualification")
    assert verify < names.index("Verify and exercise the exact published OpenBao DIDComm image")
    check = steps[verify]["run"]
    assert 'workflow=".github/workflows/cd.yml"' in check
    assert 'run_id=int(os.environ["GITHUB_RUN_ID"])' in check
    assert 'run_attempt=1' in check
    assert check.index("verify_subject(") < check.index('--build-identity')
    assert "MARTY_DEPLOY_BIN_SHA256" in check
    probe = next(step["run"] for step in steps
                 if step.get("name") == "Verify and exercise the exact published OpenBao DIDComm image")
    for required in (
        'gh attestation verify "oci://$image"',
        'export MARTY_OPENBAO_PROBE_IMAGE="$image"',
        "probe_didcomm_issuance_token.py",
        "probe_didcomm_openbao_ha.py",
        "probe_selfhost_openbao_raft_bootstrap.py",
    ):
        assert required in probe
    assert "didcomm-plugin-image-qualification" in jobs["qualify-release"]["needs"]
    assert '--gate "didcomm_plugin=$GITHUB_RUN_ID:$didcomm_digest"' in workflow
    publication = jobs["publish-manifest"]
    assert "build-openbao-didcomm" in publication["needs"]
    assert '--role openbao_didcomm --digest "$DIGEST"' in workflow
    assert 'uri: "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm"' in workflow
    assert "marty-ui-openbao-didcomm-sbom.cdx.json" in workflow


def test_release_publication_needs_qualified_artifacts_without_manual_review() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    publication = jobs["publish-manifest"]
    requirement = json.loads(_text("deploy-config/github-release-environments.json"))[
        "environments"
    ]["stack-release"]

    assert "notify-release-approval" not in jobs
    assert publication["environment"] == "stack-release"
    assert "qualify-release" in publication["needs"]
    assert requirement["require_reviewers"] is False
    assert requirement["require_branch_policy"] is True
    assert requirement["prevent_admin_bypass"] is True


def test_public_builds_do_not_checkout_sibling_sources() -> None:
    workflow = _text(".github/workflows/cd.yml")
    dockerfiles = "\n".join(
        _text(path)
        for path in (
            "docker/ui.Dockerfile",
            "services/Dockerfile",
            "services/Dockerfile.migrations",
        )
    )

    assert "context: .." not in workflow
    assert "COPY ../" not in dockerfiles
    assert "marty-migration-bootstrap" in dockerfiles
    assert "COPY ../" not in dockerfiles
    assert "pip install" not in _text("services/Dockerfile.migrations")
    assert "marty_common" not in dockerfiles


def test_stack_release_creates_the_annotated_tag_only_after_digest_qualification() -> (
    None
):
    workflow = _text(".github/workflows/cd.yml")

    assert "Require the exact claimed protected-main source" in workflow
    assert "+refs/heads/main:refs/remotes/origin/main" in workflow
    assert "Wait for the exact operator tag handoff" in workflow
    operator = _text("scripts/push_promoted_release_tag.py")
    handoff = _text("scripts/release_tag_handoff.py")
    native = _text("scripts/release_git_atomic.py")
    helper = operator + handoff + native
    # Native atomic transport remains available for the real negative probe
    # and historical replay. The new positive path promises tag absence only.
    assert '"atomic", "report-status", "side-band-64k"' in native
    assert '"old_oid"' in native and '"new_oid"' in native
    assert "marty.native-git-atomic-transaction/v1" in native
    assert "marty.release-tag-operator-observations/v3" in operator
    assert 'TAG_HANDOFF_CONTRACT = "marty.create-only-annotated-tag/v1"' in handoff
    assert 'TAG_RESULT_SCHEMA = "marty.release-tag-handoff-result/v2"' in handoff
    assert 'TAG_ADMISSION_SCHEMA = "marty.release-tag-admission/v2"' in handoff
    assert 'REF_CREATION_SCOPE = "absent_tag_only"' in handoff
    assert 'MAIN_CHECK_SCOPE = "before_after_observation"' in handoff
    assert '"tag_alone_authorizes_publication": False' in operator
    assert 'SCHEMA = "elevenid.stable-publication-checkpoint/v2"' in _text("scripts/stable_publication_checkpoint.py")
    policy = json.loads(_text("release/stable-publication-policy.json"))
    assert policy["schema"] == "elevenid.stable-publication-policy/v4"
    assert policy["source_authority_policy"] == "marty.immutable-source-authority/v1"
    assert policy["tag_handoff_contract"] == "marty.create-only-annotated-tag/v1"

    capability = operator.split("def qualify_capability(", 1)[1].split("\ndef verify_crypto(", 1)[0]
    assert "marty.release-tag-capability/v5" in capability
    assert '"negative_probe_scope": "stale_or_policy_refusal_only"' in capability
    assert capability.count("native.exchange(") == 1
    assert 'f"capability-negative-{run_id}-1"' in capability
    assert '"confirmed_stale_main_refusal", "confirmed_main_policy_refusal"' in capability
    assert capability.index("negative = native.exchange(") < capability.index("intent_reservation = github.create_tag_ref(")
    assert capability.index("intent_reservation = github.create_tag_ref(") < capability.index("positive = github.create_tag_ref(")
    assert '"positive_ref_creation": positive' in capability
    assert "positive_transaction" not in capability

    production = operator.split("def create_qualified_tag(", 1)[1].split("\ndef main(", 1)[0]
    first_write = production.index("intent_object = create_tag_object(")
    # Exact source, original claim/CD, review, signatures, immutable bytes,
    # promoted digests, protection and deadline gates precede BOTH tag objects.
    for gate in (
        "require_capability_main_protection(inspection, repository=github.repository)",
        "request = load_checkpoint(checkpoint)", 'request["repository"] == github.repository',
        'request["run_id"] == cd_run', 'request["source_sha"] == source',
        'request["claim_run_id"] == claim_run', 'request["protected_main_commit"] == source',
        'required_state="promoted"', "authority = gate_authority(", "require_review_only_history(",
        'claim.get("conclusion") == "success"', 'required_state="claimed"',
        'seed["transaction_id"] == transaction["transaction_id"]', "verify_crypto(",
        "promoted_digests(", 'git/ref/tags/{intent_tag}', 'releases/tags/{request[\'tag\']}',
        "github.artifact(cd_run, artifact_name, source) == artifact", "waiting_run(github, cd_run, source)",
        "handoff.candidate_main(github, source, main)", "handoff.remaining(github.deadline)",
    ):
        assert production.index(gate) < first_write, gate
    assert production.count("load_checkpoint(checkpoint)") == 2
    assert "native.exchange(" not in production
    assert production.count("github.create_tag_ref(") == 2
    owner_write = production.index("intent_reservation = github.create_tag_ref(intent_tag,")
    production_object = production.index("tag_object = create_tag_object(")
    production_write = production.index('reservation = github.create_tag_ref(request["tag"],')
    owner_reads = [match.start() for match in re.finditer(re.escape("read_exact_tag(github, intent_tag,"), production)]
    assert len(owner_reads) == 3
    assert first_write < owner_write < owner_reads[0] < production_object < owner_reads[1] < production_write < owner_reads[2]
    assert production_write < production.index('read_exact_tag(github, request["tag"],')
    source_reads = [match.start() for match in re.finditer(re.escape("handoff.candidate_main(github, source, main)"), production)]
    assert len(source_reads) == 6
    assert source_reads[0] < source_reads[1] < first_write < source_reads[2] < owner_write
    assert owner_reads[0] < source_reads[3] < production_object < source_reads[4] < production_write < source_reads[5]
    assert production_write < production.index("main_after = handoff.candidate_main(github, source, main)")
    assert production_write < production.index("final_run, final_source, final_inspection = inspect_repository(")
    for field in ('"intent_tag"', '"intent_object_sha"', '"intent_ref_creation"', '"tag_ref_creation"'):
        assert field in production
    assert "A retained original operator already owns this release version" in production
    assert "Intent-Ref: refs/tags/" in handoff and "Intent-Object:" in handoff
    assert "owned_intent(github, request, request_sha, artifact, operator_run)" in handoff
    assert "h.owned_intent(" in _text("scripts/stable_publication.py")

    assert "updateRefs" not in helper
    assert '"--atomic"' not in helper
    assert "git push" not in workflow
    assert workflow.index("stack-release-qualified-") < workflow.index(
        "Wait for the exact operator tag handoff"
    )


def test_workflow_changing_source_tag_uses_authenticated_operator_handoff() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    assert "STACK_RELEASE_TAG_TOKEN" not in _text(".github/workflows/cd.yml")

    publisher = jobs["publish-manifest"]
    checkout = next(
        step for step in publisher["steps"]
        if step.get("uses", "").startswith("actions/checkout@")
    )
    assert checkout["with"]["persist-credentials"] is False
    tag_step = next(
        step for step in publisher["steps"]
        if step.get("name") == "Wait for the exact operator tag handoff"
    )
    assert tag_step["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert "--artifact-id" in tag_step["run"]
    assert "--artifact-digest" in tag_step["run"]
    assert "release_tag_handoff.py wait" in tag_step["run"]
    assert '--dispatch-receipt "$RUNNER_TEMP/stable-tag-dispatch.json"' in tag_step["run"]
    dispatch_receipt = next(
        step for step in publisher["steps"]
        if step.get("with", {}).get("path") == "${{ runner.temp }}/stable-tag-dispatch.json"
    )
    assert dispatch_receipt["uses"].startswith("actions/upload-artifact@")
    assert dispatch_receipt["with"]["if-no-files-found"] == "error"
    assert "gh release create" not in tag_step["run"]
    helper = _text("scripts/push_promoted_release_tag.py")
    assert "setup-git" not in helper
    assert '"--atomic"' not in helper
    assert "secrets.STACK_RELEASE_TAG_TOKEN" not in _text(".github/workflows/release-tag-handoff.yml")


def test_bounded_publication_rejects_later_attempt_and_resume_before_builds() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]
    first = jobs["resolve-transaction"]["steps"][0]
    assert first["name"] == "Require a fresh bounded original release attempt"
    assert 'test "$GITHUB_RUN_ATTEMPT" = 1' in first["run"]
    assert 'test "$GITHUB_EVENT_NAME" = workflow_dispatch' in first["run"]
    assert 'test "$GITHUB_REF" = refs/heads/main' in first["run"]
    assert '[ -n "$RESUME_RUN_ID" ] || [ -n "$RESUME_ARTIFACT" ]' in first["run"]
    assert "exit 1" in first["run"]
    assert jobs["official-gate-evidence"]["timeout-minutes"] == 30
    assert jobs["publish-manifest"]["timeout-minutes"] == 90


@pytest.mark.parametrize(
    "changes, expected",
    [
        ({}, 0),
        ({"PUBLICATION_CONTRACT": "v2"}, 0),
        ({"PUBLISH_CLOUDFLARE_ADDON": "true"}, 0),
        ({"GITHUB_REPOSITORY": "ElevenID/application", "PUBLICATION_CONTRACT": "v2"}, 0),
        ({"GITHUB_REPOSITORY": "ElevenID/application"}, 1),
        ({"GITHUB_REPOSITORY": "ElevenID/application", "PUBLICATION_CONTRACT": "v2",
          "PUBLISH_CLOUDFLARE_ADDON": "true"}, 1),
        ({"GITHUB_REPOSITORY": "ThirdParty/application", "PUBLICATION_CONTRACT": "v2"}, 1),
        ({"GITHUB_REPOSITORY_ID": "1"}, 1),
        ({"GITHUB_REF_PROTECTED": "false"}, 1),
        ({"GITHUB_WORKFLOW_REF": "ElevenID/marty-ui/.github/workflows/other.yml@refs/heads/main"}, 1),
        ({"GITHUB_EVENT_NAME": "push"}, 1),
        ({"GITHUB_REF": "refs/heads/topic"}, 1),
        ({"GITHUB_RUN_ATTEMPT": "2"}, 1),
        ({"RESUME_RUN_ID": "1234"}, 1),
        ({"RESUME_ARTIFACT": "prior-run"}, 1),
        ({"PUBLICATION_CONTRACT": "v3"}, 1),
    ],
)
def test_stable_publication_requires_retained_repository_and_exact_workflow(
    changes: dict[str, str], expected: int
) -> None:
    if not shutil.which("bash"):
        pytest.skip("stable dispatch check requires Bash")
    guard = yaml.safe_load(_text(".github/workflows/cd.yml"))["jobs"]["resolve-transaction"]["steps"][0]
    env = {
        "GITHUB_REPOSITORY": "ElevenID/marty-ui",
        "GITHUB_REPOSITORY_ID": "1140864197",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_REF_PROTECTED": "true",
        "GITHUB_RUN_ATTEMPT": "1",
        "PUBLICATION_CONTRACT": "v1",
        "PUBLISH_CLOUDFLARE_ADDON": "false",
        "RESUME_RUN_ID": "",
        "RESUME_ARTIFACT": "",
    }
    env.update(changes)
    env.setdefault(
        "GITHUB_WORKFLOW_REF", f"{env['GITHUB_REPOSITORY']}/.github/workflows/cd.yml@refs/heads/main"
    )
    result = subprocess.run(["bash", "-c", guard["run"]], env={**os.environ, **env}, capture_output=True)
    assert result.returncode == expected, result.stderr.decode()


def test_stack_tag_requires_exact_main_gate_evidence() -> None:
    workflow = _text(".github/workflows/cd.yml")
    prepare = _text(".github/workflows/prepare-stack-tag.yml")
    ci = _text(".github/workflows/ci.yml")
    policy = json.loads(_text(".github/stack-tag-policy.json"))

    assert policy["schema"] == "elevenid.stack-tag-preparation/v1"
    assert policy["required_workflows"] == [
        {"path": ".github/workflows/ci.yml", "event": "merge_group"},
        {
            "path": ".github/workflows/open-source-policy.yml",
            "event": "merge_group",
        },
        {
            "path": ".github/workflows/organization-quality.yml",
            "event": "merge_group",
        },
        {"path": ".github/workflows/codeql-rust.yml", "event": "merge_group"},
        {"path": ".github/workflows/codeql-actions.yml", "event": "merge_group"},
    ]
    assert policy["required_full_qualification"] == {
        "path": ".github/workflows/ci.yml",
        "events": ["schedule", "workflow_dispatch", "merge_group"],
    }
    # Protected CI reuse requires the exact selected original merge group.
    # Manual and scheduled full qualification remain available.
    assert "MARTY_CANVAS_FULL_QUALIFICATION" not in ci
    events = yaml.safe_load(ci)["on"] if "on" in yaml.safe_load(ci) else yaml.safe_load(ci)[True]
    assert set(policy["required_full_qualification"]["events"]) <= events.keys()
    assert "scripts/stack_tag_gate.py prepare" in prepare
    assert "git ls-remote --tags" in prepare
    assert "git tag -a" not in prepare
    assert "git bundle create" not in prepare
    assert "scripts/check_release_absent.py" in prepare
    assert "scripts/release_transaction.py claim" in prepare
    assert "stack-release-claim-${{ inputs.tag }}" in prepare
    assert "release-transaction.json" in prepare
    assert "git push origin" not in prepare
    assert "gh workflow run cd.yml" not in prepare
    assert "scripts/release_transaction.py validate" in workflow
    assert "stack-release-claim-v" in workflow
    assert "actions: read" in workflow


def test_stack_tag_and_release_require_the_reviewed_eligibility_lock() -> None:
    workflow = _text(".github/workflows/cd.yml")
    prepare = _text(".github/workflows/prepare-stack-tag.yml")
    lock = json.loads(_text("release/stack-lock.json"))
    example_lock = json.loads(_text("release/stack-lock.example.json"))

    assert lock["release_state"] == "eligible"
    assert example_lock["release_state"] == "hold"
    assert "scripts/stack_tag_gate.py prepare" in prepare
    assert "--repository ." in prepare
    assert "scripts/release_transaction.py claim" in prepare
    assert "scripts/release_transaction.py validate" in workflow
    assert "--stack-lock release/stack-lock.json" in workflow
    assert workflow.index("scripts/release_transaction.py validate") < workflow.index(
        "scripts/build_stack_manifest.py"
    )


def test_rust_migration_image_has_no_python_runtime_or_wheels() -> None:
    service = _text("services/Dockerfile")
    migrations = _text("services/Dockerfile.migrations")

    assert "FROM ubuntu:26.04" in migrations
    assert "marty-migration-bootstrap" in migrations
    assert "marty-notification" in migrations
    assert "COPY services /app/services" not in migrations
    assert "RUN python" not in migrations
    assert "pip install" not in migrations
    assert "MARTY_RS_WHEEL" not in service
    assert "python" not in service.split("FROM ubuntu:26.04", maxsplit=1)[1]

    lock = json.loads(_text("release/stack-lock.json"))
    components = {component["name"]: component for component in lock["components"]}
    for name in (
        "marty-core-python",
        "marty-verification-python",
        "marty-iso18013-python",
    ):
        assert components[name]["version"] == CORE_VERSION
        assert components[name]["commit"] == CORE_REVISION
        assert components[name]["artifacts"][0]["uri"].startswith(
            CORE_RELEASE_URI + CORE_WHEEL_PREFIXES[name] + "-" + CORE_VERSION + "-"
        )


def test_release_images_reject_commerce_markers() -> None:
    workflow = _text(".github/workflows/cd.yml")

    assert "Reject commerce configuration" in workflow
    assert "square|subscription|product[_-]?catalog|billing" in workflow


@pytest.mark.skipif(shutil.which("jq") is None, reason="jq runs in the Ubuntu release workflow")
def test_generic_release_provenance_only_omits_exact_dedicated_archives() -> None:
    root = Path(__file__).parents[1]
    lock = json.loads((root / "release" / "stack-lock.json").read_text(encoding="utf-8"))
    jobs = yaml.safe_load((root / ".github" / "workflows" / "cd.yml").read_text(encoding="utf-8"))["jobs"]
    step = next(step for step in jobs["validate-stack"]["steps"] if step.get("name") == "Verify release artifact provenance")
    selector = re.search(r"jq -r '([^']+)'", step["run"]).group(1)

    def selected_uris() -> set[str]:
        output = subprocess.check_output(["jq", "-r", selector], input=json.dumps(lock), text=True)
        return {line.split("\t")[1] for line in output.splitlines()}

    dedicated_names = {"marty-api-core", "marty-cli", "marty-integration-tests"}
    dedicated = [component for component in lock["components"] if component["name"] in dedicated_names]
    residual = {
        artifact["uri"]
        for component in lock["components"]
        if component["name"] not in dedicated_names
        for artifact in component["artifacts"]
        if artifact["type"] != "oci"
    }
    assert len(dedicated) == 3
    assert selected_uris() == residual

    # If the singleton becomes ambiguous, preserve generic verification.
    for component in dedicated:
        original = component["artifacts"][0]
        extra = {**original, "uri": original["uri"] + ".additional"}
        component["artifacts"].append(extra)
        assert selected_uris() == residual | {original["uri"], extra["uri"]}
        component["artifacts"].pop()
        original["type"] = "other"
        assert selected_uris() == residual | {original["uri"]}
        original["type"] = "release" if component["name"] == "marty-integration-tests" else "npm"


def test_managed_auth_operator_build_is_a_draft_only_preparation() -> None:
    workflow = _text(".github/workflows/installer-managed-auth-operator.yml")
    document = yaml.safe_load(workflow)
    assert set(document[True]) == {"workflow_dispatch"}
    assert document["permissions"] == {}
    assert set(document["jobs"]) == {"prepare"}
    job = document["jobs"]["prepare"]
    assert "github.ref == 'refs/heads/main' && github.ref_protected" in job["if"]
    assert "github.run_attempt == 1" in job["if"]
    assert "environment" not in job
    assert job["permissions"] == {"contents": "read", "pull-requests": "read"}
    steps = job["steps"]
    steps_by_name = {step["name"]: step for step in steps if "name" in step}
    assert 'pulls/2253' in steps_by_name["Bind the reviewed draft"]["run"]
    assert "and .draft" in steps_by_name["Bind the reviewed draft"]["run"]
    draft_checkout = next(step for step in steps if step.get("with", {}).get("path") == "candidate")
    check = steps_by_name["Authorize private fork access"]
    fetch = steps_by_name["Fetch protected workspace dependencies"]
    compile_step = steps_by_name["Build and test the draft Linux operator"]
    assert steps.index(check) < steps.index(fetch) < steps.index(draft_checkout) < steps.index(compile_step)
    assert check["if"] == fetch["if"]
    assert "env" not in check
    assert draft_checkout["with"]["ref"] == "${{ inputs.source_sha }}"
    assert draft_checkout["with"]["persist-credentials"] is False
    assert "env" not in compile_step
    assert "qualify-installer-compose-model.sh" in compile_step["run"]
    assert 'MARTY_DEPLOY_RELEASE_TAG="qualification-$CANDIDATE_SHA"' in compile_step["run"]
    assert "elevenid.managed-auth-operator-build/v1" in compile_step["run"]
    with pytest.raises(stack_tag_gate.StackTagGateError):
        stack_tag_gate.classify_release_tag("qualification-" + "a" * 40)
    receipt_dir = "managed-auth-operator-receipt"
    receipt_name = "managed-auth-operator-build.json"
    assert f'receipt_dir="$RUNNER_TEMP/{receipt_dir}"' in compile_step["run"]
    assert 'umask 077' in compile_step["run"]
    assert 'mkdir -m 700 "$receipt_dir"' in compile_step["run"]
    assert f'> "$receipt_dir/{receipt_name}"' in compile_step["run"]
    seal_step = steps_by_name["Seal the tested operator to the approved qualification receiver"]
    assert f'--receipt-file "$RUNNER_TEMP/{receipt_dir}/{receipt_name}"' in seal_step["run"]
    assert steps[-1]["with"]["path"] == f"${{{{ runner.temp }}}}/{receipt_dir}/{receipt_name}"
