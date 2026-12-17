"""Require unqualified installer inputs before stack publication, without granting acceptance."""

from pathlib import Path

import yaml
import pytest

ROOT = Path(__file__).parents[1]
WORKFLOW = ROOT / ".github/workflows/cd.yml"


def workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_official_dispatch_requires_selfhost_inputs_without_optional_bypass() -> None:
    value = workflow()
    dispatch = value.get("on", value.get(True))["workflow_dispatch"]["inputs"]
    assert "prepare_selfhost_lock" not in dispatch
    assert dispatch["selfhost_public_profile"]["type"] == "choice"
    assert dispatch["selfhost_public_profile"]["default"] == "tester"
    assert dispatch["selfhost_public_profile"]["options"] == ["tester", "full"]
    assert dispatch["selfhost_external_images_json"]["required"] is True
    jobs = value["jobs"]
    for job_name in ("build-selfhost-lock-roles", "prepare-selfhost-image-lock"):
        assert "if" not in jobs[job_name]
        assert jobs[job_name]["runs-on"] == "ubuntu-26.04"
    assert "qualify-release" in jobs["build-selfhost-lock-roles"]["needs"]
    assert "qualify-release" in jobs["prepare-selfhost-image-lock"]["needs"]
    assert jobs["publish-manifest"]["needs"] == [
        "resolve-transaction", "validate-stack", "build-ui",
        "build-services", "build-migrations", "build-openbao-didcomm", "build-keycloak",
        "qualify-release", "build-operator-catalog", "prepare-official-candidate", "prepare-installer-inputs",
        "publish-cloudflare-addon",
    ]


def test_stable_image_source_labels_use_the_validated_transaction() -> None:
    jobs = workflow()["jobs"]
    resolver = jobs["resolve-transaction"]
    assert resolver["outputs"]["repository"] == "${{ steps.identity.outputs.repository }}"
    run = next(step["run"] for step in resolver["steps"] if step.get("id") == "identity")
    validation = run.index("python scripts/release_transaction.py validate")
    repository = run.index('echo "repository=$(jq -er .repository release-transaction.json)"')
    assert validation < repository

    expected = {
        "build-ui": ["docker/ui.Dockerfile"],
        "build-services": [
            "services/Dockerfile",
            "${{ steps.protected-service-build-input.outputs.file || steps.service-build-input.outputs.file }}",
        ],
        "build-migrations": ["services/Dockerfile.migrations", "${{ steps.migration-build-input.outputs.file }}"],
        "build-selfhost-lock-roles": ["docker/ui.Dockerfile"],
    }
    repository_arg = "APPLICATION_SOURCE_REPOSITORY=" + "${{ needs.resolve-transaction.outputs.repository }}"
    for job, recipes in expected.items():
        assert "resolve-transaction" in jobs[job]["needs"]
        builds = [step["with"] for step in jobs[job]["steps"]
                  if step.get("uses", "").startswith("docker/build-push-action@")]
        assert [step["file"] for step in builds] == recipes
        for step in builds:
            assert repository_arg in step["build-args"].splitlines()


@pytest.mark.parametrize(("name", "image"), [("services", "SERVICES_IMAGE"), ("migrations", "MIGRATIONS_IMAGE")])
def test_stable_release_builds_and_authenticates_each_image_independently(name: str, image: str) -> None:
    jobs = workflow()["jobs"]
    job_name = "build-" + name
    producer = jobs[job_name]
    output_name = name + "_digest"
    assert producer["needs"] == ["validate-stack", "resolve-transaction"]
    assert producer["outputs"] == {output_name: "${{ steps.digests.outputs." + output_name + " }}"}
    recorded = "needs.resolve-transaction.outputs." + output_name
    fresh_condition = recorded + " == ''"
    resume_condition = recorded + " != ''"
    steps = producer["steps"]
    build = next(step for step in steps if step.get("id") == name)
    attest = next(step for step in steps if step.get("uses", "").startswith("actions/attest-build-provenance@"))
    sign = next(step for step in steps if "cosign sign" in step.get("run", ""))
    resume = next(step for step in steps if "gh attestation verify" in step.get("run", ""))
    bind = next(step for step in steps if step.get("id") == "digests")
    assert attest["if"] == sign["if"] == fresh_condition
    assert resume["if"] == resume_condition
    assert build["with"]["platforms"] == "linux/amd64"
    built_digest = "steps." + name + ".outputs.digest"
    input_id = "service-build-input" if name == "services" else "migration-build-input"
    prepare = next(step for step in steps if step.get("id") == input_id)
    reuse = next(step for step in steps if step.get("id") == name + "-reused")
    assert prepare["if"] == fresh_condition
    if name == "migrations":
        assert "--component migrations" in prepare["run"]
    donor = f"steps.{input_id}.outputs.donor"
    if name == "services":
        protected_donor = "steps.protected-service-build-input.outputs.donor"
        protected = next(step for step in steps if step.get("id") == "protected-service-build-input")
        assert protected["if"] == fresh_condition + f" && {donor} == '' && vars.PRIVATE_FORKS_ENABLED == 'true'"
        assert build["if"] == fresh_condition + f" && {donor} == '' && {protected_donor} == ''"
        assert reuse["if"] == fresh_condition + f" && ({donor} != '' || {protected_donor} != '')"
        assert steps.index(prepare) < steps.index(protected) < steps.index(build)
    else:
        assert build["if"] == fresh_condition + f" && {donor} == ''"
        assert reuse["if"] == fresh_condition + f" && {donor} != ''"
    assert reuse["uses"] == build["uses"]
    for field in ("platforms", "outputs", "provenance", "sbom"):
        assert reuse["with"][field] == build["with"][field]
    assert "PRIVATE_FORKS_READ_TOKEN" not in reuse.get("env", {})
    assert not {"secrets", "secret-envs", "secret-files", "cache-from", "cache-to"} & reuse["with"].keys()
    assert steps.index(prepare) < steps.index(build) < steps.index(reuse) < steps.index(bind)
    built_digest = f"steps.{name}-reused.outputs.digest || " + built_digest
    assert attest["with"]["subject-name"] == "${{ env." + image + " }}"
    assert attest["with"]["subject-digest"] == producer["outputs"][output_name]
    assert bind["env"]["RECORDED_DIGEST"] == "${{ " + recorded + " }}"
    assert bind["env"]["BUILT_DIGEST"] == "${{ " + built_digest + " }}"
    assert steps.index(build) < steps.index(bind) < steps.index(attest) < steps.index(sign)
    assert f'"${image}@$DIGEST"' in sign["run"]
    assert f'"oci://${image}@$DIGEST"' in resume["run"]
    assert '--source-digest "$SOURCE_SHA"' in resume["run"]
    aggregate = jobs["record-digests"]
    assert job_name in aggregate["needs"]
    assert "${{ needs." + job_name + ".outputs." + output_name + " }}" in str(aggregate["steps"])
    start = jobs["prepare-official-candidate"]
    assert "record-digests" in start["needs"]
    assert job_name in jobs["publish-manifest"]["needs"]
    assert f"needs.{job_name}.result == 'success'" in jobs["publish-manifest"]["if"]


def test_new_roles_are_digest_only_signed_and_not_promoted() -> None:
    jobs = workflow()["jobs"]
    build = jobs["build-selfhost-lock-roles"]
    steps = build["steps"]
    preflight = next(index for index, step in enumerate(steps)
                     if step.get("name") == "Reject incomplete independent image inputs before building")
    first_build = next(index for index, step in enumerate(steps)
                       if step.get("uses", "").startswith("docker/build-push-action@"))
    assert preflight < first_build
    assert "to_entries | map(select" in steps[preflight]["run"]
    images = [step for step in steps if step.get("uses", "").startswith("docker/build-push-action@")]
    assert len(images) == 1
    assert {step["with"]["file"] for step in images} == {
        "docker/ui.Dockerfile",
    }
    for step in images:
        assert "push-by-digest=true" in step["with"]["outputs"]
        assert ":${{" not in step["with"]["outputs"]
        assert step["with"]["provenance"] == "mode=max"
        assert step["with"]["sbom"] is True
    ui = next(step for step in images if step["with"]["file"] == "docker/ui.Dockerfile")
    assert ui["with"]["target"] == "selfhost"
    assert "UI_VARIANT=selfhost" in ui["with"]["build-args"]
    assert "SELFHOST_PUBLIC_PROFILE=${{ inputs.selfhost_public_profile }}" in ui["with"]["build-args"]
    assert "NGINX_CONFIG=nginx.spa.conf" in ui["with"]["build-args"]
    assert len([step for step in steps if step.get("uses", "").startswith(
        "actions/attest-build-provenance@")]) == 1
    assert any("cosign sign" in step.get("run", "") for step in steps)
    assert all("imagetools create" not in step.get("run", "") for step in steps)


def test_selfhost_inputs_fail_before_expensive_release_builds() -> None:
    jobs = workflow()["jobs"]
    steps = jobs["validate-stack"]["steps"]
    preflight = next(index for index, step in enumerate(steps)
                     if step.get("name") == "Reject invalid self-host image inputs before release builds")
    provenance = next(index for index, step in enumerate(steps)
                      if step.get("name") == "Verify release artifact provenance")
    assert preflight < provenance
    assert "if" not in steps[preflight]
    assert "PyYAML==6.0.3" in steps[preflight]["run"]
    assert "scripts/check_selfhost_external_images.py" in steps[preflight]["run"]
    assert "docker compose --profile '*'" in steps[preflight]["run"]
    assert "--base-compose docker-compose.selfhost.prod.yml" in steps[preflight]["run"]
    assert "--override-compose docker-compose.selfhost.bundle.override.yml" in steps[preflight]["run"]
    for job_name in ("build-ui", "build-services", "build-migrations", "build-openbao-didcomm",
                     "build-selfhost-lock-roles"):
        assert "validate-stack" in jobs[job_name]["needs"] or (
            job_name == "build-selfhost-lock-roles" and "qualify-release" in jobs[job_name]["needs"]
        )


def test_lock_staging_checks_exact_source_provenance_and_full_profile_closure() -> None:
    jobs = workflow()["jobs"]
    preparation = jobs["prepare-selfhost-image-lock"]
    source = "\n".join(step.get("run", "") for step in preparation["steps"])
    assert "git rev-parse 'HEAD^{commit}'" in source
    assert "refs/remotes/origin/main" in source
    assert "scripts/release_transaction.py validate" in source
    assert "scripts/release_transaction.py validate --require-qualified" in source
    assert ".gates | length" not in source
    assert "docker compose --profile '*'" in source
    assert "scripts/build_selfhost_image_lock.py" in source
    assert "--source-repo ." in source
    assert "gh attestation verify" in source
    assert '.images.openbao_didcomm | .uri + "@" + .digest' in source
    assert "--source-digest \"$SOURCE_SHA\"" in source
    assert "docker logout ghcr.io" in source
    assert "docker pull \"$image\"" in source
    assert '.services[], .openbao_didcomm_image' in source
    assert "selfhost-lock-preparation-unqualified-" in str(preparation)
    assert "retention-days: 30" in WORKFLOW.read_text(encoding="utf-8")
    assert "selfhost-lock-preparation-unqualified-" not in str(jobs["publish-manifest"])


def test_prepared_consumer_is_separate_and_cannot_qualify_or_publish() -> None:
    jobs = workflow()["jobs"]
    consumer = jobs["preflight-selfhost-prepared-consumer"]
    assert "if" not in consumer
    assert consumer["needs"] == ["prepare-selfhost-image-lock"]
    assert "preflight-selfhost-prepared-consumer" in jobs["prepare-installer-inputs"]["needs"]
    assert "prepare-installer-inputs" in jobs["publish-manifest"]["needs"]
    source = "\n".join(step.get("run", "") for step in consumer["steps"])
    assert "scripts/check_prepared_selfhost_consumer.py" in source
    assert "prepared/prepared-selfhost-bundle.zip" in source
    assert "--source-checkout \"$GITHUB_WORKSPACE\"" in source
    assert 'DOCKER_CONFIG="$RUNNER_TEMP/selfhost-anonymous-docker-config"' in source
    assert "scripts/check_selfhost_locked_image_platform.py" in source
    assert "--image-lock prepared/prepared-selfhost-images.json" in source
    assert "--output \"$RUNNER_TEMP/selfhost-image-platform-preflight.json\"" in source
    assert "docker compose --profile '*'" in source
    assert '--install-root "$RUNNER_TEMP/selfhost-consumer/selfhost-prepared"' in source
    assert '--state-root "$SELFHOST_STATE_DIR"' in source
    assert '--secret-root "$SELFHOST_SECRET_DIR"' in source
    assert 'export SELFHOST_STATE_DIR="$RUNNER_TEMP/selfhost-consumer-state"' in source
    assert 'export SELFHOST_SECRET_DIR="$RUNNER_TEMP/selfhost-consumer-secrets"' in source
    assert "scripts/release_transaction.py validate" in source
    assert '--stack-lock release/stack-lock.json' in source
    assert '--source-sha "$GITHUB_SHA"' in source
    assert "scripts/release_transaction.py validate --require-qualified" in source
    assert ".gates | length" not in source
    assert "docker compose up" not in source


def test_rust_only_release_rejects_retired_issuance_image_inputs() -> None:
    value = workflow()
    assert "infrastructure images" in value.get("on", value.get(True))[
        "workflow_dispatch"
    ]["inputs"]["selfhost_external_images_json"]["description"]
    steps = value["jobs"]["validate-stack"]["steps"]
    retired = next(step for step in steps if step.get("name") ==
                   "Reject retired Credentials image from the Rust-only stack")
    assert '.name == "marty-credentials-issuance"' in retired["run"]
    assert '.type == "oci"' in retired["run"]
    assert retired["run"].count("length == 0") == 2

    for job_name in ("build-selfhost-lock-roles", "prepare-selfhost-image-lock"):
        preflight = next(step for step in value["jobs"][job_name]["steps"]
                         if "EXTERNAL_IMAGES_JSON" in step.get("env", {}))
        source = preflight["run"]
        assert '(has("issuance") | not)' in source
        assert '(has("issuance-migrations") | not)' in source
        assert 'export MARTY_ISSUANCE_IMAGE=' not in source
        assert 'one locked issuance image required' not in source


def test_wrapper_base_images_are_index_digest_pinned() -> None:
    source = (ROOT / "docker/cloudflared-wrapper.Dockerfile").read_text(encoding="utf-8")
    lines = [line for line in source.splitlines() if line.startswith("FROM ")]
    assert len(lines) == 2
    assert all("@sha256:" in line for line in lines)
    services_recipe = (ROOT / "services/Dockerfile").read_text(encoding="utf-8")
    ubuntu_base = next(line for line in services_recipe.splitlines() if line.startswith("FROM ubuntu:26.04@"))
    assert lines[-1].split()[1] == ubuntu_base.split()[1]
    ignore = ROOT / "docker/cloudflared-wrapper.Dockerfile.dockerignore"
    assert ignore.read_text(encoding="utf-8").splitlines() == ["**"]


def test_installer_inputs_are_a_mandatory_unqualified_build_dependency() -> None:
    jobs = workflow()["jobs"]
    preparation = jobs["prepare-installer-inputs"]
    assert "if" not in preparation
    assert set(preparation["needs"]) == {
        "resolve-transaction", "validate-stack", "qualify-release",
        "build-operator-catalog", "prepare-selfhost-image-lock",
        "preflight-selfhost-prepared-consumer", "verifier-differential",
    }
    assert "prepare-installer-inputs" in jobs["publish-manifest"]["needs"]
    assert preparation["permissions"] == {"contents": "read", "actions": "read"}
    steps = preparation["steps"]
    assert all("if" not in step for step in steps)
    assert "continue-on-error" not in preparation
    assert all("continue-on-error" not in step for step in steps)
    source = "\n".join(step.get("run", "") for step in steps)
    for required in (
        "scripts/release_transaction.py validate", ".tag == $tag",
        "scripts/check_prepared_selfhost_consumer.py", "--verify-archive-only",
        '"$SOURCE_SHA:$TAG"', "readelf -h", "readelf -l",
        "scripts/installer_release.py inventory", "docker compose --profile '*'",
        '--build-run-attempt "$GITHUB_RUN_ATTEMPT"',
        '--output "$output/installer-inventory.json"',
    ):
        assert required in source
    stage = next(step["run"] for step in steps if step.get("name") ==
                 "Produce exact unqualified installer input inventory")
    staged_copies = [line for line in stage.splitlines()
                    if line.startswith("cp ") and not line.startswith('cp "$inputs/')]
    assert len(staged_copies) == 5
    assert 'cp "$RUNNER_TEMP/installer-prepared/operator-product-inventory.json" "$output/"' in staged_copies
    for asset in ("install.sh", "marty-deploy-linux-amd64",
                  "prepared-selfhost-bundle.zip", "prepared-selfhost-images.json"):
        assert any(asset in line for line in staged_copies)
    assert 'cp "$inputs/"* "$output/"' in stage
    uploaded = steps[-1]["with"]
    assert uploaded["name"] == "installer-inputs-unqualified-${{ github.run_id }}-${{ github.run_attempt }}"
    assert uploaded["if-no-files-found"] == "error"
    assert "installer-inputs-unqualified" in str(jobs["publish-manifest"]["steps"])
    assert "verify-inputs" in str(jobs["publish-manifest"]["steps"])
    assert all(token not in source for token in (
        "gh release create", "gh release upload", "gh workflow run",
        "installer-admission.json", "installer-channel.json",
    ))


def test_all_installer_subjects_bind_current_attempt_before_operator_execution(monkeypatch) -> None:
    from scripts import verify_installer_provenance
    jobs = workflow()["jobs"]
    steps = jobs["prepare-installer-inputs"]["steps"]
    verify = next(step["run"] for step in steps if step.get("name") ==
                  "Verify exact source, transaction, and current-attempt producer proofs")
    embedded = verify.split("python - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    assert verify.index("verify_subject(subject") < verify.index('"$operator" --build-identity')
    verification_root = ROOT / ".synthetic-installer-verification"
    monkeypatch.setenv("RUNNER_TEMP", str(verification_root))
    monkeypatch.setenv("SOURCE_SHA", "a" * 40)
    monkeypatch.setenv("GITHUB_RUN_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "7")
    calls = []
    monkeypatch.setattr(verify_installer_provenance, "verify_subject",
                        lambda subject, bundle, **kwargs: calls.append((subject, bundle, kwargs)))
    exec(compile(embedded, "cd.yml installer verification", "exec"), {})
    assert {subject.name for subject, _, _ in calls} == {
        "marty-deploy-linux-amd64", "prepared-selfhost-bundle.zip",
        "prepared-selfhost-images.json", "prepared-selfhost-bundle.json",
        "prepared-selfhost-product-descriptor.json", "public-kms-jwk",
        "selfhost-public-kms-jwk.json", "operator-product-inventory.json",
    }
    assert len(calls) == 8
    product_proof = next((subject, bundle) for subject, bundle, _ in calls
                         if subject.name == "operator-product-inventory.json")
    assert product_proof == (
        verification_root / "installer-prepared/operator-product-inventory.json",
        verification_root / "installer-prepared-proof/installer-prepared.provenance.jsonl",
    )
    for _, _, policy in calls:
        assert policy == dict(gh=verification_root / "installer-gh/gh_2.103.2_linux_amd64/bin/gh",
                              workflow=".github/workflows/cd.yml", source_sha="a" * 40,
                              run_id=123, run_attempt=7)
    assert calls[-1][1].name == "selfhost-public-kms-jwk.slsa-bundle.json"
    def refuse_old_attempt(subject, bundle, **policy):
        # The offline verifier rejects an old certificate invocation even when
        # the source and run ID match. The workflow must propagate that error.
        assert policy["run_attempt"] == 7
        raise ValueError("certificate run attempt differs")
    monkeypatch.setattr(verify_installer_provenance, "verify_subject", refuse_old_attempt)
    with pytest.raises(ValueError, match="run attempt differs"):
        exec(compile(embedded, "cd.yml stale producer rejection", "exec"), {})
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "invalid")
    with pytest.raises(ValueError):
        exec(compile(embedded, "cd.yml invalid attempt rejection", "exec"), {})
    pinned = next(step["run"] for step in steps if step.get("name") ==
                  "Prepare the installer-pinned provenance verifier")
    assert "--max-filesize 15031001" in pinned
    assert "62ccf747115ddc61237efffdde66a3c8f70ba249433dc64f70801089b59c59c8" in pinned
    assert "sha256sum --check --strict" in pinned
    assert pinned.index("sha256sum --check --strict") < pinned.index("tar -xzf")


def test_offline_producer_bundles_do_not_change_existing_asset_artifacts() -> None:
    jobs = workflow()["jobs"]
    prepared = jobs["prepare-selfhost-image-lock"]
    attestation = next(step for step in prepared["steps"]
                       if step.get("id") == "installer_prepared_provenance")
    assert set(attestation["with"]["subject-path"].splitlines()) == {
        "prepared-selfhost-bundle.zip", "prepared-selfhost-images.json",
        "prepared-selfhost-bundle.json", "prepared-selfhost-product-descriptor.json",
        "operator-product-inventory.json",
    }
    for job, existing, separate, bundle in (
        (prepared, "selfhost-lock-preparation-unqualified-", "installer-prepared-provenance-",
         "installer-prepared.provenance.jsonl"),
        (jobs["build-operator-catalog"], "operator-catalog-", "operator-installer-provenance-",
         "marty-deploy-linux-${{ matrix.arch }}.provenance.jsonl"),
    ):
        uploads = [step["with"] for step in job["steps"]
                   if step.get("uses", "").startswith("actions/upload-artifact@")]
        original = next(upload for upload in uploads if upload["name"].startswith(existing))
        proof = next(upload for upload in uploads if upload["name"].startswith(separate))
        assert ".provenance.jsonl" not in original["path"]
        assert proof["path"] == bundle
        assert proof["if-no-files-found"] == "error"


def test_stable_packager_uses_the_platform_revision_without_private_source_access():
    job = workflow()["jobs"]["prepare-selfhost-image-lock"]
    checkout = next(step for step in job["steps"]
                    if step.get("name") == "Check out the qualified platform packager source")
    assert checkout["with"]["repository"] == "ElevenID/platform"
    assert checkout["with"]["ref"] == "${{ env.PLATFORM_PACKAGER_SOURCE }}"
    nightly = yaml.safe_load((ROOT / ".github/workflows/nightly-release.yml").read_text(encoding="utf-8"))
    assert job["env"]["PLATFORM_PACKAGER_SOURCE"] == nightly["env"]["PLATFORM_PACKAGER_SOURCE"]
    assert "PRIVATE_FORKS_READ_TOKEN" not in str(job)
    source = "\n".join(step.get("run", "") for step in job["steps"])
    assert "-p marty-selfhost-bundle --features product-integration" in source
    assert "--image-lock prepared-selfhost-images.json" in source
    assert '--compose-executable "$MARTY_SELFHOST_BUNDLE_TEST_COMPOSE"' in source
