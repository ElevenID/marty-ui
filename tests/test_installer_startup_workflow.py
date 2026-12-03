"""The workflow may sign observed startup without promoting incomplete evidence."""
import json
from pathlib import Path
import sys
import urllib.request

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/installer-acceptance.yml"


def workflow():
    return yaml.safe_load(WORKFLOW.read_text())


def steps():
    return workflow()["jobs"]["prepare-candidate-grant"]["steps"]


def named(name):
    return next(step for step in steps() if step.get("name") == name)


def python_block(step):
    return step["run"].split("python - <<'PY'\n", 1)[1].split("\nPY", 1)[0]


def test_startup_is_an_explicit_result_and_incomplete_execution_still_fails():
    value = workflow()
    trigger = value.get("on", value.get(True))["workflow_dispatch"]["inputs"]
    assert trigger["execute"]["default"] is False
    result = trigger["execution_result"]
    assert result["required"] is True and result["type"] == "choice"
    assert result["default"] == "incomplete-checkpoint"
    assert result["options"] == ["incomplete-checkpoint", "startup-observation", "functional-acceptance"]
    context = named("Authenticate the original nightly build and current acceptance invocation")
    assert "result == 'incomplete-checkpoint' or os.environ['EXECUTE'] == 'true'" in context["run"]
    refusal = named("Refuse incomplete execution as installed acceptance")
    assert refusal["if"] == "inputs.execute && inputs.execution_result == 'incomplete-checkpoint'"
    assert "exit 1" in refusal["run"]
    assert "continue-on-error" not in value["jobs"]["prepare-candidate-grant"]


@pytest.mark.parametrize("name", ["ElevenID/marty-ui", "ElevenID/application"])
@pytest.mark.parametrize("wrong_owner", [None, "build", "acceptance", "artifact", "context"])
def test_acceptance_context_reads_by_id_and_binds_run_repositories(tmp_path, monkeypatch, name, wrong_owner):
    repository = {"id": 1140864197, "full_name": name}
    main = {
        "head_sha": "a" * 40, "head_branch": "main", "event": "workflow_dispatch",
        "run_attempt": 1, "repository": repository, "head_repository": repository,
    }
    build = {**main, "id": 123, "path": ".github/workflows/nightly-release.yml",
             "status": "completed", "conclusion": "success"}
    acceptance = {**main, "id": 456, "path": ".github/workflows/installer-acceptance.yml",
                  "status": "in_progress", "conclusion": None}
    if wrong_owner == "build":
        build["repository"] = {**repository, "id": 1}
    if wrong_owner == "acceptance":
        acceptance["head_repository"] = {**repository, "id": 1}
    artifact = {"id": 789, "name": "nightly-publication-assets-123", "expired": False,
                "workflow_run": {"id": 123, "head_sha": "a" * 40, "head_branch": "main",
                                 "repository_id": 1140864197,
                                 "head_repository_id": 1 if wrong_owner == "artifact" else 1140864197}}
    api = "https://api.github.com"
    endpoint = f"{api}/repositories/1140864197"
    responses = {
        f"{endpoint}/actions/runs/123": build,
        f"{endpoint}/actions/runs/123/artifacts?per_page=100": {"total_count": 1, "artifacts": [artifact]},
        f"{endpoint}/actions/runs/456": acceptance,
        f"{api}/user/987": {"id": 987, "type": "User"},
    }

    def open_request(request, *, timeout):
        from io import BytesIO
        return BytesIO(json.dumps(responses[request.full_url]).encode())

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", lambda self, request, timeout: open_request(
        request, timeout=timeout
    ))
    monkeypatch.chdir(ROOT)
    monkeypatch.setattr(sys, "path", list(sys.path))
    environment = {
        "GITHUB_REPOSITORY": name, "GITHUB_REPOSITORY_ID": "1" if wrong_owner == "context" else "1140864197",
        "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
        "GITHUB_WORKFLOW_REF": f"{name}/.github/workflows/installer-acceptance.yml@refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "456",
        "GITHUB_RUN_ATTEMPT": "1", "GH_TOKEN": "test-token", "BUILD_SOURCE_SHA": "a" * 40,
        "BUILD_RUN_ID": "123", "BUILD_RUN_ATTEMPT": "1", "RELEASE_TAG": "v1.2.3-nightly.20261101.123",
        "PHASE": "staged", "CONTROLLER_USER_ID": "987", "EXECUTION_RESULT": "incomplete-checkpoint",
        "EXECUTE": "false", "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "outputs"),
    }
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    context = named("Authenticate the original nightly build and current acceptance invocation")
    block = compile(python_block(context), str(WORKFLOW), "exec")
    record = tmp_path / "installer-staged-grant/context/acceptance-run.json"
    if wrong_owner is not None:
        with pytest.raises(SystemExit, match="Installer grant context refused"):
            exec(block, {"__name__": "workflow_test"})
        assert not record.exists()
    else:
        exec(block, {"__name__": "workflow_test"})
        assert json.loads(record.read_text()) == acceptance
        assert (tmp_path / "outputs").read_text() == "artifact_id=789\ncontroller_user_id=987\n"


def test_startup_validates_actual_payload_before_signing_and_uses_distinct_artifact():
    all_steps = steps()
    receive = named("Receive actual signed-scope startup payload during this invocation")
    sign = named("Sign distinct startup observation only")
    attest = next(step for step in all_steps if step.get("id") == "startup_provenance")
    verify = named("Verify startup signature and exact invocation proof")
    archive = named("Archive startup observation and authenticated transport evidence")
    summary = named("Record startup observation boundary")
    indexes = [all_steps.index(step) for step in (receive, sign, attest, verify, archive, summary)]
    assert indexes == sorted(indexes) and len(set(indexes)) == len(indexes)
    for step in (receive, sign, attest, verify, summary):
        assert step["if"] == "inputs.execute && inputs.execution_result == 'startup-observation'"
        assert not step.get("continue-on-error", False)
    assert "installer_acceptance_return.py receive-startup-payload" in receive["run"]
    for argument in ("--assets", "--gh", "--cosign", "--controller-user-id", "--harness-source-sha", "--run-attempt"):
        assert argument in receive["run"]
    assert "verify-startup-return" not in receive["run"]
    assert "p.verify_subject(subject,proof" in verify["run"]
    assert archive["with"]["name"] == "installer-startup-observation-${{ github.run_id }}-${{ github.run_attempt }}"
    assert "installer-startup-observation.json" in attest["with"]["subject-path"]
    assert "Ready=false" in summary["run"] and "completed successfully" in summary["run"]
    acceptance_archives = [step for step in all_steps if step.get("with", {}).get("name", "").startswith("installer-acceptance-")]
    assert len(acceptance_archives) == 1
    assert acceptance_archives[0] == named("Archive verified functional acceptance for promotion")


@pytest.mark.parametrize("execute", ["true", "false"])
@pytest.mark.parametrize("phase", ["staged", "published"])
def test_full_acceptance_with_missing_producers_refuses_before_build_api_or_grant(tmp_path, monkeypatch, execute, phase):
    repository = "ElevenID/marty-ui"
    environment = {
        "GITHUB_REPOSITORY": repository, "GITHUB_REPOSITORY_ID": "1140864197",
        "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
        "GITHUB_WORKFLOW_REF": f"{repository}/.github/workflows/installer-acceptance.yml@refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "456",
        "GITHUB_RUN_ATTEMPT": "1", "BUILD_SOURCE_SHA": "a" * 40, "BUILD_RUN_ID": "123", "BUILD_RUN_ATTEMPT": "1",
        "RELEASE_TAG": "v1.2.3-nightly.20261101.123", "PHASE": phase, "CONTROLLER_USER_ID": "987",
        "EXECUTION_RESULT": "functional-acceptance", "EXECUTE": execute, "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "outputs"),
    }
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(ROOT)
    monkeypatch.setattr(sys, "path", list(sys.path))

    def forbidden(*_args, **_kwargs):
        pytest.fail("functional acceptance reached a remote operation without installed producers")

    monkeypatch.setattr(urllib.request, "build_opener", forbidden)
    context = named("Authenticate the original nightly build and current acceptance invocation")
    block = compile(python_block(context), str(WORKFLOW), "exec")
    error = "Installed acceptance producers unavailable: browser-tls-login" if execute == "true" else "Installer grant context refused"
    with pytest.raises(SystemExit, match=error):
        exec(block, {"__name__": "workflow_test"})
    assert not any(tmp_path.iterdir())


def test_full_acceptance_signing_sequence_has_exact_promotion_closure():
    all_steps = steps()
    receive = named("Receive complete installed acceptance from the original controller")
    sign = named("Sign the authenticated installed acceptance")
    attest = next(step for step in all_steps if step.get("id") == "functional_provenance")
    verify = named("Verify functional signature and exact invocation proof")
    archive = named("Archive verified functional acceptance for promotion")
    receipt = named("Archive the authenticated functional return receipt")
    indexes = [all_steps.index(step) for step in (receive, sign, attest, verify, archive, receipt)]
    assert indexes == sorted(indexes) and len(set(indexes)) == len(indexes)
    for step in (receive, sign, attest, verify, archive, receipt):
        assert step["if"] == "inputs.execute && inputs.execution_result == 'functional-acceptance'"
        assert not step.get("continue-on-error", False)
    assert "installer_acceptance_return.py receive-functional-payload" in receive["run"]
    assert "evidence.get('report_sha256') == report_digest" in receive["run"]
    assert "evidence.get('phase') == os.environ['PHASE']" in receive["run"]
    assert "sha256sum --check --status" in sign["run"]
    assert "digest == os.environ['REPORT_SHA256']" in verify["run"] and "retained.check()" in verify["run"]
    assert archive["with"]["name"] == "installer-acceptance-${{ inputs.phase }}-${{ github.run_id }}-${{ github.run_attempt }}"
    assert archive["with"]["if-no-files-found"] == "error"
    assert {path.rsplit("/", 1)[-1] for path in archive["with"]["path"].splitlines()} == {
        "installer-acceptance.json", "installer-acceptance.json.sigstore.json", "installer-acceptance.json.provenance.jsonl"}
    assert "installer-acceptance.json.transport.json" in receipt["with"]["path"]


def test_all_acceptance_proofs_select_the_protected_workflow_producer():
    proof_steps = [step for step in steps() if ".verify_subject(" in step.get("run", "")]
    assert len(proof_steps) == 5
    for step in proof_steps:
        assert "producer_repository=" in step["run"]
        assert ".workflow_repository(os.environ," in step["run"]
    guard = workflow()["jobs"]["prepare-candidate-grant"]["if"]
    assert "github.repository_id == '1140864197'" in guard
    assert "github.repository == 'ElevenID/marty-ui'" in guard
    assert "github.repository == 'ElevenID/application'" in guard


def test_embedded_workflow_python_remains_parseable():
    for step in steps():
        if "python - <<'PY'\n" in step.get("run", ""):
            compile(python_block(step), f"{WORKFLOW}:{step.get('name')}", "exec")


@pytest.mark.parametrize("mode", ["incomplete-checkpoint", "startup-observation", "functional-acceptance"])
@pytest.mark.parametrize("source", ["managed-ca", "production", "staging", "no-alias", "absent"])
def test_real_hosting_input_preflight_requires_public_production_alias_for_startup(tmp_path, monkeypatch, mode, source):
    cases = json.loads((ROOT / "rust/crates/deployment-catalog/tests/fixtures/installer-candidate-hosting-v2.json").read_text())
    selected = next(case for case in cases if
        json.loads(case["hosting_input"])["tls"]["certificate_source"] == ("managed-ca" if source == "managed-ca" else "acme")
        and (source == "managed-ca" or json.loads(case["hosting_input"])["tls"]["acme"]["environment"] == ("staging" if source == "staging" else "production")))
    raw = selected["hosting_input"]
    if source == "no-alias":
        value = json.loads(raw)
        value.pop("public_entry_origin", None)
        raw = json.dumps(value)
    if source == "absent":
        raw = ""
    output = tmp_path / "installer-staged-grant" / "grant"
    output.mkdir(parents=True, mode=0o700)
    monkeypatch.chdir(ROOT)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("HOSTING_INPUT", raw)
    monkeypatch.setenv("ACME_STAGING_ROOTS", selected["staging_roots"] if source == "staging" else "")
    monkeypatch.setenv("EXECUTION_RESULT", mode)
    block = python_block(named("Verify exact candidate payloads and issue an unsigned short-lived authorization"))
    admitted = mode == "incomplete-checkpoint" or source == "production"
    if admitted:
        exec(compile(block, str(WORKFLOW), "exec"), {"__name__": "workflow_test"})
        assert (output / "hosting-input.json").exists() == bool(raw)
    else:
        with pytest.raises(ValueError):
            exec(compile(block, str(WORKFLOW), "exec"), {"__name__": "workflow_test"})
        assert not any(output.iterdir())
