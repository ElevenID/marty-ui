"""Exercise the exact Python scripts embedded in independent verification."""

import json
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/product-verification.yml"
OLD = "ElevenID/marty-ui"
NEW = "ElevenID/application"
ID = 1140864197
SHA = "a" * 40
ARCHIVE_SHA = "sha256:" + "b" * 64
ARTIFACT_NAME = "marty-server-0.1.0-candidate-123-2"


def step(job, name):
    workflow = yaml.safe_load(WORKFLOW.read_bytes())
    return next(row["run"] for row in workflow["jobs"][job]["steps"] if row.get("name") == name)


def execute_python(job, name):
    script = step(job, name).split("python - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    exec(compile(script, str(WORKFLOW), "exec"), {"__name__": "__main__"})


def test_verifier_requires_only_native_linux_amd64_payload():
    jobs = yaml.safe_load(WORKFLOW.read_bytes())["jobs"]
    assert set(jobs) == {"identify", "payload-linux", "attest"}
    assert all(job["runs-on"] == "ubuntu-26.04" for job in jobs.values())
    assert jobs["attest"]["needs"] == ["identify", "payload-linux"]
    assert 'test "$(uname -s):$(uname -m)" = Linux:x86_64' in step("payload-linux", "Verify archive on Linux")


@pytest.mark.parametrize("current,producer,repository_id,head_id,valid", [
    (OLD, OLD, ID, ID, True),
    (NEW, OLD, ID, ID, True),
    (NEW, NEW, ID, ID, True),
    (OLD, NEW, ID, ID, False),
    (NEW, NEW, 1459542519, ID, False),
    (NEW, NEW, ID, 1459542519, False),
])
def test_identify_distinguishes_signed_name_from_live_repository(
    monkeypatch, tmp_path, current, producer, repository_id, head_id, valid
):
    output = tmp_path / "output"
    for key, value in {
        "PRODUCER_RUN_ID": "123", "PRODUCT": "marty-server", "GITHUB_REPOSITORY": current,
        "PRODUCT_PRODUCER_REPOSITORY": producer, "GITHUB_OUTPUT": str(output),
    }.items():
        monkeypatch.setenv(key, value)

    queries = []

    def api(command, *, text):
        assert command[:2] == ["gh", "api"] and text
        queries.append(command[2])
        if command[2].endswith("/artifacts"):
            return json.dumps({"artifacts": [{
                "name": ARTIFACT_NAME, "expired": False, "digest": ARCHIVE_SHA, "id": 456,
            }]})
        return json.dumps({
            "id": 123, "repository": {"id": repository_id, "full_name": current},
            "head_repository": {"id": head_id}, "path": ".github/workflows/product-packages.yml",
            "event": "workflow_dispatch", "head_branch": "main", "status": "completed",
            "conclusion": "success", "head_sha": SHA, "run_attempt": 2,
        })

    monkeypatch.setattr(subprocess, "check_output", api)
    name = "Authenticate exact protected producer run and artifact"
    if not valid:
        with pytest.raises(AssertionError):
            execute_python("identify", name)
        assert not output.exists()
        return
    execute_python("identify", name)
    assert queries == [
        f"repositories/{ID}/actions/runs/123", f"repositories/{ID}/actions/runs/123/artifacts"
    ]
    assert f"artifact_name={ARTIFACT_NAME}" in output.read_text()


@pytest.mark.parametrize("producer,current,signed_repository,valid", [
    (OLD, OLD, OLD, True),
    (OLD, NEW, OLD, True),
    (NEW, NEW, NEW, True),
    (NEW, NEW, OLD, False),
])
def test_report_preserves_original_producer_and_current_verifier(
    monkeypatch, tmp_path, producer, current, signed_repository, valid
):
    monkeypatch.chdir(tmp_path)
    for key, value in {
        "PRODUCT": "marty-server", "PRODUCER_RUN_ID": "123", "ATTEMPT": "2", "SOURCE_SHA": SHA,
        "PRODUCT_PRODUCER_REPOSITORY": producer, "GITHUB_REPOSITORY": current,
        "GITHUB_RUN_ID": "321", "GITHUB_RUN_ATTEMPT": "1",
        "PRODUCER_ARTIFACT_ID": "456", "PRODUCER_ARTIFACT_DIGEST": ARCHIVE_SHA,
    }.items():
        monkeypatch.setenv(key, value)
    Path("linux").mkdir()
    payload = {
        "result": "pass", "product": "marty-server", "source_sha": SHA,
        "producer_run_id": "123", "producer_run_attempt": "2", "version": "0.1.0",
        "archive_sha256": ARCHIVE_SHA, "package_sha256": ARCHIVE_SHA, "images": [],
    }
    if producer == NEW:
        payload["producer_repository"] = producer
    Path("linux/payload.json").write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
    Path("registry.json").write_text(json.dumps({"result": "pass"}))
    signed = {"result": "pass"}
    if signed_repository == NEW:
        signed["producer_repository"] = signed_repository
    Path("producer-attestations.json").write_text(json.dumps(signed))
    if not valid:
        with pytest.raises(AssertionError):
            execute_python("attest", "Emit exact candidate verification report")
        assert not Path("verification.json").exists()
        return
    execute_python("attest", "Emit exact candidate verification report")
    report = json.loads(Path("verification.json").read_bytes())
    assert report["candidate"]["source"] == {"repository": producer, "commit": SHA}
    assert report["verification"]["repository"] == current

    assert report["schema"] == "marty.product-artifact-verification/v2"
    assert report["checks"] == dict.fromkeys(("payload", "provenance", "sbom", "linux_amd64"), "pass")
    detail = json.loads(Path("verification-detail.json").read_bytes())
    with pytest.MonkeyPatch.context() as imports:
        imports.syspath_prepend(str(WORKFLOW.parents[2] / "scripts"))
        from authenticate_product_verification import verify_report_detail
    artifact = {"id": 456, "digest": ARCHIVE_SHA}
    verify_report_detail(report["schema"], detail, artifact)
    with pytest.raises(ValueError, match="payload report digest differs"):
        verify_report_detail(report["schema"], {**detail, "payload": {}}, artifact)
