"""The disposable bootstrap signer is separate from ordinary release admission."""

import base64
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import zipfile

import pytest
import yaml

from test_installer_managed_auth_authorize import invocation as invocation, request_document as request_document

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))
import build_managed_auth_qualification_approval as signer
import installer_managed_auth_authorize as ordinary
import verify_completed_auth_preview as preview
from managed_auth_stage_consumption import SCHEMA
from managed_auth_stage_request import CONTEXT_SCHEMA, REQUEST_SCHEMA, SCOPE
from verify_managed_auth_stage_permit import PERMIT_SCHEMA


@pytest.fixture
def qualification(request_document):
    value = deepcopy(request_document)
    value["schema"] = ordinary.QUALIFICATION_REVIEW
    boundary = value["boundary"]
    boundary["release_tag"] = "qualification-" + boundary["source_sha"]
    source = boundary["source_sha"]
    target = {"guest_id": "66666666-6666-4666-8666-666666666666", "disk_id": "a" * 64,
              "engine_id": "77777777-7777-4777-8777-777777777777", "installation_id": boundary["installation_id"]}
    context = {**target, "schema": CONTEXT_SCHEMA, "runtime": "rootless", "phase": "staged",
               "source_sha": source, "nonce": "1" * 64, "provider_selection_sha256": "2" * 64,
               "trusted_roots_sha256": "3" * 64}
    inputs = signer.canonical({"source_sha": source, "candidate_operator_receipt": {
        "build": {"sha256": boundary["operator_sha256"]},
    }})
    request = signer.canonical(dict(schema=REQUEST_SCHEMA, scope=SCOPE, context=context,
                                    context_sha256=signer.digest(signer.canonical(context)),
                                    qualification_inputs_sha256=signer.digest(inputs)))
    stage = dict(signer_source_sha="b" * 40, signer_run_id=88, signer_run_attempt=1,
                 context_sha256=signer.digest(signer.canonical(context)),
                 qualification_inputs_sha256=signer.digest(inputs), approved_request_sha256=signer.digest(request))
    permit = signer.canonical(dict(schema=PERMIT_SCHEMA, scope=SCOPE, **stage, issued_at=101, expires_at=299))
    stage["permit_sha256"] = signer.digest(permit)
    receipt = signer.canonical(dict(schema=SCHEMA, scope=SCOPE, target=target, nonce=context["nonce"],
                                  context_sha256=stage["context_sha256"], qualification_inputs_sha256=signer.digest(inputs),
                                  approved_request_sha256=signer.digest(request), stage_permit_sha256=stage["permit_sha256"],
                                  permit_producer_invocation="https://github.com/ElevenID/marty-ui/actions/runs/88/attempts/1",
                                  consumed_at=189, expires_at=299, installation_ready=False,
                                  host_observation_sha256="4" * 64, first_process_check_sha256="5" * 64,
                                  final_process_check_sha256="6" * 64))
    stage["controller_consumption_sha256"] = signer.digest(receipt)
    value["stage"] = stage
    boundary["inventory_sha256"] = signer.digest(inputs)
    return value, request, inputs, permit, receipt


@pytest.mark.skipif(sys.platform != "linux", reason="private Linux signing output")
def test_protected_stage_reads_bound_permit_and_receipt_archives(qualification, monkeypatch):
    value, _, _, permit, receipt = qualification
    stage = value["stage"]
    run, producer = stage["signer_run_id"], stage["signer_source_sha"]
    repository = {"id": 1140864197, "full_name": signer.release.REPOSITORY}
    run_metadata = {"id": run, "head_sha": producer, "head_branch": "main", "event": "workflow_dispatch",
                    "path": signer.WORKFLOW, "status": "completed", "conclusion": "success", "run_attempt": 1,
                    "repository": repository, "head_repository": repository}
    subjects = {
        signer.PERMIT: (permit, f"managed-auth-stage-permit-{run}-1", {}),
        signer.RECEIPT: (receipt, f"managed-auth-stage-receipt-{run}-1",
                        {"managed-auth-stage-consumption.transport.json": b"transport"}),
    }
    listing = []
    archives = {}
    for artifact_id, (subject, (record, name, extras)) in enumerate(subjects.items(), start=1):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(subject, record)
            archive.writestr(subject + signer.PROOFS[0], b"proof" * 21_000)
            archive.writestr(subject + signer.PROOFS[1], b"provenance")
            for filename, data in extras.items():
                archive.writestr(filename, data)
        data = buffer.getvalue()
        listing.append({"id": artifact_id, "name": name, "expired": False, "size_in_bytes": len(data),
                        "digest": "sha256:" + signer.digest(data)})
        archives[f"repos/{signer.release.REPOSITORY}/actions/artifacts/{artifact_id}/zip"] = data

    responses = {f"actions/runs/{run}": run_metadata,
                 f"actions/runs/{run}/artifacts?per_page=100": {"total_count": len(listing), "artifacts": listing}}
    monkeypatch.setattr(signer, "api", responses.__getitem__)
    monkeypatch.setattr(signer, "verify_producer_ancestor", lambda *_: None)
    monkeypatch.setattr(preview, "github", lambda _, route: archives[route])
    verified = []

    def verify_subject(subject, _provenance, **invocation):
        assert invocation["workflow"] == signer.WORKFLOW
        assert (invocation["source_sha"], invocation["run_id"], invocation["run_attempt"]) == (producer, run, 1)
        verified.append(subject.name)

    monkeypatch.setattr(signer.provenance, "verify_subject", verify_subject)
    with pytest.raises(ValueError, match="oversized"):
        preview.verified_artifact({"artifacts": listing}, listing[0]["name"])
    assert signer.protected_stage(stage, Path("/fixture/gh"), Path("/fixture/cosign"), "c" * 40) == (permit, receipt)
    assert verified == list(subjects)


def test_expired_stage_may_prove_previous_consumption_but_never_new_authority(qualification, invocation):
    value, request, inputs, permit, receipt = qualification
    signer.bind_stage(value, request, inputs, permit, receipt, 300)
    raw = json.dumps(value, separators=(",", ":"))
    invocation["release_tag"] = value["boundary"]["release_tag"]
    with pytest.raises(ValueError):
        ordinary.produce(reviewed_payload=raw, reviewed_sha256=signer.digest(raw.encode()), **invocation)
    assert not invocation["output"].exists()


@pytest.mark.parametrize("change", ["operator", "target", "stage-run", "receipt", "review-before-stage", "future"])
def test_qualification_binds_receipt_inputs_and_owner_review(qualification, change):
    value, request, inputs, permit, receipt = qualification
    now = 300
    if change == "operator":
        value["boundary"]["operator_sha256"] = "f" * 64
    elif change == "target":
        value["boundary"]["installation_id"] = "44444444-4444-4444-8444-444444444444"
    elif change == "stage-run":
        value["stage"]["signer_run_id"] += 1
    elif change == "receipt":
        value["stage"]["controller_consumption_sha256"] = "f" * 64
    elif change == "review-before-stage":
        value["boundary"]["created_at"] = "1970-01-01T00:00:01Z"
    else:
        now = 188
    with pytest.raises(ValueError):
        signer.bind_stage(value, request, inputs, permit, receipt, now)


def test_qualification_workflow_uses_its_own_protected_scope():
    workflow = yaml.safe_load((ROOT / ordinary.release.PROMOTION_WORKFLOW).read_text(encoding="utf-8"))
    job = workflow["jobs"]["approve-managed-auth-qualification"]
    assert job["environment"] == "stack-release"
    assert "github.ref_protected" in job["if"] and "github.run_attempt == 1" in job["if"]
    assert "inputs.operation == 'managed-auth-qualification'" in job["if"]
    sign = next(step for step in job["steps"]
                if step.get("name") == "Bind and sign the reviewed disposable bootstrap approval")
    assert sign["env"]["MANAGED_AUTH_QUALIFICATION_BOOTSTRAP_APPROVAL"].startswith("${{ vars.")
    assert sign["run"].index("build_managed_auth_qualification_approval.py") < sign["run"].index("sign-blob")
    assert "contents" in job["permissions"] and job["permissions"]["contents"] == "read"


@pytest.mark.skipif(sys.platform != "linux", reason="private Linux signing output")
def test_only_the_protected_approved_qualification_is_retained(qualification, invocation, monkeypatch):
    value, request, inputs, permit, receipt = qualification
    review = json.dumps(value, separators=(",", ":"))
    env = {**invocation["environment"], "GITHUB_RUN_ATTEMPT": "1",
           "SOURCE_SHA": value["boundary"]["source_sha"], "RELEASE_TAG": value["boundary"]["release_tag"],
           "MARTY_MANAGED_AUTH_REVIEW": review,
           "MANAGED_AUTH_REQUEST_BASE64": base64.b64encode(request).decode(),
           "MANAGED_AUTH_INPUTS_BASE64": base64.b64encode(inputs).decode(),
           "MANAGED_AUTH_QUALIFICATION_BOOTSTRAP_APPROVAL": json.dumps({
               "review_sha256": signer.digest(review.encode()), "expires_at": 301,
           })}
    pr = {"state": "open", "draft": True, "head": {"sha": env["SOURCE_SHA"], "repo": {"id": 1140864197}},
          "base": {"ref": "main", "repo": {"id": 1140864197}}}
    monkeypatch.setattr(signer, "api", lambda path: pr if path == "pulls/2253" else pytest.fail(path))
    monkeypatch.setattr(signer, "protected_stage", lambda stage, *_: (permit, receipt))
    kwargs = dict(output=invocation["output"], gh=Path("/fixture/gh"), cosign=Path("/fixture/cosign"),
                  environment=env)
    with pytest.raises(ValueError, match="approval expired"):
        signer.produce(**kwargs, clock=lambda: 301)
    assert not invocation["output"].exists()
    grant = signer.produce(**kwargs, clock=lambda: 300)
    assert grant["schema"] == ordinary.QUALIFICATION_AUTHORIZATION
    assert grant["stage"] == value["stage"]
    assert grant["review"]["approval_run_attempt"] == 1
    assert json.loads(invocation["output"].read_bytes()) == grant
