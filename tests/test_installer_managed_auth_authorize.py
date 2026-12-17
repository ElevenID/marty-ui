"""Offline producer contract only. No signing, environment approval or installer activation."""

from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import installer_managed_auth_authorize as producer  # noqa: E402

SOURCE = "a" * 40
PROMOTION = "b" * 40
MEMBER = "11111111-1111-4111-8111-111111111111"
TAG = "v1.2.3"
START = "2026-12-13T00:00:00Z"
WORKFLOW = ".github/workflows/installer-promote.yml"


@pytest.fixture
def invocation(tmp_path, monkeypatch):
    monkeypatch.setattr(producer, "time_ns", lambda: producer.instant_ns(START) + 100)
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    return dict(source_sha=SOURCE, release_tag=TAG, output=directory / "managed-auth-authorization.json",
                environment={
                    "GITHUB_REPOSITORY": "ElevenID/marty-ui", "GITHUB_REPOSITORY_ID": "1140864197",
                    "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
                    "GITHUB_EVENT_NAME": "workflow_dispatch",
                    "GITHUB_WORKFLOW_REF": f"ElevenID/marty-ui/{WORKFLOW}@refs/heads/main",
                    "GITHUB_SHA": PROMOTION, "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2",
                })


@pytest.fixture
def request_document():
    return {
        "schema": "elevenid.installer-managed-auth-review/v1",
        "boundary": {
            "schema": "elevenid.installer-managed-auth-review-boundary/v1",
            "installation_id": "22222222-2222-4222-8222-222222222222",
            "request_id": "33333333-3333-4333-8333-333333333333",
            "organization_id": "44444444-4444-4444-8444-444444444444",
            "member_id": MEMBER, "source_sha": SOURCE, "release_tag": TAG,
            "client_id": "55555555-5555-4555-8555-555555555555",
            "issuer": "https://tenant.invalid/auth/v1", "application_id": "oidc-login",
            "created_at": "2026-12-12T23:59:59.999999999Z",
            **{name + "_sha256": str(i) * 64 for i, name in enumerate((
                "inventory", "operator", "installation", "compose_session", "organization_inspection",
                "external_selection", "provider_registry"), 1)},
        },
        "review": {
            "member_id": MEMBER, "subject": "test-account",
            "principal_id": "66666666-6666-4666-8666-666666666666",
            "provider_identity_evidence_sha256": "8" * 64, "provider_identity_verified_at": START,
            "flow_definition_id": "77777777-7777-4777-8777-777777777777",
            "flow_definition_version": 1, "flow_definition_name": "Test login",
            "provider_registration": {"id": "tenant", "revision": 1, "configuration_digest": "sha256:" + "9" * 64},
            "created_at": START, "expires_at": "2026-12-13T00:15:00Z",
        },
    }


def serialize(document, invocation, *, suffix=""):
    raw = json.dumps(document, separators=(",", ":"))
    return producer.produce(reviewed_payload=raw + suffix, reviewed_sha256=hashlib.sha256(raw.encode()).hexdigest(),
                            **invocation)


@pytest.mark.skipif(os.name != "posix", reason="Linux protected workflow file custody")
@pytest.mark.parametrize("tag,expires", [(TAG, "2026-12-13T00:15:00Z"),
                                         ("v1.2.3-nightly.20261213.1", "2026-12-12T17:00:01-07:00")])
def test_only_signer_identity_and_schema_change(request_document, invocation, tag, expires):
    invocation["release_tag"] = request_document["boundary"]["release_tag"] = tag
    request_document["review"]["expires_at"] = expires
    expected = deepcopy(request_document)
    expected["schema"] = "elevenid.installer-managed-auth-authorization/v1"
    expected["review"].update(approval_source_sha=PROMOTION, approval_run_id=123, approval_run_attempt=2)
    assert serialize(request_document, invocation) == expected
    output = invocation["output"]
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert json.loads(output.read_bytes()) == expected
    with pytest.raises(FileExistsError):
        serialize(request_document, invocation)
    assert json.loads(output.read_bytes()) == expected


@pytest.mark.parametrize("key,value", [
    ("GITHUB_REF", "refs/heads/feature"), ("GITHUB_REF_PROTECTED", "false"),
    ("GITHUB_REPOSITORY_ID", "1"), ("GITHUB_EVENT_NAME", "pull_request"),
    ("GITHUB_WORKFLOW_REF", "ElevenID/marty-ui/.github/workflows/ci.yml@refs/heads/main"),
    ("GITHUB_REPOSITORY", "ElevenID/application"), ("GITHUB_RUN_ATTEMPT", "0"),
])
def test_requires_exact_protected_route(request_document, invocation, key, value):
    env = invocation["environment"]
    env[key] = value
    if key == "GITHUB_REPOSITORY":
        env["GITHUB_WORKFLOW_REF"] = f"{value}/{WORKFLOW}@refs/heads/main"
    with pytest.raises(ValueError, match="protected workflow|producer pin|exact integer"):
        serialize(request_document, invocation)
    assert not invocation["output"].exists()


def test_review_hash_is_over_exact_input_bytes(request_document, invocation):
    with pytest.raises(ValueError, match="payload changed"):
        serialize(request_document, invocation, suffix="\n")
    assert not invocation["output"].exists()


@pytest.mark.parametrize("section,key,value,reason", [
    ("boundary", "installation_id", "22222222-2222-1222-8222-222222222222", "canonical"),
    ("boundary", "request_id", "33333333-3333-5333-8333-333333333333", "canonical"),
    ("boundary", "issuer", "https://*.invalid/auth/v1", "issuer"),
    ("boundary", "issuer", "https://tenant.invalid/bad path/auth/v1", "issuer"),
    ("boundary", "source_sha", PROMOTION, "release identity"),
    ("boundary", "release_tag", "v1.2.4", "release identity"),
    ("boundary", "created_at", "2026-12-13T00:00:00.000000001Z", "expired"),
    ("review", "member_id", "88888888-8888-4888-8888-888888888888", "canonical"),
    ("review", "approval_source_sha", PROMOTION, "fields differ"),
    ("review", "provider_registration", None, "fields differ"),
    ("review", "subject", "not graphic", "subject"),
    ("review", "expires_at", "2026-12-13T00:00:00.999999999Z", "expired"),
    ("review", "expires_at", "2026-12-13T00:15:00.000000001Z", "expired"),
    ("review", "expires_at", "20261213T001500Z", "timestamp"),
    ("review", "provider_identity_verified_at", "2026-12-12T23:45:00.000000099Z", "expired"),
    ("review", "provider_identity_verified_at", "2026-12-13T00:00:00.000000001Z", "expired"),
])
def test_refuses_mismatched_review_before_writing(request_document, invocation, section, key, value, reason):
    request_document[section][key] = value
    with pytest.raises(ValueError, match=reason):
        serialize(request_document, invocation)
    assert not invocation["output"].exists()


def test_workflow_limits_approval_to_protected_main_and_archives_verified_output():
    workflow = yaml.safe_load((ROOT / WORKFLOW).read_text(encoding="utf-8"))
    assert set(workflow["on"]) == {"workflow_dispatch"}
    inputs = workflow["on"]["workflow_dispatch"]["inputs"]
    assert "managed-auth" in inputs["operation"]["options"]
    assert inputs["operation"]["default"] == "admission"
    job = workflow["jobs"]["approve-managed-auth"]
    assert job["environment"] == "stack-release"
    assert job["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}
    assert " ".join(job["if"].split()) == (
        "github.ref == 'refs/heads/main' && github.ref_protected && github.event_name == 'workflow_dispatch' && "
        "github.repository_id == '1140864197' && inputs.operation == 'managed-auth' && "
        "github.repository == 'ElevenID/marty-ui'")
    steps = job["steps"]
    assert not any(step.get("continue-on-error") for step in steps)
    bind, attest, verify, archive = steps[-4:]
    assert bind["env"] == {
        "MARTY_MANAGED_AUTH_REVIEW": "${{ inputs.managed_auth_review }}",
        "MARTY_MANAGED_AUTH_REVIEW_SHA256": "${{ inputs.managed_auth_review_sha256 }}",
        "SOURCE_SHA": "${{ inputs.source_sha }}", "RELEASE_TAG": "${{ inputs.release_tag }}",
    }
    assert bind["run"].index("installer_managed_auth_authorize.py") < bind["run"].index("sign-blob")
    assert "attest-build-provenance@" in attest["uses"]
    assert attest["with"]["subject-path"].endswith("/output/managed-auth-authorization.json")
    assert "provenance.verify_subject(" in verify["run"]
    assert "upload-artifact@" in archive["uses"]
    assert archive["with"]["if-no-files-found"] == "error"
