"""Signed release and protected plan provenance must precede Docker inspection."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from scripts.kms_core_release import (
    CORE_RELEASE_URI,
    CORE_REVISION,
    CORE_VERSION,
    CORE_WHEEL_PREFIXES,
)
from scripts.passport_supported_provisioning_plan import (
    PlanError,
    build_plan,
    protected_context,
    release_inputs,
    verify_handoff,
    verify_plan_attestation,
    verify_record,
)

SOURCE = "a" * 40
NOW = datetime(2026, 9, 27, 13, tzinfo=UTC)
SERVICES = "ghcr.io/elevenid/marty-ui-oss/services@sha256:" + "c" * 64
MIGRATIONS = "ghcr.io/elevenid/marty-ui-oss/migrations@sha256:" + "d" * 64
INFRA = {
    "postgres": "docker.io/library/postgres@sha256:" + "1" * 64,
    "redis": "docker.io/library/redis@sha256:" + "2" * 64,
    "openbao": "quay.io/openbao/openbao@sha256:" + "3" * 64,
}


def manifest() -> dict:
    ui = (
        {"name": "marty-ui", "repository": "ElevenID/marty-ui",
         "version": "1.1.219", "commit": SOURCE,
         "artifacts": [
             {"type": "oci", "uri": "ghcr.io/elevenid/marty-ui-oss/services",
              "digest": "sha256:" + "c" * 64},
             {"type": "oci", "uri": "ghcr.io/elevenid/marty-ui-oss/migrations",
              "digest": "sha256:" + "d" * 64},
             {"type": "oci", "uri": "ghcr.io/elevenid/marty-ui-oss/ui",
              "digest": "sha256:" + "f" * 64},
             {"type": "oci", "uri": "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm",
              "digest": "sha256:" + "7" * 64},
             {"type": "oci", "uri": "ghcr.io/elevenid/marty-ui-oss/keycloak",
              "digest": "sha256:" + "8" * 64},
        ]}
    )
    supporting = (
        "marty-api-core", "marty-blog", "marty-core-python",
        "marty-verification-python", "marty-iso18013-python",
        "marty-cli", "marty-integration-tests",
    )
    components = [ui]
    for name in supporting:
        if name in CORE_WHEEL_PREFIXES:
            prefix = CORE_WHEEL_PREFIXES[name]
            components.append({
                "name": name, "repository": "ElevenID/marty-core",
                "commit": CORE_REVISION, "version": CORE_VERSION,
                "artifacts": [{"type": "python",
                               "uri": f"{CORE_RELEASE_URI}{prefix}-{CORE_VERSION}-cp311.whl",
                               "digest": "sha256:" + "e" * 64}],
            })
        else:
            components.append({
                "name": name, "repository": f"ElevenID/{name}", "commit": "b" * 40,
                "artifacts": [{"type": "package", "uri": f"https://example.test/{name}",
                               "digest": "sha256:" + "e" * 64}],
            })
    return {"schema": "marty.stack/v1", "release": "marty-ui@1.1.219",
            "components": components}


def verified_inputs(tmp_path: Path) -> dict:
    path = tmp_path / "stack-manifest.json"
    path.write_text(json.dumps(manifest()), encoding="utf-8")
    result = release_inputs(path, SOURCE, verify_ui=lambda *args: True,
                            infra=lambda: INFRA)
    assert result["services_reference"] == SERVICES
    assert result["migrations_reference"] == MIGRATIONS
    assert "issuance_reference" not in result
    assert result["infra_images"] == INFRA
    return result


@pytest.mark.parametrize(("plan", "expected", "accepted"), [
    ({}, "ElevenID/marty-ui", True),
    ({"producer_repository": "ElevenID/application"}, "ElevenID/application", True),
    ({"producer_repository": "ElevenID/marty-ui"}, "ElevenID/application", False),
    ({"producer_repository": "Other/application"}, None, False),
    ({"producer_repository": None}, None, False),
])
def test_plan_signer_is_bound_to_approved_producer(
    tmp_path: Path, plan: dict, expected: str | None, accepted: bool,
) -> None:
    path = tmp_path / "plan.json"
    calls = []

    def attest(*args):
        calls.append(args)
        return True

    if accepted:
        assert verify_plan_attestation(path, plan, SOURCE, attest,
                                       expected_repository=expected) == expected
        assert calls == [(str(path), expected,
                          f"{expected}/.github/workflows/passport-supported-provisioning-plan.yml",
                          SOURCE, "refs/heads/main")]
    else:
        with pytest.raises(PlanError, match="signer repository"):
            verify_plan_attestation(path, plan, SOURCE, attest, expected_repository=expected)
        assert not calls


def test_plan_derives_exact_disposable_identity_and_short_lease(tmp_path: Path) -> None:
    plan = build_plan("base", "123456789", verified_inputs(tmp_path),
                      NOW, "0123456789abcdef")
    assert plan["status"] == "blocked"
    assert plan["producer_repository"] == "ElevenID/marty-ui"
    assert plan["project"] == "marty-passport-acceptance-base-123456789012345"
    assert plan["owner_labels"]["com.marty.passport.acceptance.run-id"] == "123456789"
    assert plan["owner_labels"]["com.marty.passport.acceptance.services-image"] == SERVICES
    assert plan["expires_at"] == "2026-09-27T15:00:00+00:00"


def test_protected_workflow_context_excludes_aliases_and_other_branches() -> None:
    context = {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "ElevenID/marty-ui",
        "GITHUB_REPOSITORY_ID": "1140864197",
        "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_WORKFLOW_REF": (
            "ElevenID/marty-ui/.github/workflows/"
            "passport-supported-provisioning-plan.yml@refs/heads/main"),
        "GITHUB_SHA": SOURCE, "GITHUB_RUN_ID": "123456789",
    }
    assert protected_context(context) == (SOURCE, "123456789")
    renamed = {**context, "GITHUB_REPOSITORY": "ElevenID/application",
               "GITHUB_WORKFLOW_REF": context["GITHUB_WORKFLOW_REF"].replace(
                   "ElevenID/marty-ui/", "ElevenID/application/", 1)}
    assert protected_context(renamed) == (SOURCE, "123456789")
    for key, value in (("GITHUB_REPOSITORY_ID", "1140864198"),
                       ("GITHUB_REPOSITORY", "ElevenID/marty-ui"),
                       ("GITHUB_REPOSITORY", "ElevenID/marty-ui-fork"),
                       ("GITHUB_REF", "refs/heads/production"),
                       ("GITHUB_WORKFLOW_REF", "other/workflow@refs/heads/main"),
                       ("GITHUB_WORKFLOW_REF", context["GITHUB_WORKFLOW_REF"] + "-evil"),
                       ("GITHUB_RUN_ID", "0")):
        bad = {**renamed, key: value}
        with pytest.raises(PlanError):
            protected_context(bad)


def test_renamed_official_release_inputs(tmp_path: Path) -> None:
    value = manifest()
    value["components"][0]["repository"] = "ElevenID/application"
    path = tmp_path / "stack-manifest.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    assert release_inputs(path, SOURCE, verify_ui=lambda *args: True,
                          infra=lambda: INFRA)["services_reference"] == SERVICES


def test_release_rejects_unbound_rust_image(tmp_path: Path) -> None:
    value = manifest()
    value["components"][0]["artifacts"][0]["uri"] = "ghcr.io/other/services"
    path = tmp_path / "stack-manifest.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PlanError, match="image"):
        release_inputs(path, SOURCE, verify_ui=lambda *args: True,
                       infra=lambda: INFRA)
    value = manifest()
    value["components"][0]["commit"] = "f" * 40
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PlanError, match="commit"):
        release_inputs(path, SOURCE, verify_ui=lambda *args: True,
                       infra=lambda: INFRA)
    value = manifest()
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PlanError, match="attestation"):
        release_inputs(path, SOURCE, verify_ui=lambda *args: False,
                       infra=lambda: INFRA)


def test_release_rejects_legacy_credentials_schema_image(tmp_path: Path) -> None:
    path = tmp_path / "stack-manifest.json"
    value = manifest()
    path.write_text(json.dumps(value), encoding="utf-8")
    release_inputs(path, SOURCE, verify_ui=lambda *args: True, infra=lambda: INFRA)
    value["components"].append({
        "name": "marty-credentials-issuance", "repository": "ElevenID/marty-credentials",
        "version": "0.1.78", "commit": "b" * 40,
        "artifacts": [{"type": "oci", "uri": "ghcr.io/elevenid/marty-credentials-issuance",
                       "digest": "sha256:" + "e" * 64}],
    })
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PlanError, match="legacy credentials"):
        release_inputs(path, SOURCE, verify_ui=lambda *args: True, infra=lambda: INFRA)


def test_release_rejects_missing_component_and_duplicate_ui_image(tmp_path: Path) -> None:
    path = tmp_path / "stack-manifest.json"
    value = manifest()
    value["components"] = [component for component in value["components"]
                           if component["name"] != "marty-blog"]
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PlanError, match="missing components"):
        release_inputs(path, SOURCE, verify_ui=lambda *args: True, infra=lambda: INFRA)

    value = manifest()
    value["components"][0]["artifacts"].append(
        dict(value["components"][0]["artifacts"][0]))
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PlanError, match="exactly one services image"):
        release_inputs(path, SOURCE, verify_ui=lambda *args: True, infra=lambda: INFRA)

    value = manifest()
    value["components"][0]["artifacts"].append(
        {"type": "oci", "uri": "ghcr.io/elevenid/unreviewed/image",
         "digest": "sha256:" + "9" * 64})
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(PlanError, match="image roles"):
        release_inputs(path, SOURCE, verify_ui=lambda *args: True, infra=lambda: INFRA)


def record_files(tmp_path: Path) -> tuple[Path, Path, dict, dict]:
    plan = build_plan("base", "123456789", verified_inputs(tmp_path),
                      NOW, "0123456789abcdef")
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    record = {
        "schema": "marty.passport-supported-compose-ownership/v1",
        "plan_sha256": hashlib.sha256(plan_path.read_bytes()).hexdigest(),
        "producer_run_id": "555555555",
        **{key: plan[key] for key in (
            "run_id", "project", "source_commit", "services_reference",
            "migrations_reference", "created_at",
            "expires_at", "owner_labels", "infra_images")},
        "containers": {}, "networks": {}, "volumes": [],
    }
    record_path = tmp_path / "record.json"
    record_path.write_text(json.dumps(record), encoding="utf-8")
    return plan_path, record_path, plan, record


def test_unsigned_record_never_reaches_docker(tmp_path: Path) -> None:
    plan_path, record_path, _, _ = record_files(tmp_path)
    called = []
    with pytest.raises(PlanError, match="attestation"):
        verify_record(plan_path, record_path, NOW,
                      attest=lambda *args: False,
                      ownership=lambda *args: called.append(args))
    assert called == []


@pytest.mark.parametrize("key,value", [
    ("run_id", "777777777"),
    ("project", "marty-selfhost-prod"),
    ("services_reference", "ghcr.io/other/services@sha256:" + "c" * 64),
    ("migrations_reference", "ghcr.io/other/migrations@sha256:" + "d" * 64),
    ("infra_images", {**INFRA, "openbao": "quay.io/other/openbao@sha256:" + "3" * 64}),
    ("plan_sha256", "0" * 64),
])
def test_attested_but_mismatched_record_never_reaches_docker(
    tmp_path: Path, key: str, value: str,
) -> None:
    plan_path, record_path, _, record = record_files(tmp_path)
    record[key] = value
    record_path.write_text(json.dumps(record), encoding="utf-8")
    called = []
    with pytest.raises(PlanError, match="differs from attested plan"):
        verify_record(plan_path, record_path, NOW,
                      attest=lambda *args: True,
                      ownership=lambda *args: called.append(args))
    assert called == []


def test_verified_plan_and_record_still_require_route_proof(tmp_path: Path) -> None:
    plan_path, record_path, _, record = record_files(tmp_path)
    attested = []
    def attest(*args) -> bool:
        attested.append(args)
        return True
    def ownership(*args) -> dict:
        assert args == (record, "base", NOW)
        return {"live_ownership_verified": True}
    result = verify_record(plan_path, record_path, NOW,
                           attest=attest, ownership=ownership)
    assert result["status"] == "blocked"
    assert result["blocker"] == "live Rust route proof is absent"
    assert [entry[2] for entry in attested] == [
        "ElevenID/marty-ui/.github/workflows/passport-supported-provisioning-plan.yml",
        "ElevenID/marty-ui/.github/workflows/passport-supported-provisioning-record.yml",
    ]


def test_hosted_handoff_requires_exact_producer_and_signed_plan(tmp_path: Path) -> None:
    plan_path, record_path, _, record = record_files(tmp_path)
    result = verify_handoff(plan_path, record_path, SOURCE, "555555555",
                            attest=lambda *args: True)
    assert result["status"] == "blocked"
    assert result["producer_run_id"] == "555555555"
    with pytest.raises(PlanError, match="source/run mismatch"):
        verify_handoff(plan_path, record_path, SOURCE, "666666666",
                       attest=lambda *args: True)
    with pytest.raises(PlanError, match="attestation"):
        verify_handoff(plan_path, record_path, SOURCE, "555555555",
                       attest=lambda *args: False)
    record["producer_run_id"] = "marty-selfhost-prod"
    record_path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(PlanError):
        verify_handoff(plan_path, record_path, SOURCE, "555555555",
                       attest=lambda *args: True)
