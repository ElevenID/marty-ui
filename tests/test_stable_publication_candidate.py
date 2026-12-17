"""Data-only v2 candidate admission; synthetic signatures are never accepted."""
import copy
import io
import json
import sys
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import stable_publication_candidate as candidate
import stable_publication_checkpoint as checkpoint
import test_stable_publication_checkpoint as fixtures


@pytest.fixture
def sealed(monkeypatch, request):
    # Synthetic custody fixtures do not attest a Git program. Real Git closure
    # and dirty/excluded-source behavior have separate source-authority tests.
    monkeypatch.setattr(candidate, "program_digest", lambda root: "sha256:" + "7" * 64)
    fixture = fixtures.CheckpointTests()
    fixture.setUp()
    amd64_only = getattr(request, "param", False)
    if amd64_only:
        fixture.select_amd64_assets()
    fixture.prepare(amd64_only=amd64_only)
    admission = {"schema": candidate.h.TAG_ADMISSION_SCHEMA,
                 "tag_handoff_contract": candidate.h.TAG_HANDOFF_CONTRACT,
                 "operator_run_id": 991, "operator_run_attempt": 1, "result_artifact_id": 992,
                 "result_artifact_sha256": "sha256:" + "d" * 64, "result_sha256": "sha256:" + "e" * 64,
                 "tag_object_sha": "f" * 40, "intent_tag": "v-release-intent-1.2.3", "intent_object_sha": "8" * 40}
    path = fixture.base / "admission.json"
    path.write_bytes(candidate.h.encoded(admission))
    output = fixture.base / "candidate"
    manifest = candidate.seal(fixture.output, path, output, environment=fixture.environment,
                              now=fixtures.NOW + timedelta(seconds=5))
    try:
        yield fixture, output, manifest, path
    finally:
        fixture.doCleanups()


def test_v2_preserves_exact_signed_bytes_without_extending_legacy_authority(sealed):
    fixture, output, manifest, _ = sealed
    later = fixtures.NOW + timedelta(hours=1)
    result, request, _ = candidate.load_candidate(output, now=later)
    assert result == manifest
    assert request == fixture.request()
    for name in checkpoint.ASSET_NAMES:
        assert (output / "checkpoint/assets" / name).read_bytes() == (fixture.assets / name).read_bytes()
    with pytest.raises(ValueError, match="expired"):
        checkpoint.load_checkpoint(fixture.output, now=later)


def test_amd64_candidate_binds_the_exact_checkpoint_roster(sealed):
    fixture, _, _, admission = sealed
    fixture.select_amd64_assets()
    fixture.output = fixture.base / "amd64-checkpoint"
    request = fixture.prepare(amd64_only=True)
    output = fixture.base / "amd64-candidate"
    now = fixtures.NOW + timedelta(seconds=5)
    manifest = candidate.seal(fixture.output, admission, output, environment=fixture.environment, now=now)
    assert set(manifest["files"]) == candidate.AMD64_FILES
    assert candidate.load_candidate(output, now=now)[:2] == (manifest, request)


def test_candidate_seals_and_reopens_the_exact_product_checkpoint(sealed):
    fixture, _, _, admission = sealed
    fixture.add_product_inventory()
    fixture.output = fixture.base / "product-checkpoint"
    request = fixture.prepare(product_inventory=True)
    destination = fixture.base / "product-candidate"
    observed = fixtures.NOW + timedelta(seconds=5)
    manifest = candidate.seal(fixture.output, admission, destination,
                              environment=fixture.environment, now=observed)
    assert set(manifest["files"]) == candidate.PRODUCT_FILES
    assert candidate.load_candidate(destination, now=observed)[:2] == (manifest, request)
    api = API(destination, manifest)
    fetched = candidate.fetch(api, fixtures.RUN, fixture.base / "product-download", now=observed)
    assert fetched[:2] == (manifest, request)
    arm_asset = destination / "checkpoint/assets/marty-deploy-linux-arm64"
    arm_asset.write_bytes(b"unexpected historical member")
    mixed = fixture.base / "mixed-download"
    with pytest.raises(ValueError, match="unexpected files"):
        candidate.fetch(API(destination, manifest), fixtures.RUN, mixed, now=observed)
    assert not mixed.exists()
    arm_asset.unlink()
    path = destination / "checkpoint/assets" / (checkpoint.PRODUCT_INVENTORY + ".sigstore.json")
    path.unlink()
    with pytest.raises(ValueError, match="archived asset set"):
        candidate.load_candidate(destination, now=observed)


def test_renamed_v2_seal_binds_checkpoint_and_policy_to_exact_publisher(sealed):
    fixture, output, historical, admission = sealed
    repository = "ElevenID/application"
    environment = dict(fixture.environment, GITHUB_REPOSITORY=repository,
                       GITHUB_WORKFLOW_REF=f"{repository}/{checkpoint.WORKFLOW}@refs/heads/main")
    observed = fixtures.NOW + timedelta(seconds=5)
    with pytest.raises(ValueError, match="producer differs"):
        candidate.seal(fixture.output, admission, fixture.base / "wrong-producer",
                       environment=environment, now=observed)
    assert not (fixture.base / "wrong-producer").exists()

    fixture.make_fixture(repository=repository)
    fixture.output = fixture.base / "renamed-checkpoint"
    request = fixture.prepare(environment=environment)
    destination = fixture.base / "renamed-candidate"
    manifest = candidate.seal(fixture.output, admission, destination, environment=environment, now=observed)
    assert manifest["repository"] == repository
    assert manifest["policy_sha256"] == candidate.policy_digest(repository=repository)
    assert manifest["policy_sha256"] != historical["policy_sha256"]
    assert candidate.load_candidate(destination, now=observed, repository=repository)[:2] == (manifest, request)
    with pytest.raises(ValueError, match="producer contract"):
        candidate.load_candidate(destination, now=observed)
    with pytest.raises(ValueError, match="producer contract"):
        candidate.load_candidate(output, now=observed, repository=repository)

    foreign_label = {**historical, "repository": repository, "policy_sha256": manifest["policy_sha256"]}
    foreign_label["candidate_id"] = candidate.candidate_identity(foreign_label)
    (output / "candidate.json").write_bytes(candidate.h.encoded(foreign_label))
    with pytest.raises(ValueError, match="original authorized handoff"):
        candidate.load_candidate(output, now=observed, repository=repository)


def test_historical_candidate_policy_digest_is_exactly_preserved(sealed):
    _, _, historical, _ = sealed
    raw = (candidate.ROOT / candidate.POLICY_PATH).read_bytes()
    original = candidate.h.sha256(candidate.h.encoded({
        "policy_sha256": candidate.h.sha256(raw),
        "program_sha256": candidate.program_digest(candidate.ROOT),
    }))
    assert historical["policy_sha256"] == original


def test_v2_creation_still_requires_original_active_checkpoint_and_first_attempt(sealed):
    fixture, _, _, path = sealed
    with pytest.raises(ValueError, match="expired"):
        candidate.seal(fixture.output, path, fixture.base / "late", environment=fixture.environment,
                       now=fixtures.NOW + timedelta(minutes=16))
    with pytest.raises(ValueError, match="first-attempt"):
        candidate.seal(fixture.output, path, fixture.base / "rerun",
                       environment={**fixture.environment, "GITHUB_RUN_ATTEMPT": "2"}, now=fixtures.NOW)


@pytest.mark.parametrize("mutation", ["schema-less", "prior-schema", "foreign-contract", "prior-checkpoint", "prior-policy", "foreign-intent"])
def test_reservation_candidate_rejects_old_or_mixed_contract_evidence(sealed, mutation):
    fixture, output, manifest, path = sealed
    if mutation in {"schema-less", "prior-schema", "foreign-contract"}:
        value = json.loads(path.read_bytes())
        if mutation == "schema-less":
            value.pop("schema"); value.pop("tag_handoff_contract")
        elif mutation == "prior-schema":
            value["schema"] = "marty.release-tag-admission/v1"
        else:
            value["tag_handoff_contract"] = "marty.atomic-main-tag/v1"
        with pytest.raises(ValueError):
            candidate.validate_admission(value)
    elif mutation == "prior-checkpoint":
        request_path = output / "checkpoint/request.json"
        value = json.loads(request_path.read_bytes())
        value["schema"] = "elevenid.stable-publication-checkpoint/v1"
        request_path.write_bytes(candidate.h.encoded(value))
        # Rehashing unsigned containers cannot promote old atomic evidence.
        manifest["files"]["checkpoint/request.json"] = {
            "size": request_path.stat().st_size, "sha256": candidate.h.file_digest(request_path)}
        manifest["candidate_id"] = candidate.candidate_identity(manifest)
        (output / "candidate.json").write_bytes(candidate.h.encoded(manifest))
        with pytest.raises(ValueError):
            candidate.load_candidate(output, now=fixtures.NOW + timedelta(seconds=5))
    elif mutation == "prior-policy":
        policy = copy.deepcopy(candidate.POLICY)
        policy["schema"] = "elevenid.stable-publication-policy/v2"
        policy.pop("tag_handoff_contract")
        foreign = fixture.base / "foreign-policy"
        (foreign / "release").mkdir(parents=True)
        (foreign / candidate.POLICY_PATH).write_bytes(candidate.h.encoded(policy))
        with pytest.raises(ValueError):
            candidate.policy_digest(foreign)
    else:
        value = json.loads(path.read_bytes())
        value["intent_tag"] = "v-release-intent-1.2.4"
        path.write_bytes(candidate.h.encoded(value))
        with pytest.raises(ValueError, match="another release version"):
            candidate.seal(fixture.output, path, fixture.base / "foreign-owner", environment=fixture.environment,
                           now=fixtures.NOW + timedelta(seconds=5))


@pytest.mark.parametrize("field,value", [("schema", checkpoint.SCHEMA), ("run_attempt", True),
    ("run_attempt", 2), ("run_id", True), ("repository", "foreign/repo"),
    ("producer_workflow", candidate.PUBLISHER_WORKFLOW), ("source_sha", "main"),
    ("tag", "v1.2.3/foreign"), ("unexpected", "value")])
def test_closed_candidate_identity(sealed, field, value):
    _, _, manifest, _ = sealed
    changed = copy.deepcopy(manifest); changed[field] = value
    changed["candidate_id"] = candidate.candidate_identity(changed)
    with pytest.raises(ValueError):
        candidate.validate_manifest(changed, now=fixtures.NOW + timedelta(seconds=5))


def test_candidate_expiry_is_fixed_and_future_creation_is_rejected(sealed):
    _, _, manifest, _ = sealed
    for clock in (fixtures.NOW, fixtures.NOW + timedelta(days=1, seconds=5)):
        with pytest.raises(ValueError):
            candidate.validate_manifest(manifest, now=clock)
    changed = copy.deepcopy(manifest); changed["not_after"] = "2026-11-06T01:02:08Z"
    changed["candidate_id"] = candidate.candidate_identity(changed)
    with pytest.raises(ValueError):
        candidate.validate_manifest(changed, now=fixtures.NOW + timedelta(seconds=5))


@pytest.mark.parametrize("operation", ["asset", "request", "gate", "extra", "symlink", "hardlink"])
def test_candidate_files_fail_closed(sealed, operation):
    _, output, _, _ = sealed
    path = output / "checkpoint/assets/marty-ui-sbom.cdx.json"
    if operation == "asset":
        path.write_bytes(b"changed signed bytes")
    elif operation == "request":
        (output / "checkpoint/request.json").write_bytes(b"{}")
    elif operation == "gate":
        (output / "checkpoint/official-interoperability.json").write_bytes(b"{}")
    elif operation == "extra":
        (output / "extra").write_text("foreign")
    elif operation == "symlink":
        path.unlink(); path.symlink_to(output / "candidate.json")
    else:
        import os
        os.link(path, output.parent / "linked")
    with pytest.raises((ValueError, OSError)):
        candidate.load_candidate(output, now=fixtures.NOW + timedelta(seconds=5))


def test_existing_candidate_cannot_be_reopened_to_refresh_lifetime(sealed):
    fixture, output, manifest, path = sealed
    with pytest.raises((ValueError, OSError)):
        candidate.seal(fixture.output, path, output, environment=fixture.environment,
                       now=fixtures.NOW + timedelta(seconds=20))
    assert candidate.load_candidate(output, now=fixtures.NOW + timedelta(seconds=20))[0] == manifest


class API(candidate.h.GitHub):
    def __init__(self, directory, manifest):
        super().__init__(repository=manifest["repository"])
        self.run_value = {"id": fixtures.RUN, "path": candidate.h.CD_WORKFLOW,
            "event": "workflow_dispatch", "head_branch": "main", "head_sha": fixtures.SOURCE,
            "run_attempt": 1, "repository": {"id": candidate.h.REPOSITORY_ID, "full_name": self.repository},
            "status": "completed", "conclusion": "success"}
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for path in directory.rglob("*"):
                if path.is_file():
                    archive.writestr(str(path.relative_to(directory)), path.read_bytes())
        self.archive = stream.getvalue()
        self.items = [{"id": 123, "name": candidate.artifact_name(fixtures.RUN, fixtures.TAG), "expired": False,
                       "digest": candidate.h.sha256(self.archive), "size_in_bytes": len(self.archive),
                       "workflow_run": {"id": fixtures.RUN, "head_sha": fixtures.SOURCE, "head_branch": "main", "run_attempt": 1}}]

    def json(self, path, **kwargs):
        if path == f"repos/{self.repository}":
            return {"id": candidate.h.REPOSITORY_ID, "node_id": candidate.h.REPOSITORY_NODE,
                    "full_name": self.repository}
        assert path == f"repos/{self.repository}/actions/runs/{fixtures.RUN}"
        return copy.deepcopy(self.run_value)

    def artifacts(self, run_id):
        assert run_id == fixtures.RUN
        return copy.deepcopy(self.items)

    def download(self, artifact, path):
        path.write_bytes(self.archive)


def test_fetch_binds_original_successful_cd_and_exact_artifact(sealed):
    fixture, output, manifest, _ = sealed
    api = API(output, manifest)
    actual, request, _, artifact = candidate.fetch(api, fixtures.RUN, fixture.base / "download",
                                                 now=fixtures.NOW + timedelta(hours=1))
    assert actual == manifest and request == fixture.request() and artifact["id"] == 123


@pytest.mark.parametrize("key,value", [("conclusion", "failure"), ("status", "in_progress"),
    ("run_attempt", 2), ("run_attempt", True), ("path", candidate.PUBLISHER_WORKFLOW),
    ("event", "pull_request"), ("head_branch", "foreign")])
def test_failed_rerun_or_foreign_original_producer_is_refused(sealed, key, value):
    fixture, output, manifest, _ = sealed
    api = API(output, manifest); api.run_value[key] = value
    with pytest.raises(ValueError):
        candidate.fetch(api, fixtures.RUN, fixture.base / "download", now=fixtures.NOW + timedelta(seconds=5))


def test_only_automatic_legacy_completion_may_skip_absent_candidate(sealed):
    _, output, manifest, _ = sealed
    api = API(output, manifest); api.items = []
    assert candidate.find_artifact(api, fixtures.RUN, allow_absent=True) is None
    with pytest.raises(ValueError):
        candidate.find_artifact(api, fixtures.RUN)
    api = API(output, manifest); api.items *= 2
    with pytest.raises(ValueError):
        candidate.find_artifact(api, fixtures.RUN, allow_absent=True)


def test_reindexed_signed_asset_cannot_evade_original_checkpoint_semantics(sealed):
    _, output, manifest, _ = sealed
    path = output / "checkpoint/assets/install.sh"
    path.write_bytes(b"foreign installer")
    changed = copy.deepcopy(manifest)
    changed["files"]["checkpoint/assets/install.sh"] = {"size": path.stat().st_size, "sha256": candidate.h.file_digest(path)}
    changed["candidate_id"] = candidate.candidate_identity(changed)
    (output / "candidate.json").write_bytes(candidate.h.encoded(changed))
    with pytest.raises(ValueError):
        candidate.load_candidate(output, now=fixtures.NOW + timedelta(seconds=5))
