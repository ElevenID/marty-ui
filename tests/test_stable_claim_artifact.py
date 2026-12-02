from __future__ import annotations

import io
import json
import zipfile

import pytest
import yaml

from scripts import release_transaction as transaction
from scripts import stable_claim_artifact as importer

SOURCE = "a" * 40
RUN_ID = 123
TAG = "v1.2.3"
ROUTE = f"repositories/{importer.h.REPOSITORY_ID}/actions/runs/{RUN_ID}"


@pytest.mark.parametrize("repository", importer.h.READ_REPOSITORIES)
@pytest.mark.parametrize("fault", [None, "head_repo", "artifact_repo", "digest", "evidence", "duplicate"])
def test_claim_import_rechecks_exact_run_and_archive(tmp_path, monkeypatch, repository, fault):
    lock = tmp_path / "stack-lock.json"
    lock.write_text(json.dumps(dict(schema="marty.stack-lock/v1", release="marty-ui@1.2.3",
                                    release_state="eligible")), encoding="utf-8")
    claim = transaction.create_claim(repository=repository, tag=TAG, source_sha=SOURCE,
        stack_lock=lock, claim_run_id=str(RUN_ID), image_uris=transaction.IMAGE_URIS,
        tag_absent=True, release_absent=True,
        version_tags_absent=dict.fromkeys(transaction.REQUIRED_IMAGE_ROLES, True))
    evidence = dict(schema="elevenid.stack-tag-preparation/v1", repository=repository,
                    source_sha=SOURCE, tag=TAG, preparation_run_id=RUN_ID)
    if fault == "evidence":
        evidence["repository"] = next(name for name in importer.h.READ_REPOSITORIES if name != repository)
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr(importer.CLAIM, json.dumps(claim))
        archive.writestr(importer.EVIDENCE, json.dumps(evidence))
    archive_bytes = raw.getvalue()
    identity = dict(id=importer.h.REPOSITORY_ID, full_name=repository)
    run = dict(id=RUN_ID, path=importer.CLAIM_WORKFLOW, event="workflow_dispatch",
               head_branch="main", head_sha=SOURCE, run_attempt=1, status="completed",
               conclusion="success", repository=identity, head_repository=identity.copy())
    if fault == "head_repo":
        run["head_repository"]["id"] = 42
    artifact = dict(id=1234, name=importer.ARTIFACT_PREFIX + TAG, expired=False,
                    size_in_bytes=len(archive_bytes), digest=importer.h.sha256(archive_bytes),
                    workflow_run=dict(id=RUN_ID, head_sha=SOURCE, head_branch="main",
                        repository_id=importer.h.REPOSITORY_ID, head_repository_id=importer.h.REPOSITORY_ID))
    if fault == "artifact_repo":
        artifact["workflow_run"]["head_repository_id"] = 42
    elif fault == "digest":
        artifact["digest"] = "sha256:" + "f" * 64
    artifacts = [artifact, {**artifact, "id": 1235}] if fault == "duplicate" else [artifact]

    def command(args, *, destination=None, **kwargs):
        if destination is not None:
            assert args[-1] == f"repositories/{importer.h.REPOSITORY_ID}/actions/artifacts/1234/zip"
            assert kwargs["maximum"] == len(archive_bytes)
            destination.write_bytes(archive_bytes)
            return 0, b""
        assert args[args.index("--method") + 1] == "GET"
        if ROUTE in args:
            payload = run
        else:
            assert f"{ROUTE}/artifacts?per_page=100&page=1" in args
            payload = dict(total_count=len(artifacts), artifacts=artifacts)
        return 0, b"HTTP/2.0 200 OK\r\n\r\n" + json.dumps(payload).encode()

    monkeypatch.setattr(importer.h, "command", command)
    github = importer.h.GitHub()
    output = tmp_path / "claim"
    args = dict(run_id=RUN_ID, source=SOURCE, repository=repository, stack_lock=lock, output=output)
    if fault is None:
        assert importer.fetch_claim(github, **args) == claim
        assert {path.name for path in output.iterdir()} == {importer.CLAIM, importer.EVIDENCE}
    else:
        with pytest.raises(importer.h.HandoffError):
            importer.fetch_claim(github, **args)
        assert not output.exists()
    assert github.mutations == []


def test_cd_imports_by_original_run_before_validating_transaction():
    from pathlib import Path

    source = Path(__file__).resolve().parents[1]
    steps = yaml.safe_load((source / ".github/workflows/cd.yml").read_text())["jobs"]["resolve-transaction"]["steps"]
    names = [step.get("name") for step in steps]
    imported = names.index("Import the exact original stack-release-claim-v artifact")
    assert names.index("Wait for the admitted original claim before downloading it") < imported
    assert imported < names.index("Validate the exact durable transaction")
    assert 'python scripts/stable_claim_artifact.py --run-id "$CLAIM_RUN_ID"' in steps[imported]["run"]
