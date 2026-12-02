import hashlib
import json
from pathlib import Path

import pytest

from scripts.read_protected_passport_artifact import (
    ProtectedArtifactError, read_artifact,
)


RUN = 12345
SOURCE = "a" * 40


def metadata(workflow, repository="ElevenID/marty-ui"):
    return {
        "id": RUN, "event": "workflow_dispatch",
        "path": f".github/workflows/{workflow}",
        "head_branch": "v1.1.244", "head_sha": SOURCE,
        "run_attempt": 1, "status": "completed", "conclusion": "success",
        "run_started_at": "2026-10-01T12:00:00Z",
        "updated_at": "2026-10-01T12:10:00Z",
        "repository": {"id": 1140864197, "full_name": repository},
        "head_repository": {"id": 1140864197, "full_name": repository},
    }


def downloader(kind, *, run=None, artifact=None, extra=None):
    workflows = {
        "preliminary": ("passport-beta-preliminary.yml", "passport-beta-preliminary"),
        "soak": ("passport-beta-soak-sample.yml", "passport-beta-soak"),
        "publication": ("passport-beta-demo-publication.yml",
                        "passport-beta-demo-publication"),
    }
    workflow, prefix = workflows[kind]
    source = run or metadata(workflow)
    media = {}
    negative_runs = {}
    if kind == "preliminary":
        for case in ("unsigned", "foreign"):
            video_name = f"{case}-callback-uncut.webm"
            scan_name = f"{case}-callback-privacy-scan.json"
            video = f"{case} uncut synthetic video".encode()
            video_hash = hashlib.sha256(video).hexdigest()
            scan = json.dumps({
                "schemaVersion": 1, "passed": True, "findings": [],
                "videoSha256": video_hash, "frameSamplingFps": 2,
            }).encode()
            media[video_name] = video
            media[scan_name] = scan
            negative_runs[case] = {
                "video_sha256": video_hash,
                "privacy_scan_report_sha256": hashlib.sha256(scan).hexdigest(),
            }
    payload = artifact or ({
        "schema": "marty.passport-beta-preliminary/v1",
        "status": "qualified_for_recording", "negative_runs": negative_runs,
    } if kind == "preliminary" else {
        "schema": "marty.passport-beta-soak-sample/v1", "status": "observed",
        "protected_run": {"run_id": str(RUN), "workflow_commit": SOURCE},
    } if kind == "soak" else {
        "schema": "marty.passport-beta-demo-publication/v1",
        "status": "public_verified",
        "protected_run": {"run_id": str(RUN), "workflow_commit": SOURCE},
    })

    def execute(args):
        if args[-2:] == ["show", f"{SOURCE}:release/stack-lock.json"]:
            return json.dumps({"schema": "marty.stack-lock/v1",
                               "release": "marty-ui@1.1.244",
                               "release_state": "eligible"})
        if args[:2] == ["gh", "api"]:
            if args[2] == "repositories/1140864197/git/ref/tags/v1.1.244":
                return json.dumps({"ref": "refs/tags/v1.1.244",
                                   "object": {"type": "tag", "sha": "d" * 40}})
            if args[2] == "repositories/1140864197/git/tags/" + "d" * 40:
                return json.dumps({
                    "sha": "d" * 40,
                    "tag": "v1.1.244", "object": {"type": "commit", "sha": SOURCE},
                    "message": (f"Release-Transaction: {'e' * 64}\n"
                                f"Claim-Run: 123\nSource-SHA: {SOURCE}\n"),
                })
            if args[2].endswith("/actions/runs/123"):
                return json.dumps({
                    "id": 123, "path": ".github/workflows/prepare-stack-tag.yml",
                    "event": "workflow_dispatch", "head_branch": "main",
                    "head_sha": SOURCE, "status": "completed",
                    "conclusion": "success",
                })
            if args[2].endswith("/releases/tags/v1.1.244"):
                return json.dumps({"tag_name": "v1.1.244", "draft": False,
                                   "prerelease": False,
                                   "published_at": "2026-10-11T16:00:00Z"})
            assert args[2] == f"repositories/1140864197/actions/runs/{RUN}"
            return json.dumps(source)
        assert args[:3] == ["gh", "run", "download"]
        assert args[args.index("--repo") + 1] == source["repository"]["full_name"]
        destination = Path(args[args.index("--dir") + 1])
        (destination / f"{prefix}-{RUN}.json").write_text(json.dumps(payload))
        for name, contents in media.items():
            (destination / name).write_bytes(contents)
        if extra is not None:
            (destination / extra).write_text("unexpected")
        return ""

    return execute


def test_reads_exact_protected_preliminary_soak_and_publication():
    preliminary = read_artifact("preliminary", RUN,
                                execute=downloader("preliminary"))
    assert preliminary["kind"] == "preliminary"
    assert len(preliminary["artifact_sha256"]) == 64
    assert len(preliminary["media_sha256"]) == 4
    soak = read_artifact("soak", RUN, execute=downloader("soak"))
    assert soak["workflow_commit"] == SOURCE
    assert soak["value"]["protected_run"]["run_id"] == str(RUN)
    publication = read_artifact("publication", RUN,
                                execute=downloader("publication"))
    assert publication["kind"] == "publication"
    assert publication["artifact_name"] == f"passport-beta-demo-publication-{RUN}"


def test_reads_historical_protected_artifact_through_renamed_repository():
    run = metadata("passport-beta-soak-sample.yml", "ElevenID/application")
    assert read_artifact("soak", RUN, execute=downloader("soak", run=run))["workflow_commit"] == SOURCE


@pytest.mark.parametrize(("key", "value"), [
    ("repository", {"id": 1140864198, "full_name": "ElevenID/application"}),
    ("head_repository", {"id": 1140864198, "full_name": "ElevenID/application"}),
    ("head_repository", {"id": 1140864197, "full_name": "ElevenID/marty-ui"}),
    ("repository", {"id": 1140864197, "full_name": "Other/application"}),
])
def test_rejects_mismatched_retained_identity(key, value):
    run = metadata("passport-beta-soak-sample.yml", "ElevenID/application")
    run[key] = value
    with pytest.raises(ProtectedArtifactError, match="release-tag"):
        read_artifact("soak", RUN, execute=downloader("soak", run=run))


def test_rejects_unprotected_run_or_bad_workflow():
    wrong_branch = metadata("passport-beta-preliminary.yml")
    wrong_branch["head_branch"] = "feature"
    with pytest.raises(ProtectedArtifactError, match="release-tag"):
        read_artifact("preliminary", RUN,
                      execute=downloader("preliminary", run=wrong_branch))
    wrong_workflow = metadata("ci.yml")
    with pytest.raises(ProtectedArtifactError, match="release-tag"):
        read_artifact("preliminary", RUN,
                      execute=downloader("preliminary", run=wrong_workflow))


def test_rejects_soak_artifact_with_wrong_run_binding():
    forged = {"schema": "marty.passport-beta-soak-sample/v1",
              "status": "observed", "protected_run": {
                  "run_id": str(RUN + 1), "workflow_commit": SOURCE}}
    with pytest.raises(ProtectedArtifactError, match="does not bind"):
        read_artifact("soak", RUN,
                      execute=downloader("soak", artifact=forged))


def test_rejects_publication_artifact_with_wrong_run_binding():
    forged = {"schema": "marty.passport-beta-demo-publication/v1",
              "status": "public_verified", "protected_run": {
                  "run_id": str(RUN + 1), "workflow_commit": SOURCE}}
    with pytest.raises(ProtectedArtifactError, match="D-12 publication artifact"):
        read_artifact("publication", RUN,
                      execute=downloader("publication", artifact=forged))


def test_rejects_preliminary_with_unexpected_file_or_bad_media():
    with pytest.raises(ProtectedArtifactError, match="shape"):
        read_artifact("preliminary", RUN,
                      execute=downloader("preliminary", extra="unexpected.txt"))
    with pytest.raises(ProtectedArtifactError, match="differs from its receipt"):
        read_artifact("preliminary", RUN,
                      execute=downloader("preliminary", artifact={
                          "schema": "marty.passport-beta-preliminary/v1",
                          "status": "qualified_for_recording",
                          "negative_runs": {
                              case: {"video_sha256": "0" * 64,
                                     "privacy_scan_report_sha256": "0" * 64}
                              for case in ("unsigned", "foreign")},
                      }))
