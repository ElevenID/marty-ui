from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shlex
import shutil
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SPEC = importlib.util.spec_from_file_location("scripts.official_review_gate", ROOT / "scripts/official_review_gate.py")
assert SPEC and SPEC.loader
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)
LANES = ["oid4vci-issuer", "oid4vp-final", "oid4vp-url-query", "oid4vp-mdoc", "haip", "w3c-v2", "eudi"]



def test_stack_release_requires_runtime_receipts_on_both_official_gate_steps():
    workflow = yaml.safe_load((ROOT / ".github/workflows/cd.yml").read_text(encoding="utf-8"))
    gate_steps = workflow["jobs"]["official-gate-evidence"]["steps"]
    for phase in ("snapshot", "qualify"):
        command, = (
            step["run"]
            for step in gate_steps
            if step.get("run", "").startswith(f"python scripts/official_review_gate.py {phase} ")
        )
        assert "--require-gateway-runtime" in shlex.split(command)


def manifest(repository, source):
    return json.dumps({"schema": "marty.stack/v1", "components": [
        {"name": "marty-ui", "repository": repository, "commit": source}]}).encode()


@pytest.mark.parametrize(("defect", "error"), [
    (None, None),
    ("missing", "lacks the candidate services image receipt"),
    ("foreign", "lacks the candidate services image receipt"),
    ("different", "different gateway image IDs"),
    ("ambiguous-manifest", "exactly one immutable services image"),
])
def test_runtime_binding_is_required_when_candidate_gate_opts_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, defect: str | None, error: str | None,
) -> None:
    uri = "ghcr.io/elevenid/marty-ui-oss/services"
    digest = "sha256:" + "1" * 64
    image_id = "sha256:" + "2" * 64
    service = {"type": "oci", "uri": uri, "digest": digest}
    artifacts = [service, service] if defect == "ambiguous-manifest" else [service]
    manifest = {"schema": "marty.stack/v1", "components": [{"name": "marty-ui", "artifacts": artifacts}]}
    (tmp_path / "stack-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    for lane in LANES:
        directory = tmp_path / "official-summaries" / f"official-{lane}-17-2"
        directory.mkdir(parents=True)
        receipt = {"image_reference": f"{uri}@{digest}", "image_id": image_id}
        if lane == "eudi":
            if defect == "missing":
                receipt = None
            if defect == "foreign":
                receipt["image_reference"] = f"{uri}@sha256:" + "3" * 64
            if defect == "different":
                receipt["image_id"] = "sha256:" + "3" * 64
        (directory / "summary.json").write_text(json.dumps({"gateway_runtime": receipt}), encoding="utf-8")

    args = argparse.Namespace(snapshot=tmp_path, run_id=17, validator=Path("validator"),
                              source="a" * 40, harness="b" * 40, require_gateway_runtime=True)
    monkeypatch.setattr(gate, "command", lambda _command: b"independent Rust validation")
    if error is None:
        assert gate.validator(args, 2, ["--prepare-review"]) == b"independent Rust validation"
    else:
        with pytest.raises(ValueError, match=error):
            gate.validator(args, 2, ["--prepare-review"])


@pytest.fixture
def fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Transport-only controls: module/candidate/outcome validation is tested
    # with the real Rust implementation in release-evidence/tests/official.rs.
    args = argparse.Namespace(validator=Path("owned-validator"), manifest=tmp_path / "candidate.json",
                              snapshot=tmp_path / "snapshot",
                              output=tmp_path / "gate.json", source="a" * 40, harness="b" * 40,
                              run_id=17, current_attempt=2)
    args.manifest.write_bytes(manifest(gate.REPOSITORY, args.source))
    for key, value in {"GITHUB_REPOSITORY": gate.REPOSITORY, "GITHUB_REF": "refs/heads/main",
                       "GITHUB_REF_PROTECTED": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
                       "GITHUB_WORKFLOW_REF": f"{gate.REPOSITORY}/{gate.handoff.CD_WORKFLOW}@refs/heads/main",
                       "GITHUB_REPOSITORY_ID": gate.REPOSITORY_ID, "GITHUB_SHA": args.source,
                       "GITHUB_RUN_ID": "17", "GITHUB_RUN_ATTEMPT": "2"}.items():
        monkeypatch.setenv(key, value)
    calls = []
    plan = json.dumps({"pending": ["transport-unit-fixture-only"], "release_qualified": False}).encode()

    def validator(arguments, **kwargs):
        calls.append(arguments)
        if arguments[1:] == ["--list-lanes"]:
            return json.dumps(LANES).encode()
        if arguments[1] == "--prepare-review":
            return plan
        return b'{"unit_fixture_only":true}'

    monkeypatch.setattr(gate, "command", validator)

    def source_authority(github, source, executable, **kwargs):
        calls.append(("source_authority", source, executable))
        return github.main()["commit"]["sha"]

    monkeypatch.setattr(gate.source_authority, "authenticated_current", source_authority)
    frozen = tmp_path / "frozen"
    frozen.mkdir()
    (frozen / "stack-manifest.json").write_bytes(args.manifest.read_bytes())
    (frozen / "origin-attempt.txt").write_bytes(b"1\n")
    (frozen / "assessment.json").write_bytes(plan)

    class GitHub(gate.GitHub):
        def __init__(self):
            super().__init__()
            self.calls = []
            self.identity = {"id": gate.handoff.REPOSITORY_ID, "node_id": gate.handoff.REPOSITORY_NODE,
                             "full_name": self.repository}
            self.artifacts = [{"name": "official-evidence-input-17", "expired": False}]
            self.branch = {"name": "main", "protected": True, "commit": {"sha": "c" * 40}}

        def api(self, path, **kwargs):
            self.calls.append(("api", path, kwargs))
            if not path:
                return json.dumps(self.identity).encode()
            if path.startswith("actions/"):
                return json.dumps([{"artifacts": self.artifacts}]).encode()
            if path == "branches/main":
                return json.dumps(self.branch).encode()
            return b"protected-main-record-unit-fixture-only"

        def download(self, run_id, name, directory):
            self.calls.append(("download", run_id, name))
            if name == "official-evidence-input-17":
                shutil.copytree(frozen, directory)
            else:
                directory.mkdir(parents=True)
                (directory / "summary.json").write_bytes(b"transport-unit-fixture-only")

    return args, GitHub(), calls, frozen


def test_renamed_collector_requires_exact_manifest_and_authenticated_repository(fixture, monkeypatch):
    args, github, _, _ = fixture
    repository = "ElevenID/application"
    github.repository = repository
    args.current_attempt = 1
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("GITHUB_REPOSITORY", repository)
    monkeypatch.setenv("GITHUB_WORKFLOW_REF", f"{repository}/{gate.handoff.CD_WORKFLOW}@refs/heads/main")
    with pytest.raises(ValueError, match="manifest producer differs"):
        gate.snapshot(args, github)
    assert not github.calls and not args.snapshot.exists()

    args.manifest.write_bytes(manifest(repository, args.source))
    with pytest.raises(ValueError, match="repository identity differs"):
        gate.snapshot(args, github)
    assert github.calls == [("api", "", {})]
    github.identity["full_name"] = repository
    github.artifacts = [{"name": f"official-{lane}-17-1", "expired": False} for lane in LANES]
    assert gate.snapshot(args, github) is True
    assert (args.snapshot / "stack-manifest.json").read_bytes() == args.manifest.read_bytes()

    github.branch["commit"]["sha"] = args.source
    assessment = (args.snapshot / "assessment.json").read_bytes()
    result = json.dumps({"schema": "marty.official-release-gate/v2", "automated_qualification": {
        "request_sha256": "sha256:" + hashlib.sha256(assessment).hexdigest(),
        "automated_cases": 1}}).encode()
    monkeypatch.setattr(gate, "validator", lambda _args, _attempt, mode: assessment if mode == ["--prepare-review"] else result)

    def authority(raw, transaction, *, run_id):
        assert raw == result and transaction["repository"] == repository and run_id == args.run_id
        return {"protected_main_commit": args.source, "review_required": False, "harness_sha": args.harness,
                "manifest_sha256": "sha256:" + hashlib.sha256(args.manifest.read_bytes()).hexdigest()}

    monkeypatch.setattr(gate, "gate_authority", authority)
    gate.qualify(args, github)
    assert args.output.read_bytes() == result


def test_snapshot_can_read_historical_origin_but_bounded_qualification_rejects_retry(fixture) -> None:
    args, github, calls, _ = fixture
    assert gate.snapshot(args, github) is False
    downloads = [call for call in github.calls if call[0] == "download"]
    assert downloads == [("download", 17, "official-evidence-input-17")]
    assert calls[-1][-2:] == ["1", str(args.snapshot / "official-summaries")]
    with pytest.raises(ValueError, match="original protected-main dispatch attempt"):
        gate.qualify(args, github)
    assert not args.output.exists()
    assert not any(call[0] == "api" and call[1] == "branches/main" for call in github.calls)


def test_first_collection_downloads_the_complete_current_set_before_freezing(fixture) -> None:
    args, github, calls, _ = fixture
    github.artifacts = [{"name": f"official-{lane}-17-2", "expired": False} for lane in LANES]
    assert gate.snapshot(args, github) is True
    assert [call[2] for call in github.calls if call[0] == "download"] == [f"official-{lane}-17-2" for lane in LANES]
    assert (args.snapshot / "origin-attempt.txt").read_bytes() == b"2\n"
    assert calls[-1][-2] == "2"


def test_interrupted_snapshot_upload_recovers_the_completed_origin_without_protocol_replay(fixture) -> None:
    args, github, calls, _ = fixture
    github.artifacts = [{"name": f"official-{lane}-17-1", "expired": False} for lane in LANES]
    assert gate.snapshot(args, github) is True
    assert [call[2] for call in github.calls if call[0] == "download"] == [f"official-{lane}-17-1" for lane in LANES]
    assert (args.snapshot / "origin-attempt.txt").read_bytes() == b"1\n"
    assert calls[-1][-2] == "1"


def test_a_newer_partial_collection_cannot_be_hidden_by_an_older_complete_set(fixture) -> None:
    args, github, _, _ = fixture
    github.artifacts = [{"name": f"official-{lane}-17-1", "expired": False} for lane in LANES]
    github.artifacts += [{"name": "official-oid4vp-final-17-2", "expired": False}]
    with pytest.raises(ValueError, match="incomplete"):
        gate.snapshot(args, github)
    assert not args.snapshot.exists()
    assert not any(call[0] == "download" for call in github.calls)


@pytest.mark.parametrize("artifact_change", ["expired", "duplicate", "newer-lane"])
def test_expired_ambiguous_or_newer_evidence_cannot_fall_back_to_an_old_snapshot(fixture, artifact_change) -> None:
    args, github, _, _ = fixture
    if artifact_change == "expired":
        github.artifacts[0]["expired"] = True
    elif artifact_change == "duplicate":
        github.artifacts += [dict(github.artifacts[0])]
    else:
        github.artifacts += [{"name": "official-oid4vp-final-17-2", "expired": False}]
    with pytest.raises(ValueError):
        gate.snapshot(args, github)
    assert not args.output.exists()
    assert not any(call[0] == "api" and call[1] == "branches/main" for call in github.calls)


@pytest.mark.parametrize("changed", ["manifest", "request", "future-attempt"])
def test_mutated_frozen_inputs_are_rejected_before_loading_authorization(fixture, changed) -> None:
    args, github, _, frozen = fixture
    if changed == "manifest":
        (frozen / "stack-manifest.json").write_bytes(b"other-candidate")
    elif changed == "request":
        (frozen / "assessment.json").write_bytes(b"other-request")
    else:
        (frozen / "origin-attempt.txt").write_bytes(b"3\n")
    with pytest.raises(ValueError):
        gate.snapshot(args, github)
    assert not args.output.exists()


@pytest.mark.parametrize(("key", "value"), [("GITHUB_REPOSITORY", "other/repository"),
                                          ("GITHUB_REF", "refs/heads/feature"),
                                          ("GITHUB_RUN_ID", "18"), ("GITHUB_RUN_ATTEMPT", "1"),
                                          ("GITHUB_REF_PROTECTED", "false"),
                                          ("GITHUB_REPOSITORY_ID", "1")])
def test_foreign_contexts_fail_before_network_or_filesystem_mutation(fixture, monkeypatch, key, value) -> None:
    args, github, _, _ = fixture
    monkeypatch.setenv(key, value)
    with pytest.raises(ValueError):
        gate.snapshot(args, github)
    assert not github.calls and not args.snapshot.exists()


@pytest.mark.parametrize("protected", [False, None, "true"])
def test_only_real_protected_main_can_qualify_the_candidate(fixture, monkeypatch, protected) -> None:
    args, github, _, _ = fixture
    gate.snapshot(args, github)
    args.current_attempt = 1
    for key, value in {"GITHUB_RUN_ATTEMPT": "1", "GITHUB_EVENT_NAME": "workflow_dispatch",
                       "GITHUB_SHA": args.source, "GITHUB_REPOSITORY_ID": gate.REPOSITORY_ID}.items():
        monkeypatch.setenv(key, value)
    github.branch["protected"] = protected
    with pytest.raises(ValueError):
        gate.qualify(args, github)
    assert not args.output.exists()
    assert not any(call[0] == "api" and call[1].startswith("contents/") for call in github.calls)


def test_local_forged_record_is_never_used_as_authorization(fixture, monkeypatch) -> None:
    args, github, _, _ = fixture
    gate.snapshot(args, github)
    args.current_attempt = 1
    for key, value in {"GITHUB_RUN_ATTEMPT": "1", "GITHUB_EVENT_NAME": "workflow_dispatch",
                       "GITHUB_SHA": args.source, "GITHUB_REPOSITORY_ID": gate.REPOSITORY_ID}.items():
        monkeypatch.setenv(key, value)
    legacy = args.manifest.parent / "official-review-authorization"
    legacy.mkdir()
    record = legacy / "record.json"
    record.write_bytes(b'{"verdict":"accepted"}')
    github.branch["commit"]["sha"] = args.source
    with pytest.raises(ValueError, match="automated v2"):
        gate.qualify(args, github)
    assert record.read_bytes() == b'{"verdict":"accepted"}'
    assert not args.output.exists()


def _original_dispatch(fixture, monkeypatch: pytest.MonkeyPatch):
    args, github, calls, _ = fixture
    gate.snapshot(args, github)
    args.current_attempt = 1
    for key, value in {"GITHUB_RUN_ATTEMPT": "1", "GITHUB_EVENT_NAME": "workflow_dispatch",
                       "GITHUB_SHA": args.source, "GITHUB_REPOSITORY_ID": gate.REPOSITORY_ID}.items():
        monkeypatch.setenv(key, value)
    return args, github, calls


def test_policy_compatible_descendant_is_checked_before_automated_evidence(fixture, monkeypatch) -> None:
    args, github, calls = _original_dispatch(fixture, monkeypatch)
    github.branch["commit"]["sha"] = "d" * 40
    with pytest.raises(ValueError, match="automated v2"):
        gate.qualify(args, github)
    assert ("source_authority", args.source, args.source) in calls
    assert not args.output.exists()


def test_source_authority_rejection_stops_before_automated_evidence(fixture, monkeypatch) -> None:
    args, github, calls = _original_dispatch(fixture, monkeypatch)
    github.branch["commit"]["sha"] = "d" * 40

    def reject(*_args, **_kwargs):
        raise gate.source_authority.SourceAuthorityError("release program changed")

    monkeypatch.setattr(gate.source_authority, "authenticated_current", reject)
    with pytest.raises(ValueError, match="release program changed"):
        gate.qualify(args, github)
    assert not any(isinstance(call, list) and "--automated" in call for call in calls)
    assert not args.output.exists()


@pytest.mark.parametrize("reject_second", [False, True])
def test_compatible_main_is_rechecked_before_exclusive_gate_output(fixture, monkeypatch, reject_second) -> None:
    args, github, _ = _original_dispatch(fixture, monkeypatch)
    github.branch["commit"]["sha"] = "d" * 40
    request = (args.snapshot / "assessment.json").read_bytes()
    result = json.dumps({"schema": "marty.official-release-gate/v2",
                         "automated_qualification": {"request_sha256": "sha256:" + hashlib.sha256(request).hexdigest(),
                                                     "automated_cases": 1}}).encode()
    monkeypatch.setattr(gate, "validator", lambda _args, _attempt, mode: request if mode == ["--prepare-review"] else result)
    monkeypatch.setattr(gate, "gate_authority", lambda *_args, **_kwargs: {
        "protected_main_commit": args.source, "review_required": False, "harness_sha": args.harness,
        "manifest_sha256": "sha256:" + hashlib.sha256(args.manifest.read_bytes()).hexdigest()})
    reads = []

    def source_authority(github, source, executable, **kwargs):
        reads.append((source, executable, kwargs["verified"]))
        if reject_second and len(reads) == 2:
            raise gate.source_authority.SourceAuthorityError("protected main policy changed")
        return github.main()["commit"]["sha"]

    monkeypatch.setattr(gate.source_authority, "authenticated_current", source_authority)
    if reject_second:
        with pytest.raises(ValueError, match="protected main policy changed"):
            gate.qualify(args, github)
        assert not args.output.exists()
    else:
        gate.qualify(args, github)
        assert args.output.read_bytes() == result
    assert len(reads) == 2 and all(row[:2] == (args.source, args.source) for row in reads)
    assert reads[0][2] is reads[1][2]


def test_github_host_cannot_be_redirected_by_local_defaults(monkeypatch) -> None:
    calls = []
    monkeypatch.setenv("GH_HOST", "untrusted.example")
    monkeypatch.setattr(gate, "command", lambda arguments: calls.append(arguments) or b"[]")
    github = gate.GitHub()
    github.api("branches/main")
    github.download(17, "official-evidence-input-17", Path("owned-output"))
    assert calls[0][:4] == ["gh", "api", "--hostname", "github.com"]
    assert calls[0][4] == "repos/ElevenID/marty-ui/branches/main"
    assert calls[1][calls[1].index("--repo") + 1] == "https://github.com/ElevenID/marty-ui"
