from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "stack_tag_gate.py"
SPEC = importlib.util.spec_from_file_location("stack_tag_gate", SCRIPT)
assert SPEC and SPEC.loader
stack_tag_gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stack_tag_gate)

COMMIT = "a" * 40
TAG_OBJECT = "b" * 40
MISSING = object()
POLICY = {
    "schema": stack_tag_gate.SCHEMA,
    "required_workflows": [
        {"path": ".github/workflows/ci.yml", "event": "merge_group"},
        {"path": ".github/workflows/open-source-policy.yml", "event": "merge_group"},
        {"path": ".github/workflows/organization-quality.yml", "event": "merge_group"},
    ],
    "required_full_qualification": {
        "path": ".github/workflows/ci.yml",
        "events": ["schedule", "workflow_dispatch"],
    },
}


@pytest.mark.parametrize(
    ("tag", "tier", "version"),
    [
        ("v1.2.3", "stable", "1.2.3"),
        ("v1.2.4-nightly.20261005.123456789", "nightly", "1.2.4-nightly.20261005.123456789"),
    ],
)
def test_release_tag_tier_syntax(tag: str, tier: str, version: str) -> None:
    assert stack_tag_gate.classify_release_tag(tag) == (tier, version)


@pytest.mark.parametrize(
    "tag",
    [
        "v01.2.3",
        "v1.02.3",
        "v1.2.03",
        "v1.2.4-nightly.20260230.123",
        "v1.2.4-nightly.20261005.0",
        "v1.2.4-nightly.20261005.00123",
        "v1.2.4-nightly.20261005",
        "v1.2.4-rc.1",
        "v1.2.4-nightly.20261005.123.extra",
    ],
)
def test_release_tag_tier_rejects_unknown_or_ambiguous_tags(tag: str) -> None:
    with pytest.raises(stack_tag_gate.StackTagGateError):
        stack_tag_gate.classify_release_tag(tag)


def test_stable_stack_claim_rejects_nightly_tag() -> None:
    with pytest.raises(stack_tag_gate.StackTagGateError, match="invalid stable tag"):
        stack_tag_gate.version_from_tag("v1.2.4-nightly.20261005.123456789")


def write_stack_lock(
    repository: Path,
    *,
    release_state: object = stack_tag_gate.RELEASE_ELIGIBLE_STATE,
    release: str = "marty-ui@1.2.3",
    schema: object = stack_tag_gate.STACK_LOCK_SCHEMA,
) -> None:
    document: dict[str, object] = {"release": release}
    if schema is not MISSING:
        document["schema"] = schema
    if release_state is not MISSING:
        document["release_state"] = release_state
    release_directory = repository / "release"
    release_directory.mkdir()
    (release_directory / "stack-lock.json").write_text(
        json.dumps(document), encoding="utf-8"
    )


def test_stable_source_gate_rejects_nightly_even_with_eligible_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_stack_lock(tmp_path)
    monkeypatch.setattr(stack_tag_gate, "_git", lambda *_args: COMMIT)
    nightly = "v1.2.4-nightly.20261005.123456789"
    with pytest.raises(stack_tag_gate.StackTagGateError, match="invalid stable tag"):
        stack_tag_gate.require_release_eligible(tmp_path, nightly)
    with pytest.raises(stack_tag_gate.StackTagGateError, match="invalid stable tag"):
        stack_tag_gate.validate_source(tmp_path, nightly, COMMIT)


def run(run_id: int, path: str, event: str, **updates: object) -> dict[str, object]:
    value: dict[str, object] = {
        "id": run_id,
        "path": path,
        "event": event,
        "status": "completed",
        "conclusion": "success",
        "head_sha": COMMIT,
        "head_branch": "main",
        "created_at": f"2026-10-14T00:00:{run_id:02d}Z",
        "run_started_at": f"2026-10-14T00:00:{run_id:02d}Z",
    }
    value.update(updates)
    return value


def payload() -> dict[str, object]:
    return {
        "workflow_runs": [
            run(10, ".github/workflows/ci.yml", "merge_group"),
            run(11, ".github/workflows/open-source-policy.yml", "merge_group"),
            run(12, ".github/workflows/organization-quality.yml", "merge_group"),
            run(13, ".github/workflows/ci.yml", "workflow_dispatch"),
        ]
    }


def test_exact_head_terminal_workflows_pass() -> None:
    accepted = stack_tag_gate.validate_workflow_runs(payload(), POLICY, COMMIT, 99)
    assert [item["run_id"] for item in accepted] == [10, 11, 12, 13]


@pytest.mark.parametrize(("admitted", "attempt", "accepted"),
                         [(13, 1, True), (14, 1, False), (13, 2, False), (13, True, False),
                          (True, 1, False), (0, 1, False)])
def test_claim_is_bound_to_the_admitted_original_full_ci(admitted, attempt, accepted) -> None:
    document = payload()
    document["workflow_runs"][-1]["run_attempt"] = attempt
    if accepted:
        result = stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99, admitted)
        assert result[-1]["run_id"] == 13
    else:
        with pytest.raises(stack_tag_gate.StackTagGateError, match="admitted original run"):
            stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99, admitted)


def test_protected_ci_requires_explicit_policy_and_exact_latest_original(monkeypatch) -> None:
    monkeypatch.syspath_prepend(str(SCRIPT.parent))
    document = payload()
    document["workflow_runs"].pop()
    protected = document["workflow_runs"][0]
    identity = {"id": 1140864197, "full_name": "ElevenID/marty-ui"}
    protected.update(head_branch="gh-readonly-queue/main/pr-17-" + "b" * 40, run_attempt=1,
                     repository=identity, head_repository=identity.copy())
    with pytest.raises(stack_tag_gate.StackTagGateError, match="qualification is missing"):
        stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99, 10)
    policy = {**POLICY, "required_full_qualification": stack_tag_gate.FULL_CI_WITH_PROTECTED}
    accepted = stack_tag_gate.validate_workflow_runs(document, policy, COMMIT, 99, 10)
    assert [row["run_id"] for row in accepted] == [10, 11, 12]
    manual = run(13, ".github/workflows/ci.yml", "workflow_dispatch", conclusion="failure")
    document["workflow_runs"].append(manual)
    with pytest.raises(stack_tag_gate.StackTagGateError, match="later exact-main full CI"):
        stack_tag_gate.validate_workflow_runs(document, policy, COMMIT, 99, 10)
    document["workflow_runs"].pop()
    document["workflow_runs"].append({**protected, "id": 14, "run_started_at": "2026-10-14T00:00:14Z"})
    with pytest.raises(stack_tag_gate.StackTagGateError, match="qualification is missing"):
        stack_tag_gate.validate_workflow_runs(document, policy, COMMIT, 99, 10)
    document["workflow_runs"][-1]["run_attempt"] = 2
    with pytest.raises(stack_tag_gate.StackTagGateError, match="differs from its admitted original"):
        stack_tag_gate.validate_workflow_runs(document, policy, COMMIT, 99, 14)


def test_required_workflow_uses_latest_attempt_and_still_rejects_pending() -> None:
    document = payload()
    workflow_runs = document["workflow_runs"]
    assert isinstance(workflow_runs, list)
    workflow_runs[0]["run_started_at"] = "2026-10-14T02:00:00Z"
    workflow_runs.append(
        run(
            14,
            ".github/workflows/ci.yml",
            "merge_group",
            conclusion="cancelled",
            run_started_at="2026-10-14T01:00:00Z",
        )
    )
    assert stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)[0][
        "run_id"
    ] == 10
    workflow_runs[0].update(status="in_progress", conclusion=None)
    with pytest.raises(stack_tag_gate.StackTagGateError, match="still pending"):
        stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)


@pytest.mark.parametrize(
    ("updates", "message"),
    [
        ({"status": "in_progress", "conclusion": None}, "still pending"),
        ({"conclusion": "failure"}, "did not succeed"),
        ({"head_sha": "c" * 40}, "missing"),
        ({"head_branch": "develop"}, "missing"),
        ({"event": "pull_request"}, "missing"),
    ],
)
def test_full_platform_qualification_must_be_successful_on_exact_main(
    updates: dict[str, object], message: str
) -> None:
    document = payload()
    workflow_runs = document["workflow_runs"]
    assert isinstance(workflow_runs, list)
    workflow_runs[-1].update(updates)
    with pytest.raises(stack_tag_gate.StackTagGateError, match=message):
        stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)


def test_latest_full_platform_qualification_controls_release_claim() -> None:
    document = payload()
    workflow_runs = document["workflow_runs"]
    assert isinstance(workflow_runs, list)
    workflow_runs.append(
        run(14, ".github/workflows/ci.yml", "schedule", conclusion="failure")
    )
    with pytest.raises(stack_tag_gate.StackTagGateError, match="did not succeed"):
        stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)
    workflow_runs[-1]["conclusion"] = "success"
    accepted = stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)
    assert accepted[-1] == {
        "path": ".github/workflows/ci.yml",
        "event": "schedule",
        "run_id": 14,
        "conclusion": "success",
    }


def test_successful_rerun_after_newer_cancelled_run_qualifies() -> None:
    document = payload()
    workflow_runs = document["workflow_runs"]
    assert isinstance(workflow_runs, list)
    workflow_runs[-1]["run_started_at"] = "2026-10-14T02:00:00Z"
    workflow_runs.append(
        run(
            14,
            ".github/workflows/ci.yml",
            "workflow_dispatch",
            conclusion="cancelled",
            run_started_at="2026-10-14T01:00:00Z",
        )
    )
    accepted = stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)
    assert accepted[-1]["run_id"] == 13


def test_newer_failed_rerun_still_blocks_claim() -> None:
    document = payload()
    workflow_runs = document["workflow_runs"]
    assert isinstance(workflow_runs, list)
    workflow_runs[-1].update(
        conclusion="failure", run_started_at="2026-10-14T02:00:00Z"
    )
    workflow_runs.append(
        run(
            14,
            ".github/workflows/ci.yml",
            "workflow_dispatch",
            run_started_at="2026-10-14T01:00:00Z",
        )
    )
    with pytest.raises(stack_tag_gate.StackTagGateError, match="did not succeed"):
        stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)


@pytest.mark.parametrize("timestamp", [None, "not-a-timestamp", "2026-10-14T00:00:00"])
def test_qualification_rejects_missing_or_ambiguous_execution_time(
    timestamp: object,
) -> None:
    document = payload()
    workflow_runs = document["workflow_runs"]
    assert isinstance(workflow_runs, list)
    workflow_runs[-1]["run_started_at"] = timestamp
    if timestamp is None:
        workflow_runs[-1].pop("created_at")
    with pytest.raises(stack_tag_gate.StackTagGateError, match="timestamp"):
        stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)


def test_full_platform_qualification_policy_cannot_be_removed() -> None:
    policy = {key: value for key, value in POLICY.items() if key != "required_full_qualification"}
    with pytest.raises(stack_tag_gate.StackTagGateError, match="required_full_qualification"):
        stack_tag_gate.validate_workflow_runs(payload(), policy, COMMIT, 99)


@pytest.mark.parametrize("conclusion", ["skipped", "failure"])
def test_non_successful_open_source_policy_workflow_cannot_satisfy_policy(
    conclusion: str,
) -> None:
    document = payload()
    workflow_runs = document["workflow_runs"]
    assert isinstance(workflow_runs, list)
    workflow_runs[1]["conclusion"] = conclusion

    with pytest.raises(stack_tag_gate.StackTagGateError, match="open-source-policy"):
        stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)


@pytest.mark.parametrize(
    ("updates", "message"),
    [
        ({"status": "in_progress", "conclusion": None}, "pending"),
        ({"conclusion": "failure"}, "did not succeed"),
        ({"head_sha": "c" * 40}, "missing"),
    ],
)
def test_pending_failing_or_different_head_workflow_blocks(
    updates: dict[str, object], message: str
) -> None:
    document = payload()
    workflow_runs = document["workflow_runs"]
    assert isinstance(workflow_runs, list)
    workflow_runs[0].update(updates)
    with pytest.raises(stack_tag_gate.StackTagGateError, match=message):
        stack_tag_gate.validate_workflow_runs(document, POLICY, COMMIT, 99)


def test_source_requires_exact_main_and_matching_stack_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_stack_lock(tmp_path)
    monkeypatch.setattr(stack_tag_gate, "_git", lambda *_args: COMMIT)

    stack_tag_gate.validate_source(tmp_path, "v1.2.3", COMMIT)
    with pytest.raises(stack_tag_gate.StackTagGateError, match="does not match"):
        stack_tag_gate.validate_source(tmp_path, "v1.2.4", COMMIT)


@pytest.mark.parametrize(
    "release_state",
    [MISSING, None, False, True, 0, "", "hold", "Eligible", " eligible ", [], {}],
    ids=[
        "missing",
        "null",
        "false",
        "true",
        "zero",
        "empty",
        "hold",
        "wrong-case",
        "whitespace",
        "array",
        "object",
    ],
)
def test_source_fails_closed_without_exact_release_eligibility(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    release_state: object,
) -> None:
    write_stack_lock(tmp_path, release_state=release_state)
    monkeypatch.setattr(stack_tag_gate, "_git", lambda *_args: COMMIT)

    with pytest.raises(
        stack_tag_gate.StackTagGateError,
        match="release_state must be exactly 'eligible'",
    ):
        stack_tag_gate.validate_source(tmp_path, "v1.2.3", COMMIT)


@pytest.mark.parametrize("schema", [MISSING, None, "marty.stack-lock/v2"])
def test_source_rejects_missing_or_invalid_stack_lock_schema(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    schema: object,
) -> None:
    write_stack_lock(tmp_path, schema=schema)
    monkeypatch.setattr(stack_tag_gate, "_git", lambda *_args: COMMIT)

    with pytest.raises(stack_tag_gate.StackTagGateError, match="schema is invalid"):
        stack_tag_gate.validate_source(tmp_path, "v1.2.3", COMMIT)


def release_evidence() -> dict[str, object]:
    return {
        "schema": stack_tag_gate.SCHEMA,
        "repository": "ElevenID/marty-ui",
        "tag": "v1.2.3",
        "source_sha": COMMIT,
        "preparation_run_id": 42,
        "required_workflows": [{"path": "ci", "run_id": 10}],
        "tag_object_sha": TAG_OBJECT,
        "peeled_source_sha": COMMIT,
    }


def preparation_run() -> dict[str, object]:
    return {
        "id": 42,
        "path": stack_tag_gate.PREPARATION_WORKFLOW,
        "event": "workflow_dispatch",
        "head_sha": COMMIT,
        "head_branch": "main",
        "status": "completed",
        "conclusion": "success",
    }


def tag_message() -> str:
    return (
        "Release 1.2.3\n\n"
        f"Stack-Tag-Gate: {stack_tag_gate.SCHEMA}\n"
        "Preparation-Run: 42\n"
        f"Source-SHA: {COMMIT}\n"
    )


def test_exact_annotated_release_proof_passes(tmp_path: Path) -> None:
    write_stack_lock(tmp_path)
    stack_tag_gate.validate_release_proof(
        tmp_path,
        "ElevenID/marty-ui",
        "v1.2.3",
        COMMIT,
        "tag",
        TAG_OBJECT,
        tag_message(),
        preparation_run(),
        release_evidence(),
    )


@pytest.mark.parametrize(
    ("tag_type", "message", "run_updates"),
    [
        ("commit", "annotated", {}),
        ("tag", "exact successful main", {"head_branch": "topic"}),
        ("tag", "exact successful main", {"conclusion": "failure"}),
    ],
)
def test_invalid_tag_or_preparation_run_is_rejected(
    tmp_path: Path,
    tag_type: str,
    message: str,
    run_updates: dict[str, object],
) -> None:
    write_stack_lock(tmp_path)
    run_document = preparation_run()
    run_document.update(run_updates)
    with pytest.raises(stack_tag_gate.StackTagGateError, match=message):
        stack_tag_gate.validate_release_proof(
            tmp_path,
            "ElevenID/marty-ui",
            "v1.2.3",
            COMMIT,
            tag_type,
            TAG_OBJECT,
            tag_message(),
            run_document,
            release_evidence(),
        )


@pytest.mark.parametrize(
    "release_state",
    [MISSING, None, False, True, 0, "", "hold", "Eligible", " eligible ", [], {}],
    ids=[
        "missing",
        "null",
        "false",
        "true",
        "zero",
        "empty",
        "hold",
        "wrong-case",
        "whitespace",
        "array",
        "object",
    ],
)
def test_release_proof_fails_closed_without_exact_release_eligibility(
    tmp_path: Path, release_state: object
) -> None:
    write_stack_lock(tmp_path, release_state=release_state)

    with pytest.raises(
        stack_tag_gate.StackTagGateError,
        match="release_state must be exactly 'eligible'",
    ):
        stack_tag_gate.validate_release_proof(
            tmp_path,
            "ElevenID/marty-ui",
            "v1.2.3",
            COMMIT,
            "tag",
            TAG_OBJECT,
            tag_message(),
            preparation_run(),
            release_evidence(),
        )


def test_cli_rejects_malformed_tag_without_creating_a_ref(tmp_path: Path) -> None:
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "prepare",
            "--repository",
            str(tmp_path),
            "--repository-name",
            "ElevenID/marty-ui",
            "--tag",
            "v1.2",
            "--commit",
            COMMIT,
            "--run-id",
            "99",
            "--runs-json",
            str(tmp_path / "missing-runs.json"),
            "--policy",
            str(tmp_path / "missing-policy.json"),
            "--evidence",
            str(tmp_path / "evidence.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "invalid stable tag" in result.stderr
