#!/usr/bin/env python3
"""Validate the exact-main gate and annotated stack-tag handoff."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

SCHEMA = "elevenid.stack-tag-preparation/v1"
STACK_LOCK_SCHEMA = "marty.stack-lock/v1"
RELEASE_ELIGIBLE_STATE = "eligible"
TAG_PATTERN = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
NIGHTLY_TAG_PATTERN = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"-nightly\.(20[0-9]{6})\.([1-9][0-9]*)$"
)
SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")
PREPARATION_WORKFLOW = ".github/workflows/prepare-stack-tag.yml"
FULL_CI_WORKFLOW = ".github/workflows/ci.yml"
FULL_MAIN_CI_EVENTS = ["schedule", "workflow_dispatch"]
FULL_CI_WITH_PROTECTED = {"path": FULL_CI_WORKFLOW, "events": [*FULL_MAIN_CI_EVENTS, "merge_group"]}


class StackTagGateError(ValueError):
    """Raised when stack-tag evidence is incomplete or inconsistent."""


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise StackTagGateError(f"{label} must be a JSON object")
    return value


def _execution_order(run: dict[str, Any]) -> tuple[datetime, int]:
    """Order reruns by the current attempt, not the original workflow ID."""
    raw = run.get("run_started_at") or run.get("created_at")
    if not isinstance(raw, str):
        raise StackTagGateError("workflow execution timestamp is missing")
    try:
        started = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as error:
        raise StackTagGateError("workflow execution timestamp is invalid") from error
    if started.utcoffset() is None:
        raise StackTagGateError("workflow execution timestamp has no timezone")
    return started, int(run.get("id", 0))


def _load_json(path: Path, label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as error:
        raise StackTagGateError(f"cannot load {label}: {error}") from error


def classify_release_tag(tag: str) -> tuple[str, str]:
    """Parse a tag's syntax; release-claim provenance is checked separately."""

    stable = TAG_PATTERN.fullmatch(tag)
    if stable is not None:
        return "stable", ".".join(stable.groups())
    nightly = NIGHTLY_TAG_PATTERN.fullmatch(tag)
    if nightly is not None:
        date = nightly.group(4)
        try:
            datetime.strptime(date, "%Y%m%d")
        except ValueError as error:
            raise StackTagGateError(f"invalid nightly date: {date}") from error
        return "nightly", tag[1:]
    raise StackTagGateError(f"invalid release tag: {tag}")


def version_from_tag(tag: str) -> str:
    try:
        tier, version = classify_release_tag(tag)
    except StackTagGateError as error:
        raise StackTagGateError(f"invalid stable tag: {tag}") from error
    if tier != "stable":
        raise StackTagGateError(f"invalid stable tag: {tag}")
    return version


def _git(repository: Path, *arguments: str) -> str:
    try:
        return subprocess.run(
            ["git", *arguments],
            cwd=repository,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except subprocess.CalledProcessError as error:
        raise StackTagGateError(
            f"git {' '.join(arguments)} failed: {error.stderr.strip()}"
        ) from error


def require_release_eligible(repository: Path, tag: str) -> None:
    version = version_from_tag(tag)
    lock = _load_json(repository / "release" / "stack-lock.json", "stack lock")
    document = _object(lock, "stack lock")
    if document.get("schema") != STACK_LOCK_SCHEMA:
        raise StackTagGateError("stack-lock schema is invalid")
    if document.get("release") != f"marty-ui@{version}":
        raise StackTagGateError("stack-lock release does not match the stable tag")
    if document.get("release_state") != RELEASE_ELIGIBLE_STATE:
        raise StackTagGateError(
            "stack-lock release_state must be exactly 'eligible'"
        )


def validate_source(repository: Path, tag: str, expected_commit: str) -> None:
    if not SHA_PATTERN.fullmatch(expected_commit):
        raise StackTagGateError("source commit must be a full lowercase SHA")
    require_release_eligible(repository, tag)
    head = _git(repository, "rev-parse", "HEAD^{commit}")
    main = _git(repository, "rev-parse", "refs/remotes/origin/main^{commit}")
    if head != expected_commit:
        raise StackTagGateError(
            f"source mismatch: HEAD={head}, origin/main={main}, expected={expected_commit}"
        )
    if main != expected_commit:
        if __package__:
            from . import release_source_authority as authority
            from . import release_tag_handoff as handoff
        else:
            import release_source_authority as authority
            import release_tag_handoff as handoff
        try:
            # Reject unsupported historical sources locally before any API read.
            authority.require_compatible_source(expected_commit, expected_commit, main, repository=repository)
            authority.authenticated_current(handoff.GitHub(), expected_commit, expected_commit,
                                            repository=repository)
        except (ValueError, OSError):
            raise StackTagGateError("source mismatch: advanced main does not preserve admitted release policy") from None


def _workflow_runs(payload: Any) -> list[dict[str, Any]]:
    pages = payload if isinstance(payload, list) else [payload]
    runs: list[dict[str, Any]] = []
    for page_index, page_value in enumerate(pages):
        page = _object(page_value, f"workflow-runs page {page_index}")
        page_runs = page.get("workflow_runs")
        if not isinstance(page_runs, list):
            raise StackTagGateError(
                f"workflow-runs page {page_index} has no workflow_runs array"
            )
        for run_index, run_value in enumerate(page_runs):
            runs.append(_object(run_value, f"workflow run {run_index}"))
    return runs


def validate_workflow_runs(
    payload: Any,
    policy: Any,
    expected_commit: str,
    current_run_id: int,
    qualification_run_id: int | None = None,
    *,
    repository_name: str = "ElevenID/marty-ui",
) -> list[dict[str, Any]]:
    document = _object(policy, "stack-tag policy")
    if document.get("schema") != SCHEMA:
        raise StackTagGateError("stack-tag policy schema is invalid")
    required = document.get("required_workflows")
    if not isinstance(required, list) or not required:
        raise StackTagGateError("stack-tag policy requires at least one workflow")

    runs = _workflow_runs(payload)
    accepted: list[dict[str, Any]] = []
    protected_ci = None
    seen_keys: set[tuple[str, str]] = set()
    for index, required_value in enumerate(required):
        item = _object(required_value, f"required_workflows[{index}]")
        path = item.get("path")
        event = item.get("event")
        if not isinstance(path, str) or not path:
            raise StackTagGateError(f"required_workflows[{index}].path is invalid")
        if not isinstance(event, str) or not event:
            raise StackTagGateError(f"required_workflows[{index}].event is invalid")
        key = (path, event)
        if key in seen_keys:
            raise StackTagGateError(f"duplicate required workflow: {path} ({event})")
        seen_keys.add(key)
        matches = [
            run
            for run in runs
            if run.get("path") == path
            and run.get("event") == event
            and run.get("head_sha") == expected_commit
            and run.get("id") != current_run_id
        ]
        if not matches:
            raise StackTagGateError(f"required exact-main workflow is missing: {path}")
        latest = max(matches, key=_execution_order)
        if latest.get("status") != "completed":
            raise StackTagGateError(f"required workflow is still pending: {path}")
        if latest.get("conclusion") != "success":
            raise StackTagGateError(
                f"required workflow did not succeed: {path} ({latest.get('conclusion')})"
            )
        if path == FULL_CI_WORKFLOW and event == "merge_group":
            protected_ci = latest
        accepted.append(
            {
                "path": path,
                "event": event,
                "run_id": latest.get("id"),
                "conclusion": latest.get("conclusion"),
            }
        )
    qualification = _object(
        document.get("required_full_qualification"), "required_full_qualification"
    )
    if qualification not in (
        {"path": FULL_CI_WORKFLOW, "events": FULL_MAIN_CI_EVENTS}, FULL_CI_WITH_PROTECTED
    ):
        raise StackTagGateError("full platform qualification policy is invalid")
    qualification_runs = [
        run
        for run in runs
        if run.get("path") == qualification["path"]
        and run.get("event") in FULL_MAIN_CI_EVENTS
        and run.get("head_sha") == expected_commit
        and run.get("head_branch") == "main"
        and run.get("id") != current_run_id
    ]
    if (qualification == FULL_CI_WITH_PROTECTED and qualification_run_id is not None
            and protected_ci is not None and protected_ci.get("id") == qualification_run_id):
        if sum(run.get("id") == qualification_run_id for run in runs) != 1:
            raise StackTagGateError("protected CI qualification is ambiguous")
        if __package__:
            from . import release_tag_handoff as handoff
        else:
            import release_tag_handoff as handoff
        try:
            handoff.original_protected_ci(protected_ci, qualification_run_id, expected_commit,
                                          repository=repository_name)
        except ValueError as error:
            raise StackTagGateError("protected CI differs from its admitted original run") from error
        if any(_execution_order(run) > _execution_order(protected_ci) for run in qualification_runs):
            raise StackTagGateError("a later exact-main full CI run supersedes the protected qualification")
        return accepted
    if not qualification_runs:
        raise StackTagGateError("exact-main full platform qualification is missing")
    latest_qualification = max(qualification_runs, key=_execution_order)
    if qualification_run_id is not None and (
        type(qualification_run_id) is not int or qualification_run_id <= 0
        or latest_qualification.get("id") != qualification_run_id
        or type(latest_qualification.get("run_attempt")) is not int
        or latest_qualification["run_attempt"] != 1
    ):
        raise StackTagGateError("full platform qualification differs from its admitted original run")
    if latest_qualification.get("status") != "completed":
        raise StackTagGateError("full platform qualification is still pending")
    if latest_qualification.get("conclusion") != "success":
        raise StackTagGateError("full platform qualification did not succeed")
    accepted.append(
        {
            "path": qualification["path"],
            "event": latest_qualification["event"],
            "run_id": latest_qualification["id"],
            "conclusion": latest_qualification["conclusion"],
        }
    )
    return accepted


def preparation_evidence(
    repository_name: str,
    tag: str,
    commit: str,
    run_id: int,
    workflows: list[dict[str, Any]],
) -> dict[str, Any]:
    if not repository_name or "/" not in repository_name:
        raise StackTagGateError("repository name must use owner/name form")
    return {
        "schema": SCHEMA,
        "repository": repository_name,
        "tag": tag,
        "source_sha": commit,
        "preparation_run_id": run_id,
        "required_workflows": workflows,
    }


def record_tag(evidence: Any, tag_object: str, peeled_commit: str) -> dict[str, Any]:
    document = _object(evidence, "preparation evidence").copy()
    if document.get("schema") != SCHEMA:
        raise StackTagGateError("preparation evidence schema is invalid")
    if not SHA_PATTERN.fullmatch(tag_object):
        raise StackTagGateError("annotated tag object must be a full lowercase SHA")
    if peeled_commit != document.get("source_sha"):
        raise StackTagGateError("annotated tag does not peel to the prepared source")
    document["tag_object_sha"] = tag_object
    document["peeled_source_sha"] = peeled_commit
    return document


def parse_tag_message(message: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in message.splitlines():
        if ": " not in line:
            continue
        key, value = line.split(": ", 1)
        if key in {"Stack-Tag-Gate", "Preparation-Run", "Source-SHA"}:
            if key in fields:
                raise StackTagGateError(f"duplicate annotated-tag field: {key}")
            fields[key] = value.strip()
    if fields.get("Stack-Tag-Gate") != SCHEMA:
        raise StackTagGateError("annotated tag has no valid stack-tag gate marker")
    return fields


def validate_release_proof(
    repository: Path,
    repository_name: str,
    tag: str,
    commit: str,
    tag_type: str,
    tag_object: str,
    tag_message: str,
    run_payload: Any,
    evidence: Any,
) -> None:
    require_release_eligible(repository, tag)
    if tag_type != "tag":
        raise StackTagGateError("stable release ref must be an annotated tag object")
    if not SHA_PATTERN.fullmatch(commit) or not SHA_PATTERN.fullmatch(tag_object):
        raise StackTagGateError("release tag identity contains an invalid SHA")
    fields = parse_tag_message(tag_message)
    if fields.get("Source-SHA") != commit:
        raise StackTagGateError("annotated tag source marker does not match its peel")
    try:
        message_run_id = int(fields.get("Preparation-Run", ""))
    except ValueError as error:
        raise StackTagGateError("annotated tag preparation run is invalid") from error

    run = _object(run_payload, "preparation run")
    if (
        run.get("id") != message_run_id
        or run.get("path") != PREPARATION_WORKFLOW
        or run.get("event") != "workflow_dispatch"
        or run.get("head_sha") != commit
        or run.get("head_branch") != "main"
        or run.get("status") != "completed"
        or run.get("conclusion") != "success"
    ):
        raise StackTagGateError(
            "preparation workflow run is not an exact successful main run"
        )

    document = _object(evidence, "preparation evidence")
    expected = {
        "schema": SCHEMA,
        "repository": repository_name,
        "tag": tag,
        "source_sha": commit,
        "preparation_run_id": message_run_id,
        "tag_object_sha": tag_object,
        "peeled_source_sha": commit,
    }
    mismatches = [key for key, value in expected.items() if document.get(key) != value]
    if mismatches:
        raise StackTagGateError(
            "preparation evidence does not match release identity: " + ", ".join(mismatches)
        )
    workflows = document.get("required_workflows")
    if not isinstance(workflows, list) or not workflows:
        raise StackTagGateError("preparation evidence has no required workflow results")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare = subparsers.add_parser("prepare")
    prepare.add_argument("--repository", type=Path, required=True)
    prepare.add_argument("--repository-name", required=True)
    prepare.add_argument("--tag", required=True)
    prepare.add_argument("--commit", required=True)
    prepare.add_argument("--run-id", type=int, required=True)
    prepare.add_argument("--runs-json", type=Path, required=True)
    prepare.add_argument("--qualification-run-id", type=int)
    prepare.add_argument("--policy", type=Path, required=True)
    prepare.add_argument("--evidence", type=Path, required=True)
    record = subparsers.add_parser("record-tag")
    record.add_argument("--evidence", type=Path, required=True)
    record.add_argument("--tag-object", required=True)
    record.add_argument("--peeled-commit", required=True)
    release = subparsers.add_parser("validate-release")
    release.add_argument("--repository", type=Path, required=True)
    release.add_argument("--repository-name", required=True)
    release.add_argument("--tag", required=True)
    release.add_argument("--commit", required=True)
    release.add_argument("--tag-type", required=True)
    release.add_argument("--tag-object", required=True)
    release.add_argument("--tag-message", type=Path, required=True)
    release.add_argument("--run-json", type=Path, required=True)
    release.add_argument("--evidence", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "prepare":
            validate_source(args.repository, args.tag, args.commit)
            workflows = validate_workflow_runs(
                _load_json(args.runs_json, "workflow runs"),
                _load_json(args.policy, "stack-tag policy"),
                args.commit,
                args.run_id,
                args.qualification_run_id,
                repository_name=args.repository_name,
            )
            evidence = preparation_evidence(
                args.repository_name, args.tag, args.commit, args.run_id, workflows
            )
            args.evidence.write_text(
                json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        elif args.command == "record-tag":
            evidence = record_tag(
                _load_json(args.evidence, "preparation evidence"),
                args.tag_object,
                args.peeled_commit,
            )
            args.evidence.write_text(
                json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        else:
            validate_release_proof(
                args.repository,
                args.repository_name,
                args.tag,
                args.commit,
                args.tag_type,
                args.tag_object,
                args.tag_message.read_text(encoding="utf-8"),
                _load_json(args.run_json, "preparation run"),
                _load_json(args.evidence, "preparation evidence"),
            )
    except StackTagGateError as error:
        print(f"stack tag gate failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
