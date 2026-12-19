#!/usr/bin/env python3
"""Collect exact, non-authorizing inputs for protected Managed Auth qualification."""

from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
import zipfile

from pathlib import Path

from check_managed_auth_staged_files import verify_staged_files
from check_managed_auth_staged_runtime import LOCK, observe_staged_runtime
from managed_auth_stage_request import SOURCE_REF, canonical, context_from_file, stage_request
from verify_completed_auth_preview import (
    REPOSITORY,
    REPOSITORY_ID,
    api,
    digest,
    github,
    require,
    verify_completed,
)

OPERATOR_WORKFLOW = ".github/workflows/installer-managed-auth-operator.yml"
RECEIPT = "managed-auth-operator-build.json"
PULL_REQUEST = 2253


def verify_draft(source_sha: str) -> None:
    draft = api(f"pulls/{PULL_REQUEST}")
    require(
        draft["number"] == PULL_REQUEST
        and draft["state"] == "open"
        and draft["draft"] is True
        and draft["head"]["sha"] == source_sha
        and f"refs/heads/{draft['head']['ref']}" == SOURCE_REF
        and draft["base"]["ref"] == "main"
        and all(draft[key]["repo"]["id"] == REPOSITORY_ID
                and draft[key]["repo"]["full_name"] == REPOSITORY for key in ("head", "base")),
        "Managed Auth draft is no longer the expected same-repository candidate",
    )


def verify_operator(run_id: str, source_sha: str, producer_sha: str) -> dict:
    require(re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is not None, "Invalid operator run ID")
    require(
        all(re.fullmatch(r"[a-f0-9]{40}", value) for value in (source_sha, producer_sha)),
        "Invalid operator source or producer SHA",
    )
    run_path = f"actions/runs/{run_id}"
    run = api(run_path)
    require(
        (
            run["id"], run["head_branch"], run["head_sha"], run["path"], run["event"],
            run["status"], run["conclusion"], run["run_attempt"],
        ) == (int(run_id), "main", producer_sha, OPERATOR_WORKFLOW, "workflow_dispatch", "completed", "success", 1),
        "Operator build is not the expected completed protected producer run",
    )
    require(
        all(run[key]["id"] == REPOSITORY_ID and run[key]["full_name"] == REPOSITORY
            for key in ("repository", "head_repository")),
        "Operator producer repository differs",
    )
    jobs = api(f"{run_path}/attempts/1/jobs?per_page=100")
    prepared = [job for job in jobs["jobs"] if job["name"] == "prepare"]
    require(
        len(prepared) == 1 and prepared[0]["conclusion"] == "success",
        "Operator preparation job did not complete",
    )
    required_steps = {"Bind the reviewed draft", "Build and test the draft Linux operator"}
    steps = [step for step in prepared[0]["steps"] if step["name"] in required_steps]
    require(
        len(steps) == len(required_steps)
        and {step["name"] for step in steps if step["conclusion"] == "success"} == required_steps,
        "Operator candidate binding or native tests did not succeed",
    )
    artifacts = api(f"{run_path}/artifacts?per_page=100")
    require(artifacts["total_count"] <= 100, "Operator artifact listing is incomplete")
    matches = [item for item in artifacts["artifacts"]
               if item["name"] == f"managed-auth-operator-build-{run_id}-1"]
    require(len(matches) == 1, "Operator build receipt is missing or ambiguous")
    item = matches[0]
    require(
        item["expired"] is False and 0 < item["size_in_bytes"] <= 16_384,
        "Operator build artifact is expired or oversized",
    )
    data = github("api", f"repos/{REPOSITORY}/actions/artifacts/{int(item['id'])}/zip")
    require(
        len(data) == item["size_in_bytes"] and item["digest"] == f"sha256:{digest(data)}",
        "Operator build artifact bytes differ from the GitHub run record",
    )
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        require(
            len(members) == 1 and members[0].filename == RECEIPT and 0 < members[0].file_size <= 4096,
            "Operator build artifact must contain exactly one bounded receipt",
        )
        receipt_bytes = archive.read(members[0])
    receipt = json.loads(receipt_bytes)
    operator = receipt.get("operator", {})
    require(
        type(operator.get("size")) is int and 0 < operator["size"] <= 134_217_728
        and isinstance(operator.get("sha256"), str) and re.fullmatch(r"[a-f0-9]{64}", operator["sha256"])
        and receipt == {
            "schema": "elevenid.managed-auth-operator-build/v1",
            "repository": REPOSITORY,
            "pull_request": PULL_REQUEST,
            "source_sha": source_sha,
            "producer_sha": producer_sha,
            "run_id": int(run_id),
            "run_attempt": 1,
            "platform": "linux/amd64",
            "operator": {
                "identity": f"{source_sha}:qualification-{source_sha}",
                "size": operator["size"],
                "sha256": operator["sha256"],
            },
        }
        and type(receipt["run_id"]) is int and type(receipt["run_attempt"]) is int
        and type(receipt["pull_request"]) is int,
        "Operator build receipt differs from the exact candidate or producer",
    )
    return {
        "run_id": int(run_id),
        "run_attempt": 1,
        "job_id": prepared[0]["id"],
        "producer_sha": producer_sha,
        "artifact_id": item["id"],
        "artifact_digest": item["digest"],
        "receipt_sha256": digest(receipt_bytes),
        "build": operator,
    }


def collect(
    source_sha: str,
    preview_run_id: str,
    preview_producer_sha: str,
    operator_run_id: str,
    operator_producer_sha: str,
    require_rootless: bool = False,
) -> dict:
    verify_draft(source_sha)
    preview = verify_completed(preview_run_id, source_sha, preview_producer_sha, require_rootless=require_rootless)
    operator = verify_operator(operator_run_id, source_sha, operator_producer_sha)
    verify_draft(source_sha)
    return {
        "schema": "elevenid.managed-auth-qualification-inputs/v1",
        "source_sha": source_sha,
        "platform": "linux/amd64",
        "source_ref": SOURCE_REF,
        "candidate_operator_receipt": operator,
        "completed_packaged_preview": preview,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--preview-run-id", required=True)
    parser.add_argument("--preview-producer-sha", required=True)
    parser.add_argument("--operator-run-id", required=True)
    parser.add_argument("--operator-producer-sha", required=True)
    parser.add_argument("--require-rootless", action="store_true")
    parser.add_argument("--assets-dir", type=Path)
    parser.add_argument("--stage-context", type=Path)
    parser.add_argument(
        "--stage-evidence-out",
        type=Path,
        help="Write the exact qualification evidence hashed by the stage request to a new private file",
    )
    options = vars(parser.parse_args())
    assets_dir = options.pop("assets_dir")
    stage_context = options.pop("stage_context")
    stage_evidence_out = options.pop("stage_evidence_out")
    if stage_evidence_out is not None and (stage_context is None or assets_dir is None):
        parser.error("--stage-evidence-out requires --stage-context and --assets-dir")
    try:
        inputs = collect(**options)
        if assets_dir is not None:
            inputs["observed_private_staging"] = verify_staged_files(assets_dir, inputs)
            verify_draft(options["source_sha"])
        if stage_context is not None:
            require(assets_dir is not None, "Stage review requires private staged assets")
            context = context_from_file(stage_context)
            inputs["observed_staged_runtime"] = observe_staged_runtime(
                assets_dir, inputs["observed_private_staging"][LOCK], context["engine_id"],
            )
            verify_draft(options["source_sha"])
            request = stage_request(inputs, context)
            if stage_evidence_out is not None:
                # Use the signer's own size bound and private Linux file writer.
                from verify_managed_auth_stage_permit import MAX_RECORD_BYTES, authorizer

                evidence = canonical(inputs)
                require(len(evidence) <= MAX_RECORD_BYTES, "Stage evidence exceeds the signer input bound")
                authorizer.write_exclusive(stage_evidence_out, evidence)
            inputs = request
    except (AttributeError, KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError,
            zipfile.BadZipFile) as error:
        parser.exit(1, f"Could not collect Managed Auth qualification inputs: {error}\n")
    print(json.dumps(inputs, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
