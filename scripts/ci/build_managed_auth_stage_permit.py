"""Create a short-lived disposable stage permit from an independently approved request."""

from __future__ import annotations

import argparse
import base64
import os
from pathlib import Path
import re
import subprocess
import time
import zipfile

from collect_managed_auth_qualification_inputs import collect
from managed_auth_stage_request import SCOPE, canonical, stage_request
from verify_completed_auth_preview import REPOSITORY, api, require
from verify_managed_auth_stage_permit import (
    MAX_LIFETIME_SECONDS, MAX_RECORD_BYTES, PERMIT_SCHEMA, WORKFLOW, verify_binding, verify_request,
    authorizer, provenance, release,
)


def decode_input(encoded: str) -> bytes:
    require(0 < len(encoded) <= 4 * ((MAX_RECORD_BYTES + 2) // 3),
            "Invalid encoded Managed Auth review input size")
    raw = base64.b64decode(encoded, validate=True)
    require(0 < len(raw) <= MAX_RECORD_BYTES, "Invalid Managed Auth review input size")
    return raw


def approve(approval_raw: bytes, request_raw: bytes, *, now: int) -> tuple[dict, str, int]:
    approval = release.decode(approval_raw)
    require(
        set(approval) == {"request_sha256", "expires_at"}
        and type(approval["expires_at"]) is int
        and now < approval["expires_at"] <= now + MAX_LIFETIME_SECONDS,
        "Protected environment has no current exact stage approval",
    )
    sha256 = approval["request_sha256"]
    return verify_request(request_raw, sha256), sha256, approval["expires_at"]


def verify_producer_ancestor(producer_sha: str, signer_sha: str) -> None:
    require(re.fullmatch(r"[a-f0-9]{40}", producer_sha), "Invalid protected evidence producer SHA")
    comparison = api(f"compare/{producer_sha}...{signer_sha}")
    require(comparison["base_commit"]["sha"] == producer_sha
            and comparison["merge_base_commit"]["sha"] == producer_sha
            and comparison["status"] in {"ahead", "identical"},
            "Evidence producer was not on the protected history selected for signing")


def admit_evidence(review: dict, inputs: dict, signer_sha: str) -> None:
    preview = inputs["completed_packaged_preview"]
    operator = inputs["candidate_operator_receipt"]
    for producer in (preview["preview_producer_sha"], operator["producer_sha"]):
        verify_producer_ancestor(producer, signer_sha)
    checked = collect(
        review["context"]["source_sha"],
        str(preview["preview_run_id"]),
        preview["preview_producer_sha"],
        str(operator["run_id"]),
        operator["producer_sha"],
        require_rootless=True,
    )
    require(
        set(inputs) == {*checked, "observed_private_staging", "observed_staged_runtime"}
        and all(inputs.get(key) == value for key, value in checked.items())
        and review == stage_request(inputs, review["context"]),
        "Reviewed stage evidence differs from the source, run receipts or private stage observation",
    )
    protected_images = checked["completed_packaged_preview"]["rootless_images"]["observation"]
    protected_runtime = protected_images["rootless_observation"]
    runtime = inputs["observed_staged_runtime"]
    require(
        runtime["image_lock_sha256"] == protected_runtime["image_lock_sha256"]
        and set(runtime["images"]) == set(protected_runtime["images"])
        and all(isinstance(value, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", value)
                for value in runtime["images"].values()),
        "Reviewed stage does not cover the authenticated full prepared image closure",
    )


def permit(review: dict, request_sha: str, *, signer_sha: str, run_id: int,
           issued_at: int, expires_at: int) -> dict:
    record = {
        "schema": PERMIT_SCHEMA, "scope": SCOPE, "approved_request_sha256": request_sha,
        "context_sha256": review["context_sha256"],
        "qualification_inputs_sha256": review["qualification_inputs_sha256"],
        "signer_source_sha": signer_sha, "signer_run_id": run_id, "signer_run_attempt": 1,
        "issued_at": issued_at, "expires_at": expires_at,
    }
    verify_binding(record, review, request_sha256=request_sha, signer_sha=signer_sha,
                   signer_run=run_id, signer_attempt=1, now=issued_at)
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    output = parser.parse_args().output
    try:
        env = os.environ
        require(provenance.workflow_repository(env, workflow=WORKFLOW) == REPOSITORY
                and env["GITHUB_RUN_ATTEMPT"] == "1",
                "Stage permit requires the first exact protected signing invocation")
        signer_sha, invocation = env["GITHUB_SHA"], env["GITHUB_RUN_ID"]
        require(re.fullmatch(r"[a-f0-9]{40}", signer_sha)
                and re.fullmatch(r"[1-9][0-9]{0,15}", invocation)
                and 0 < int(invocation) < 9_007_199_254_740_992,
                "Invalid protected signer invocation")
        raw = decode_input(env["MANAGED_AUTH_REQUEST_BASE64"])
        approval = env["MANAGED_AUTH_STAGE_APPROVAL"].encode("ascii")
        require(0 < len(approval) <= 1024, "A protected environment stage approval is required")
        review, approved_sha, expires = approve(approval, raw, now=int(time.time()))
        inputs = release.decode(decode_input(env["MANAGED_AUTH_INPUTS_BASE64"]))
        admit_evidence(review, inputs, signer_sha)
        record = permit(review, approved_sha, signer_sha=signer_sha, run_id=int(invocation),
                        issued_at=int(time.time()), expires_at=expires)
        authorizer.write_exclusive(output, canonical(record) + b"\n")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError,
            zipfile.BadZipFile) as error:
        parser.exit(1, f"Could not create Managed Auth staging permit: {error}\n")


if __name__ == "__main__":
    main()
