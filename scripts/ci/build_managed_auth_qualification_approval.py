"""Bind a protected bootstrap approval to one consumed disposable owner stage."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import tempfile
import time
import zipfile

from build_managed_auth_stage_permit import decode_input, verify_producer_ancestor
from managed_auth_stage_consumption import bind
from managed_auth_stage_request import canonical
from verify_completed_auth_preview import api, read_artifact, verified_artifact
from verify_managed_auth_stage_permit import PERMIT, SCOPE, WORKFLOW, digest, verify_binding, verify_request
import installer_managed_auth_authorize as approval
import installer_release as release
import verify_installer_provenance as provenance
from installer_candidate_authorize import write_exclusive


RECEIPT = "managed-auth-stage-consumption.json"
PROOFS = (".sigstore.json", ".provenance.jsonl")


def protected_stage(stage: dict, gh: Path, cosign: Path, signer_sha: str) -> tuple[bytes, bytes]:
    run, producer = stage["signer_run_id"], stage["signer_source_sha"]
    release.positive(run)
    release.sha(producer)
    release.require(type(stage["signer_run_attempt"]) is int and stage["signer_run_attempt"] == 1,
                    "Qualification requires the first stage signing invocation")
    verify_producer_ancestor(producer, signer_sha)
    metadata = api(f"actions/runs/{run}")
    release.require(
        (metadata["id"], metadata["head_sha"], metadata["head_branch"], metadata["event"], metadata["path"],
         metadata["status"], metadata["conclusion"], metadata["run_attempt"])
        == (run, producer, "main", "workflow_dispatch", WORKFLOW, "completed", "success", 1)
        and all(metadata[field]["id"] == 1140864197 and metadata[field]["full_name"] == release.REPOSITORY
                for field in ("repository", "head_repository")),
        "Stage evidence is not from the completed protected invocation",
    )
    listing = api(f"actions/runs/{run}/artifacts?per_page=100")
    release.require(listing["total_count"] <= 100, "Stage artifact listing is incomplete")
    with tempfile.TemporaryDirectory(prefix="managed-auth-stage-authority-") as directory:
        held = Path(directory)
        records = []
        for subject, name, expected, extras in (
            (PERMIT, f"managed-auth-stage-permit-{run}-1", stage["permit_sha256"], set()),
            (RECEIPT, f"managed-auth-stage-receipt-{run}-1", stage["controller_consumption_sha256"],
             {"managed-auth-stage-consumption.transport.json"}),
        ):
            _, archive = verified_artifact(listing, name, maximum=3 * 1024 * 1024)
            members = read_artifact(archive, expected={subject, *(subject + suffix for suffix in PROOFS), *extras},
                                    maximum=1024 * 1024)
            record = members[subject]
            release.require(0 < len(record) <= 65_536 and digest(record) == expected,
                            "Stage record differs from the reviewed qualification")
            for key in (subject, *(subject + suffix for suffix in PROOFS)):
                write_exclusive(held / key, members[key])
            provenance.verify_subject(
                held / subject, held / (subject + PROOFS[1]), gh=gh, cosign=cosign,
                signature_bundle=held / (subject + PROOFS[0]), workflow=WORKFLOW,
                producer_repository=release.REPOSITORY, source_sha=producer, run_id=run, run_attempt=1,
            )
            records.append(record)
    return records[0], records[1]


def bind_stage(value: dict, request: bytes, inputs: bytes, permit_raw: bytes, receipt_raw: bytes, now: int) -> None:
    stage = value["stage"]
    reviewed = verify_request(request, stage["approved_request_sha256"])
    permit, receipt = release.decode(permit_raw), release.decode(receipt_raw)
    consumed = receipt["consumed_at"]
    release.require(type(consumed) is int and 0 < consumed <= now,
                    "Disposable stage consumption is not historical")
    verify_binding(
        permit, reviewed, request_sha256=stage["approved_request_sha256"],
        signer_sha=stage["signer_source_sha"], signer_run=stage["signer_run_id"],
        signer_attempt=stage["signer_run_attempt"], now=consumed,
    )
    bind(receipt, reviewed, {
        "permit_sha256": digest(permit_raw), "context_sha256": permit["context_sha256"],
        "producer_invocation": f"https://github.com/{release.REPOSITORY}/actions/runs/{permit['signer_run_id']}/attempts/1",
        "issued_at": permit["issued_at"], "expires_at": permit["expires_at"],
    }, stage["approved_request_sha256"], consumed)
    qualification = release.decode(inputs)
    boundary = value["boundary"]
    context = reviewed["context"]
    release.require(
        digest(canonical(qualification)) == reviewed["qualification_inputs_sha256"]
        == stage["qualification_inputs_sha256"] == boundary["inventory_sha256"]
        and context["source_sha"] == qualification["source_sha"] == boundary["source_sha"]
        and context["installation_id"] == boundary["installation_id"]
        and permit["context_sha256"] == stage["context_sha256"]
        and digest(permit_raw) == stage["permit_sha256"]
        and digest(receipt_raw) == stage["controller_consumption_sha256"]
        and qualification["candidate_operator_receipt"]["build"]["sha256"] == boundary["operator_sha256"]
        and permit["scope"] == SCOPE
        and approval.instant_ns(boundary["created_at"]) >= consumed * approval.SECOND_NS,
        "Owner review differs from the consumed protected stage, inputs, or operator",
    )


def produce(*, output: Path, gh: Path, cosign: Path, environment=None, clock=time.time):
    env = os.environ if environment is None else environment
    release.require(provenance.workflow_repository(env, workflow=release.PROMOTION_WORKFLOW) == release.REPOSITORY
                    and env["GITHUB_RUN_ATTEMPT"] == "1", "Qualification signer invocation differs")
    source = env["SOURCE_SHA"]
    release.sha(source)
    release.require(env["RELEASE_TAG"] == f"qualification-{source}", "Qualification operator tag differs")
    approval_raw = release.decode(env["MANAGED_AUTH_QUALIFICATION_BOOTSTRAP_APPROVAL"].encode("ascii"))
    release.exact(approval_raw, {"review_sha256", "expires_at"}, "protected qualification bootstrap approval")
    now = int(clock())
    release.require(type(approval_raw["expires_at"]) is int
                    and now < approval_raw["expires_at"] <= now + 900,
                    "Protected qualification bootstrap approval expired")
    reviewed = approval.validate_review(
        env["MARTY_MANAGED_AUTH_REVIEW"], approval_raw["review_sha256"],
        source, f"qualification-{source}", qualification=True,
    )
    stage = reviewed["stage"]
    release.exact(stage, {"permit_sha256", "controller_consumption_sha256", "signer_source_sha", "signer_run_id",
                          "signer_run_attempt", "context_sha256", "approved_request_sha256",
                          "qualification_inputs_sha256"}, "reviewed disposable stage evidence")
    for key in ("permit_sha256", "controller_consumption_sha256", "context_sha256",
                "approved_request_sha256", "qualification_inputs_sha256"):
        release.sha(stage[key], 64)
    draft = api("pulls/2253")
    release.require(draft["state"] == "open" and draft["draft"] is True and draft["head"]["sha"] == source
                    and draft["base"]["ref"] == "main"
                    and all(draft[field]["repo"]["id"] == 1140864197 for field in ("head", "base")),
                    "Qualification review must match the live exact draft")
    permit, receipt = protected_stage(stage, gh, cosign, env["GITHUB_SHA"])
    bind_stage(reviewed, decode_input(env["MANAGED_AUTH_REQUEST_BASE64"]),
               decode_input(env["MANAGED_AUTH_INPUTS_BASE64"]), permit, receipt, int(clock()))
    release.require(int(clock()) < approval_raw["expires_at"], "Protected qualification approval expired during verification")
    # Recheck provider proof age after the protected artifact operations.
    approval.validate_review(env["MARTY_MANAGED_AUTH_REVIEW"], approval_raw["review_sha256"],
                             source, f"qualification-{source}", qualification=True)
    return approval.retain_authorization(reviewed, output, env, qualification=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("output", "gh", "cosign"):
        parser.add_argument("--" + name, required=True, type=Path)
    try:
        produce(**vars(parser.parse_args()))
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Managed Auth qualification approval refused: {error}\n")


if __name__ == "__main__":
    main()
