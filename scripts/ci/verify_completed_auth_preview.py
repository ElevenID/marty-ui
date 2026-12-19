#!/usr/bin/env python3
"""Verify completed packaged Auth evidence for a protected qualification producer."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


REPOSITORY = "ElevenID/marty-ui"
REPOSITORY_ID = 1140864197
WORKFLOW = ".github/workflows/selfhost-auth-preview.yml"
PREDICATE = "https://slsa.dev/provenance/v1"
BINDING = "prepared/auth-preview-preparation.json"
STARTUP = "auth-startup-result.json"
RETIREMENT = "openbao-retirement.json"
MEMBERS = {BINDING, STARTUP, RETIREMENT}
BOUND_FILES = {
    "prepared-selfhost-bundle.json",
    "prepared-selfhost-bundle.zip",
    "prepared-selfhost-images.json",
    "selfhost-preparation-transaction.json",
}
REQUIRED_STEPS = {
    "Assemble the disposable bundle",
    "Verify the attested package against the same local images",
    "Run the packaged Auth fixture on the same engine",
    "Retire the owned loopback registry",
}


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def github(*arguments: str) -> bytes:
    result = subprocess.run(["gh", *arguments], capture_output=True, check=True, timeout=90)
    return result.stdout


def api(path: str) -> dict:
    return json.loads(github("api", f"repos/{REPOSITORY}/{path}"))


def read_artifact(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = archive.infolist()
        require(
            len(members) == len(MEMBERS) and {item.filename for item in members} == MEMBERS,
            "Auth preview artifact has an unexpected file set",
        )
        require(
            all(0 < item.file_size <= 16_384 for item in members),
            "Auth preview artifact contains an invalid file size",
        )
        return {item.filename: archive.read(item) for item in members}


def attest(binding: bytes, producer_sha: str, run_id: str) -> None:
    with tempfile.TemporaryDirectory(prefix="completed-auth-preview-") as scratch:
        subject = Path(scratch) / Path(BINDING).name
        subject.write_bytes(binding)
        proofs = json.loads(github(
            "attestation", "verify", str(subject), "--repo", REPOSITORY,
            "--signer-workflow", f"{REPOSITORY}/{WORKFLOW}", "--signer-digest", producer_sha,
            "--source-digest", producer_sha, "--source-ref", "refs/heads/main",
            "--deny-self-hosted-runners", "--predicate-type", PREDICATE, "--format", "json",
        ))
    invocation = f"https://github.com/{REPOSITORY}/actions/runs/{run_id}/attempts/1"
    for proof in proofs:
        result = proof["verificationResult"]
        statement = result["statement"]
        if (
            result["signature"]["certificate"].get("runInvocationURI") == invocation
            and statement.get("predicateType") == PREDICATE
            and statement["predicate"]["runDetails"]["metadata"].get("invocationId") == invocation
            and any(row.get("digest", {}).get("sha256") == digest(binding)
                    for row in statement.get("subject", []))
        ):
            return
    raise ValueError("Auth preview preparation signature is from another invocation")


def verify_preparation_binding(binding: dict, source_sha: str, run_id: str) -> None:
    require(
        set(binding) == {"schema", "source_sha", "run_id", "files"}
        and (binding["schema"], binding["source_sha"], binding["run_id"])
        == ("marty.auth-preview-preparation/v1", source_sha, run_id)
        and set(binding["files"]) == BOUND_FILES
        and all(re.fullmatch(r"[a-f0-9]{64}", value) for value in binding["files"].values()),
        "Auth preview preparation binding differs from the exact candidate",
    )


def verify_completed(run_id: str, source_sha: str, producer_sha: str) -> dict:
    require(re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is not None, "Invalid preview run ID")
    require(
        all(re.fullmatch(r"[a-f0-9]{40}", value) for value in (source_sha, producer_sha)),
        "Invalid Auth preview source or producer SHA",
    )
    run_path = f"actions/runs/{run_id}"
    run = api(run_path)
    require(
        (
            run["id"], run["head_branch"], run["head_sha"], run["path"], run["event"],
            run["status"], run["conclusion"], run["run_attempt"],
        ) == (int(run_id), "main", producer_sha, WORKFLOW, "workflow_dispatch", "completed", "success", 1),
        "Auth preview is not the expected completed protected producer run",
    )
    require(
        all(run[key]["id"] == REPOSITORY_ID and run[key]["full_name"] == REPOSITORY
            for key in ("repository", "head_repository")),
        "Auth preview producer repository differs",
    )
    jobs = api(f"{run_path}/attempts/1/jobs?per_page=100")
    prepared = [job for job in jobs["jobs"] if job["name"] == "prepare"]
    require(
        len(prepared) == 1 and prepared[0]["conclusion"] == "success",
        "Auth preview preparation job did not complete",
    )
    steps = [row for row in prepared[0]["steps"] if row["name"] in REQUIRED_STEPS]
    require(
        len(steps) == len(REQUIRED_STEPS)
        and {row["name"] for row in steps if row["conclusion"] == "success"} == REQUIRED_STEPS,
        "Packaged Auth runtime or its retirement did not complete",
    )
    artifacts = api(f"{run_path}/artifacts?per_page=100")
    require(artifacts["total_count"] <= 100, "Auth preview artifact listing is incomplete")
    matches = [item for item in artifacts["artifacts"]
               if item["name"] == f"auth-preview-preparation-{run_id}"]
    require(len(matches) == 1, "Auth preview preparation artifact is missing or ambiguous")
    artifact = matches[0]
    require(
        artifact["expired"] is False and 0 < artifact["size_in_bytes"] <= 100_000,
        "Auth preview preparation artifact is expired or oversized",
    )
    data = github("api", f"repos/{REPOSITORY}/actions/artifacts/{int(artifact['id'])}/zip")
    require(
        len(data) == artifact["size_in_bytes"] and artifact["digest"] == f"sha256:{digest(data)}",
        "Auth preview artifact bytes differ from the GitHub run record",
    )
    members = read_artifact(data)
    binding = json.loads(members[BINDING])
    verify_preparation_binding(binding, source_sha, run_id)
    attest(members[BINDING], producer_sha, run_id)
    startup = json.loads(members[STARTUP])
    counts = startup["issuer_request_counts"]
    require(
        startup["source_sha"] == source_sha
        and startup["packaged_startup_observed"] is True
        and startup["signed_bootstrap_qualified"] is False
        and startup["installed_journey_qualified"] is False
        and startup["runtime_uid"] == 10001
        and startup["required_health_components"] >= 10
        and counts["discovery"] > 0 and counts["jwks"] > 0 and counts["rejected"] == 0
        and json.loads(members[RETIREMENT]) == {"preview_openbao_retired": True},
        "Auth preview packaged runtime or its retirement did not meet qualification inputs",
    )
    return {
        "schema": "elevenid.completed-auth-preview/v1",
        "source_sha": source_sha,
        "preview_producer_sha": producer_sha,
        "preview_run_id": int(run_id),
        "preview_run_attempt": 1,
        "preview_job_id": prepared[0]["id"],
        "artifact_id": artifact["id"],
        "artifact_digest": artifact["digest"],
        "preparation_sha256": digest(members[BINDING]),
        "packaged_startup_sha256": digest(members[STARTUP]),
        "openbao_retirement_sha256": digest(members[RETIREMENT]),
        "prepared_files": binding["files"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--producer-sha", required=True)
    options = parser.parse_args()
    try:
        result = verify_completed(options.run_id, options.source_sha, options.producer_sha)
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Could not verify completed Auth preview: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
