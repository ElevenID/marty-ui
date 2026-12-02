#!/usr/bin/env python3
"""Import the original protected-main stable claim by immutable Actions artifact ID."""
from __future__ import annotations

import argparse
import os
import tempfile
import zipfile
from pathlib import Path

if __package__:
    from . import release_tag_handoff as h
    from .release_transaction import validate_resume
else:
    import release_tag_handoff as h
    from release_transaction import validate_resume

CLAIM_WORKFLOW = ".github/workflows/prepare-stack-tag.yml"
ARTIFACT_PREFIX = "stack-release-claim-"
CLAIM = "release-transaction.json"
EVIDENCE = "stack-tag-evidence.json"
LIMIT = 1024 * 1024
MEMBER_LIMITS = {CLAIM: 65536, EVIDENCE: 65536}


def fetch_claim(github: h.GitHub, *, run_id: int, source: str, repository: str,
                stack_lock: Path, output: Path) -> dict:
    h.require(h.positive(run_id) and repository in h.READ_REPOSITORIES
              and h.SHA.fullmatch(source) is not None, "Invalid stable claim selection")
    endpoint = f"repositories/{h.REPOSITORY_ID}/actions/runs/{run_id}"
    run = h.original_run_identity(github.json(endpoint), run_id, CLAIM_WORKFLOW, source,
                                  repository=repository)
    head = run.get("head_repository")
    h.require(isinstance(head, dict) and head.get("id") == h.REPOSITORY_ID
              and head.get("full_name") == repository and run.get("status") == "completed"
              and run.get("conclusion") == "success", "Original stable claim did not succeed")
    matches = [
        item for item in github.pages(f"{endpoint}/artifacts", "artifacts")
        if isinstance(item.get("name"), str) and item["name"].startswith(ARTIFACT_PREFIX)
    ]
    h.require(len(matches) == 1, "Expected one original stable claim artifact")
    artifact = matches[0]
    owner = artifact.get("workflow_run")
    h.require(isinstance(owner, dict) and h.positive(owner.get("id")) and owner["id"] == run_id
              and owner.get("repository_id") == h.REPOSITORY_ID
              and owner.get("head_repository_id") == h.REPOSITORY_ID
              and owner.get("head_branch") == "main" and owner.get("head_sha") == source
              and ("run_attempt" not in owner or type(owner["run_attempt"]) is int
                   and owner["run_attempt"] == 1),
              "Stable claim artifact belongs to another invocation")
    h.require(artifact.get("expired") is False and type(artifact.get("size_in_bytes")) is int
              and 0 < artifact["size_in_bytes"] <= LIMIT
              and isinstance(artifact.get("digest"), str)
              and h.DIGEST.fullmatch(artifact["digest"]) is not None,
              "Stable claim artifact is expired or lacks a bounded immutable digest")
    h.require(not output.exists() and not output.is_symlink(), "Stable claim output already exists")
    with tempfile.TemporaryDirectory(prefix=".stable-claim-", dir=output.parent) as temporary:
        archive = Path(temporary) / "claim.zip"
        extracted = Path(temporary) / "claim"
        github.download(artifact, archive, numeric=True)
        h.extract_archive(archive, extracted, set(MEMBER_LIMITS),
                          maximum=sum(MEMBER_LIMITS.values()), limits=MEMBER_LIMITS)
        claim = validate_resume(h.decode(h.bounded_file(extracted / CLAIM, MEMBER_LIMITS[CLAIM])),
                                repository=repository, source_sha=source, stack_lock=stack_lock,
                                claim_run_id=str(run_id), required_state="claimed")
        evidence = h.decode(h.bounded_file(extracted / EVIDENCE, MEMBER_LIMITS[EVIDENCE]))
        h.require(isinstance(evidence, dict)
                  and evidence.get("schema") == "elevenid.stack-tag-preparation/v1"
                  and evidence.get("repository") == repository and evidence.get("source_sha") == source
                  and type(evidence.get("preparation_run_id")) is int
                  and evidence["preparation_run_id"] == run_id and evidence.get("tag") == claim["tag"]
                  and artifact["name"] == ARTIFACT_PREFIX + claim["tag"],
                  "Stable claim and preparation evidence differ")
        h.require(not output.exists() and not output.is_symlink(), "Stable claim output appeared during import")
        extracted.rename(output)
    return claim


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", type=int, required=True)
    parser.add_argument("--stack-lock", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        h.require(os.environ.get("GITHUB_REPOSITORY_ID") == str(h.REPOSITORY_ID)
                  and os.environ.get("GITHUB_REF_PROTECTED") == "true",
                  "Stable claim import requires the protected application repository")
        current_run, source = h.exact_context(h.CD_WORKFLOW, repository=repository)
        h.require(current_run != args.run_id, "A workflow cannot import its own claim")
        fetch_claim(h.GitHub(), run_id=args.run_id, source=source, repository=repository,
                    stack_lock=args.stack_lock, output=args.output)
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
        print("Stable claim artifact refused; no release state was changed.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
