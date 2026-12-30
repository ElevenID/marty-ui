#!/usr/bin/env python3
"""Verify a protected producer's disposable Auth preview binding."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess

from check_prepared_selfhost_consumer import verify_receipt
from record_selfhost_bundle_preparation import file_digest


TRANSACTION = "selfhost-preparation-transaction.json"
LOCK = "prepared-selfhost-images.json"
ARCHIVE = "prepared-selfhost-bundle.zip"
RECEIPT = "prepared-selfhost-bundle.json"
BINDING = "auth-preview-preparation.json"
FILES = (ARCHIVE, LOCK, RECEIPT, TRANSACTION)
REPOSITORY = "ElevenID/marty-ui"
REPOSITORY_ID = 1140864197
WORKFLOW = ".github/workflows/selfhost-auth-preview.yml"
PREDICATE = "https://slsa.dev/provenance/v1"


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def github_json(*arguments: str):
    try:
        result = subprocess.run(["gh", *arguments], check=True, capture_output=True, timeout=90)
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("Cannot verify Auth preview producer through GitHub") from error
    return json.loads(result.stdout)


def verify_producer(binding: Path, run_id: str, binding_sha256: str) -> None:
    run = github_json("api", f"repos/{REPOSITORY}/actions/runs/{run_id}")
    require(isinstance(run, dict), "Auth preview producer response is invalid")
    require(run.get("id") == int(run_id) and run.get("path") == WORKFLOW
            and run.get("head_branch") == "main" and run.get("event") == "workflow_dispatch"
            and run.get("run_attempt") == 1
            and ((run.get("status") == "completed" and run.get("conclusion") == "success")
                 or run.get("status") == "in_progress"),
            "Auth preview producer run differs")
    for field in ("repository", "head_repository"):
        identity = run.get(field) or {}
        require(identity.get("id") == REPOSITORY_ID and identity.get("full_name") == REPOSITORY,
                "Auth preview producer repository differs")
    source = run.get("head_sha")
    require(isinstance(source, str) and re.fullmatch(r"[a-f0-9]{40}", source),
            "Auth preview producer source is invalid")
    entries = github_json(
        "attestation", "verify", str(binding), "--repo", REPOSITORY,
        "--signer-workflow", f"{REPOSITORY}/{WORKFLOW}", "--source-digest", source,
        "--source-ref", "refs/heads/main", "--signer-digest", source, "--deny-self-hosted-runners",
        "--predicate-type", PREDICATE, "--format", "json",
    )
    invocation = f"https://github.com/{REPOSITORY}/actions/runs/{run_id}/attempts/1"
    # A commit can have multiple attestations. Accept only the invocation selected
    # by the operator, since a different run could have inspected other images.
    require(isinstance(entries, list), "Auth preview attestation response is invalid")
    for entry in entries:
        result = entry["verificationResult"]
        statement = result["statement"]
        if (result["signature"]["certificate"].get("runInvocationURI") == invocation
                and statement.get("predicateType") == PREDICATE
                and any(subject.get("digest", {}).get("sha256") == binding_sha256
                        for subject in statement.get("subject", []))
                and statement["predicate"]["runDetails"]["metadata"].get("invocationId") == invocation):
            return
    raise ValueError("Auth preview attestation is from another invocation")


def verify_preview(assets: Path, source_sha: str, run_id: str) -> dict:
    if not re.fullmatch(r"[1-9][0-9]{0,19}", run_id) or not re.fullmatch(r"[a-f0-9]{40}", source_sha):
        raise ValueError("Invalid Auth preview source or run")
    for name in (*FILES, BINDING):
        path = assets / name
        require(path.is_file() and not path.is_symlink(), f"Missing regular Auth preview file: {name}")
    binding = assets / BINDING
    require(binding.stat().st_size <= 8192, "Auth preview binding is oversized")
    original = binding.read_bytes()
    manifest = json.loads(original)
    require(isinstance(manifest, dict)
            and set(manifest) == {"schema", "source_sha", "run_id", "files"}
            and manifest.get("schema") == "marty.auth-preview-preparation/v1"
            and manifest.get("source_sha") == source_sha and manifest.get("run_id") == run_id,
            "Auth preview binding identifies another source or producer")
    files = manifest.get("files")
    require(isinstance(files, dict) and set(files) == set(FILES)
            and all(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)
                    for value in files.values()), "Auth preview binding file set is invalid")
    verify_producer(binding, run_id, hashlib.sha256(original).hexdigest())
    require(binding.read_bytes() == original, "Auth preview binding changed during attestation")
    require(all(file_digest(assets / name) == digest for name, digest in files.items()),
            "Auth preview bytes differ from the attested binding")
    transaction = json.loads((assets / TRANSACTION).read_bytes())
    require(transaction.get("schema") == "marty.auth-preview-inputs/v1"
            and transaction.get("source_sha") == source_sha and transaction.get("run_id") == run_id,
            "Auth preview input transaction differs from the attested binding")
    receipt = verify_receipt(assets / ARCHIVE, assets / LOCK, assets / TRANSACTION,
                             assets / RECEIPT, source_sha, run_id)
    require(receipt["archive_sha256"] == files[ARCHIVE] and receipt["image_lock_sha256"] == files[LOCK]
            and receipt["transaction_sha256"] == files[TRANSACTION],
            "Auth preview bytes changed during archive verification")
    return receipt
