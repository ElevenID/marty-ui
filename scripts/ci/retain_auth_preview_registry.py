#!/usr/bin/env python3
"""Seal the registry bytes that matched the protected rootless preview."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile
import tempfile

from verify_completed_auth_preview import (
    BINDING, ROOTLESS, digest, require, verify_preparation_binding, verify_rootless_observation,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from installer_candidate_authorize import read_record, write_exclusive
from installer_release import REPOSITORY, encode, sha
from managed_auth_operator_transport import certificate, private_directory, recipient_sha256
from protected_services_artifact import file_sha256, seal
from verify_installer_provenance import workflow_repository


WORKFLOW = ".github/workflows/selfhost-auth-preview.yml"
MANIFEST = "auth-preview-registry-transfer.json"
CIPHERTEXT = "auth-preview-registry.cms"
MAX_ARCHIVE = 1024**3
RESERVE = 20 * 1024**3


def archive_registry(data: Path, archive: Path, expected_bytes: int, expected_sha: str) -> None:
    require(0 < expected_bytes <= MAX_ARCHIVE, "Rootless registry archive exceeds transfer budget")
    private_directory(data.parent)
    total = 0
    for path in (data, *data.rglob("*")):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                "Registry archive contains an unexpected filesystem entry")
        total += info.st_size if stat.S_ISREG(info.st_mode) else 0
        require(total <= expected_bytes, "Registry contents exceed the observed archive size")
    require(shutil.disk_usage(archive.parent).free >= RESERVE + 2 * expected_bytes + 65_536,
            "Insufficient hosted storage to seal the exact rootless registry archive")
    with tarfile.open(archive, mode="x:") as writer:
        writer.add(data, arcname="docker")
    require(archive.stat().st_size == expected_bytes and file_sha256(archive) == expected_sha,
            "Registry archive differs from the completed rootless observation")


def retain(work: Path, output: Path, approved_recipient: str) -> None:
    env = os.environ
    require(workflow_repository(env, workflow=WORKFLOW) == REPOSITORY
            and env.get("GITHUB_RUN_ATTEMPT") == "1" and env.get("AUTH_PREVIEW_PR") == "2253",
            "Registry transfer requires the exact first protected Auth preview")
    source, run_id, producer = env["AUTH_PREVIEW_SHA"], env["GITHUB_RUN_ID"], env["GITHUB_SHA"]
    sha(source)
    sha(producer)
    sha(approved_recipient, 64)
    pem = certificate(env["MANAGED_AUTH_IMAGE_RECIPIENT_PEM"].encode("ascii"))
    require(recipient_sha256(pem) == approved_recipient, "Registry transfer receiver differs from dispatch approval")

    private_directory(work)
    require(output == work / "encrypted-registry-transfer", "Unexpected registry transfer output")
    require((work / "retired-rootful-registry-id").is_file() and not (work / "registry-id").exists(),
            "Registry transfer requires the owned rootful registry to be retired")
    prepared = work / "prepared"
    private_directory(prepared)
    binding_bytes = read_record(work / BINDING)
    binding = json.loads(binding_bytes)
    verify_preparation_binding(binding, source, run_id)
    lock_bytes = read_record(prepared / "prepared-selfhost-images.json")
    observed_bytes = read_record(work / ROOTLESS)
    observation = verify_rootless_observation(
        observed_bytes, lock_bytes, source_sha=source, run_id=run_id,
        preparation_sha256=digest(binding_bytes), lock_sha256=binding["files"]["prepared-selfhost-images.json"],
    )
    private_directory(work / "registry-data")
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="registry-transfer-", dir=work) as scratch:
        archive = Path(scratch) / "registry.tar"
        archive_registry(work / "registry-data/docker", archive, observation["registry_archive_bytes"],
                         observation["registry_archive_sha256"])
        envelope = output / CIPHERTEXT
        seal(archive, envelope, pem)
        envelope.chmod(0o600)
        require(archive.stat().st_size < envelope.stat().st_size <= archive.stat().st_size + 65_536,
                "Encrypted registry transfer differs from its bounded input")
        write_exclusive(output / MANIFEST, encode({
            "schema": "elevenid.auth-preview-registry-transfer/v1",
            "source_sha": source, "producer_sha": producer, "run_id": int(run_id), "run_attempt": 1,
            "rootless_receipt_sha256": digest(observed_bytes),
            "image_lock_sha256": digest(lock_bytes), "preparation_sha256": digest(binding_bytes),
            "recipient_certificate_sha256": approved_recipient,
            "registry_archive": {"sha256": observation["registry_archive_sha256"],
                                 "size": observation["registry_archive_bytes"]},
            "envelope": {"name": CIPHERTEXT, "sha256": file_sha256(envelope), "size": envelope.stat().st_size},
        }))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--approved-recipient", required=True)
    args = parser.parse_args()
    retain(args.work, args.output, args.approved_recipient)


if __name__ == "__main__":
    main()
