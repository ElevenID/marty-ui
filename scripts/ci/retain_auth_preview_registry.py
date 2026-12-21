#!/usr/bin/env python3
"""Seal the prepared package and registry observed by the protected preview."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tarfile
import tempfile
import zipfile

from verify_completed_auth_preview import (
    BINDING, BOUND_FILES, ROOTLESS, digest, require, verify_preparation_binding,
    verify_rootless_observation,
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
PACKAGE_MANIFEST = "auth-preview-prepared-transfer.json"
PACKAGE_CIPHERTEXT = "auth-preview-prepared.cms"
PACKAGE_ZIP_LIMIT = 256 * 1024**2
MAX_PACKAGE_ARCHIVE = PACKAGE_ZIP_LIMIT + 4 * 65_536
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


def archive_prepared(prepared: Path, archive: Path, expected: dict) -> None:
    """Take a bounded snapshot of the four receipt-bound assets."""
    private_directory(prepared)
    require(set(expected) == BOUND_FILES, "Prepared package file set differs")
    with zipfile.ZipFile(archive, mode="x", compression=zipfile.ZIP_STORED) as package:
        for name, sha256 in sorted(expected.items()):
            maximum = PACKAGE_ZIP_LIMIT if name.endswith(".zip") else 65_536
            fd = os.open(prepared / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                        and info.st_uid == os.geteuid() and info.st_mode & 0o022 == 0
                        and 0 < info.st_size <= maximum, "Invalid prepared package asset")
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = (stat.S_IFREG | 0o600) << 16
                hasher = hashlib.sha256()
                seen = 0
                with package.open(entry, "w") as snapshot:
                    for chunk in iter(lambda: source.read(65_536), b""):
                        seen += len(chunk)
                        require(seen <= info.st_size, "Prepared package asset grew during retention")
                        hasher.update(chunk)
                        snapshot.write(chunk)
                require(seen == info.st_size and hasher.hexdigest() == sha256,
                        f"Prepared package asset differs from the observed hash: {name}")


def retain_prepared(work: Path, prepared: Path, binding: dict, binding_bytes: bytes,
                    producer: str, pem: str, approved_recipient: str) -> None:
    require(shutil.disk_usage(work).free >= RESERVE + 2 * MAX_PACKAGE_ARCHIVE + 65_536,
            "Insufficient hosted storage for the prepared package transfer")
    output = work / "encrypted-prepared-transfer"
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="prepared-transfer-", dir=work) as scratch:
        package = Path(scratch) / "prepared.zip"
        archive_prepared(prepared, package, binding["files"])
        size = package.stat().st_size
        require(0 < size <= MAX_PACKAGE_ARCHIVE, "Prepared transfer archive exceeds its bound")
        envelope = output / PACKAGE_CIPHERTEXT
        seal(package, envelope, pem)
        envelope.chmod(0o600)
        envelope_size = envelope.stat().st_size
        require(size < envelope_size <= size + 65_536, "Prepared transfer envelope exceeds its bound")
        write_exclusive(output / PACKAGE_MANIFEST, encode({
            "schema": "elevenid.auth-preview-prepared-transfer/v1",
            "source_sha": binding["source_sha"], "producer_sha": producer,
            "run_id": int(binding["run_id"]), "run_attempt": 1,
            "preparation_sha256": digest(binding_bytes), "prepared_files": binding["files"],
            "recipient_certificate_sha256": approved_recipient,
            "archive": {"sha256": file_sha256(package), "size": size},
            "envelope": {"name": PACKAGE_CIPHERTEXT, "sha256": file_sha256(envelope), "size": envelope_size},
        }))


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
    retain_prepared(work, prepared, binding, binding_bytes, producer, pem, approved_recipient)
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
