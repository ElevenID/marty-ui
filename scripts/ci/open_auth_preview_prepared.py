"""Verify or open the exact sealed package produced by a protected Auth preview."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

from check_managed_auth_staged_files import MAX_PACKAGE_BYTES, MAX_PACKAGE_RECORD, check_file
from verify_completed_auth_preview import (
    BOUND_FILES, api, attest, digest, read_artifact, require, verified_artifact, verify_completed,
)
from verify_managed_auth_stage_permit import authorizer, controller, private_bytes, release
from managed_auth_operator_transport import KEY_PREFIX, certificate, private_directory, recipient_sha256
from protected_services_artifact import unseal


SCHEMA = "elevenid.auth-preview-prepared-transfer/v1"
MANIFEST = "auth-preview-prepared-transfer.json"
ENVELOPE = "auth-preview-prepared.cms"
MAX_ARCHIVE = MAX_PACKAGE_BYTES + 4 * MAX_PACKAGE_RECORD
MAX_ENVELOPE = MAX_ARCHIVE + 65_536


def validate_manifest(raw: bytes, envelope: tuple[str, int], expected_recipient: str) -> dict:
    manifest = release.decode(raw)
    release.exact(manifest, {"schema", "source_sha", "producer_sha", "run_id", "run_attempt",
                            "preparation_sha256", "prepared_files", "recipient_certificate_sha256",
                            "archive", "envelope"}, "prepared transfer")
    require(manifest["schema"] == SCHEMA and type(manifest["run_attempt"]) is int
            and manifest["run_attempt"] == 1, "Prepared transfer schema or attempt differs")
    for field in ("source_sha", "producer_sha"):
        release.sha(manifest[field])
    release.positive(manifest["run_id"])
    release.sha(manifest["preparation_sha256"], 64)
    release.sha(expected_recipient, 64)
    files = manifest["prepared_files"]
    require(manifest["recipient_certificate_sha256"] == expected_recipient
            and isinstance(files, dict) and set(files) == BOUND_FILES,
            "Prepared transfer recipient or asset scope differs")
    for value in files.values():
        release.sha(value, 64)
    archive = manifest["archive"]
    release.exact(archive, {"sha256", "size"}, "prepared transfer archive")
    release.sha(archive["sha256"], 64)
    sha256, size = envelope
    require(type(archive["size"]) is int and 0 < archive["size"] <= MAX_ARCHIVE
            and archive["size"] < size <= min(MAX_ENVELOPE, archive["size"] + 65_536)
            and manifest["envelope"] == {"name": ENVELOPE, "size": size, "sha256": sha256},
            "Prepared transfer archive or envelope differs")
    return manifest


def authenticate(run_id: str, source_sha: str, producer_sha: str,
                 expected_recipient: str, output: Path) -> dict:
    """Authenticate the completed producer and retain its exact ciphertext."""
    preview = verify_completed(run_id, source_sha, producer_sha, require_rootless=True)
    artifacts = api(f"actions/runs/{run_id}/artifacts?per_page=100")
    require(artifacts["total_count"] <= 100, "Prepared transfer artifact listing is incomplete")
    artifact, raw = verified_artifact(
        artifacts, f"auth-preview-encrypted-prepared-{run_id}", maximum=MAX_ENVELOPE + 2 * MAX_PACKAGE_RECORD,
    )
    files = read_artifact(raw, expected={MANIFEST, ENVELOPE}, maximum=MAX_ENVELOPE)
    metadata, ciphertext = files[MANIFEST], files[ENVELOPE]
    require(len(metadata) <= MAX_PACKAGE_RECORD, "Prepared transfer manifest exceeds its bound")
    manifest = validate_manifest(metadata, (digest(ciphertext), len(ciphertext)), expected_recipient)
    require(manifest["source_sha"] == preview["source_sha"]
            and manifest["producer_sha"] == preview["preview_producer_sha"]
            and manifest["run_id"] == preview["preview_run_id"]
            and manifest["preparation_sha256"] == preview["preparation_sha256"]
            and manifest["prepared_files"] == preview["prepared_files"],
            "Sealed package differs from the completed protected preview")
    attest(metadata, producer_sha, run_id, subject_name=MANIFEST)
    private_directory(output.parent)
    output.mkdir(mode=0o700)
    authorizer.write_exclusive(output / ENVELOPE, ciphertext)
    authorizer.write_exclusive(output / MANIFEST, metadata)
    return {"verified_manifest_sha256": digest(metadata), "artifact_id": artifact["id"],
            "artifact_digest": artifact["digest"], "run_id": manifest["run_id"],
            "source_sha": source_sha, "producer_sha": producer_sha}


def unpack(archive: Path, stage: Path, expected: dict) -> None:
    with zipfile.ZipFile(archive) as package:
        assets = package.infolist()
        require(len(assets) == len(BOUND_FILES) and {item.filename for item in assets} == BOUND_FILES,
                "Prepared archive contains an unexpected file set")
        for asset in assets:
            maximum = MAX_PACKAGE_BYTES if asset.filename.endswith(".zip") else MAX_PACKAGE_RECORD
            require(asset.compress_type == zipfile.ZIP_STORED
                    and stat.S_IFMT(asset.external_attr >> 16) == stat.S_IFREG
                    and 0 < asset.file_size <= maximum and asset.compress_size == asset.file_size,
                    "Prepared archive asset has an invalid size or type")
            path = stage / asset.filename
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as destination, package.open(asset) as source:
                hasher = hashlib.sha256()
                size = 0
                for chunk in iter(lambda: source.read(65_536), b""):
                    size += len(chunk)
                    require(size <= asset.file_size, "Prepared archive asset grew")
                    destination.write(chunk)
                    hasher.update(chunk)
                require(size == asset.file_size and hasher.hexdigest() == expected[asset.filename],
                        "Prepared archive asset differs from the verified preview")
                destination.flush()
                os.fsync(destination.fileno())


def open_transfer(transfer: Path, expected_manifest_sha256: str, receiver_cert: Path,
                  receiver_key: Path, output: Path) -> None:
    """Open with the previously authenticated manifest digest from the trusted controller."""
    private_directory(transfer)
    private_directory(output.parent)
    require({path.name for path in transfer.iterdir()} == {MANIFEST, ENVELOPE},
            "Prepared transfer file set differs")
    metadata = private_bytes(transfer / MANIFEST, MAX_PACKAGE_RECORD)
    require(digest(metadata) == expected_manifest_sha256, "Prepared transfer manifest is unverified")
    pem = certificate(private_bytes(receiver_cert, 16_384))
    envelope = transfer / ENVELOPE
    envelope_identity = controller.private_file(envelope, MAX_ENVELOPE)
    manifest = validate_manifest(metadata, envelope_identity, recipient_sha256(pem))
    key = private_bytes(receiver_key, 16_384).decode("ascii")
    require(key.startswith(KEY_PREFIX), "Receiver key must be a private PKCS#8 file")
    archive = manifest["archive"]
    require(shutil.disk_usage(output.parent).free >= 3 * archive["size"],
            "Insufficient private staging space for the prepared transfer")
    with tempfile.TemporaryDirectory(prefix="opened-auth-prepared-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        package = scratch / "prepared.zip"
        unseal(envelope, package, pem, key)
        package.chmod(0o600)
        require(controller.private_file(package, MAX_ARCHIVE) == (archive["sha256"], archive["size"])
                and controller.private_file(envelope, MAX_ENVELOPE) == envelope_identity
                and private_bytes(transfer / MANIFEST, MAX_PACKAGE_RECORD) == metadata,
                "Opened archive or sealed transfer changed")
        unpack(package, scratch, manifest["prepared_files"])
        output.mkdir(mode=0o700)
        for name in sorted(BOUND_FILES):
            os.link(scratch / name, output / name, follow_symlinks=False)
    descriptor = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name, expected in sorted(manifest["prepared_files"].items()):
            check_file(descriptor, name, expected)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    verify = actions.add_parser("authenticate")
    for flag in ("run-id", "source-sha", "producer-sha", "expected-recipient"):
        verify.add_argument("--" + flag, required=True)
    opening = actions.add_parser("open")
    opening.add_argument("--expected-manifest-sha256", required=True)
    for flag in ("transfer", "receiver-cert", "receiver-key"):
        opening.add_argument("--" + flag, required=True, type=Path)
    for action in (verify, opening):
        action.add_argument("--output", required=True, type=Path)
    flags = vars(parser.parse_args())
    action = flags.pop("action")
    try:
        if action == "authenticate":
            sys.stdout.buffer.write(release.encode(authenticate(**flags)))
        else:
            open_transfer(**flags)
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Prepared Auth transfer refused: {error}\n")


if __name__ == "__main__":
    main()
