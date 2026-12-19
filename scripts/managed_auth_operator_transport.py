"""Encrypt one verified Auth qualification operator for a private receiver."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

import installer_candidate_authorize as authorizer
import installer_candidate_dispatch as controller
import installer_release as release
import protected_services_artifact as protected
import verify_installer_provenance as provenance


WORKFLOW = ".github/workflows/installer-managed-auth-operator.yml"
SCHEMA = "elevenid.managed-auth-operator-transfer/v1"
BUILD_SCHEMA = "elevenid.managed-auth-operator-build/v1"
ENVELOPE = "managed-auth-operator.cms"
MANIFEST = "managed-auth-operator-transfer.json"
OPERATOR = "marty-deploy-linux-amd64"
MAX_OPERATOR = 134_217_728
MAX_ENVELOPE = MAX_OPERATOR + 65_536
CERT_PREFIX = "-----BEGIN CERTIFICATE-----"
KEY_PREFIX = "-----BEGIN PRIVATE KEY-----"


def checked_receipt(path: Path, expected_sha256: str | None = None) -> tuple[dict, str]:
    raw = authorizer.read_record(path)
    actual = release.digest(raw)
    if expected_sha256 is not None:
        release.sha(expected_sha256, 64)
        release.require(actual == expected_sha256, "Operator receipt differs from verified build metadata")
    value = release.decode(raw)
    release.exact(value, {"schema", "repository", "pull_request", "source_sha", "producer_sha",
                          "run_id", "run_attempt", "platform", "operator"}, "managed Auth operator build")
    release.require(
        value["schema"] == BUILD_SCHEMA and value["repository"] == release.REPOSITORY
        and type(value["pull_request"]) is int and value["pull_request"] == 2253
        and type(value["run_attempt"]) is int and value["run_attempt"] == 1
        and value["platform"] == "linux/amd64",
        "Operator receipt does not belong to the protected Auth draft build",
    )
    release.sha(value["source_sha"])
    release.sha(value["producer_sha"])
    release.positive(value["run_id"])
    operator = value["operator"]
    release.exact(operator, {"identity", "sha256", "size"}, "managed Auth operator identity")
    release.sha(operator["sha256"], 64)
    release.require(
        type(operator["size"]) is int and 0 < operator["size"] <= MAX_OPERATOR
        and operator["identity"] == f"{value['source_sha']}:qualification-{value['source_sha']}",
        "Operator qualification build identity or size differs",
    )
    return value, actual


def certificate(raw: bytes) -> str:
    release.require(
        len(raw) <= 16_384 and re.fullmatch(
            rb"-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+"
            rb"-----END CERTIFICATE-----\r?\n?", raw
        ),
        "Expected exactly one public receiver certificate",
    )
    return raw.decode("ascii").replace("\r\n", "\n")


def recipient_sha256(pem: str) -> str:
    result = subprocess.run(
        ["/usr/bin/openssl", "x509", "-outform", "DER"], input=pem.encode("ascii"),
        capture_output=True, check=True, timeout=15,
    )
    release.require(0 < len(result.stdout) <= 16_384, "Invalid receiver certificate")
    return hashlib.sha256(result.stdout).hexdigest()


def private_directory(path: Path) -> None:
    descriptor = controller._directory(path)
    os.close(descriptor)


def manifest(receipt: dict, receipt_sha256: str, envelope: Path, pem: str) -> dict:
    sealed_sha, sealed_size = controller.private_file(envelope, MAX_ENVELOPE)
    return {
        "schema": SCHEMA,
        "source_sha": receipt["source_sha"],
        "producer_sha": receipt["producer_sha"],
        "run_id": receipt["run_id"],
        "run_attempt": receipt["run_attempt"],
        "receipt_sha256": receipt_sha256,
        "operator": receipt["operator"],
        "recipient_certificate_sha256": recipient_sha256(pem),
        "envelope": {"name": ENVELOPE, "sha256": sealed_sha, "size": sealed_size},
    }


def seal(*, operator: Path, receipt_file: Path, output: Path, recipient: str, environment=None) -> None:
    environment = os.environ if environment is None else environment
    repository = provenance.workflow_repository(environment, workflow=WORKFLOW)
    receipt, receipt_sha256 = checked_receipt(receipt_file)
    release.require(
        repository == release.REPOSITORY and receipt["producer_sha"] == environment["GITHUB_SHA"]
        and str(receipt["run_id"]) == environment["GITHUB_RUN_ID"]
        and str(receipt["run_attempt"]) == environment["GITHUB_RUN_ATTEMPT"],
        "Only the exact protected operator build can seal its own output",
    )
    pem = certificate(recipient.encode("ascii"))
    expected = (receipt["operator"]["sha256"], receipt["operator"]["size"])
    private_directory(output)
    release.require(not any(output.iterdir()), "Encrypted operator output directory must be empty")
    release.require(controller.private_file(operator, MAX_OPERATOR, executable=True) == expected,
                    "Operator bytes differ from the protected build receipt")
    envelope = output / ENVELOPE
    protected.seal(operator, envelope, pem)
    os.chmod(envelope, 0o600)
    release.require(controller.private_file(operator, MAX_OPERATOR, executable=True) == expected
                    and checked_receipt(receipt_file, receipt_sha256)[1] == receipt_sha256,
                    "Protected build output changed while sealing")
    record = manifest(receipt, receipt_sha256, envelope, pem)
    authorizer.write_exclusive(output / MANIFEST, release.encode(record))


def open_transfer(*, transfer: Path, receipt_file: Path, expected_receipt_sha256: str,
                  receiver_cert: Path, receiver_key: Path, output: Path) -> Path:
    private_directory(transfer)
    private_directory(output)
    release.require(not any(output.iterdir()), "Private operator output directory must be empty")
    release.require({path.name for path in transfer.iterdir()} == {ENVELOPE, MANIFEST},
                    "Encrypted operator transfer file set differs")
    receipt, receipt_sha256 = checked_receipt(receipt_file, expected_receipt_sha256)
    controller.private_file(receiver_cert, 16_384)
    controller.private_file(receiver_key, 16_384)
    pem = certificate(receiver_cert.read_bytes())
    private_key = receiver_key.read_text(encoding="ascii")
    release.require(private_key.startswith(KEY_PREFIX), "Receiver key must be a private PKCS#8 file")
    output_file = output / OPERATOR
    envelope = transfer / ENVELOPE
    transport = release.decode(authorizer.read_record(transfer / MANIFEST))
    release.require(transport == manifest(receipt, receipt_sha256, envelope, pem),
                    "Transfer differs from the verified receipt, receiver certificate, or envelope")
    with tempfile.TemporaryDirectory(prefix="managed-auth-operator-", dir=output) as stage:
        plain = Path(stage) / OPERATOR
        protected.unseal(envelope, plain, pem, private_key)
        os.chmod(plain, 0o700)
        expected = (receipt["operator"]["sha256"], receipt["operator"]["size"])
        release.require(controller.private_file(plain, MAX_OPERATOR, executable=True) == expected,
                        "Decrypted operator does not match the verified native build")
        release.require(transport == manifest(receipt, receipt_sha256, envelope, pem),
                        "Encrypted operator transfer changed while opening")
        # Atomic, exclusive handoff within the same file system.
        os.link(plain, output_file, follow_symlinks=False)
    release.require(controller.private_file(output_file, MAX_OPERATOR, executable=True) == expected,
                    "Private operator readback differs")
    return output_file


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    sealing = actions.add_parser("seal")
    sealing.add_argument("--operator", type=Path, required=True)
    sealing.add_argument("--receipt-file", type=Path, required=True)
    sealing.add_argument("--output", type=Path, required=True)
    opening = actions.add_parser("open")
    opening.add_argument("--transfer", type=Path, required=True)
    opening.add_argument("--receipt-file", type=Path, required=True)
    opening.add_argument("--expected-receipt-sha256", required=True)
    opening.add_argument("--receiver-cert", type=Path, required=True)
    opening.add_argument("--receiver-key", type=Path, required=True)
    opening.add_argument("--output", type=Path, required=True)
    options = vars(parser.parse_args())
    action = options.pop("action")
    try:
        if action == "seal":
            seal(recipient=os.environ.get("MANAGED_AUTH_RECEIVER_CERT_PEM", ""), **options)
        else:
            open_transfer(**options)
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        parser.exit(1, "Managed Auth operator transfer checks failed. Keep the original evidence.\n")


if __name__ == "__main__":
    main()
