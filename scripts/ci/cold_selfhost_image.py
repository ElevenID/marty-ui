"""Verify the self-host image loaded by this runner's BuildKit invocation."""
from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess


TAG = "marty-selfhost-public:contract"
PLATFORM = {"os": "linux", "architecture": "amd64"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST_TYPES = {
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
}
MAX_METADATA = 1024 * 1024


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def require_empty_image_tag() -> None:
    existing = subprocess.check_output(
        ["docker", "image", "ls", "--filter", f"reference={TAG}", "--format", "{{.Repository}}:{{.Tag}}"],
        text=True,
    )
    require(not existing.strip(), "a self-host runtime is already present on the consumer")


def describe(metadata: Path, checkout: str, image_source: str, run_id: str, attempt: str) -> dict[str, str]:
    require(metadata.stat().st_size <= MAX_METADATA, "oversized BuildKit image metadata")
    result = json.loads(metadata.read_bytes())["selfhost"]
    descriptor = result["containerimage.descriptor"]
    digest = result["containerimage.digest"]
    require(DIGEST.fullmatch(digest) and descriptor["digest"] == digest
            and descriptor["mediaType"] in MANIFEST_TYPES
            and descriptor["platform"] == PLATFORM
            and result["image.name"] == f"docker.io/library/{TAG}", "unexpected BuildKit self-host image manifest")
    inspected, = json.loads(subprocess.check_output(["docker", "image", "inspect", TAG]))
    require(inspected["Id"] == digest and inspected["Descriptor"]["digest"] == digest
            and inspected["Descriptor"]["mediaType"] == descriptor["mediaType"],
            "loaded self-host image does not match the BuildKit manifest")
    config = inspected["Config"]
    labels = config["Labels"]
    require(inspected["Os"] == PLATFORM["os"] and inspected["Architecture"] == PLATFORM["architecture"]
            and labels.get("org.opencontainers.image.revision") == image_source
            and labels.get("org.opencontainers.image.version") == "ci",
            "unexpected self-host image platform or source")
    require(config["User"] == "10001:10001" and config["Cmd"] == ["/app/services/entrypoint.sh"]
            and "SERVICE_NAME=issuance_native" in config["Env"],
            "loaded image does not contain the self-host acceptance runtime")
    return {
        "schema": "marty.cold-selfhost-image/v2",
        "run_id": run_id,
        "attempt": attempt,
        "checkout": checkout,
        "image_source": image_source,
        "manifest_digest": digest,
    }
