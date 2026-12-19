"""Observe the exact prepared image closure on the proposed rootless stage engine."""

from __future__ import annotations

import os
from pathlib import Path
import re
import sys
import tempfile

from check_managed_auth_staged_files import MAX_PACKAGE_RECORD
from verify_completed_auth_preview import digest, require

# The product probes also run directly from scripts/ in the installed fixtures.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_selfhost_locked_image_platform import accepted_repo_digests, locked_references
from installer_host_probe import SAFE_PATH, command, decode, observe


LOCK = "prepared-selfhost-images.json"
DOCKER = Path("/usr/bin/docker")
IMAGE_FORMAT = '{"id":{{json .Id}},"os":{{json .Os}},"arch":{{json .Architecture}},"digests":{{json .RepoDigests}}}'
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")


def locked_images(directory: Path, recorded: dict) -> set[str]:
    descriptor = os.open(directory / LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as file:
        contents = file.read(MAX_PACKAGE_RECORD + 1)
    require(
        len(contents) == recorded["size"] <= MAX_PACKAGE_RECORD
        and digest(contents) == recorded["sha256"],
        "Staged image lock changed after private file verification",
    )
    return locked_references(decode(contents))


def inspect_image(run, reference: str) -> str:
    image = decode(run("image", "inspect", "--format", IMAGE_FORMAT, reference))
    require(
        image["os"] == "linux" and image["arch"] == "amd64"
        and isinstance(image["id"], str) and IMAGE_ID.fullmatch(image["id"])
        and isinstance(image["digests"], list)
        and any(isinstance(value, str) and value in accepted_repo_digests(reference)
                for value in image["digests"]),
        f"Local image is missing its exact locked Linux/amd64 identity: {reference}",
    )
    return image["id"]


def observe_staged_runtime(directory: Path, recorded: dict, engine_id: str) -> dict:
    """Inspect existing local images. This observation grants no activation authority."""
    references = locked_images(directory, recorded)
    with tempfile.TemporaryDirectory(prefix="managed-auth-docker-") as temporary:
        config = Path(temporary).resolve()
        before = observe(DOCKER, config, ambient={})
        require(before["engine_id"] == engine_id,
                "Stage context identifies a different rootless engine")
        env = {"PATH": SAFE_PATH, "HOME": str(config), "LANG": "C", "LC_ALL": "C"}
        prefix = [str(DOCKER), "--host", before["runtime"]["docker_host"], "--config", str(config)]

        def run(*arguments):
            return command(prefix + list(arguments), env=env)

        images = {ref: inspect_image(run, ref) for ref in sorted(references)}
        after = observe(DOCKER, config, ambient={})
    remaining = set(images.values())
    for sample in (before, after):
        require(
            sample["engine_id"] == engine_id and sample["runtime"] == before["runtime"]
            and sample["docker_data_filesystem"]["device"] == before["docker_data_filesystem"]["device"]
            and sample["docker_data_filesystem"]["free_bytes"] >= 20 * 1024**3
            and min(sample["docker_memory_bytes"], sample["guest_memory_bytes"]) >= 7 * 1024**3
            and remaining <= set(sample["resources"]["images"]),
            "Rootless engine, image inventory, or measured stage capacity changed or is unavailable",
        )
    return {
        "engine_id": engine_id,
        "runtime": after["runtime"],
        "rootless_resource_controls": after["rootless_resource_controls"],
        "docker_data_filesystem": after["docker_data_filesystem"],
        "guest_memory_bytes": after["guest_memory_bytes"],
        "docker_memory_bytes": after["docker_memory_bytes"],
        "image_lock_sha256": recorded["sha256"],
        "platform": "linux/amd64",
        "images": images,
    }
