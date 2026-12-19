#!/usr/bin/env python3
"""Probe exact locked self-host images for Linux/amd64, without qualifying runtime."""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

if __package__:
    from .build_selfhost_image_lock import EXACT_IMAGE
else:
    from build_selfhost_image_lock import EXACT_IMAGE


PULL_DELAYS = (0, 3, 12)
PULL_TIMEOUT = 120
INSPECT_TIMEOUT = 30


def accepted_repo_digests(ref: str) -> set[str]:
    """Allow only Docker's official-library shorthand for a full Docker Hub ref."""
    accepted = {ref}
    repository, separator, digest = ref.partition("@")
    prefix = "docker.io/library/"
    if separator and repository.startswith(prefix):
        image = repository[len(prefix):]
        if image and "/" not in image:
            accepted.add(f"{image}@{digest}")
    return accepted


def validate_locked_image(ref: str, record: dict) -> None:
    """Check a Docker inspection without pulling or changing the selected image."""
    if not isinstance(ref, str) or EXACT_IMAGE.fullmatch(ref) is None:
        raise ValueError("image probe requires exact digests")
    if (not isinstance(record, dict) or record.get("Os") != "linux"
            or record.get("Architecture") != "amd64"):
        raise ValueError(f"locked image is not Linux/amd64: {ref}")
    digests = record.get("RepoDigests")
    accepted = accepted_repo_digests(ref)
    if not isinstance(digests, list) or not any(
            isinstance(digest, str) and digest in accepted for digest in digests):
        raise ValueError(f"inspected image is not associated with locked digest: {ref}")


def pull_exact_image(ref: str) -> None:
    for attempt, delay in enumerate(PULL_DELAYS, start=1):
        if delay:
            time.sleep(delay)
        try:
            subprocess.run(
                ["docker", "pull", "--platform", "linux/amd64", ref],
                check=True, capture_output=True, text=True, timeout=PULL_TIMEOUT,
            )
            return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            if attempt == len(PULL_DELAYS):
                raise ValueError(f"cannot anonymously pull locked image {ref} after {attempt} attempts") from error
            print(f"Retrying anonymous pull of {ref} after attempt {attempt}", file=sys.stderr)


def probe_images(references: set[str]) -> dict[str, str]:
    """Shared exact-image probe for core and independently selected add-ons."""
    if not references or any(not isinstance(ref, str) or EXACT_IMAGE.fullmatch(ref) is None
                             for ref in references):
        raise ValueError("image probe requires exact digests")
    platforms = {}
    for ref in sorted(references):
        pull_exact_image(ref)
        try:
            inspected = subprocess.run(
                ["docker", "image", "inspect", ref, "--format", "{{json .}}"],
                check=True, capture_output=True, text=True, timeout=INSPECT_TIMEOUT,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise ValueError(f"cannot inspect anonymously pulled locked image {ref}") from error
        validate_locked_image(ref, json.loads(inspected.stdout))
        platforms[ref] = "linux/amd64"
    return platforms


def locked_references(lock: dict) -> set[str]:
    if not isinstance(lock, dict) or lock.get("schema") != "marty.selfhost-image-lock/v1":
        raise ValueError("unsupported self-host image lock")
    services = lock.get("services")
    if not isinstance(services, dict) or not services:
        raise ValueError("self-host image lock has no services")
    if any(not isinstance(name, str) or not name or not isinstance(ref, str)
           or EXACT_IMAGE.fullmatch(ref) is None for name, ref in services.items()):
        raise ValueError("self-host image lock requires exact service digests")
    plugin = lock.get("openbao_didcomm_image")
    if (not isinstance(plugin, str) or EXACT_IMAGE.fullmatch(plugin) is None
            or not plugin.startswith("ghcr.io/elevenid/marty-ui-oss/openbao-didcomm@")):
        raise ValueError("self-host image lock requires the exact OpenBao DIDComm image")
    return {*services.values(), plugin}


def probe(lock_path: Path) -> dict:
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    platforms = probe_images(locked_references(lock))
    services = lock["services"]
    return {"schema": "marty.selfhost-image-platform-preflight/v1",
            "qualification": "unqualified", "platform": "linux/amd64",
            "services": dict(sorted(services.items())), "images": platforms}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-lock", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = probe(args.image_lock)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
