"""Produce the stable operator product inventory from the reviewed preparation descriptor."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

import installer_release as release
from verify_installer_provenance import PRODUCER_REPOSITORIES, local_file

INVENTORY = "operator-product-inventory.json"
SCHEMA = "elevenid.operator-product-inventory/v1"
BUNDLE = "prepared-selfhost-bundle.zip"
IMAGE_LOCK = "prepared-selfhost-images.json"


def produce(archive: Path, image_lock: Path, descriptor: Path, *, repository: str,
            source_sha: str, tag: str, run_id: int, run_attempt: int) -> dict:
    """Bind the exact preparation descriptor to the stable producer attempt."""
    release.require(repository in PRODUCER_REPOSITORIES, "unknown product repository")
    release.identity(source_sha, tag, run_id, run_attempt)
    release.require(release.classify_release_tag(tag)[0] == "stable", "stable product tag required")

    local_file(descriptor, maximum=65536)
    record = release.decode(descriptor.read_bytes())
    release.require(record.get("schema") == "marty.product-artifact/v1"
                    and record.get("product") == "organizational-platform"
                    and record.get("source") == {"repository": f"https://github.com/{repository}", "commit": source_sha}
                    and record["preparation"]["run_id"] == str(run_id),
                    "product descriptor source or run differs")
    local_file(archive, maximum=release.ARTIFACT_MAX_BYTES[BUNDLE])
    with archive.open("rb") as stream:
        bundle_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    local_file(image_lock, maximum=release.ARTIFACT_MAX_BYTES[IMAGE_LOCK])
    lock_bytes = image_lock.read_bytes()
    lock_sha = release.digest(lock_bytes)
    release.require(record["artifact"] == {"uri": f"urn:sha256:{bundle_sha}", "digest": f"sha256:{bundle_sha}"}
                    and record["preparation"]["image_lock_sha256"] == f"sha256:{lock_sha}",
                    "product bundle or image lock differs from descriptor")
    lock = release.decode(lock_bytes)
    images = release.images(lock, tag, set(lock["services"]))
    return {
        "schema": SCHEMA,
        "repository": repository,
        "source_sha": source_sha,
        "release_tag": tag,
        "platform": "linux/amd64",
        "build_run_id": run_id,
        "build_run_attempt": run_attempt,
        "artifacts": [
            {"name": BUNDLE, "sha256": bundle_sha, "size": archive.stat().st_size},
            {"name": IMAGE_LOCK, "sha256": lock_sha, "size": len(lock_bytes)},
        ],
        "images": images,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "image-lock", "descriptor", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    for name in ("repository", "source-sha", "tag"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("run-id", "run-attempt"):
        parser.add_argument(f"--{name}", required=True, type=int)
    args = parser.parse_args()
    record = produce(
        args.archive.absolute(), args.image_lock.absolute(), args.descriptor.absolute(),
        repository=args.repository, source_sha=args.source_sha, tag=args.tag,
        run_id=args.run_id, run_attempt=args.run_attempt,
    )
    with args.output.open("xb") as stream:
        stream.write(release.encode(record))


if __name__ == "__main__":
    main()
