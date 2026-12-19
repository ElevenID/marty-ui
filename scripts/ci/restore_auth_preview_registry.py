#!/usr/bin/env python3
"""Restore one attested image archive to an owned live rootless qualification guest."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import uuid

from verify_completed_auth_preview import require, verify_completed

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from installer_candidate_controller import ControllerLease
from installer_candidate_dispatch import private_file
from installer_candidate_vm_create import _read_record
from probe_auth_vm_registry_handoff import transfer_registry_archive


def restore(archive: Path, registry: Path, runtime: Path, vm_id: str, *, run_id: str,
            source: str, producer: str) -> dict:
    require(os.geteuid() == 0, "Live archive restore requires the owned root controller")
    identity = uuid.UUID(vm_id)
    require(identity.version == 4 and str(identity) == vm_id, "Invalid live qualification VM identity")
    verified = verify_completed(run_id, source, producer, require_rootless=True)
    closure = verified["rootless_images"]["observation"]
    observed = closure["rootless_observation"]
    require(private_file(archive, 1024**3) == (
        closure["registry_archive_sha256"], closure["registry_archive_bytes"],
    ), "Private registry archive differs from the protected rootless observation")
    with ControllerLease(registry) as lease:
        seed = _read_record(lease.parent, f"{vm_id}.seed-receipt.json")[1]
        readiness = _read_record(lease.parent, f"{vm_id}.guest-readiness.json")[1]
        require(seed["vm_id"] == readiness["vm_id"] == vm_id
                and readiness["guest"]["docker_initially_empty"] is True,
                "Archive restore requires the recorded clean guest")
    result = transfer_registry_archive(
        archive, registry, runtime, seed, readiness, expected=observed["images"], source=source, keep_images=True,
        archive_identity=(closure["registry_archive_sha256"], closure["registry_archive_bytes"]),
    )
    require(result["archive_sha256"] == closure["registry_archive_sha256"]
            and result["archive_bytes"] == closure["registry_archive_bytes"],
            "Registry archive changed after protected verification")
    return {"schema": "elevenid.managed-auth-live-image-restore/v1", "vm_id": vm_id,
            "source_sha": source, "preview_run_id": int(run_id), "preview_producer_sha": producer,
            "image_lock_sha256": observed["image_lock_sha256"],
            "retained_image_ids": {ref: item["id"] for ref, item in result["images"].items()},
            "rootless_engine": result["engine"], "guest_registry_retired": result["guest_registry_retired"]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "registry", "runtime"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("vm-id", "run-id", "source", "producer"):
        parser.add_argument("--" + name, required=True)
    print(json.dumps(restore(**vars(parser.parse_args())), sort_keys=True))


if __name__ == "__main__":
    main()
