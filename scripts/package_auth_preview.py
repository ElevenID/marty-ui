#!/usr/bin/env python3
"""Assemble evidence for a disposable Auth preview on the local producer."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

from build_auth_preview_image_lock import build_lock, object_file
from package_nightly_installation import RENDERER_ENVIRONMENT, write
from record_selfhost_bundle_preparation import file_digest, record
from smoke_auth_image import check_host, inspected


TRANSACTION = "selfhost-preparation-transaction.json"
LOCK = "prepared-selfhost-images.json"
ARCHIVE = "prepared-selfhost-bundle.zip"
RECEIPT = "prepared-selfhost-bundle.json"
BINDING = "auth-preview-preparation.json"


def package(source: Path, output: Path, revision: str, run_id: str, registry: str, images: dict,
            external: dict, packager: Path, compose: Path) -> None:
    source = source.resolve(strict=True)
    if (not re.fullmatch(r"[a-f0-9]{40}", revision)
            or not re.fullmatch(r"[1-9][0-9]{0,19}", run_id)):
        raise ValueError("Preview source or producer run identity is invalid")
    if (not output.is_absolute() or output.parent.resolve(strict=True) != output.parent
            or output.exists() or output.is_symlink() or output.is_relative_to(source)):
        raise ValueError("Preview output must be fresh and outside the source checkout")
    if any(not tool.is_absolute() or tool.resolve(strict=True) != tool or not tool.is_file()
           for tool in (packager, compose)):
        raise ValueError("Preview tools must be explicit regular executables")

    stack = object_file(source / "release/stack-lock.json")
    release = stack.get("release")
    if not isinstance(release, str) or not re.fullmatch(r"marty-ui@[0-9]+\.[0-9]+\.[0-9]+", release):
        raise ValueError("Missing exact source release")
    engine, _ = check_host()
    env = {key: os.environ[key] for key in RENDERER_ENVIRONMENT if key in os.environ}
    env.update({
        "SELFHOST_IMAGE_PREFIX": "ghcr.io/elevenid/marty-ui",
        "SELFHOST_IMAGE_TAG": release.split("@", 1)[1],
        "MARTY_KEYCLOAK_KMS_IMAGE": images["keycloak"],
    })
    render = subprocess.run(
        [str(compose), "--profile", "*", "--env-file", ".env.selfhost.production.example",
         "-f", "docker-compose.selfhost.prod.yml", "-f", "docker-compose.selfhost.bundle.override.yml",
         "config", "--format", "json"],
        cwd=source, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=60,
    )
    lock = build_lock(source, revision, registry, json.loads(render.stdout), images, external,
                      inspect_image=lambda ref: inspected("image", ref))
    if check_host()[0] != engine:
        raise ValueError("Preview Docker engine changed during verification")

    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="auth-preview-", dir=output) as directory:
        stage = Path(directory)
        write(stage / LOCK, lock)
        write(stage / TRANSACTION, {
            "schema": "marty.auth-preview-inputs/v1",
            "source_sha": revision,
            "run_id": run_id,
            "roles": dict(sorted(images.items())),
        })
        subprocess.run(
            [str(packager), "--repo-root", str(source), "--output-dir", str(stage / "selfhost-prepared"),
             "--archive", str(stage / Path(ARCHIVE).stem), "--image-lock", str(stage / LOCK),
             "--compose-executable", str(compose)],
            cwd=source, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=180,
        )
        write(stage / RECEIPT, record(stage / ARCHIVE, stage / LOCK, stage / TRANSACTION, revision, run_id))
        # Only a separately trusted attestation for these bytes can establish
        # producer provenance. The binding is not a release product descriptor.
        files = (ARCHIVE, LOCK, RECEIPT, TRANSACTION)
        write(stage / BINDING, {
            "schema": "marty.auth-preview-preparation/v1",
            "source_sha": revision,
            "run_id": run_id,
            "files": {name: file_digest(stage / name) for name in files},
        })
        # Put the binding in place last so a partial write cannot look complete.
        for name in (*files, BINDING):
            (stage / name).rename(output / name)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source-checkout", "output", "built-images", "external-images", "packager", "compose-executable"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("source-sha", "run-id", "registry"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        package(args.source_checkout, args.output, args.source_sha, args.run_id, args.registry,
                object_file(args.built_images), object_file(args.external_images),
                args.packager, args.compose_executable)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, subprocess.SubprocessError,
            zipfile.BadZipFile) as error:
        print(f"Auth preview preparation failed ({type(error).__name__})", file=sys.stderr)
        return 2
    print("Prepared an unqualified Auth preview. Producer attestation is required before admission.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
