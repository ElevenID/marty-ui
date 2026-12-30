#!/usr/bin/env python3
"""Build a local image lock for disposable packaged Auth qualification."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

from build_selfhost_image_lock import (
    KEYCLOAK_SERVICES,
    LEGACY_ROLE,
    _exact_image,
    _ownership,
    _validate_external_services,
    _verify_source_files,
)
from check_selfhost_locked_image_platform import validate_locked_image
from smoke_auth_image import check_core_revision, check_host, inspected
from stage_selfhost_disposable_preview import clean_source_sha


ROLES = {
    "services": "services",
    "db-migrate": "migrations",
    "ui-selfhost": "ui-selfhost",
    "keycloak": "keycloak",
}
REGISTRY = re.compile(r"localhost:([1-9][0-9]{0,4})")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def build_lock(source: Path, revision: str, registry: str, model: dict,
               images: dict, external: dict, *, inspect_image) -> dict:
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("Preview source must be an exact commit")
    match = REGISTRY.fullmatch(registry)
    require(match is not None and int(match[1]) <= 65535, "A loopback registry port is required")
    require(set(images) == set(ROLES.values()) | {"openbao-didcomm"},
            "Preview image roles are incomplete or unexpected")
    for role in ROLES.values():
        ref = _exact_image(images[role], role)
        require(ref.partition("@")[0] == f"{registry}/marty-auth-preview/{role}",
                f"{role} must come from the selected preview registry")
    plugin = _exact_image(images["openbao-didcomm"], "openbao-didcomm")
    require(plugin.partition("@")[0] == "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm",
            "An independently verified OpenBao DIDComm image is required")

    stack = source / "release/stack-lock.json"
    base = source / "docker-compose.selfhost.prod.yml"
    override = source / "docker-compose.selfhost.bundle.override.yml"
    openbao = source / "docker-compose.selfhost.openbao.yml"
    require(clean_source_sha(source) == revision, "Source checkout does not match the preview revision")
    _verify_source_files(source, revision, (stack, base, override, openbao))
    stack_lock = json.loads(stack.read_bytes())
    release = stack_lock.get("release")
    require(stack_lock.get("schema") == "marty.stack-lock/v1"
            and isinstance(release, str) and re.fullmatch(r"marty-ui@[0-9]+\.[0-9]+\.[0-9]+", release),
            "Preview requires the committed stable stack version")
    version = release.split("@", 1)[1]

    names, ownership = _ownership(base, override)
    services = model.get("services")
    require(isinstance(services, dict) and set(services) == names, "Rendered Compose service set differs")
    require(all(isinstance(service, dict) and "build" not in service for service in services.values()),
            "Rendered Compose still contains a source build")
    _validate_external_services(services, ownership, external, preview_keycloak_image=images["keycloak"])
    resolved = {}
    for name, service in services.items():
        if name in ownership:
            image = service.get("image")
            role = LEGACY_ROLE.fullmatch(image) if isinstance(image, str) else None
            require(role is not None and role["role"] == ownership[name] and role["version"] == version,
                    f"Rendered image role or version differs for {name}")
            resolved[name] = images[ROLES[ownership[name]]]
        elif name in KEYCLOAK_SERVICES:
            resolved[name] = images["keycloak"]
        else:
            resolved[name] = external[name]

    records = {}
    for ref in sorted(set(resolved.values()) | {plugin}):
        record = inspect_image(ref)
        validate_locked_image(ref, record)
        records[ref] = record
    for role in ROLES.values():
        labels = records[images[role]].get("Config", {}).get("Labels") or {}
        require(labels.get("org.opencontainers.image.revision") == revision,
                f"Built {role} image differs from the selected revision")
    check_core_revision(resolved, records, revision)
    return {
        "schema": "marty.selfhost-image-lock/v1",
        "release": release,
        "services": dict(sorted(resolved.items())),
        "openbao_didcomm_image": plugin,
    }


def object_file(path: Path) -> dict:
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-checkout", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--compose-model", type=Path, required=True)
    parser.add_argument("--built-images", type=Path, required=True)
    parser.add_argument("--external-images", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        engine, _ = check_host()
        lock = build_lock(
            args.source_checkout.resolve(strict=True), args.source_sha, args.registry,
            object_file(args.compose_model), object_file(args.built_images), object_file(args.external_images),
            inspect_image=lambda ref: inspected("image", ref),
        )
        require(check_host()[0] == engine, "Local engine changed during image verification")
        with args.output.open("x", encoding="utf-8") as target:
            target.write(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Auth preview image lock refused ({type(error).__name__})", file=sys.stderr)
        return 2
    print("Verified local Auth preview image lock. This does not authorize release or installation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
