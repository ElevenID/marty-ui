"""Bind verified Managed Auth build inputs to a proposed disposable installation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import uuid

from check_managed_auth_staged_files import OPERATOR
from verify_completed_auth_preview import BOUND_FILES, digest, require


CONTEXT_SCHEMA = "elevenid.managed-auth-stage-context/v1"
REQUEST_SCHEMA = "elevenid.managed-auth-stage-request/v1"
SCOPE = "prepare-managed-auth-owner-review"
SOURCE_REF = "refs/heads/refactor/auth-openidconnect-client"
MAX_CONTEXT_BYTES = 8192


def decode_context(raw: bytes) -> dict:
    def collect(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Stage context contains a duplicate field")
            result[key] = value
        return result

    require(0 < len(raw) <= MAX_CONTEXT_BYTES, "Stage context has an invalid size")
    return json.loads(raw, object_pairs_hook=collect)


def context_from_file(path: Path) -> dict:
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "Stage context must be an absolute, non-symlink path")
    parent = path.parent.stat()
    require(parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700,
            "Stage context directory must be private and caller-owned")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as file:
        info = os.fstat(file.fileno())
        require(
            stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.geteuid() and info.st_nlink == 1,
            "Stage context must be a private caller-owned regular file",
        )
        raw = file.read(MAX_CONTEXT_BYTES + 1)
        after = os.fstat(file.fileno())
        current = path.stat(follow_symlinks=False)
        require(
            len(raw) == info.st_size
            and all((item.st_dev, item.st_ino, item.st_size, item.st_ctime_ns)
                    == (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns)
                    for item in (after, current)),
            "Stage context changed during reading",
        )
    return decode_context(raw)


def canonical(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def uuid4(value) -> bool:
    try:
        identifier = uuid.UUID(value)
    except (AttributeError, TypeError, ValueError):
        return False
    return identifier.version == 4 and str(identifier) == value


def validate_context(context: dict) -> None:
    """Require the target identity shape consumed by the protected controller and native operator."""
    require(
        isinstance(context, dict) and set(context) == {
            "schema", "source_sha", "phase", "runtime", "guest_id", "disk_id", "engine_id",
            "installation_id", "nonce", "provider_selection_sha256", "trusted_roots_sha256",
        }
        and context["schema"] == CONTEXT_SCHEMA
        and context["phase"] == "staged" and context["runtime"] == "rootless"
        and isinstance(context["source_sha"], str) and re.fullmatch(r"[a-f0-9]{40}", context["source_sha"]),
        "Stage context must identify one exact draft source and rootless stage",
    )
    require(
        all(uuid4(context[key]) for key in ("guest_id", "engine_id", "installation_id"))
        and all(isinstance(context[key], str) and re.fullmatch(r"[a-f0-9]{64}", context[key])
                for key in ("disk_id", "nonce", "provider_selection_sha256", "trusted_roots_sha256")),
        "Stage context needs canonical UUIDv4 guest, engine and installation IDs and exact disk and trust bindings",
    )


def stage_request(inputs: dict, context: dict) -> dict:
    """Build a review request. A receipt producer must authenticate it separately."""
    validate_context(context)
    require(
        context["source_sha"] == inputs["source_sha"]
        and inputs["platform"] == "linux/amd64" and inputs["source_ref"] == SOURCE_REF,
        "Stage context must match the exact draft on a disposable rootless Linux/amd64 installation",
    )
    staged = inputs.get("observed_private_staging", {})
    require(set(staged) == BOUND_FILES | {OPERATOR},
            "Stage review requires observation of all exact private files")
    preview = inputs["completed_packaged_preview"]
    operator = inputs["candidate_operator_receipt"]
    require(
        all(record["sha256"] == preview["prepared_files"][name]
            for name, record in staged.items() if name in BOUND_FILES)
        and (staged[OPERATOR]["sha256"], staged[OPERATOR]["size"])
        == (operator["build"]["sha256"], operator["build"]["size"]),
        "Stage review observation differs from the verified inputs",
    )
    runtime = inputs.get("observed_staged_runtime", {})
    require(
        runtime.get("engine_id") == context["engine_id"]
        and runtime.get("platform") == inputs["platform"]
        and runtime.get("runtime", {}).get("profile") == "rootless"
        and bool(runtime.get("images"))
        and runtime.get("image_lock_sha256") == staged["prepared-selfhost-images.json"]["sha256"],
        "Stage review requires an observation of the locked images on its rootless engine",
    )
    return {
        "schema": REQUEST_SCHEMA,
        "scope": SCOPE,
        "context": context,
        "qualification_inputs_sha256": digest(canonical(inputs)),
        "context_sha256": digest(canonical(context)),
    }
