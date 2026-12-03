"""Read-only Passport model policy backed by an authenticated native operator."""
from __future__ import annotations

import json
import os
import re
import subprocess
from functools import cache
from hashlib import file_digest
from pathlib import Path
from tempfile import TemporaryDirectory

if __package__:
    from .platform_bootstrap_input import stage_bootstrap
    from .selfhost_native_operator import operator_bytes
else:
    from platform_bootstrap_input import stage_bootstrap
    from selfhost_native_operator import operator_bytes

ROOT = Path(__file__).resolve().parents[1]


PLATFORM_PIN = (
    "PASSPORT_PLATFORM_POLICY_TAG",
    "PASSPORT_PLATFORM_POLICY_SOURCE_SHA",
    "PASSPORT_PLATFORM_POLICY_SHA256",
)
NATIVE_ENV = {"PATH": "/usr/bin:/bin"}


@cache
def _stage_platform_policy(tag: str, source_sha: str, expected_sha256: str) -> TemporaryDirectory:
    if (not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", tag)
            or not re.fullmatch(r"[0-9a-f]{40}", source_sha)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256)):
        raise ValueError("Platform policy requires an exact release, source and digest")

    # Keep the executable in the same private directory for this verifier process.
    stage = TemporaryDirectory(prefix="passport-platform-policy-")
    root = Path(stage.name)
    bootstrap = root / "install.sh"
    binary = root / "marty-deploy"
    try:
        stage_bootstrap(bootstrap)
        with binary.open("xb") as stream:
            subprocess.run(
                ["/usr/bin/setpriv", "--no-new-privs", "--", "/bin/sh", str(bootstrap),
                 "--platform-release", tag, "--export-platform-operator", expected_sha256],
                stdout=stream, env=NATIVE_ENV, check=True, timeout=1200,
            )
        with binary.open("rb") as stream:
            actual_sha256 = file_digest(stream, "sha256").hexdigest()
        if actual_sha256 != expected_sha256:
            raise ValueError("Platform policy executable digest differs")
        binary.chmod(0o500)
        identity = subprocess.run(
            [str(binary), "--build-identity"], capture_output=True, env=NATIVE_ENV,
            text=True, check=True, timeout=10,
        )
        if identity.stdout.strip() != f"{source_sha}:{tag}":
            raise ValueError("Platform policy build identity differs")
        return stage
    except BaseException:
        stage.cleanup()
        raise


def _policy_bytes(operation: str, payload: bytes) -> bytes:
    pin = tuple(os.environ.get(name, "") for name in PLATFORM_PIN)
    arguments = ("operator", "passport-model", operation)
    if not any(pin):
        return operator_bytes(ROOT, *arguments, input=payload)

    stage = _stage_platform_policy(*pin)
    binary = Path(stage.name) / "marty-deploy"
    return subprocess.run(
        [str(binary), *arguments], input=payload, capture_output=True, env=NATIVE_ENV,
        check=True, timeout=300,
    ).stdout

def evaluate(operation: str, *, error_type=ValueError, **context):
    try:
        result = json.loads(_policy_bytes(operation, json.dumps(context).encode("utf-8")))
        if (not isinstance(result, dict) or type(result.get("ok")) is not bool
                or (result["ok"] and set(result) != {"ok", "value"})
                or (not result["ok"] and (set(result) != {"ok", "error"}
                                         or not isinstance(result["error"], str)))):
            raise ValueError("Invalid native policy response")
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
        raise error_type("Rust Passport model policy could not be verified") from exc
    if not result["ok"]:
        raise error_type(result["error"])
    return result["value"]
