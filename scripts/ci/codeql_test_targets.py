"""Prove reviewed ordinary-PR service test targets are absent from production CodeQL.

This is a bounded, source-bound proof, not a general Rust macro interpreter.
Any changed ownership, incomplete Git history or unexpected reference retains
the full scan. No Cargo resolution, reader token, or compiler cache is used.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys

from affected_components import identity

# Exact reviewed Cargo manifests and (where present) proto-only build scripts.
# Changes to either require a fresh review before a test-only skip is permitted.
REVIEWED = {
    "rust/services/applicant": (
        "f1b669157ad70c88b45b4cf4866473015b380e15", None,
        ("application_behavior.rs", "domain_behavior.rs", "http_behavior.rs"),
    ),
    "rust/services/notification": (
        "b3a6e082665ef4901c85011171884dd4aeadb676",
        "21167f2adc1a4e113da3cdffdd6638ce99b8f894", ("behavior.rs",),
    ),
    "rust/services/revocation-profile": (
        "cbf841d52741395bafce6264952e3d07cee7d20d",
        "c0d50fc442451ca8c9b449142b89b5f2cfaff8bb", ("contracts.rs",),
    ),
    "rust/services/device-registration": (
        "dbe564abd783f431d0582a281bf00c9dd98b4d10",
        "8e120cd5ebf5b0fc35f7dd7b4f23cbabe95ec195", ("behavior.rs",),
    ),
    "rust/services/compliance-profile": (
        "837f8898b1d9b7c3e9cc33bb07364f287c9ef63b", None,
        ("service_behavior.rs",),
    ),
}


def git(root: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE)


def blob(root: Path, commit: str, path: str) -> str | None:
    raw = git(root, "ls-tree", "-z", commit, "--", path)
    if not raw:
        return None
    # Require exactly one non-executable, non-symlink regular blob.
    match = re.fullmatch(rb"100644 blob ([0-9a-f]{40})\t" + re.escape(path.encode()) + rb"\0", raw)
    if not match:
        raise ValueError(f"nonregular or ambiguous input: {path}")
    return match[1].decode()


def prove(root: Path, binding: dict, reviewed=REVIEWED) -> list[str]:
    if binding["event"] != "pull_request":
        return []
    base, head, source = (binding[key] for key in ("base_sha", "head_sha", "source_sha"))
    if git(root, "rev-parse", "HEAD").decode().strip() != source:
        return []
    # Read the actual commit header even when checkout is shallow.
    header = git(root, "cat-file", "-p", source).split(b"\n\n", 1)[0]
    if re.findall(rb"^parent ([0-9a-f]{40})$", header, re.MULTILINE) != [base.encode(), head.encode()]:
        return []

    raw = git(root, "diff", "--name-status", "-z", "--no-renames", base, source)
    if not raw or not raw.endswith(b"\0"):
        return []
    parts = raw[:-1].split(b"\0")
    if len(parts) % 2 or any(status != b"M" for status in parts[::2]):
        return []
    paths = [path.decode("utf-8") for path in parts[1::2]]
    targets = {f"{package}/tests/{name}": package
               for package, (_, _, names) in reviewed.items() for name in names}
    if len(paths) != len(set(paths)) or not all(path in targets for path in paths):
        return []

    for path in paths:
        owner = targets[path]
        manifest, build, _ = reviewed[owner]
        before, after = (blob(root, commit, path) for commit in (base, source))
        if not before or not after or before == after:
            return []
        if (blob(root, source, owner + "/Cargo.toml") != manifest
                or blob(root, source, owner + "/build.rs") != build):
            return []

        # No other tracked Rust source or manifest may name this target as an
        # input. Match complete filenames; "behavior.rs" is not "http_behavior.rs".
        name = Path(path).name
        search = subprocess.run(
            ["git", "grep", "-l", "-z", "-F", "-e", name, source, "--", "*.rs", "*Cargo.toml"],
            cwd=root, capture_output=True, check=False,
        )
        if search.returncode not in (0, 1) or search.stderr:
            return []
        if search.returncode == 0 and not search.stdout.endswith(b"\0"):
            return []
        for record in search.stdout.split(b"\0")[:-1]:
            prefix, separator, referenced = record.decode("utf-8").partition(":")
            if prefix != source or not separator:
                return []
            if referenced in {path, owner + "/Cargo.toml"}:
                continue
            content = git(root, "show", source + ":" + referenced)
            if re.search(rb"(?<![A-Za-z0-9_])" + re.escape(name.encode()) + rb"(?![A-Za-z0-9_])", content):
                return []
    return paths


def main() -> int:
    if sys.argv[1:] != ["--emit-reviewed-service-tests"]:
        return 1
    try:
        paths = prove(Path.cwd(), identity(os.environ))
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError):
        return 1
    if not paths:
        return 1
    sys.stdout.buffer.write(b"".join(path.encode("utf-8") + b"\0" for path in paths))
    return 0


if __name__ == "__main__":
    sys.exit(main())
