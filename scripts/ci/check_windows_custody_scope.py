#!/usr/bin/env python3
"""Identify identical native Windows custody inputs on two exact Git objects."""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from package_windows_owner_source import exact_sha, git, source_snapshot


HARNESS_INPUTS = (
    ".gitattributes", ".gitmodules", ".github/actions", ".github/workflows/ci.yml",
    ".github/workflows/windows-owner-source.yml", "pyproject.toml", "pytest.ini",
    "setup.cfg", "tox.ini", "uv.lock", "requirements*.txt", "conftest.py",
    ":(glob)scripts/**/*.py", ":(glob)scripts/**/*.ps1", ":(glob)docs/windows-*",
    "tests/__init__.py", ":(glob)tests/**/conftest.py", "tests/fixtures",
    ":(glob)tests/test_windows_*.py", ":(glob)tests/test_selfhost_windows_*.py",
    ":(glob)tests/test_website_*.py", "tests/test_deploy_website.py",
    "tests/test_package_web_composition.py", "tests/test_full_standalone_website_release.py",
)


def inputs_match(repository: Path, base: str, source: str, *, pull_request_head: str | None = None) -> bool:
    for commit in (base, source):
        exact_sha(commit, 40)
    if pull_request_head is not None:
        exact_sha(pull_request_head, 40)
        headers = git(repository, "cat-file", "commit", source).split(b"\n\n", 1)[0]
        parents = [line.removeprefix(b"parent ") for line in headers.splitlines() if line.startswith(b"parent ")]
        if parents != [base.encode("ascii"), pull_request_head.encode("ascii")]:
            return False
    if git(repository, "diff", "--name-only", "-z", "--no-renames", base, source, "--", *HARNESS_INPUTS):
        return False
    previous, _ = source_snapshot(repository, base)
    current, _ = source_snapshot(repository, source)
    for manifest in (previous, current):
        del manifest["source_commit"], manifest["source_tree"]
    return previous == current


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    parser.add_argument("source")
    parser.add_argument("--pull-request-head")
    arguments = parser.parse_args()
    try:
        unchanged = inputs_match(
            Path.cwd(), arguments.base, arguments.source, pull_request_head=arguments.pull_request_head
        )
    except (ValueError, OSError, subprocess.SubprocessError, SyntaxError):
        print("Windows custody input comparison unavailable; native verification required", file=sys.stderr)
        unchanged = False
    print("unchanged" if unchanged else "verify")


if __name__ == "__main__":
    main()
