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
    ".gitattributes", ".gitmodules", ".github/actions",
    ".github/workflows/windows-owner-source.yml", "pyproject.toml", "pytest.ini",
    ".github/workflows/cd.yml", ".github/scripts",
    "setup.cfg", "tox.ini", "uv.lock", "requirements*.txt", "conftest.py",
    ":(glob)scripts/**/*.py", ":(glob)scripts/**/*.ps1", ":(glob)docs/windows-*",
    "tests/__init__.py", ":(glob)tests/**/conftest.py", "tests/fixtures",
    ":(glob)tests/test_windows_*.py", ":(glob)tests/test_selfhost_windows_*.py",
    ":(glob)tests/test_website_*.py", "tests/test_deploy_website.py",
    "tests/test_package_web_composition.py", "tests/test_full_standalone_website_release.py",
    # These helpers only prepare native Linux images and compiler objects. The
    # package snapshot below still checks it if the source catalog selects it.
    ":(exclude,literal)scripts/prepare_services_compiled_reuse.py",
    ":(exclude,literal)scripts/ci/public_rust_cache.py",
)

PARENT_WORKFLOW = ".github/workflows/ci.yml"


def parent_workflow_inputs(repository: Path, commit: str) -> list[tuple[str, str]]:
    # The runner needs PyYAML only when comparing different workflow files.
    import yaml

    def mapping(node):
        if not isinstance(node, yaml.MappingNode):
            raise ValueError("Expected a workflow mapping")
        entries = {}
        for key, value in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.value in entries:
                raise ValueError("Invalid or duplicate workflow key")
            entries[key.value] = (key, value)
        return entries

    source = git(repository, "show", f"{commit}:{PARENT_WORKFLOW}")
    try:
        document = mapping(yaml.compose(source))
        _, jobs_node = document.pop("jobs")
        jobs = mapping(jobs_node)
        if "test-windows-owner-source" not in jobs:
            raise ValueError("Required workflow jobs are absent")
        _, rust_job = jobs.pop("test-rust-services")
        _, runner = mapping(rust_job)["runs-on"]
        if not isinstance(runner, yaml.ScalarNode) or runner.value != "ubuntu-26.04":
            raise ValueError("Rust workflow no longer targets the pinned Ubuntu runner")
        # Serialize the original nodes to preserve expression text, tags, and
        # resolved alias targets in every retained job and top-level entry.
        return [
            (section, yaml.serialize(yaml.MappingNode("tag:yaml.org,2002:map", list(entries.values()))))
            for section, entries in (("workflow", document), ("jobs", jobs))
        ]
    except (yaml.YAMLError, KeyError) as error:
        raise ValueError("Cannot compare the parent workflow") from error


def inputs_match(repository: Path, base: str, source: str) -> bool:
    for commit in (base, source):
        exact_sha(commit, 40)
    if git(repository, "diff", "--name-only", "-z", "--no-renames", base, source, "--", *HARNESS_INPUTS):
        return False
    if git(repository, "diff", "--name-only", "-z", "--no-renames", base, source, "--", PARENT_WORKFLOW):
        if parent_workflow_inputs(repository, base) != parent_workflow_inputs(repository, source):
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
    arguments = parser.parse_args()
    try:
        unchanged = inputs_match(Path.cwd(), arguments.base, arguments.source)
    except (ValueError, OSError, subprocess.SubprocessError, SyntaxError, ImportError):
        print("Windows custody input comparison unavailable; native verification required", file=sys.stderr)
        unchanged = False
    print("unchanged" if unchanged else "verify")


if __name__ == "__main__":
    main()
