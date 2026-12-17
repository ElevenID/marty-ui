#!/usr/bin/env python3
"""Identify identical native Windows custody inputs on two exact Git objects."""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ci.affected_components import integration_harness_change
from package_windows_owner_source import exact_sha, git, source_snapshot


HARNESS_INPUTS = (
    ".gitattributes", ".gitmodules", ".github/actions",
    ".github/workflows/windows-owner-source.yml", "pyproject.toml", "pytest.ini",
    ".github/scripts",
    "setup.cfg", "tox.ini", "uv.lock", "requirements*.txt", "conftest.py",
    ":(glob)scripts/**/*.py", ":(glob)scripts/**/*.ps1", ":(glob)docs/windows-*",
    "tests/__init__.py", ":(glob)tests/**/conftest.py", "tests/fixtures",
    ":(glob)tests/test_windows_*.py", ":(glob)tests/test_selfhost_windows_*.py",
    ":(glob)tests/test_website_*.py", "tests/test_deploy_website.py",
    "tests/test_package_web_composition.py", "tests/test_full_standalone_website_release.py",
    # These helpers only prepare native Linux images and compiler objects. The
    # package snapshot below still checks it if the source catalog selects it.
    ":(exclude,literal)scripts/ci/cold_selfhost_image.py",
    ":(exclude,literal)scripts/prepare_cold_rust_images.py",
    ":(exclude,literal)scripts/prepare_services_compiled_reuse.py",
    ":(exclude,literal)scripts/protected_services_artifact.py",
    ":(exclude,literal)scripts/ci/public_rust_cache.py",
    ":(exclude,literal)scripts/probe_integration_secret_coordinated_restore.py",
    # The Linux Gateway probe and stable OCI publisher do not participate in
    # the Windows source runner. The committed package and import inventory
    # below still requires native verification if either starts using them.
    ":(exclude,literal)scripts/probe_signing_keys_openbao_policy.py",
    ":(exclude,literal)scripts/public_demo_grant_probe.py",
    ":(exclude,literal)scripts/stable_publication.py",
    ":(exclude,glob)tests/fixtures/deployment_catalog_acme/*.rs",
)

CI_WORKFLOW = ".github/workflows/ci.yml"
CD_WORKFLOW = ".github/workflows/cd.yml"
LINUX_ONLY_JOBS = {
    CI_WORKFLOW: (
        "test-rust-services", "test-openbao-didcomm-plugin", "rust-lint-policy",
        "test-rust-service-images", "attest-protected-services", "test-release-contracts",
    ),
    CD_WORKFLOW: ("prepare-selfhost-image-lock",),
}
REQUIRED_JOBS = {
    CI_WORKFLOW: {"test-rust-services", "rust-lint-policy", "test-windows-owner-source"},
    CD_WORKFLOW: {"prepare-selfhost-image-lock"},
}


def workflow_inputs(repository: Path, commit: str, workflow: str) -> list[tuple[str, str]]:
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

    source = git(repository, "show", f"{commit}:{workflow}")
    try:
        document = mapping(yaml.compose(source))
        _, jobs_node = document.pop("jobs")
        jobs = mapping(jobs_node)
        if not REQUIRED_JOBS[workflow] <= jobs.keys():
            raise ValueError("Required workflow jobs are absent")
        linux_jobs = LINUX_ONLY_JOBS[workflow]
        if workflow == CI_WORKFLOW:
            # The custody call waits for classification but must not consume
            # its outputs. Preserve the classifier if the call gains inputs.
            _, windows_job = jobs["test-windows-owner-source"]
            windows_call = mapping(windows_job)
            expected_call = {
                "name": "Windows owner source",
                "needs": "changes",
                "if": "github.event.repository.private == false && (github.event_name == 'merge_group' || github.event_name == 'workflow_dispatch')",
                "uses": "./.github/workflows/windows-owner-source.yml",
            }
            if windows_call.keys() == expected_call.keys() and all(
                isinstance(windows_call[key][1], yaml.ScalarNode)
                and windows_call[key][1].value == value
                for key, value in expected_call.items()
            ):
                linux_jobs += ("changes",)
        excluded = []
        for name in linux_jobs:
            if name not in jobs:
                continue
            _, linux_job = jobs.pop(name)
            _, runner = mapping(linux_job)["runs-on"]
            if not isinstance(runner, yaml.ScalarNode) or runner.value != "ubuntu-26.04":
                raise ValueError("Linux job no longer targets the pinned Ubuntu runner")
            excluded.append(name)
        # Preserve the presence of each excluded job and serialize every
        # retained YAML node with its original expressions and alias targets.
        return [("linux jobs", ",".join(excluded))] + [
            (section, yaml.serialize(yaml.MappingNode("tag:yaml.org,2002:map", list(entries.values()))))
            for section, entries in (("workflow", document), ("jobs", jobs))
        ]
    except (yaml.YAMLError, KeyError) as error:
        raise ValueError("Cannot compare the workflow") from error


def inputs_match(repository: Path, base: str, source: str) -> bool:
    for commit in (base, source):
        exact_sha(commit, 40)
    changed = git(repository, "diff", "--name-only", "-z", "--no-renames", base, source, "--", *HARNESS_INPUTS)
    integration_pin = (
        changed == b"scripts/selfhost_handoff_contract.py\0"
        and integration_harness_change(base, source, lambda *args: git(repository, *args))
    )
    if changed and not integration_pin:
        return False
    for workflow in LINUX_ONLY_JOBS:
        # The complete pin proof already compares all other CD workflow
        # bytes. Always compare the committed Windows package below.
        if workflow == CD_WORKFLOW and integration_pin:
            continue
        if git(repository, "diff", "--name-only", "-z", "--no-renames", base, source, "--", workflow):
            if workflow_inputs(repository, base, workflow) != workflow_inputs(repository, source, workflow):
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
    except (ValueError, OSError, subprocess.SubprocessError, SyntaxError, ImportError, TypeError):
        print("Windows custody input comparison unavailable; native verification required", file=sys.stderr)
        unchanged = False
    print("unchanged" if unchanged else "verify")


if __name__ == "__main__":
    main()
