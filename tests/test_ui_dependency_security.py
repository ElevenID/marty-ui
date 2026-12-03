from __future__ import annotations

import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SECURITY_FLOORS = {
    "body-parser": (1, 20, 9),
    "brace-expansion": (5, 0, 12),
    "browserslist": (4, 28, 9),
    # Match Ajv's major-3 API rather than forcing an incompatible major 4.
    "fast-uri": (3, 1, 9),
    "follow-redirects": (1, 16, 1),
    "qs": (6, 16, 0),
    "undici": (8, 12, 2),
    "zod": (4, 6, 7),
}


def _text(relative_path: str) -> str:
    return (ROOT / relative_path).read_text(encoding="utf-8")


def test_ui_security_overrides_are_pinned_in_both_lockfiles() -> None:
    package = json.loads(_text("ui/package.json"))
    npm_lock = json.loads(_text("ui/package-lock.json"))
    bun_lock = _text("ui/bun.lock")
    bun_overrides = bun_lock.split('  "overrides": {', 1)[1].split(
        '  "packages": {', 1
    )[0]

    for dependency, floor in SECURITY_FLOORS.items():
        version = package["overrides"][dependency]
        assert re.fullmatch(r"\d+\.\d+\.\d+", version)
        resolved = tuple(map(int, version.split(".")))
        assert resolved[0] == floor[0] and resolved >= floor
        # npm can correctly nest a compatible dependency under its consumer.
        # Check every resolved copy, so nesting cannot hide an old version.
        npm_versions = [
            metadata["version"] for path, metadata in npm_lock["packages"].items()
            if path.endswith(f"node_modules/{dependency}")
        ]
        assert f'"{dependency}": "{version}"' in bun_overrides
        bun_versions = re.findall(
            rf'^    "[^"]+": \["{re.escape(dependency)}@([^"]+)"',
            bun_lock,
            re.MULTILINE,
        )
        if (dependency in {"body-parser", "follow-redirects", "qs"}
                and "@elevenid/marty-blog" not in package["dependencies"]
                and not npm_versions and not bun_versions):
            # These packages disappear with the website-only inputs. If either
            # lock selects one again, both locks must satisfy the same floor.
            continue
        assert npm_versions and set(npm_versions) == {version}
        assert bun_versions and set(bun_versions) == {version}


def test_security_job_rejects_a_stale_bun_lock_before_auditing() -> None:
    workflow = _text(".github/workflows/ci.yml")

    assert (
        "bun install --frozen-lockfile --ignore-scripts && python3 ../scripts/ci/audit-ui-dependencies.py"
        in workflow
    )


def test_e2e_http_client_uses_patched_redirect_dependency() -> None:
    lock = json.loads(_text("tests/package-lock.json"))
    versions = [
        metadata["version"]
        for path, metadata in lock["packages"].items()
        if path.endswith("node_modules/follow-redirects")
    ]
    assert versions
    assert all(tuple(map(int, version.split("."))) >= (1, 16, 1) for version in versions)


def test_vitest_suite_excludes_redirect_mock_file_read_advisory() -> None:
    # GHSA-82fw-gwwq-j7x9: both vitest and @vitest/mocker require 4.1.11.
    package = json.loads(_text("ui/package.json"))
    npm_lock = json.loads(_text("ui/package-lock.json"))
    bun_lock = _text("ui/bun.lock")
    suite = ("vitest", "@vitest/ui", "@vitest/coverage-v8")
    npm_versions = set()
    bun_versions = set()

    for dependency in (*suite, "@vitest/mocker"):
        version = npm_lock["packages"][f"node_modules/{dependency}"]["version"]
        assert re.fullmatch(r"\d+\.\d+\.\d+", version)
        assert tuple(map(int, version.split("."))) >= (4, 1, 11)
        npm_versions.add(version)
        bun_match = re.search(
            rf'^    "{re.escape(dependency)}": '
            rf'\["{re.escape(dependency)}@(\d+\.\d+\.\d+)"',
            bun_lock,
            re.MULTILINE,
        )
        assert bun_match, f"Bun lock is missing {dependency}"
        bun_version = bun_match.group(1)
        assert tuple(map(int, bun_version.split("."))) >= (4, 1, 11)
        bun_versions.add(bun_version)

    assert len(npm_versions) == 1, "npm Vitest runner, UI, coverage and mocker must agree"
    assert len(bun_versions) == 1, "Bun Vitest runner, UI, coverage and mocker must agree"
    for dependency in suite:
        requirement = package["devDependencies"][dependency]
        assert re.fullmatch(r"\^\d+\.\d+\.\d+", requirement)
        assert tuple(map(int, requirement[1:].split("."))) >= (4, 1, 11)
        assert npm_lock["packages"][""]["devDependencies"][dependency] == requirement
        assert f'"{dependency}": "{requirement}"' in bun_lock.split(
            '  "packages": {', 1
        )[0]


def test_no_nested_vitest_or_mocker_copies_retain_the_advisory() -> None:
    npm_lock = json.loads(_text("ui/package-lock.json"))
    bun_lock = _text("ui/bun.lock")
    for dependency in ("vitest", "@vitest/mocker"):
        npm_versions = [
            metadata["version"]
            for path, metadata in npm_lock["packages"].items()
            if path.endswith(f"node_modules/{dependency}")
        ]
        bun_versions = re.findall(
            rf'^    "[^"]+": \["{re.escape(dependency)}@([^"]+)"',
            bun_lock,
            re.MULTILINE,
        )
        assert npm_versions and bun_versions
        for version in (*npm_versions, *bun_versions):
            assert re.fullmatch(r"\d+\.\d+\.\d+", version)
            assert tuple(map(int, version.split("."))) >= (4, 1, 11)
