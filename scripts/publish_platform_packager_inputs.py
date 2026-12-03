"""Retain one attested packager fixture in its own immutable prerelease."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess

from installer_publish_admission import Client
from installer_release import require
from package_platform_packager_inputs import MAX_INPUT_BYTES
from verify_installer_provenance import local_file, verify_subject, workflow_repository


WORKFLOW = ".github/workflows/platform-packager-inputs.yml"
ARCHIVE = "platform-packager-inputs.zip"
PROVENANCE = ARCHIVE + ".provenance.jsonl"
LIMITS = {ARCHIVE: MAX_INPUT_BYTES + 2 * 1024 * 1024, PROVENANCE: 4 * 1024 * 1024}


def release_tag(source: str, run: int, attempt: int) -> str:
    require(
        re.fullmatch("[0-9a-f]{40}", source) is not None
        and all(type(number) is int and 0 < number < 2**53 for number in (run, attempt)),
        "invalid packager fixture release identity",
    )
    return f"platform-packager-inputs-{source}-r{run}-a{attempt}"


def expected_assets(directory: Path) -> dict[str, tuple[int, str]]:
    require({entry.name for entry in directory.iterdir()} == LIMITS.keys(), "packager asset roster differs")
    expected = {}
    for name, limit in LIMITS.items():
        path = directory / name
        local_file(path, maximum=limit, private=True)
        with path.open("rb") as stream:
            expected[name] = (path.stat().st_size, "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest())
    return expected


def source_tag(client: Client, tag: str, source: str, *, create: bool) -> None:
    route = f"{client.repo_path}/git/ref/tags/{tag}"
    existing = client.request("GET", route, missing=True)
    if existing is None and create:
        tag_record = client.request("POST", f"{client.repo_path}/git/tags", {
            "tag": tag, "message": "Retain the exact attested Platform packager input fixture",
            "object": source, "type": "commit",
        })
        require(re.fullmatch("[0-9a-f]{40}", tag_record.get("sha", "")) is not None,
                "GitHub returned an invalid fixture tag object")
        client.request("POST", f"{client.repo_path}/git/refs", {
            "ref": f"refs/tags/{tag}", "sha": tag_record["sha"],
        })
        existing = client.request("GET", route)
    require(isinstance(existing, dict), "fixture release does not have the exact annotated ref")
    target = existing.get("object", {})
    require(
        existing.get("ref") == f"refs/tags/{tag}" and target.get("type") == "tag"
        and re.fullmatch("[0-9a-f]{40}", target.get("sha", "")) is not None,
        "fixture release does not have the exact annotated tag",
    )
    annotation = client.request("GET", f"{client.repo_path}/git/tags/{target['sha']}")
    require(
        annotation.get("tag") == tag and annotation.get("object", {}).get("type") == "commit"
        and annotation["object"].get("sha") == source,
        "fixture release tag identifies a different producer commit",
    )


def release_at_coordinate(client: Client, tag: str) -> dict | None:
    route = f"{client.repo_path}/releases/tags/{tag}"
    release = client.request("GET", route, missing=True)
    if release is not None:
        return release

    # Published-tag lookup can omit drafts. The publication credential can see
    # them in the repository listing. Refuse an uncertain or occupied coordinate.
    found = None
    seen = set()
    for page in range(1, 251):
        rows = client.request("GET", f"{client.repo_path}/releases?per_page=10&page={page}")
        require(isinstance(rows, list) and len(rows) <= 10, "fixture release listing is invalid")
        for row in rows:
            require(
                isinstance(row, dict) and type(row.get("id")) is int and row["id"] > 0
                and row["id"] not in seen and isinstance(row.get("tag_name"), str)
                and type(row.get("draft")) is bool,
                "invalid or duplicate fixture release listing entry",
            )
            seen.add(row["id"])
            if row["tag_name"] == tag:
                require(found is None, "multiple releases occupy the fixture coordinate")
                found = row
        if len(rows) < 10:
            return found
    raise ValueError("fixture release listing exceeds pagination bound")


def verify_release(release: dict, tag: str, expected: dict[str, tuple[int, str]]) -> None:
    require(
        release.get("tag_name") == tag and release.get("draft") is False
        and release.get("prerelease") is True and release.get("immutable") is True,
        "unpublished or mutable fixture release",
    )
    assets = release.get("assets", [])
    require(
        len(assets) == len(expected) and {item.get("name") for item in assets} == expected.keys(),
        "immutable fixture release asset roster differs",
    )
    require(
        all(item.get("state") == "uploaded"
            and (item.get("size"), item.get("digest")) == expected[item["name"]] for item in assets),
        "immutable fixture release asset size or digest differs",
    )


def publish(
    client: Client, directory: Path, gh: Path, source: str, run: int, attempt: int,
    *, verify=verify_subject, execute=subprocess.run,
) -> str:
    tag = release_tag(source, run, attempt)
    expected = expected_assets(directory)
    verify(
        directory / ARCHIVE, directory / PROVENANCE, gh=gh, workflow=WORKFLOW,
        producer_repository=client.repository, source_sha=source, run_id=run, run_attempt=attempt,
    )
    client.verify_repository()
    policy = client.request("GET", f"{client.repo_path}/immutable-releases", policy=True)
    require(policy.get("enabled") is True, "fixture publication requires immutable releases")
    release = release_at_coordinate(client, tag)
    if release is not None:
        verify_release(release, tag, expected)
        source_tag(client, tag, source, create=False)
        return tag

    source_tag(client, tag, source, create=True)
    result = execute([
        str(gh), "release", "create", tag, "--repo", client.repository,
        "--verify-tag", "--prerelease", "--latest=false", "--title", "Platform packager inputs",
        "--notes", "Attested raw Application inputs for Platform packager and Compose CI.",
        *(str(directory / name) for name in LIMITS),
    ], stdin=subprocess.DEVNULL, capture_output=True, timeout=180, check=False)
    require(result.returncode == 0, "fixture release creation failed")
    release = client.request("GET", f"{client.repo_path}/releases/tags/{tag}")
    verify_release(release, tag, expected)
    return tag


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", required=True, type=Path)
    parser.add_argument("--gh", required=True, type=Path)
    args = parser.parse_args()
    try:
        repository = workflow_repository(os.environ, workflow=WORKFLOW)
        source = os.environ["GITHUB_SHA"]
        run = int(os.environ["GITHUB_RUN_ID"])
        attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
        client = Client(os.environ.get("GH_TOKEN", ""),
                        os.environ.get("INSTALLER_REPOSITORY_POLICY_TOKEN", ""), repository=repository)
        print(publish(client, args.assets, args.gh, source, run, attempt))
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Could not publish the exact Application packager fixture: {error}\n")


if __name__ == "__main__":
    main()
