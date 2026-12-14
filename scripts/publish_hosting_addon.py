#!/usr/bin/env python3
"""Authenticate optional connector assets before one immutable publication."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path

from hosting_addon import ASSETS, MANIFEST, build_workflow, validate_assets
from installer_release import decode, require, validate_inventory
from nightly_claim import REPOSITORIES
from publish_nightly_release import (
    PROVENANCE_LIMIT, command, policy, provenance_files, validate_publisher_context,
)
from release_transaction import file_digest
from verify_installer_provenance import local_file, verify_subject


def publication_files() -> set[str]:
    return {name + suffix for name in ASSETS for suffix in ("", ".sigstore.json", ".provenance.jsonl")}


def core_assets(tag: str, *, product_inventory: bool = False, amd64_only: bool = False) -> set[str]:
    source = Path(__file__).resolve().parents[1]
    if build_workflow(tag) == ".github/workflows/nightly-release.yml":
        payloads = set(policy(source))
        return payloads | {name + ".sigstore.json" for name in payloads} | provenance_files() | {"RELEASE-SHA256SUMS"}
    # The existing stable publisher owns this policy. Do not maintain a second
    # stable asset table or infer a loose allowlist from the remote response.
    select = ""
    expected_count = 32
    if product_inventory:
        select = "operator_release_select_product_policy; "
        expected_count = 33
    elif amd64_only:
        select = "operator_release_select_amd64_policy; "
        expected_count = 30
    raw = command("bash", "--noprofile", "--norc", "-euo", "pipefail", "-c",
                  'source "$1"; ' + select + 'printf "%s\\n" "${OPERATOR_RELEASE_ASSETS[@]}"', "--",
                  str(source / "scripts/operator-release-assets.sh"))
    names = raw.splitlines()
    require(len(names) == expected_count and len(set(names)) == expected_count, "stable core asset policy differs")
    return set(names)


def publisher_repository(value: dict) -> str:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    require(repository in REPOSITORIES, "unexpected hosting add-on producer repository")
    require(str(value["build_run_attempt"]) == os.environ.get("GITHUB_RUN_ATTEMPT"),
            "hosting add-on is not from this protected-main attempt")
    validate_publisher_context(repository, value["source_sha"], str(value["build_run_id"]),
                               workflow=build_workflow(value["release_tag"]))
    return repository


def validate(directory: Path) -> dict:
    local_file(directory / MANIFEST, maximum=65536, private=True)
    value = decode((directory / MANIFEST).read_bytes())
    publisher_repository(value)
    return validate_assets(directory, source_sha=value["source_sha"], release_tag=value["release_tag"],
        build_run_id=value["build_run_id"], build_run_attempt=value["build_run_attempt"])


def verify_signatures(directory: Path) -> dict:
    value = validate(directory)
    repository = publisher_repository(value)
    for name in ASSETS:
        local_file(directory / (name + ".sigstore.json"), maximum=PROVENANCE_LIMIT, private=True)
        command("cosign", "verify-blob", str(directory / name), "--bundle",
                str(directory / (name + ".sigstore.json")), "--certificate-identity",
                f"https://github.com/{repository}/{value['signer_workflow']}@refs/heads/main",
                "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com")
    return value


def sign(directory: Path) -> None:
    validate(directory)
    require({p.name for p in directory.iterdir()} == set(ASSETS), "unexpected unsigned add-on asset")
    for name in ASSETS:
        command("cosign", "sign-blob", "--yes", "--bundle",
                str(directory / (name + ".sigstore.json")), str(directory / name))


def export_provenance(directory: Path, bundle: Path, gh: Path) -> None:
    value = verify_signatures(directory)
    repository = publisher_repository(value)
    require(bundle.is_file() and not bundle.is_symlink()
            and 0 < bundle.stat().st_size <= PROVENANCE_LIMIT, "invalid add-on provenance bundle")
    with bundle.open("rb") as source:
        raw = source.read(PROVENANCE_LIMIT + 1)
    require(0 < len(raw) <= PROVENANCE_LIMIT, "invalid add-on provenance bundle")
    with tempfile.TemporaryDirectory(prefix="marty-addon-provenance-") as temporary:
        held = Path(temporary).resolve() / "bundle.jsonl"
        held.write_bytes(raw)
        for name in ASSETS:
            verify_subject(directory / name, held, gh=gh, workflow=value["signer_workflow"],
                source_sha=value["source_sha"], run_id=value["build_run_id"],
                run_attempt=value["build_run_attempt"], producer_repository=repository)
        for name in ASSETS:
            with (directory / (name + ".provenance.jsonl")).open("xb") as output:
                output.write(raw)


def verify_prepared(directory: Path, core_directory: Path, gh: Path, *,
                    expected_repository: str | None = None) -> dict:
    """Bind the complete selected add-on to the already-authenticated core bytes."""
    value = verify_signatures(directory)
    repository = publisher_repository(value)
    require(expected_repository is None or expected_repository == repository,
            "core and optional producer repository differ")
    expected = publication_files()
    require({p.name for p in directory.iterdir()} == expected, "signed add-on asset closure differs")
    require(all(p.is_file() and not p.is_symlink() and p.stat().st_size > 0
                for p in directory.iterdir()), "linked or empty signed add-on asset")
    for name in ASSETS:
        local_file(directory / (name + ".provenance.jsonl"), maximum=PROVENANCE_LIMIT, private=True)
        verify_subject(directory / name, directory / (name + ".provenance.jsonl"), gh=gh,
            workflow=value["signer_workflow"], source_sha=value["source_sha"], run_id=value["build_run_id"],
            run_attempt=value["build_run_attempt"], producer_repository=repository)
    for name, limit in (("installer-inventory.json", 65536),
                        ("installer-inventory.json.sigstore.json", PROVENANCE_LIMIT),
                        ("installer-inventory.json.provenance.jsonl", PROVENANCE_LIMIT)):
        local_file(core_directory / name, maximum=limit, private=True)
    subject = core_directory / "installer-inventory.json"
    verify_subject(subject, core_directory / "installer-inventory.json.provenance.jsonl", gh=gh,
        workflow=value["signer_workflow"], source_sha=value["source_sha"], run_id=value["build_run_id"],
        run_attempt=value["build_run_attempt"], producer_repository=repository)
    command("cosign", "verify-blob", str(subject), "--bundle",
            str(core_directory / "installer-inventory.json.sigstore.json"), "--certificate-identity",
            f"https://github.com/{repository}/{value['signer_workflow']}@refs/heads/main",
            "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com")
    inventory = decode(subject.read_bytes())
    validate_inventory(inventory, producer_repository=repository)
    require(all(inventory[key] == value[key] for key in
                ("source_sha", "release_tag", "build_run_id", "build_run_attempt")),
            "core and optional producer identity or attempt differ")
    return value


def verify_published(directory: Path, gh: Path) -> None:
    """Read back the complete selected release; never append or replace assets."""
    value = validate(directory)
    repository = publisher_repository(value)
    expected = publication_files()
    tag = value["release_tag"]
    release = json.loads(command("gh", "api", f"repos/{repository}/releases/tags/{tag}"))
    nightly = build_workflow(tag) == ".github/workflows/nightly-release.yml"
    require(release["tag_name"] == tag and release["prerelease"] is nightly
            and release["draft"] is False and release.get("immutable") is True,
            "the expected core release has not been published")
    ref = json.loads(command("gh", "api", f"repos/{repository}/git/ref/tags/{tag}"))
    require(ref["object"]["type"] == "tag", "core source tag is not annotated")
    annotated = json.loads(command("gh", "api", f"repos/{repository}/git/tags/{ref['object']['sha']}"))
    require(annotated["tag"] == tag and annotated["object"]["type"] == "commit"
            and annotated["object"]["sha"] == value["source_sha"], "core and add-on source differ")
    names = [item["name"] for item in release["assets"]]
    product_names = {"operator-product-inventory.json" + suffix
                     for suffix in ("", ".sigstore.json", ".provenance.jsonl")}
    core = core_assets(tag, product_inventory=not nightly and bool(product_names.intersection(names)),
                       amd64_only=not nightly and "marty-deploy-linux-arm64" not in names)
    require(len(names) == len(set(names)) and set(names) == core | expected
            and all(item["state"] == "uploaded" and item["size"] > 0 for item in release["assets"]),
            "published core or optional asset closure differs")
    # A rerun may only verify the same original core/add-on bytes and invocation.
    with tempfile.TemporaryDirectory(prefix="marty-addon-core-") as temporary:
        core_directory = Path(temporary).resolve()
        for name, limit in (("installer-inventory.json", 65536),
                            ("installer-inventory.json.sigstore.json", PROVENANCE_LIMIT),
                            ("installer-inventory.json.provenance.jsonl", PROVENANCE_LIMIT)):
            item = next(item for item in release["assets"] if item["name"] == name)
            require(0 < item["size"] <= limit, "published core inventory exceeds bound")
            command("gh", "release", "download", tag, "--repo", repository,
                    "--pattern", name, "--dir", temporary)
            local_file(core_directory / name, maximum=limit, private=True)
        verify_prepared(directory, core_directory, gh)
    with tempfile.TemporaryDirectory(prefix="marty-addon-published-") as temporary:
        for name in sorted(expected):
            command("gh", "release", "download", tag, "--repo", repository,
                    "--pattern", name, "--dir", temporary)
            require(file_digest(Path(temporary) / name) == file_digest(directory / name),
                    "existing add-on asset differs; refusing overwrite")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("sign", "export-provenance", "verify-prepared", "verify-published"), required=True)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--gh", type=Path)
    parser.add_argument("--provenance-bundle", type=Path)
    parser.add_argument("--core-assets", type=Path)
    args = parser.parse_args()
    directory = args.assets.resolve(strict=True)
    require((args.core_assets is not None) == (args.phase == "verify-prepared"),
            "core assets are required only for pre-publication verification")
    if args.phase == "sign":
        require(args.gh is None and args.provenance_bundle is None, "unexpected signing argument")
        sign(directory)
    else:
        require(args.gh is not None and args.gh.is_absolute(), "explicit trusted verifier path required")
        if args.phase == "export-provenance":
            require(args.provenance_bundle is not None, "provenance action output required")
            export_provenance(directory, args.provenance_bundle, args.gh)
        else:
            require(args.provenance_bundle is None, "unexpected publication bundle")
            if args.phase == "verify-prepared":
                verify_prepared(directory, args.core_assets.resolve(strict=True), args.gh)
            else:
                verify_published(directory, args.gh)


if __name__ == "__main__":
    main()
