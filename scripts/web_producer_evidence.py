#!/usr/bin/env python3
"""Retain and verify hosted producer evidence before uploading fixed receipts."""
from __future__ import annotations

import argparse
from pathlib import Path

import ui_release as ui
import website_provenance as proof
import website_release as web
import website_producer_policy as policy
import web_auth as auth
import web_release_authorization as local_approval

SUBJECTS = {"website-release.json", "production-web-release.json", "application-web-compatibility.json", "application-release.json",
            "production-deployment.json", "production-openbao.zip", "ui.sbom.cdx.json", "ui-build-evidence.json",
            "deployment/production-deployment.json", "deployment/production-openbao.zip",
            "web-composition.json", "web-composition.zip"}


def subject_role(names: list[str]) -> str:
    ui.require(names and len(names) == len(set(names)) and set(names).issubset(SUBJECTS), "unexpected producer subjects")
    # SBOM/build evidence belongs to the selected release receipt. Its basename
    # alone cannot distinguish a website build from an application build.
    auxiliary = {"ui.sbom.cdx.json", "ui-build-evidence.json"}
    roles = {"website" if name == "website-release.json" else
             "composition" if name in {"web-composition.json", "web-composition.zip"} else
             "package-application" if name == "application-release.json" else "application"
             for name in names if name not in auxiliary}
    ui.require(len(roles) == 1, "producer subjects mix release roles")
    role = roles.pop()
    ui.require(role != "composition" or not auxiliary.intersection(names),
               "composition has no image build evidence")
    ui.require(role != "package-application" or names == ["application-release.json"],
               "package application has exactly one release subject")
    return role


def retain(directory: Path, *, names: list[str], producer: dict, release_provenance: Path,
           gh: Path, cosign: Path, image: dict | None = None, image_provenance: Path | None = None,
           registry_config: Path | None = None) -> None:
    role = subject_role(names)
    proof.validate_producer(producer, role=role)
    if image is not None:
        web.object_keys(image, {"uri", "digest", "platform"}, "producer image")
        owner = policy.image_policy(image["uri"], role=role, repository=producer["repository"])
        ui.require(owner["repository"] == producer["repository"], "image and original producer differ")
    proof.verifier.local_file(release_provenance, maximum=proof.PROOF_LIMIT)
    held = release_provenance.read_bytes()
    approvals = []
    for name in names:
        subject = directory / name
        proof.verifier.local_file(subject, private=True)
        path = subject.with_name(subject.name + ".provenance.jsonl")
        with path.open("xb") as stream:
            stream.write(held)
        path.chmod(0o600)
        approvals.append(proof.verify_subject(subject, producer=producer, gh=gh, cosign=cosign, role=role))
    if image is not None:
        ui.require(image_provenance is not None, "image provenance is required")
        proof.verifier.local_file(image_provenance, maximum=proof.PROOF_LIMIT)
        target = directory / "image.provenance.jsonl"
        with target.open("xb") as stream:
            stream.write(image_provenance.read_bytes())
        target.chmod(0o600)
        approvals.append(proof.verify_image(image, target, producer=producer, gh=gh, cosign=cosign, registry_config=registry_config, role=role))
    else:
        ui.require(image_provenance is None, "unexpected image proof")
    ui.require(all(a == approvals[0] for a in approvals), "producer signing approvals differ")
    if approvals[0] is not None:
        reader = auth.GitHubReader(gh=gh, repository=producer['repository'], run_id=producer['run_id'],
                                  attempt=producer['run_attempt'], kind=role)
        local_approval.check_assignment(approvals[0], proof.parse_verified_json(reader.jobs()), completed=False)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--subject", action="append", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--release-provenance", type=Path, required=True)
    parser.add_argument("--image-provenance", type=Path)
    parser.add_argument("--image")
    parser.add_argument("--image-digest")
    parser.add_argument("--gh", type=Path, required=True)
    parser.add_argument("--cosign", type=Path, required=True)
    parser.add_argument("--registry-config", type=Path, help="explicit private Docker config.json for private OCI reads")
    args = parser.parse_args()
    role = subject_role(args.subject)
    producer = {"repository": args.repository, "source_sha": args.source_sha, "ref": web.REF,
                "workflow": policy.producer_policy(args.repository, role=role)["workflow"],
                "run_id": args.run_id, "run_attempt": args.run_attempt}
    image = {"uri": args.image, "digest": args.image_digest, "platform": "linux/amd64"} if args.image else None
    retain(args.assets.absolute(), names=args.subject, producer=producer,
           release_provenance=args.release_provenance.absolute(),
           image=image, image_provenance=args.image_provenance.absolute() if args.image_provenance else None,
           gh=args.gh.absolute(), cosign=args.cosign.absolute(), registry_config=args.registry_config)


if __name__ == "__main__":
    main()
