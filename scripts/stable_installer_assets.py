"""Verify stable installer inputs and export offline producer evidence.

The publisher owns signing, exact release allowlists and immutable publication.
These checks establish artifact identity, never installer acceptance/admission.
Callers must exclude concurrent writers while consuming the verified files.
"""
from __future__ import annotations

import argparse
import shutil
import tempfile
from pathlib import Path

import installer_release as release
import produce_operator_product_inventory as product
import verify_installer_provenance as provenance

WORKFLOW = ".github/workflows/cd.yml"
SUBJECTS = ("install.sh", "marty-deploy-linux-amd64", "prepared-selfhost-bundle.zip",
            "prepared-selfhost-images.json", "installer-inventory.json")
PROVENANCE_LIMIT = 1024 * 1024


def read_inventory(assets: Path, *, producer_repository: str = release.REPOSITORY) -> dict:
    path = assets / "installer-inventory.json"
    provenance.local_file(path, maximum=65536)
    with path.open("rb") as stream:
        record = release.decode(stream.read(65537))
    release.validate_inventory(record, producer_repository=producer_repository)
    return record


def verify_inputs(assets: Path, *, source_sha: str, tag: str,
                  run_id: int, run_attempt: int,
                  producer_repository: str = release.REPOSITORY,
                  product_inventory: bool = False) -> dict:
    release.require(release.classify_release_tag(tag)[0] == "stable", "stable release required")
    for name in SUBJECTS:
        provenance.local_file(assets / name)
    installer = release.verify_inventory_assets(assets, source_sha=source_sha, release_tag=tag,
                                                build_run_id=run_id, build_run_attempt=run_attempt,
                                                producer_repository=producer_repository)
    if product_inventory:
        product.verify_inventory(assets, repository=producer_repository, source_sha=source_sha,
                                 tag=tag, run_id=run_id, run_attempt=run_attempt)
    return installer


def proof_bytes(path: Path) -> bytes:
    provenance.local_file(path, maximum=PROVENANCE_LIMIT)
    with path.open("rb") as stream:
        raw = stream.read(PROVENANCE_LIMIT + 1)
    release.require(0 < len(raw) <= PROVENANCE_LIMIT, "installer provenance exceeds transport limit")
    return raw


def verify_copies(assets: Path, proofs: dict[str, bytes], *, gh: Path,
                  source_sha: str, tag: str, run_id: int, run_attempt: int,
                  producer_repository: str = release.REPOSITORY,
                  product_inventory: bool = False) -> None:
    """Verify private held copies, then ensure the original inputs still match."""
    subjects = (*SUBJECTS, product.INVENTORY) if product_inventory else SUBJECTS
    records = ("installer-inventory.json", product.INVENTORY) if product_inventory else ("installer-inventory.json",)
    before = {name: (assets / name).read_bytes() for name in records}
    with tempfile.TemporaryDirectory(prefix="stable-installer-proof-") as temporary:
        staged = Path(temporary).resolve()
        for name in subjects:
            shutil.copyfile(assets / name, staged / name)
        verify_inputs(staged, source_sha=source_sha, tag=tag,
                      run_id=run_id, run_attempt=run_attempt, producer_repository=producer_repository,
                      product_inventory=product_inventory)
        release.require(all((staged / name).read_bytes() == raw for name, raw in before.items()),
                        "signed inventory changed during verification")
        for name in subjects:
            bundle = staged / (name + ".provenance.jsonl")
            bundle.write_bytes(proofs[name])
            provenance.verify_subject(staged / name, bundle, gh=gh, workflow=WORKFLOW,
                                      source_sha=source_sha, run_id=run_id, run_attempt=run_attempt, producer_repository=producer_repository)
    verify_inputs(assets, source_sha=source_sha, tag=tag,
                  run_id=run_id, run_attempt=run_attempt, producer_repository=producer_repository,
                  product_inventory=product_inventory)
    release.require(all((assets / name).read_bytes() == raw for name, raw in before.items()),
                    "signed inventory changed during verification")


def export_provenance(assets: Path, *, source_sha: str, tag: str, run_id: int,
                      run_attempt: int, bundle: Path, gh: Path,
                      producer_repository: str = release.REPOSITORY,
                      product_inventory: bool = False) -> None:
    selection = dict(source_sha=source_sha, tag=tag, run_id=run_id, run_attempt=run_attempt,
                     producer_repository=producer_repository, product_inventory=product_inventory)
    verify_inputs(assets, **selection)
    raw = proof_bytes(bundle)
    subjects = (*SUBJECTS, product.INVENTORY) if product_inventory else SUBJECTS
    verify_copies(assets, dict.fromkeys(subjects, raw), gh=gh, **selection)
    # Never replace earlier proof files or partially publish an authentication
    # failure. I/O failure may leave partial local evidence; final allowlist and
    # crypto verification still gate publication.
    release.require(all(not (assets / (name + ".provenance.jsonl")).exists()
                        and not (assets / (name + ".provenance.jsonl")).is_symlink()
                        for name in subjects), "installer provenance already exists")
    for name in subjects:
        with (assets / (name + ".provenance.jsonl")).open("xb") as output:
            output.write(raw)


def verify_published(assets: Path, *, source_sha: str, tag: str, gh: Path,
                     producer_repository: str = release.REPOSITORY,
                     product_inventory: bool = False) -> None:
    # The inventory's claimed producer is not trusted until its own certificate
    # and all four payload certificates authenticate that same original run.
    # A resumed publisher must not relabel an immutable prior release.
    inventory = read_inventory(assets, producer_repository=producer_repository)
    run_id, attempt = inventory["build_run_id"], inventory["build_run_attempt"]
    selection = dict(source_sha=source_sha, tag=tag, run_id=run_id, run_attempt=attempt,
                     producer_repository=producer_repository, product_inventory=product_inventory)
    verify_inputs(assets, **selection)
    subjects = (*SUBJECTS, product.INVENTORY) if product_inventory else SUBJECTS
    proofs = {name: proof_bytes(assets / (name + ".provenance.jsonl")) for name in subjects}
    verify_copies(assets, proofs, gh=gh, **selection)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("verify-inputs", "export-provenance", "verify-published"), required=True)
    parser.add_argument("--assets", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--producer-repository", choices=provenance.PRODUCER_REPOSITORIES,
                        default=release.REPOSITORY)
    parser.add_argument("--run-id", type=int)
    parser.add_argument("--run-attempt", type=int)
    parser.add_argument("--provenance-bundle", type=Path)
    parser.add_argument("--gh", type=Path)
    parser.add_argument("--product-inventory", action="store_true")
    args = parser.parse_args()
    common = dict(source_sha=args.source_sha, tag=args.tag, producer_repository=args.producer_repository,
                  product_inventory=args.product_inventory)
    if args.phase == "verify-published":
        release.require(args.gh is not None and args.run_id is None and args.run_attempt is None
                        and args.provenance_bundle is None, "published verification uses original producer")
        verify_published(args.assets.absolute(), gh=args.gh.absolute(), **common)
        return
    release.positive(args.run_id)
    release.positive(args.run_attempt)
    common.update(run_id=args.run_id, run_attempt=args.run_attempt)
    if args.phase == "verify-inputs":
        release.require(args.gh is None and args.provenance_bundle is None, "unexpected verifier inputs")
        verify_inputs(args.assets.absolute(), **common)
    else:
        release.require(args.gh is not None and args.provenance_bundle is not None, "missing provenance verifier inputs")
        export_provenance(args.assets.absolute(), bundle=args.provenance_bundle.absolute(),
                          gh=args.gh.absolute(), **common)


if __name__ == "__main__":
    main()
