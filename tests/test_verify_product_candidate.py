"""Installed candidate payloads must fail closed on tampering and unsafe paths."""

import hashlib
import io
import json
import runpy
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILDER = runpy.run_path(str(ROOT / "scripts/product_package_plan.py"))
VERIFIER = runpy.run_path(str(ROOT / "scripts/verify_product_candidate.py"))


def candidate(tmp_path: Path, product: str, *, repository: str = "ElevenID/marty-ui",
              plan_repository: str | None = None) -> tuple[Path, Path]:
    plan = BUILDER["build_plan"](ROOT, product, "a" * 40, producer_repository=repository)
    receipts = tmp_path / "receipts"
    receipts.mkdir()
    for image in plan["images"]:
        (receipts / (image["role"] + ".json")).write_text(
            json.dumps({
                "product": product, "version": plan["version"],
                "source_sha": plan["source_sha"], "role": image["role"],
                "image": image["image"], "digest": "sha256:" + "e" * 64,
                "run_id": "123", "run_attempt": "2",
            }), encoding="utf-8")
    package = BUILDER["assemble_package"](
        ROOT, plan, receipts, "123", "2", producer_repository=repository
    )
    if plan_repository is not None:
        plan["repository"] = plan_repository
        canonical_plan = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
        package["build_plan_sha256"] = "sha256:" + hashlib.sha256(canonical_plan).hexdigest()
    bundle = tmp_path / "bundle"
    BUILDER["write_bundle"](ROOT, plan, package, bundle)
    archive = tmp_path / "product-package.tar.gz"
    BUILDER["write_archive"](bundle, archive)
    return archive, tmp_path / "product-package.tar.gz.sha256"


@pytest.mark.parametrize("product", ["marty-server", "marty-console"])
def test_real_builder_archive_is_portable_and_exact(tmp_path, product):
    archive, checksum = candidate(tmp_path, product)
    result = VERIFIER["verify"](archive, checksum, product, "123", "2", "a" * 40)
    assert result["result"] == "pass"
    assert result["producer_run_attempt"] == "2"
    assert len(result["images"]) == (4 if product == "marty-server" else 1)


@pytest.mark.parametrize("product", ["marty-server", "marty-console"])
def test_application_payload_binds_manifest_and_plan_to_selected_producer(tmp_path, product):
    repository = "ElevenID/application"
    archive, checksum = candidate(tmp_path, product, repository=repository)
    verify = VERIFIER["verify"]
    inputs = (archive, checksum, product, "123", "2", "a" * 40)
    with pytest.raises(ValueError, match="source or producer"):
        verify(*inputs)
    assert verify(*inputs, producer_repository=repository)["producer_repository"] == repository
    with pytest.raises(ValueError, match="unknown product producer repository"):
        verify(*inputs, producer_repository="ElevenID/website")

    alternate = tmp_path / "mixed"
    alternate.mkdir()
    archive, checksum = candidate(alternate, product, repository=repository,
                                  plan_repository="ElevenID/marty-ui")
    with pytest.raises(ValueError, match="build plan differs"):
        verify(archive, checksum, *inputs[2:], producer_repository=repository)


def test_application_bundle_contains_a_working_standalone_renderer(tmp_path):
    from jsonschema import Draft202012Validator

    repository = "ElevenID/application"
    candidate(tmp_path, "marty-console", repository=repository)
    bundle = tmp_path / "bundle"
    package_path = bundle / "product-package.json"
    package = json.loads(package_path.read_bytes())
    schema = json.loads((bundle / "deploy-config/schemas/product-package.schema.json").read_bytes())
    Draft202012Validator(schema).validate(package)
    output = tmp_path / "compose.json"
    command = [
        sys.executable, str(bundle / "scripts/compose_product_packages.py"), "--package",
        str(package_path), "--server-origin", "https://api.example.com", "--output", str(output),
    ]
    rejected = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True)
    assert rejected.returncode != 0 and "product source is invalid" in rejected.stderr
    subprocess.run(command + ["--producer-repository", repository], cwd=tmp_path, check=True)
    assert json.loads(output.read_bytes())["services"]["console"]["image"].endswith("@sha256:" + "e" * 64)
    assert "--producer-repository ElevenID/application" in (bundle / "README.md").read_text()


def test_changed_checksum_or_source_blocks_verification(tmp_path):
    archive, checksum = candidate(tmp_path, "marty-console")
    with pytest.raises(ValueError, match="source or producer"):
        VERIFIER["verify"](archive, checksum, "marty-console", "124", "2", "a" * 40)
    checksum.write_text("0" * 64 + "  product-package.tar.gz\n", encoding="utf-8")
    with pytest.raises(ValueError, match="adjacent archive checksum"):
        VERIFIER["verify"](archive, checksum, "marty-console", "123", "2", "a" * 40)


def test_path_traversal_is_rejected_before_extraction(tmp_path):
    archive = tmp_path / "product-package.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        payload = b"outside"
        item = tarfile.TarInfo("../outside.txt")
        item.size = len(payload)
        item.mode = 0o644
        bundle.addfile(item, io.BytesIO(payload))
    checksum = tmp_path / "product-package.tar.gz.sha256"
    checksum.write_text(hashlib.sha256(archive.read_bytes()).hexdigest()
                        + "  product-package.tar.gz\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe archive path"):
        VERIFIER["verify"](archive, checksum, "marty-console", "123", "2", "a" * 40)


@pytest.mark.parametrize("repository", ["ElevenID/marty-ui", "ElevenID/application"])
def test_attestation_binding_requires_selected_repository_for_all_subjects(tmp_path, repository):
    verifier = runpy.run_path(str(ROOT / "scripts/verify_product_attestations.py"))
    product = "marty-console"
    archive, checksum = candidate(tmp_path, product, repository=repository)
    payload = VERIFIER["verify"](
        archive, checksum, product, "123", "2", "a" * 40, producer_repository=repository
    )
    payload_path = tmp_path / "payload.json"
    payload_path.write_text(json.dumps(payload))
    image, = payload["images"]
    registry_path = tmp_path / "registry.json"
    registry_path.write_text(json.dumps({
        "product": product, "result": "pass", "archive_sha256": payload["archive_sha256"],
        **({"producer_repository": repository} if repository != "ElevenID/marty-ui" else {}),
        "images": [{"role": "ui", "uri": image["uri"], "index_digest": image["digest"]}],
    }))
    attestations = tmp_path / "attestations"
    attestations.mkdir()
    repository_uri = f"https://github.com/{repository}"
    invocation = f"{repository_uri}/actions/runs/123/attempts/2"
    cert = {
        "subjectAlternativeName": f"{repository_uri}/.github/workflows/product-packages.yml@refs/heads/main",
        "githubWorkflowRepository": repository,
        "githubWorkflowRef": "refs/heads/main",
        "sourceRepositoryDigest": "a" * 40,
        "sourceRepositoryRef": "refs/heads/main",
        "runnerEnvironment": "github-hosted",
        "runInvocationURI": invocation,
    }
    if repository == "ElevenID/application":
        cert.update(sourceRepositoryURI=repository_uri, sourceRepositoryIdentifier="1140864197")

    def write_attestation(name, subjects, **certificate_overrides):
        # Shape returned by gh after verification. These fixtures exercise identity
        # binding and do not contain a signature or a GitHub verification result.
        (attestations / name).write_text(json.dumps([{"verificationResult": {
            "signature": {"certificate": {**cert, **certificate_overrides}},
            "statement": {
                "predicateType": "https://slsa.dev/provenance/v1",
                "predicate": {"runDetails": {"metadata": {"invocationId": invocation}}},
                "subject": subjects,
            },
        }}]))

    archive_subjects = [
        {"name": archive.name, "digest": {"sha256": payload["archive_sha256"][7:]}},
        {"name": checksum.name, "digest": {"sha256": hashlib.sha256(checksum.read_bytes()).hexdigest()}},
    ]
    image_subject = [{"name": image["uri"], "digest": {"sha256": image["digest"][7:]}}]
    for filename in ("archive.json", "checksum.json"):
        write_attestation(filename, archive_subjects)
    write_attestation("ui.json", image_subject)

    args = (payload_path, registry_path, checksum, attestations)
    verify = verifier["verify"]
    result = verify(*args, producer_repository=repository)
    assert result["result"] == "pass"
    if repository == "ElevenID/marty-ui":
        assert result == verify(*args)
        assert "producer_repository" not in result
        with pytest.raises(ValueError, match="payload producer repository"):
            verify(*args, producer_repository="ElevenID/application")
    else:
        with pytest.raises(ValueError, match="payload producer repository"):
            verify(*args)
        assert result["producer_repository"] == repository
        registry = json.loads(registry_path.read_text())
        registry.pop("producer_repository")
        registry_path.write_text(json.dumps(registry))
        with pytest.raises(ValueError, match="registry producer repository"):
            verify(*args, producer_repository=repository)
        registry["producer_repository"] = repository
        registry_path.write_text(json.dumps(registry))
        for bad_identifier in (None, "1459542519"):
            write_attestation("ui.json", image_subject, sourceRepositoryIdentifier=bad_identifier)
            with pytest.raises(ValueError, match="application repository identity"):
                verify(*args, producer_repository=repository)
        write_attestation("ui.json", image_subject, githubWorkflowRepository="ElevenID/marty-ui")
        with pytest.raises(ValueError, match="attestation certificate identity"):
            verify(*args, producer_repository=repository)
