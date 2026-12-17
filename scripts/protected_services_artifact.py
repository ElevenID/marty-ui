#!/usr/bin/env python3
"""Prepare release Services from the signed binaries tested by original protected CI."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import zipfile

if __package__:
    from . import prepare_services_compiled_reuse as reuse, release_tag_handoff as handoff
    from .stable_claim_artifact import EVIDENCE, fetch_claim
else:
    import prepare_services_compiled_reuse as reuse
    import release_tag_handoff as handoff
    from stable_claim_artifact import EVIDENCE, fetch_claim


WORKFLOW = ".github/workflows/ci.yml"
ARCHIVE = "compiled-services.zip"
ENVELOPE = "compiled-services.cms"
IDENTITY = "compiled-services-identity.json"
MANIFEST = "manifest.json"
SECONDARY_REFERENCE = "release/ci-secondary-services-reference.json"
SECONDARY_ROLES = {
    "approval": ("marty-delegation-approval", "marty-delegation-commands"),
    "delegated-use": ("marty-delegated-use",),
}
MAX_BINARY = 128 * 1024 * 1024
BIN_DIR = "usr/local/bin"
QUEUE = re.compile(r"refs/heads/gh-readonly-queue/main/pr-[1-9][0-9]*-[0-9a-f]{40}")


def runtime_inputs(root: Path, source: str) -> tuple[str, list[str], dict]:
    dockerfile = reuse.git_at(root, source, reuse.DOCKERFILE)
    build_script = "scripts/build-rust-service-binaries.sh"
    commands = reuse.git_at(root, source, build_script)
    runtime = reuse.service_binary_runtime(dockerfile.decode(), commands.decode())
    names = sorted(re.findall(r"^COPY --from=compiled /usr/local/bin/(marty-[a-z0-9-]+) /usr/local/bin/\1$",
                              runtime, re.MULTILINE))
    handoff.require(bool(names) and len(names) == len(set(names)), "Unexpected compiled inventory")
    metadata = {"dockerfile_sha256": reuse.sha256(dockerfile), "commands_sha256": reuse.sha256(commands)}
    return runtime, names, metadata


def require_binary(path: Path) -> None:
    status = path.lstat()
    handoff.require(stat.S_ISREG(status.st_mode) and 64 <= status.st_size <= MAX_BINARY,
                    "Compiled runtime contains an invalid file")
    with path.open("rb") as stream:
        header = stream.read(64)
    handoff.require(header[:6] == b"\x7fELF\x02\x01" and header[18:20] == b"\x3e\x00",
                    "Expected an AMD64 ELF executable")


def manifest(source: str, run: int, repository: str, metadata: dict) -> dict:
    return {"schema": "marty.protected-services/v1", "run_id": run, "attempt": 1,
            "source": source, "repository": repository, "platform": "linux/amd64",
            "private_forks": True, **metadata}


def recipient_file(path: Path, credential: str, *, prefix: str) -> Path:
    handoff.require(credential.startswith(prefix) and 0 < len(credential) <= 16384,
                    "Missing or invalid Services transfer credential")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as file:
        file.write(credential)
    return path


def seal(archive: Path, envelope: Path, certificate: str) -> None:
    with tempfile.TemporaryDirectory(prefix="recipient-", dir=envelope.parent) as directory:
        cert = recipient_file(Path(directory) / "recipient.pem", certificate, prefix="-----BEGIN CERTIFICATE-----")
        subprocess.run(
            ["openssl", "cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
             "-in", str(archive), "-out", str(envelope), "-recip", str(cert),
             "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256",
             "-keyopt", "rsa_mgf1_md:sha256"],
            check=True, capture_output=True, timeout=120,
        )


def unseal(envelope: Path, archive: Path, certificate: str, private_key: str) -> None:
    with tempfile.TemporaryDirectory(prefix="recipient-", dir=archive.parent) as directory:
        directory = Path(directory)
        cert = recipient_file(directory / "recipient.pem", certificate, prefix="-----BEGIN CERTIFICATE-----")
        key = recipient_file(directory / "key.pem", private_key, prefix="-----BEGIN PRIVATE KEY-----")
        subprocess.run(
            ["openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-in", str(envelope),
             "-out", str(archive), "-recip", str(cert), "-inkey", str(key)],
            check=True, capture_output=True, timeout=120,
        )


def file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def executable_set_sha256(directory: Path, names: list[str]) -> str:
    members = []
    for name in sorted(names):
        path = directory / name
        members.append({"name": name, "size": path.stat().st_size, "sha256": file_sha256(path)})
    value = {"schema": "marty.services-executable-set/v1", "members": members}
    return reuse.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def compare_reviewed_secondary_roles(root: Path, source: str, staging: Path) -> dict | None:
    if not (root / SECONDARY_REFERENCE).is_file():
        return None
    reference = handoff.decode(reuse.git_at(root, source, SECONDARY_REFERENCE))
    reason = "Invalid reviewed secondary Services reference"
    handoff.require(
        isinstance(reference, dict) and set(reference) == {"schema", "image_digest", "roles"}
        and reference["schema"] == "marty.services-secondary-reference/v1"
        and handoff.DIGEST.fullmatch(reference["image_digest"])
        and isinstance(reference["roles"], dict) and reference["roles"].keys() == SECONDARY_ROLES.keys(),
        reason,
    )
    matches = {}
    for role, names in SECONDARY_ROLES.items():
        expected = reference["roles"][role]
        handoff.require(
            isinstance(expected, dict) and expected.keys() == set(names)
            and all(isinstance(digest, str) and handoff.DIGEST.fullmatch(digest) for digest in expected.values()),
            reason,
        )
        observed = {name: "sha256:" + file_sha256(staging / name) for name in names}
        matches[role] = observed == expected
    return {"donor_image_digest": reference["image_digest"], "matches": matches}


def pack(root: Path, output: Path, image: str, *, write_identity: bool = False) -> None:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    source = os.environ.get("GITHUB_SHA", "")
    run = int(os.environ.get("GITHUB_RUN_ID", "0"))
    ref = os.environ.get("GITHUB_REF", "")
    handoff.require(repository in handoff.READ_REPOSITORIES
                    and os.environ.get("GITHUB_REPOSITORY_ID") == str(handoff.REPOSITORY_ID)
                    and os.environ.get("GITHUB_EVENT_NAME") == "merge_group" and QUEUE.fullmatch(ref)
                    and os.environ.get("GITHUB_WORKFLOW_REF") == f"{repository}/{WORKFLOW}@{ref}"
                    and os.environ.get("GITHUB_RUN_ATTEMPT") == "1" and handoff.positive(run)
                    and handoff.SHA.fullmatch(source), "Compiled services require original protected CI")
    handoff.require(reuse.command(root, "git", "rev-parse", "HEAD").decode().strip() == source,
                    "Compiled service checkout differs")
    _, names, metadata = runtime_inputs(root, source)
    [record] = json.loads(reuse.command(root, "docker", "image", "inspect", image))
    labels = record["Config"]["Labels"]
    handoff.require(record["Os"] == "linux" and record["Architecture"] == "amd64"
                    and handoff.DIGEST.fullmatch(record["Id"])
                    and labels.get("org.opencontainers.image.revision") == source
                    and labels.get("org.opencontainers.image.version") == "ci",
                    "Compiled service image differs from the protected runtime")
    with tempfile.TemporaryDirectory(prefix="protected-services-", dir=output.parent) as temp:
        temp = Path(temp)
        container = reuse.command(root, "docker", "create", "--network", "none", record["Id"]).decode().strip()
        try:
            staging = temp / "bin"
            staging.mkdir()
            reuse.command(root, "docker", "cp", f"{container}:/{BIN_DIR}/.", str(staging))
        finally:
            reuse.command(root, "docker", "rm", container)
        candidate = temp / ARCHIVE
        with zipfile.ZipFile(candidate, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zipout:
            zipout.writestr(MANIFEST, handoff.encoded(manifest(source, run, repository, metadata)))
            for name in names:
                path = staging / name
                require_binary(path)
                zipout.write(path, f"{BIN_DIR}/{name}")
        handoff.require(candidate.stat().st_size <= handoff.MAX_ARCHIVE and not output.exists(),
                        "Compiled services archive exceeds its bound or already exists")
        envelope = temp / ENVELOPE
        seal(candidate, envelope, os.environ.get("PROTECTED_SERVICES_RECIPIENT_PEM", ""))
        handoff.require(envelope.stat().st_size <= handoff.MAX_ARCHIVE,
                        "Encrypted Services transfer exceeds its bound")
        envelope.rename(output)
        if write_identity:
            # The optional readback binds the tested binary set to the already
            # sealed transfer. It never writes executable bytes to the receipt.
            try:
                identity = {
                    **manifest(source, run, repository, metadata),
                    "schema": "marty.protected-services-identity/v1",
                    "compiled_archive_sha256": "sha256:" + file_sha256(output),
                    "executable_set_sha256": executable_set_sha256(staging, names),
                    "executable_count": len(names),
                }
                try:
                    comparison = compare_reviewed_secondary_roles(root, source, staging)
                except (OSError, ValueError, TypeError, subprocess.SubprocessError):
                    comparison = None
                    print("Optional secondary Services comparison unavailable.")
                if comparison is not None:
                    identity["schema"] = "marty.protected-services-identity/v2"
                    identity["reviewed_secondary_roles"] = comparison
                receipt = temp / IDENTITY
                receipt.write_bytes(handoff.encoded(identity))
                os.link(receipt, output.with_name(IDENTITY))
            except OSError:
                print("Optional Services identity receipt unavailable. The sealed transfer was retained.")


def protected_run(github: handoff.GitHub, claim_id: int, source: str, root: Path, temp: Path) -> dict:
    claim_dir = temp / "claim"
    fetch_claim(github, run_id=claim_id, source=source, repository=github.repository,
                stack_lock=root / "release/stack-lock.json", output=claim_dir)
    evidence = handoff.decode(handoff.bounded_file(claim_dir / EVIDENCE, 65536))
    ci = [item for item in evidence["required_workflows"] if item.get("path") == WORKFLOW]
    handoff.require(len(ci) == 1 and ci[0].get("event") == "merge_group"
                    and ci[0].get("conclusion") == "success" and handoff.positive(ci[0].get("run_id")),
                    "Stable claim has no original protected compile run")
    run_id = ci[0]["run_id"]
    run = handoff.original_protected_ci(
        github.json(f"repositories/{handoff.REPOSITORY_ID}/actions/runs/{run_id}"),
        run_id, source, repository=github.repository,
    )
    handoff.require_protected_ci_gate(github, run_id, source)
    return run


def verify_signature(path: Path, repository: str, run: dict, source: str) -> None:
    arguments = [
        "gh", "attestation", "verify", str(path), "--repo", repository, "--signer-workflow",
        f"{repository}/{WORKFLOW}", "--source-digest", source, "--source-ref",
        f"refs/heads/{run['head_branch']}", "--deny-self-hosted-runners", "--predicate-type",
        "https://slsa.dev/provenance/v1", "--format", "json",
    ]
    proof = reuse.verify_with_public_verifier_retry(
        lambda: subprocess.run(arguments, check=True, capture_output=True, timeout=90).stdout,
    )
    [entry] = json.loads(proof)
    result = entry["verificationResult"]
    statement = result["statement"]
    uri = f"https://github.com/{repository}/actions/runs/{run['id']}/attempts/1"
    handoff.require(result["signature"]["certificate"]["runInvocationURI"] == uri
                    and statement["predicateType"] == "https://slsa.dev/provenance/v1"
                    and statement["predicate"]["runDetails"]["metadata"]["invocationId"] == uri,
                    "Compiled services signature is from another invocation")


def extract(archive: Path, directory: Path, names: list[str], expected: dict) -> None:
    limits = {f"{BIN_DIR}/{name}": MAX_BINARY for name in names}
    limits[MANIFEST] = 4096
    handoff.extract_archive(archive, directory, set(limits), maximum=handoff.MAX_ARCHIVE, limits=limits)
    found = handoff.decode(handoff.bounded_file(directory / MANIFEST, 4096))
    handoff.require(found == expected, "Compiled services manifest differs from the release claim")
    (directory / MANIFEST).unlink()
    for name in names:
        file = directory / BIN_DIR / name
        require_binary(file)
        file.chmod(0o755)


def prepare(root: Path, destination: Path, claim_id: int, repository: str, source: str, *,
            certificate: str, private_key: str) -> tuple[Path, int]:
    github = handoff.GitHub(repository=repository)
    runtime, names, metadata = runtime_inputs(root, source)
    with tempfile.TemporaryDirectory(prefix="protected-services-intake-", dir=destination) as temp:
        temp = Path(temp)
        run = protected_run(github, claim_id, source, root, temp)
        id = run["id"]
        endpoint = f"repositories/{handoff.REPOSITORY_ID}/actions/runs/{id}"
        matches = [a for a in github.pages(f"{endpoint}/artifacts", "artifacts")
                   if a.get("name") == f"protected-compiled-services-{id}-1"]
        handoff.require(len(matches) == 1, "No unique original protected Services artifact")
        [artifact] = matches
        owner = artifact.get("workflow_run", {})
        handoff.require(owner.get("id") == id and owner.get("head_sha") == source
                        and owner.get("repository_id") == owner.get("head_repository_id") == handoff.REPOSITORY_ID
                        and owner.get("head_branch") == run["head_branch"]
                        and artifact.get("expired") is False and type(artifact.get("size_in_bytes")) is int
                        and 0 < artifact["size_in_bytes"] <= handoff.MAX_ARCHIVE
                        and handoff.DIGEST.fullmatch(artifact.get("digest", "")),
                        "Compiled Services artifact metadata differs from protected CI")
        outer = temp / "transport.zip"
        github.download(artifact, outer, numeric=True)
        incoming = temp / "incoming"
        handoff.extract_archive(outer, incoming, {ENVELOPE})
        envelope = incoming / ENVELOPE
        verify_signature(envelope, repository, run, source)
        payload = temp / ARCHIVE
        unseal(envelope, payload, certificate, private_key)
        binaries = temp / "compiled"
        extract(payload, binaries, names, manifest(source, id, repository, metadata))
        recipe = temp / "Dockerfile"
        recipe.write_text(f"# syntax=docker/dockerfile:1.7\n{runtime}", encoding="utf-8")
        recipe.with_suffix(".dockerignore").write_bytes(reuse.git_at(root, source, reuse.DOCKERFILE + ".dockerignore"))
        product = destination / "protected-compiled-services"
        product.mkdir()
        for entry in (binaries, recipe, recipe.with_suffix(".dockerignore")):
            entry.rename(product / entry.name)
    return product, id


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("pack", "prepare"))
    parser.add_argument("--path", required=True, type=Path)
    parser.add_argument("--image")
    parser.add_argument("--write-identity", action="store_true")
    parser.add_argument("--claim-id", type=int)
    args = parser.parse_args()
    if args.mode == "pack":
        pack(Path.cwd(), args.path, args.image, write_identity=args.write_identity)
        return 0
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    certificate = os.environ.get("PROTECTED_SERVICES_RECIPIENT_PEM", "")
    private_key = os.environ.pop("PROTECTED_SERVICES_PRIVATE_KEY_PEM", "")
    try:
        handoff.require(bool(certificate and private_key), "Services transfer credentials are not configured")
        _, source = handoff.exact_context(handoff.CD_WORKFLOW, repository=repository)
        root = Path.cwd()
        handoff.require(reuse.command(root, "git", "rev-parse", "HEAD").decode().strip() == source,
                        "Services release checkout differs from the claimed source")
        product, run = prepare(root, args.path, args.claim_id, repository, source,
                               certificate=certificate, private_key=private_key)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile):
        print("No verified same-source Services archive. Use the existing cold build.")
    else:
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write(f"file={product / 'Dockerfile'}\ncontexts=compiled={product / 'compiled'}\n")
            output.write(f"donor=protected-ci-{run}\n")
        print(f"Selected attested Services binaries from original protected CI {run}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
