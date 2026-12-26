#!/usr/bin/env python3
"""Prepare a runtime from an explicitly reviewed, signed prior build."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import time
from typing import Callable
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

if __package__:
    from .generate_local_runtime_dockerfiles import ISSUER_WORKER_COPY, issuer_worker_stage, service_runtime
else:
    from generate_local_runtime_dockerfiles import ISSUER_WORKER_COPY, issuer_worker_stage, service_runtime


REPOSITORY = "ElevenID/marty-ui"
IMAGE_PATH = "elevenid/marty-ui-oss/services"
DOCKERFILE = "services/Dockerfile"
# Organization policy admits this recipe's exact optional signed public
# compiler context. It supplies compiler objects, not tracked build source.
RELEASE_SEED_DOCKERFILE_SHA256 = "sha256:aad58b01ff27f34f4580157f71b821efcb7ec761bf3be4f4a6b5961c83442d43"
RELEASE_SMOKE_DOCKERFILE_SHA256 = "sha256:91c8257490dde1414519da51866331753361d7b0c9b7c82adf9dc958a3c1a4aa"
RELEASE_FANOUT_DOCKERFILE_SHA256 = "sha256:e80c4845a87de5eb1a9e828daf3c0fb3d18980b8405adb782ea66b836d3d4714"
RELEASE_OID4VCGO_DOCKERFILE_SHA256 = "sha256:df1bbe4b95d9811facf033afd14fdc0d1e5ff8c9c2f54cd36f8af91c364381ba"
RELEASE_CHAINED_PKI_WORKER_DOCKERFILE_SHA256 = "sha256:28c144c4bcae1fc71f8f0f43052a6c2b18c4643fc37fdaac4da3273fc40ec701"
RELEASE_PARALLEL_PKI_WORKER_DOCKERFILE_SHA256 = "sha256:644059489c0dcb9aa966da1df53dea9e07c8fe650bcf4bd043bca47e190b8b6a"
RELEASE_APPROVAL_SEED_DOCKERFILE_SHA256 = "sha256:74e95a1faac828d1538be5ab1b2b71f671250ee98de9a00979fabafcd5a3d1a6"
DONOR_PIN = "release/services-image-donor.json"
MIGRATIONS_IMAGE_PATH = "elevenid/marty-ui-oss/migrations"
MIGRATIONS_DOCKERFILE = "services/Dockerfile.migrations"
MIGRATIONS_DONOR_PIN = "release/migrations-image-donor.json"
DEDICATED_DOCKERFILE = "rust/services/Dockerfile.ci"
DEDICATED_DONOR_PIN = "release/dedicated-services-image-donor.json"
DEDICATED_TARGETS_FILE = "dedicated-service-image-targets.tsv"
PUBLIC_VERIFIER_UNAVAILABLE = (
    b"Error: failed to choose verifier based on provided bundle issuer: "
    b"public good verifier is not available (initialization may have failed)"
)
SHA = r"[0-9a-f]{40}"
DIGEST = r"sha256:[0-9a-f]{64}"
VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
BINARY_COPY = re.compile(
    r"^COPY --from=rust-service-builder /build/rust/target/release/(marty-[a-z0-9-]+) /usr/local/bin/\1$",
    re.MULTILINE,
)
MIGRATION_BINARY_COPY = re.compile(
    r"^COPY --from=rust-migration-builder /build/rust/target/release/(marty-[a-z0-9-]+) /usr/local/bin/\1$",
    re.MULTILINE,
)
MIGRATION_DOCKER_STAGE = re.compile(r"^FROM docker:29-cli@sha256:[0-9a-f]{64} AS docker-cli$", re.MULTILINE)
DEDICATED_BINARY_COPY = re.compile(
    r"^COPY --from=builder /build/rust/target/release/(marty-[a-z0-9-]+) /usr/local/bin/\1$",
    re.MULTILINE,
)
DEDICATED_RUNTIME = re.compile(r"^FROM ubuntu:26\.04@sha256:[0-9a-f]{64} AS runtime$", re.MULTILINE)
CONTEXT_COPY = re.compile(
    r"^COPY (?:--chmod=\d+ |--chown=\d+:\d+ )?((?:[a-zA-Z0-9_./-]+ )+)[a-zA-Z0-9_./-]+$"
)


class ReuseRejected(ValueError):
    """A normal cold build is required."""


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ReuseRejected(reason)


def command(root: Path, *args: str) -> bytes:
    return subprocess.check_output(args, cwd=root, stderr=subprocess.PIPE, timeout=60)


def api(root: Path, suffix: str, *options: str) -> bytes:
    return command(root, "gh", "api", *options, f"repos/{REPOSITORY}/{suffix}")


def sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def git_at(root: Path, commit: str, path: str) -> bytes:
    return command(root, "git", "show", f"{commit}:{path}")


def service_binary_runtime(source: str, build_script: str, *, issuance_only: bool = False) -> str:
    runtime = service_runtime(source)
    names = BINARY_COPY.findall(runtime)
    require(names and len(names) == len(set(names))
            and set(names) == set(re.findall(r"--bin (marty-[a-z0-9-]+)", build_script)),
            "service compile and runtime inventories differ")
    require(runtime.count("COPY --from=") == len(names) + 1
            and runtime.count(ISSUER_WORKER_COPY) == 1, "unexpected runtime image copy")
    worker = issuer_worker_stage(source)
    require("RUN apt-get update && apt-get install" in runtime, "runtime package refresh missing")
    if issuance_only:
        marker = "FROM rust-service-runtime AS selfhost-issuance-acceptance\n"
        end = "\nFROM rust-service-runtime AS rust-service-runtime-full\n"
        require(source.count(marker) == source.count(end) == 1, "unexpected issuance acceptance stages")
        acceptance = source.split(marker, 1)[1].split(end, 1)[0]
        issuance_copy = (
            "COPY --from=rust-service-acceptance-builder "
            "/build/rust/target/release/marty-issuance-service /usr/local/bin/marty-issuance-service"
        )
        require(acceptance.splitlines() == [issuance_copy, ISSUER_WORKER_COPY, "ENV SERVICE_NAME=issuance_native"],
                "unexpected issuance acceptance stage instructions")
        require("marty-issuance-service" in names, "issuance executable missing from signed services")
        runtime = runtime.split("COPY --from=rust-service-builder ", 1)[0] + acceptance.replace(
            issuance_copy, "COPY --from=compiled /usr/local/bin/marty-issuance-service /usr/local/bin/marty-issuance-service",
        )
    else:
        runtime = BINARY_COPY.sub(r"COPY --from=compiled /usr/local/bin/\1 /usr/local/bin/\1", runtime)
    return worker + runtime


def binary_recipe(
    source: str, donor: str, build_script: str, *, issuance_only: bool = False
) -> str:
    require(re.fullmatch(rf"ghcr\.io/{IMAGE_PATH}@{DIGEST}", donor) is not None, "invalid donor image")
    runtime = service_binary_runtime(source, build_script, issuance_only=issuance_only)
    return "# syntax=docker/dockerfile:1.7\n" + f"FROM {donor} AS compiled\n\n" + runtime


def migration_runtime(source: str) -> str:
    starts = list(MIGRATION_DOCKER_STAGE.finditer(source))
    require(len(starts) == 1, "migration Docker CLI stage differs")
    return source[starts[0].start():]


def migration_binary_recipe(source: str, donor: str) -> str:
    require(re.fullmatch(rf"ghcr\.io/{MIGRATIONS_IMAGE_PATH}@{DIGEST}", donor) is not None, "invalid donor image")
    runtime = migration_runtime(source)
    builder = source[:-len(runtime)]
    names = MIGRATION_BINARY_COPY.findall(runtime)
    require(len(names) == 4 and len(set(names)) == 4
            and set(names) == set(re.findall(r"--bin (marty-[a-z0-9-]+)", builder)),
            "migration compile and runtime inventories differ")
    outside = [line for line in runtime.splitlines() if line.startswith("COPY --from=")
               and not MIGRATION_BINARY_COPY.fullmatch(line)]
    require(outside == ["COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker"],
            "unexpected migration runtime image copy")
    require("RUN apt-get update && apt-get install" in runtime, "runtime package refresh missing")
    runtime = MIGRATION_BINARY_COPY.sub(r"COPY --from=compiled /usr/local/bin/\1 /usr/local/bin/\1", runtime)
    return "# syntax=docker/dockerfile:1.7\n" + f"FROM {donor} AS compiled\n\n" + runtime


def dedicated_runtime_recipe(source: str, build_script: str) -> tuple[str, str]:
    stages = list(DEDICATED_RUNTIME.finditer(source))
    require(len(stages) == 1, "dedicated Ubuntu runtime stage differs")
    start = stages[0].start()
    runtime = source[start:]
    copies = DEDICATED_BINARY_COPY.findall(runtime)
    require(len(copies) == len(set(copies)) == 20 and runtime.count("COPY --from=") == 23
            and runtime.count(ISSUER_WORKER_COPY) == 3
            and set(copies) == set(re.findall(r"--bin (marty-[a-z0-9-]+)", source[:start]))
            and set(copies) <= set(re.findall(r"--bin (marty-[a-z0-9-]+)", build_script)),
            "dedicated runtime binary inventory differs")
    targets = re.findall(r"(?m)^FROM runtime AS ([a-z_]+)$", runtime)
    require(len(set(targets)) == len(targets) == 16 and runtime.count("FROM ") == 17,
            "dedicated runtime target inventory differs")
    require("RUN apt-get update" in runtime and "--mount=type=secret" not in runtime,
            "dedicated runtime refresh or secret boundary differs")
    issuance = runtime.split("FROM runtime AS issuance\n", 1)[1].split("\nFROM ", 1)[0]
    flow = runtime.split("FROM runtime AS flow\n", 1)[1].split("\nFROM ", 1)[0]
    policy = runtime.split("FROM runtime AS presentation_policy\n", 1)[1].split("\nFROM ", 1)[0]
    require(all(ISSUER_WORKER_COPY in stage.splitlines() for stage in (issuance, flow, policy)),
            "OID4VCgo worker missing from Issuance, Flow or Presentation Policy")
    worker = issuer_worker_stage(source)
    aliases = {"verification": "verification-service"}
    rows = "".join(f"{target}\tmarty-{aliases.get(target, target.replace('_', '-'))}:ci\n" for target in targets)
    return worker + runtime, rows


def dedicated_binary_recipe(source: str, donor: str, build_script: str) -> tuple[str, str]:
    require(re.fullmatch(rf"ghcr\.io/{IMAGE_PATH}@{DIGEST}", donor) is not None, "invalid donor image")
    runtime, rows = dedicated_runtime_recipe(source, build_script)
    recipe = DEDICATED_BINARY_COPY.sub(r"COPY --from=compiled /usr/local/bin/\1 /usr/local/bin/\1", runtime)
    return "# syntax=docker/dockerfile:1.7\n" + f"FROM {donor} AS compiled\n\n" + recipe, rows


DELEGATED_COMMAND_TEST_SOURCE = b"rust/services/delegated-authority/src/commands/delegated_authority_command_tests.rs"


def proves_excluded_test_source(filename: bytes, ignore: bytes) -> bool:
    # Recognize a small subset of Docker patterns. Leave all other changes to
    # the cold path rather than trying to emulate the full matcher.
    test = re.fullmatch(rb"(rust/crates/[A-Za-z0-9_-]+/tests)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.rs", filename)
    lines = ignore.removeprefix(b"\xef\xbb\xbf")
    if not lines.isascii() or (test is None and filename != DELEGATED_COMMAND_TEST_SOURCE):
        return False
    # A reviewed service test file needs its own literal exclusion.
    exclusions = (filename,) if test is None else (filename, test[1], b"rust/crates/*/tests")
    for raw_rule in reversed(lines.split(b"\n")):
        rule = raw_rule.strip()
        if rule.startswith(b"!"):
            exception = rule[1:].strip().strip(b"/").split(b"/")
            # A later broad or ambiguous exception could put the file back.
            if exception[0] == b"rust" or not all(
                re.fullmatch(rb"[A-Za-z0-9_.-]+", part) and part not in (b".", b"..") for part in exception
            ):
                return False
        elif rule.strip(b"/") in exclusions:
            return True
    return False


def has_context_mount(dockerfile: str) -> bool:
    for options in re.findall(r"(?i)--mount=(\S+)", dockerfile):
        # The reviewed ordinary cache, secret, and tmpfs mounts use literal
        # options. Implicit or ambiguous mount types are treated as inputs.
        if any(character in options for character in ("'", '"', "\\")):
            return True
        kinds = [field[5:] for field in options.lower().split(",") if field.startswith("type=")]
        if len(kinds) != 1 or kinds[0] not in {"cache", "secret", "ssh", "tmpfs"}:
            return True
    return False


def require_same_inputs(root: Path, old: str, new: str, dockerfile: str, path: str = DOCKERFILE) -> None:
    reviewed_seed_context = path == DOCKERFILE and sha256(dockerfile.encode()) in {
        RELEASE_SEED_DOCKERFILE_SHA256, RELEASE_SMOKE_DOCKERFILE_SHA256, RELEASE_FANOUT_DOCKERFILE_SHA256,
        RELEASE_OID4VCGO_DOCKERFILE_SHA256, RELEASE_CHAINED_PKI_WORKER_DOCKERFILE_SHA256,
        RELEASE_PARALLEL_PKI_WORKER_DOCKERFILE_SHA256, RELEASE_APPROVAL_SEED_DOCKERFILE_SHA256,
    }
    require(not re.search(r"(?mi)^\s*ADD\s", dockerfile)
            and (reviewed_seed_context or not has_context_mount(dockerfile)),
            "unsupported extra build-context input")
    inputs = {".gitattributes", ".dockerignore", path, path + ".dockerignore"}
    for line in dockerfile.splitlines():
        if not line.startswith("COPY ") or line.startswith("COPY --from="):
            continue
        match = CONTEXT_COPY.fullmatch(line)
        require(match is not None, "unsupported build-context input")
        sources = match[1].split()
        require(all(not path.startswith(("/", "-")) and ".." not in PurePosixPath(path).parts
                    for path in sources), "unsupported build-context input")
        inputs.update(sources)
    paths = ("--", *sorted(inputs))
    arguments = ("git", "ls-tree", "-r", "-l", "-z")
    candidate_inputs = command(root, *arguments, new, *paths)
    require(candidate_inputs and all(row.split(b" ", 2)[1] == b"blob" for row in candidate_inputs.split(b"\0") if row),
            "build inputs include an unsupported Git object")
    previous_inputs = command(root, *arguments, old, *paths)
    if previous_inputs != candidate_inputs:
        before = {name: metadata for metadata, name in (row.split(b"\t", 1) for row in previous_inputs.split(b"\0") if row)}
        after = {name: metadata for metadata, name in (row.split(b"\t", 1) for row in candidate_inputs.split(b"\0") if row)}
        changed = {name for name in before.keys() | after.keys() if before.get(name) != after.get(name)}
        ignore_path = (path + ".dockerignore").encode()
        if ignore_path not in before and ignore_path not in after:
            ignore_path = b".dockerignore"
        ignore_entry = after.get(ignore_path, b"")
        require(ignore_entry.startswith(b"100644 blob ") and ignore_entry == before.get(ignore_path),
                "tracked build inputs changed")
        ignored = git_at(root, new, ignore_path.decode())
        require(all(before.get(name, b"").startswith(b"100644 blob ")
                    and after.get(name, b"").startswith(b"100644 blob ")
                    and proves_excluded_test_source(name, ignored) for name in changed),
                "tracked build inputs changed")
    require(not command(root, "git", "status", "--porcelain", "--untracked-files=all", *paths)
            and not command(root, "git", "ls-files", "--others", "-z", *paths),
            "build context contains unpublished inputs")


def verify_with_public_verifier_retry(verify: Callable[[], bytes]) -> bytes:
    """Retry only GitHub CLI's public verifier initialization failure."""
    for delay in (1, 3, 0):
        try:
            return verify()
        except subprocess.CalledProcessError as error:
            if not delay or PUBLIC_VERIFIER_UNAVAILABLE not in (error.stderr or b"").splitlines():
                raise
            print("GitHub's public attestation verifier could not initialize. Retrying the same verification.")
            time.sleep(delay)


def original_invocation(root: Path, subject: str, source: str) -> str:
    verified = json.loads(verify_with_public_verifier_retry(lambda: command(
        root, "gh", "attestation", "verify", subject, "--repo", REPOSITORY,
        "--signer-workflow", REPOSITORY + "/.github/workflows/cd.yml", "--source-ref", "refs/heads/main",
        "--source-digest", source, "--deny-self-hosted-runners", "--format", "json",
    )))
    invocations = {
        item["verificationResult"]["statement"]["predicate"]["runDetails"]["metadata"]["invocationId"]
        for item in verified
    }
    matched = [re.fullmatch(rf"https://github\.com/{re.escape(REPOSITORY)}/actions/runs/([1-9]\d*)/attempts/1", n)
               for n in invocations]
    require(len(matched) == 1 and matched[0] is not None, "no unique original release invocation")
    return matched[0][1]


def verify_manifest(root: Path, output: Path, pin: dict, tag: str, image_path: str = IMAGE_PATH) -> tuple[str, str, str]:
    release = json.loads(api(root, f"releases/tags/{tag}"))
    require(release["immutable"] is True and release["tag_name"] == tag
            and not release["draft"] and not release["prerelease"], "donor release is not immutable stable")
    assets = [row for row in release["assets"] if row["name"] == "stack-manifest.json"]
    require(len(assets) == 1 and 0 < assets[0]["size"] <= 256 * 1024, "donor manifest is missing or oversized")
    asset = assets[0]
    raw = api(root, f"releases/assets/{int(asset['id'])}", "-H", "Accept: application/octet-stream")
    require(len(raw) == asset["size"] and sha256(raw) == asset["digest"], "donor manifest digest differs")
    manifest = json.loads(raw)
    require(manifest["schema"] == "marty.stack/v1" and manifest["release"] == "marty-ui@" + tag[1:],
            "donor manifest names the wrong release")
    components = [row for row in manifest["components"] if row["name"] == "marty-ui"]
    require(len(components) == 1, "donor product is missing or ambiguous")
    product = components[0]
    previous = product["commit"]
    image = f"ghcr.io/{image_path}"
    images = [row for row in product["artifacts"] if row["type"] == "oci" and row["uri"] == image]
    require(product["repository"] == REPOSITORY and re.fullmatch(SHA, previous) is not None
            and len(images) == 1 and images[0]["digest"] == pin["image_digest"],
            "donor manifest has a different producer or image")
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        manifest_path = Path(scratch) / "stack-manifest.json"
        manifest_path.write_bytes(raw)
        run = original_invocation(root, str(manifest_path), previous)
    return previous, f"{image}@{pin['image_digest']}", run


def verify_build(root: Path, image: str, donor_source: str, tag: str, private_mode: str,
                 run: str, dockerfile: str, component: str = "services") -> None:
    migrations = component == "migrations"
    image_path = MIGRATIONS_IMAGE_PATH if migrations else IMAGE_PATH
    dockerfile_name = "Dockerfile.migrations" if migrations else "Dockerfile"
    require(original_invocation(root, "oci://" + image, donor_source) == run,
            "manifest and image have different release producers")
    # The signed index authenticates its nested BuildKit attestations.
    oid = image.split("@", 1)[1]
    query = urlencode({"scope": f"repository:{image_path}:pull", "service": "ghcr.io"})
    with urlopen("https://ghcr.io/token?" + query, timeout=20) as response:
        token = json.load(response)["token"]

    def blob(section: str, digest: str) -> dict:
        require(re.fullmatch(DIGEST, digest) is not None, "invalid OCI reference")
        request = Request(f"https://ghcr.io/v2/{image_path}/{section}/{digest}", headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json",
        })
        with urlopen(request, timeout=20) as response:
            raw = response.read(8 * 1024 * 1024)
        require(sha256(raw) == digest, "OCI content digest differs")
        return json.loads(raw)

    rows = blob("manifests", oid)["manifests"]
    runtimes = [r for r in rows if r.get("platform", {}).get("os") != "unknown"]
    require(len(runtimes) == 1 and runtimes[0]["platform"] == {"architecture": "amd64", "os": "linux"},
            "donor target is not exactly Linux AMD64")
    runtime = runtimes[0]["digest"]
    attestations = [r for r in rows if r.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest"
                    and r["annotations"].get("vnd.docker.reference.digest") == runtime]
    require(len(attestations) == 1, "donor BuildKit attestation is missing or ambiguous")
    kinds = {r["annotations"]["in-toto.io/predicate-type"]: r["digest"]
             for r in blob("manifests", attestations[0]["digest"])["layers"]}
    require(set(kinds) == {"https://spdx.dev/Document", "https://slsa.dev/provenance/v1"},
            "donor BuildKit provenance or SBOM missing")
    statement = blob("blobs", kinds["https://slsa.dev/provenance/v1"])
    sbom = blob("blobs", kinds["https://spdx.dev/Document"])
    require(all(any(entry["digest"]["sha256"] == runtime.split(":", 1)[1] for entry in item["subject"])
                for item in (statement, sbom)), "donor provenance or SBOM names another runtime")
    definition = statement["predicate"]["buildDefinition"]
    meta = definition["internalParameters"]
    build = definition["externalParameters"]
    args = build["request"]["args"]
    expected = {
        "github_job": "build-" + component, "github_repository": REPOSITORY, "github_repository_id": "1140864197",
        "github_ref": "refs/heads/main", "github_ref_protected": "true", "github_run_id": run,
        "github_run_attempt": "1", "github_workflow_sha": donor_source, "targetPlatform": "linux/amd64",
    }
    require(all(meta.get(k) == v for k, v in expected.items())
            and build["configSource"]["path"] == dockerfile_name, "donor was not the protected default Docker build")
    require(args.get("build-arg:PRIVATE_FORKS_ENABLED") == private_mode
            and args.get("build-arg:MARTY_UI_SHA") == donor_source
            and args.get("build-arg:MARTY_RELEASE_VERSION") == tag[1:], "donor build settings differ")
    if migrations:
        require(args.get("build-arg:APPLICATION_SOURCE_REPOSITORY") == REPOSITORY,
                "migration donor source repository differs")
    else:
        require(args.get("build-arg:MARTY_COLD_CI_BUILD", "false") == "false"
                and args.get("build-arg:SERVICE_NAME") == "gateway", "donor build settings differ")
    expected_materials = set(re.findall(r"(?m)^FROM [^\n]*?@sha256:([0-9a-f]{64})\b", dockerfile))
    actual_materials = {item.get("digest", {}).get("sha256") for item in definition["resolvedDependencies"]
                        if item["uri"].startswith("pkg:docker/")}
    require(expected_materials and expected_materials <= actual_materials, "donor base materials differ")
    config = blob("blobs", blob("manifests", runtime)["config"]["digest"])
    history = [x["created_by"] for x in config["history"] if not x.get("empty_layer", False)]
    names = [name for instruction in history for name in re.findall(
        r"^COPY /build/rust/target/release/(marty-[a-z0-9-]+) /usr/local/bin/\1 # buildkit$", instruction)]
    expected_names = (MIGRATION_BINARY_COPY.findall(migration_runtime(dockerfile))
                      if migrations else BINARY_COPY.findall(service_runtime(dockerfile)))
    require(names and names == expected_names, "donor binary inventory differs")


def prepare(root: Path, output: Path, source: str, version: str, private_mode: str, *,
            protected_selfhost: bool = False, component: str = "services",
            issuance_only: bool = False) -> tuple[Path, str]:
    require(component in {"services", "migrations", "dedicated-services"}, "invalid build component")
    migrations = component == "migrations"
    dedicated = component == "dedicated-services"
    require(not (migrations and protected_selfhost), "migration reuse requires a release candidate")
    require(not (dedicated and protected_selfhost), "dedicated image reuse is separate from self-host")
    require(not issuance_only or protected_selfhost, "issuance-only image requires self-host CI")
    donor_pin = DEDICATED_DONOR_PIN if dedicated else MIGRATIONS_DONOR_PIN if migrations else DONOR_PIN
    dockerfile_path = MIGRATIONS_DOCKERFILE if migrations else DOCKERFILE
    image_path = MIGRATIONS_IMAGE_PATH if migrations else IMAGE_PATH
    require(re.fullmatch(SHA, source) is not None and re.fullmatch(VERSION, version) is not None,
            "invalid candidate identity")
    require(command(root, "git", "rev-parse", "HEAD").decode().strip() == source
            and not command(root, "git", "diff", "--name-only", "HEAD", "--", donor_pin),
            "candidate source or donor pin differs from the checked-out commit")
    pin = json.loads(git_at(root, source, donor_pin))
    fields = {"schema", "donor_tag", "image_digest"}
    schema = f"marty.{component}-compiled-donor"
    require(isinstance(pin, dict), "invalid reviewed donor pin")
    if pin.get("schema") == schema + "/v2":
        require(set(pin) == fields | {"target_versions"}, "invalid reviewed donor pin")
        targets = pin["target_versions"]
    else:
        require(pin.get("schema") == schema + "/v1" and set(pin) == fields | {"target_version"},
                "invalid reviewed donor pin")
        targets = [pin["target_version"]]
    require(isinstance(targets, list) and targets
            and all(isinstance(value, str) and re.fullmatch(VERSION, value) for value in targets)
            and len(set(targets)) == len(targets), "invalid reviewed donor targets")
    tag = pin["donor_tag"]
    require(re.fullmatch("v" + VERSION, tag) is not None and re.fullmatch(DIGEST, pin["image_digest"]) is not None
            and private_mode in {"true", "false"}, "invalid donor identity or build mode")
    donor_version = tuple(map(int, tag[1:].split(".")))
    require(all(donor_version < tuple(map(int, target.split("."))) for target in targets),
            "donor must precede its pinned release target")
    if protected_selfhost or dedicated:
        # CI may compile the same product version after its immutable release.
        require(donor_version <= tuple(map(int, version.split("."))),
                "donor is newer than the protected candidate")
    else:
        require(version in targets, "no reviewed donor for this candidate version")
    previous, image, run = verify_manifest(root, output, pin, tag, image_path)
    comparison = json.loads(api(root, f"compare/{previous}...{source}?per_page=1"))
    require(comparison["status"] == "ahead" and comparison["merge_base_commit"]["sha"] == previous,
            "donor is not an ancestor of the exact candidate")
    command(root, "git", "-c", f"core.hooksPath={os.devnull}", "fetch", "--no-tags", "--depth=1", "origin", previous)
    dockerfile = git_at(root, source, dockerfile_path).decode()
    require_same_inputs(root, previous, source, dockerfile, dockerfile_path)
    verify_build(root, image, previous, tag, private_mode, run, dockerfile,
                 "services" if dedicated else component)
    if dedicated:
        # This separate reviewed pin binds the demonstrated dedicated-to-primary
        # Cargo graph relationship for the signed release. Recheck both exact
        # build contexts on the protected source, including its runtime files.
        dedicated_file = git_at(root, source, DEDICATED_DOCKERFILE).decode()
        require_same_inputs(root, previous, source, dedicated_file, DEDICATED_DOCKERFILE)
        build_script = git_at(root, source, "scripts/build-rust-service-binaries.sh").decode()
        rendered, targets = dedicated_binary_recipe(dedicated_file, image, build_script)
        (output / DEDICATED_TARGETS_FILE).write_text(targets, encoding="utf-8", newline="\n")
        dockerfile_path = DEDICATED_DOCKERFILE
    elif migrations:
        rendered = migration_binary_recipe(dockerfile, image)
    else:
        build_script = git_at(root, source, "scripts/build-rust-service-binaries.sh").decode()
        rendered = binary_recipe(dockerfile, image, build_script, issuance_only=issuance_only)
    destination = output / f"{component}-with-verified-binaries.Dockerfile"
    with destination.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(rendered)
    destination.with_suffix(".Dockerfile.dockerignore").write_bytes(git_at(root, source, dockerfile_path + ".dockerignore"))
    print(f"Selected signed {component} binaries from {tag}, original attempt 1 of run {run}.")
    return destination, image


def require_ci_donor_pin(reviewed: bytes, proposed: bytes, version: str) -> None:
    if reviewed == proposed:
        return

    reason = "PR changes the reviewed signed CI donor beyond appending its release version"

    def unique_members(pairs):
        fields = dict(pairs)
        require(len(fields) == len(pairs), reason)
        return fields

    previous = json.loads(reviewed, object_pairs_hook=unique_members)
    require(isinstance(previous, dict), reason)
    schema = previous.get("schema")
    require(isinstance(schema, str) and re.fullmatch(
        r"marty\.(?:services|dedicated-services)-compiled-donor/v[12]", schema
    ) is not None, reason)
    targets_key = "target_version" if schema.endswith("/v1") else "target_versions"
    require(set(previous) == {"schema", "donor_tag", "image_digest", targets_key}, reason)
    prior_targets = previous[targets_key]
    if targets_key == "target_version":
        prior_targets = [prior_targets]
    require(isinstance(prior_targets, list) and prior_targets
            and all(isinstance(target, str) and re.fullmatch(VERSION, target)
                    for target in prior_targets)
            and version not in prior_targets, reason)
    # CI still uses the protected donor's identity. This edit cannot approve a
    # new donor. The separate release path still requires the exact version to
    # appear in the pin on protected main.
    require(json.loads(proposed, object_pairs_hook=unique_members) == {
        "schema": schema[:-1] + "2",
        "donor_tag": previous["donor_tag"],
        "image_digest": previous["image_digest"],
        "target_versions": [*prior_targets, version],
    }, reason)


def first_party_pr_merge_identity(root: Path, source: str) -> tuple[str, str, list[str]]:
    """Read the trusted event identities and actual checked-out merge parents."""
    payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    pull = payload["pull_request"]
    base, head = pull["base"], pull["head"]
    require(
        os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
        and os.environ.get("GITHUB_REPOSITORY", "").casefold() == REPOSITORY.casefold()
        and str(base["repo"]["full_name"]).casefold() == str(head["repo"]["full_name"]).casefold() == REPOSITORY.casefold()
        and base["ref"] == "main"
        and os.environ.get("GITHUB_REF") == f"refs/pull/{payload['number']}/merge"
        and re.fullmatch(SHA, base["sha"]) is not None
        and re.fullmatch(SHA, head["sha"]) is not None
        and re.fullmatch(SHA, source) is not None,
        "signed CI donor reuse requires a first-party PR test merge into main",
    )
    require(command(root, "git", "rev-parse", "HEAD").decode().strip() == source,
            "signed CI donor source is not the checked-out PR merge")
    header = command(root, "git", "cat-file", "-p", source).split(b"\n\n", 1)[0]
    parents = [line.removeprefix(b"parent ").decode()
               for line in header.splitlines() if line.startswith(b"parent ")]
    return base["sha"], head["sha"], parents


def require_first_party_pr(root: Path, source: str, pin: str, version: str) -> None:
    base, head, parents = first_party_pr_merge_identity(root, source)
    require(parents == [base, head],
            "signed CI donor source has unexpected PR merge parents")
    command(root, "git", "-c", f"core.hooksPath={os.devnull}", "fetch",
            "--no-tags", "--depth=1", "origin", base)
    require_ci_donor_pin(git_at(root, base, pin), git_at(root, source, pin), version)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--private-mode", required=True)
    parser.add_argument("--runner-temp", required=True, type=Path)
    parser.add_argument("--component", choices=("services", "migrations", "dedicated-services"), default="services")
    parser.add_argument("--protected-selfhost", action="store_true",
                        help="allow a published donor at the current version in the self-host CI lane")
    parser.add_argument("--first-party-pr", action="store_true",
                        help="allow a protected donor identity in the exact first-party PR merge")
    args = parser.parse_args()
    root = Path.cwd()
    dockerfile_path, donor_pin = {
        "services": (DOCKERFILE, DONOR_PIN),
        "migrations": (MIGRATIONS_DOCKERFILE, MIGRATIONS_DONOR_PIN),
        "dedicated-services": (DEDICATED_DOCKERFILE, DEDICATED_DONOR_PIN),
    }[args.component]
    dedicated = args.component == "dedicated-services"
    dockerfile, donor = Path(dockerfile_path), ""
    if (root / donor_pin).is_file():
        try:
            ci_mode = args.protected_selfhost or dedicated
            if args.first_party_pr:
                require(ci_mode, "first-party PR donor reuse is limited to the CI image lanes")
                require_first_party_pr(root, args.source, donor_pin, args.version)
            else:
                require(not ci_mode or os.environ.get("GITHUB_EVENT_NAME") == "merge_group",
                        "protected donor reuse requires merge-group CI")
            dockerfile, donor = prepare(root, args.runner_temp, args.source, args.version, args.private_mode,
                                        protected_selfhost=args.protected_selfhost, component=args.component,
                                        issuance_only=args.first_party_pr and args.protected_selfhost
                                        and args.private_mode == "true")
        except ReuseRejected as exc:
            print(f"Using the normal {args.component} build: {exc}.")
        except (OSError, URLError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            print(f"Using the normal {args.component} build: prior signed inputs could not be verified.")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as outputs:
        outputs.write(f"file={dockerfile.as_posix()}\ndonor={donor}\n")
        if dedicated and donor:
            outputs.write(f"targets={(args.runner_temp / DEDICATED_TARGETS_FILE).as_posix()}\n")


if __name__ == "__main__":
    main()
