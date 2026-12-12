"""Render one local BuildKit graph for both cold Rust CI image consumers."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

if __package__:
    from . import prepare_services_compiled_reuse as reuse
    from .ci import cold_selfhost_image
else:
    import prepare_services_compiled_reuse as reuse
    from ci import cold_selfhost_image


COMPILED_CONTEXT = "marty-candidate-compiled"


def prepare(root: Path, output: Path, source: str, image_source: str, event: str, private_mode: str) -> Path:
    reuse.require(re.fullmatch(reuse.SHA, source) and re.fullmatch(reuse.SHA, image_source), "invalid candidate identity")
    reuse.require(event in {"pull_request", "merge_group"}, "unsupported cold image event")
    reuse.require(private_mode in {"true", "false"}, "invalid private-fork mode")
    reuse.require(reuse.command(root, "git", "rev-parse", "HEAD").decode().strip() == source,
            "the Docker context does not match the exact candidate")
    reuse.require(not reuse.command(root, "git", "status", "--porcelain", "--untracked-files=all", "--ignored=matching"),
            "the Docker context must be a clean checkout")
    if event == "pull_request":
        parents = reuse.command(root, "git", "rev-list", "--parents", "-n1", source).decode().split()
        reuse.require(len(parents) == 3 and parents[2] == image_source, "the Docker context is not the expected PR merge")
    else:
        reuse.require(image_source == source, "the protected image label differs from the candidate")
    reuse.require(not output.is_relative_to(root), "the generated plan must be outside the Docker context")

    services = reuse.git_at(root, source, reuse.DOCKERFILE).decode()
    runtime, rows = reuse.dedicated_runtime_recipe(
        reuse.git_at(root, source, reuse.DEDICATED_DOCKERFILE).decode(),
        reuse.git_at(root, source, "scripts/build-rust-service-binaries.sh").decode(),
    )
    issuance_only = event == "pull_request" and private_mode == "true"
    compiler = "rust-service-acceptance-builder" if issuance_only else "rust-service-builder"
    selfhost = "selfhost-issuance-acceptance" if issuance_only else "rust-service-runtime-full"
    scopes = re.split(r"(?m)^FROM ", services)
    stage, = [scope for scope in scopes if scope.splitlines() and scope.splitlines()[0].endswith(f" AS {selfhost}")]
    reuse.require(f"COPY --from={compiler} " in stage, "the self-host runtime does not use the shared compiler")

    recipe = reuse.DEDICATED_BINARY_COPY.sub(
        r"COPY --from=compiled /build/rust/target/release/\1 /usr/local/bin/\1", runtime
    )
    recipe_path = output / "dedicated-runtime.Dockerfile"
    plan_path = output / "bake.json"
    labels = {"MARTY_UI_SHA": image_source, "MARTY_RELEASE_VERSION": "ci"}
    platform = {"context": root.as_posix(), "platforms": ["linux/amd64"]}
    service = {
        **platform,
        "dockerfile": reuse.DOCKERFILE,
        "args": {**labels, "PRIVATE_FORKS_ENABLED": private_mode, "MARTY_COLD_CI_BUILD": "true"},
    }
    targets = {
        "compiled": {**service, "target": compiler},
        "selfhost": {**service, "target": selfhost, "tags": ["marty-selfhost-public:contract"],
                     "args": {**service["args"], "SERVICE_NAME": "issuance_native"},
                     "output": ["type=docker"]},
    }
    for target, tag in (row.split("\t") for row in rows.splitlines()):
        targets[target] = {
            **platform, "dockerfile": recipe_path.as_posix(), "target": target,
            "contexts": {COMPILED_CONTEXT: "target:compiled"}, "args": labels,
            "tags": [tag], "output": ["type=docker"],
        }
    plan = {"group": {"default": {"targets": [target for target in targets if target != "compiled"]}},
            "target": targets}
    output.mkdir()
    recipe_path.write_text(f"# syntax=docker/dockerfile:1.7\nFROM {COMPILED_CONTEXT} AS compiled\n\n{recipe}",
                           encoding="utf-8")
    recipe_path.with_suffix(".Dockerfile.dockerignore").write_bytes(
        reuse.git_at(root, source, reuse.DEDICATED_DOCKERFILE + ".dockerignore")
    )
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    return plan_path


def both_image_consumers_require_cold_build(root: Path, source: str) -> bool:
    """Select sharing only for a proven common build-input mismatch."""
    if not re.fullmatch(reuse.SHA, source) or reuse.command(root, "git", "rev-parse", "HEAD").decode().strip() != source:
        raise reuse.ReuseRejected("the cold preflight does not use the exact checkout")
    try:
        selfhost = json.loads(reuse.git_at(root, source, reuse.DONOR_PIN))
        dedicated = json.loads(reuse.git_at(root, source, reuse.DEDICATED_DONOR_PIN))
        tag, digest = selfhost["donor_tag"], selfhost["image_digest"]
        if (
            not re.fullmatch("v" + reuse.VERSION, tag)
            or not re.fullmatch(reuse.DIGEST, digest)
            or (dedicated["donor_tag"], dedicated["image_digest"]) != (tag, digest)
        ):
            return False
        metadata = json.loads(reuse.api(root, f"releases/tags/{tag}"))
        previous = metadata["target_commitish"]
        if (
            metadata["tag_name"] != tag
            or metadata["immutable"] is not True
            or metadata["draft"]
            or metadata["prerelease"]
            or not re.fullmatch(reuse.SHA, previous)
        ):
            return False
        reuse.command(root, "git", "-c", f"core.hooksPath={os.devnull}",
                      "fetch", "--no-tags", "--depth=1", "origin", previous)
        dockerfile = reuse.git_at(root, source, reuse.DOCKERFILE).decode()
        try:
            # Both original donor paths require these exact primary service inputs.
            reuse.require_same_inputs(root, previous, source, dockerfile)
        except reuse.ReuseRejected as error:
            if str(error) != "tracked build inputs changed":
                return False
            with tempfile.TemporaryDirectory(prefix="cold-rust-donor-") as directory:
                verified, _, _ = reuse.verify_manifest(root, Path(directory), selfhost, tag)
            return verified == previous
        return False
    except (KeyError, OSError, ValueError, TypeError, subprocess.SubprocessError):
        # The regular warm/cold decision remains authoritative when preflight is inconclusive.
        return False


def build(root: Path, output: Path, source: str, image_source: str, event: str,
          private_mode: str, builder: str, run_id: str, attempt: str) -> Path:
    reuse.require(private_mode == "true", "shared cold producer requires private runtime mode")
    reuse.require(bool(os.environ.get("PRIVATE_FORKS_READ_TOKEN")), "missing private reader")
    reuse.require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", builder), "invalid BuildKit builder")
    reuse.require(re.fullmatch(r"[1-9][0-9]*", run_id) and re.fullmatch(r"[1-9][0-9]*", attempt),
                  "invalid CI invocation")
    plan = prepare(root, output, source, image_source, event, private_mode)
    archive = output / "selfhost.tar"
    graph = json.loads(plan.read_text(encoding="utf-8"))
    secret = "type=env,id=private_forks_read_token,env=PRIVATE_FORKS_READ_TOKEN"
    for stage in ("compiled", "selfhost"):
        graph["target"][stage]["secret"] = [secret]
    graph["target"]["selfhost"]["output"] = [{"type": "docker", "dest": archive.as_posix()}]
    plan.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    subprocess.run(
        ["docker", "buildx", "bake", "--builder", builder, "--file", str(plan),
         "--progress=plain", "--provenance=false", "--sbom=false"],
        cwd=root, check=True,
    )
    record = output / "selfhost.json"
    with record.open("x", encoding="utf-8") as handle:
        json.dump(cold_selfhost_image.describe(archive, source, image_source, run_id, attempt),
                  handle, sort_keys=True)
        handle.write("\n")
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--image-source", required=True)
    parser.add_argument("--event", required=True, choices=("pull_request", "merge_group"))
    parser.add_argument("--private-mode", required=True, choices=("true", "false"))
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--builder", help="Run the prepared graph using this existing BuildKit builder")
    args = parser.parse_args()
    inputs = (Path.cwd(), args.output.resolve(), args.source, args.image_source, args.event, args.private_mode)
    if args.builder:
        print(build(*inputs, args.builder, os.environ.get("GITHUB_RUN_ID", ""),
                    os.environ.get("GITHUB_RUN_ATTEMPT", "")))
    else:
        print(prepare(*inputs))


if __name__ == "__main__":
    main()
