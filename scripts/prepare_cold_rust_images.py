"""Assemble both cold CI image sets from one candidate's compiled service runtime."""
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
COLD_EVENTS = ("pull_request", "merge_group", "schedule")
ORDINARY_SMOKE_IMAGE_TARGETS = frozenset({
    "credential_template", "gateway", "issuance", "organization",
    "signing_keys", "verification",
})


def prepare(root: Path, output: Path, donor: Path, source: str, image_source: str,
            event: str, private_mode: str) -> Path:
    reuse.require(re.fullmatch(reuse.SHA, source) and re.fullmatch(reuse.SHA, image_source), "invalid candidate identity")
    reuse.require(event in COLD_EVENTS, "unsupported cold image event")
    reuse.require(private_mode in {"true", "false"}, "invalid private-fork mode")
    if event == "schedule":
        reuse.require(os.environ.get("GITHUB_REF") == "refs/heads/main" and private_mode == "true",
                      "scheduled cold image assembly requires protected main and private build mode")
    reuse.require(reuse.command(root, "git", "rev-parse", "HEAD").decode().strip() == source,
                  "the Docker context does not match the exact candidate")
    reuse.require(not reuse.command(root, "git", "status", "--porcelain", "--untracked-files=all", "--ignored=matching"),
                  "the Docker context must be a clean checkout")
    if event == "pull_request":
        commit = reuse.command(root, "git", "cat-file", "commit", source)
        parents = re.findall(rb"(?m)^parent ([a-f0-9]{40})$", commit.split(b"\n\n", 1)[0])
        reuse.require(len(parents) == 2 and parents[1] == image_source.encode(),
                      "the Docker context is not the expected PR merge")
    else:
        reuse.require(image_source == source, "the protected image label differs from the candidate")
    reuse.require(not output.is_relative_to(root) and not donor.is_relative_to(root)
                  and not donor.is_relative_to(output) and not output.is_relative_to(donor),
                  "the generated plan and runtime export must be separate from the Docker context and each other")

    services = reuse.git_at(root, source, reuse.DOCKERFILE).decode()
    script = reuse.git_at(root, source, "scripts/build-rust-service-binaries.sh").decode()
    dedicated, rows = reuse.dedicated_runtime_recipe(
        reuse.git_at(root, source, reuse.DEDICATED_DOCKERFILE).decode(), script,
    )
    issuance_only = event == "pull_request" and private_mode == "true"
    selfhost = reuse.service_binary_runtime(services, script, issuance_only=issuance_only)
    dedicated_targets = [row.split("\t") for row in rows.splitlines()]
    if issuance_only:
        # Keep whole runtime targets and their complete binary inventory.
        dedicated_targets = [row for row in dedicated_targets if row[0] in ORDINARY_SMOKE_IMAGE_TARGETS]
        reuse.require({target for target, _ in dedicated_targets} == ORDINARY_SMOKE_IMAGE_TARGETS,
                      "ordinary smoke images are missing a dedicated runtime target")
        runtime, *stages = re.split(r"(?m)^(?=FROM runtime AS )", dedicated)
        selected = {f"FROM runtime AS {target}" for target, _ in dedicated_targets}
        dedicated = runtime + "".join(stage for stage in stages if stage.partition("\n")[0] in selected)
    required_binaries = set(reuse.DEDICATED_BINARY_COPY.findall(dedicated))
    if issuance_only:
        required_binaries.add("marty-issuance-service")
    else:
        required_binaries.update(reuse.BINARY_COPY.findall(reuse.service_runtime(services)))
    for name in sorted(required_binaries):
        executable = donor / "usr/local/bin" / name
        reuse.require(executable.resolve() == executable and executable.is_file()
                      and os.access(executable, os.X_OK), f"candidate runtime export is missing executable {name}")

    dedicated = reuse.DEDICATED_BINARY_COPY.sub(
        rf"COPY --from={COMPILED_CONTEXT} /usr/local/bin/\1 /usr/local/bin/\1", dedicated,
    )
    selfhost = selfhost.replace("COPY --from=compiled ", f"COPY --from={COMPILED_CONTEXT} ")

    output.mkdir()
    for filename, recipe, original in (
        ("selfhost-runtime.Dockerfile", selfhost, reuse.DOCKERFILE),
        ("dedicated-runtime.Dockerfile", dedicated, reuse.DEDICATED_DOCKERFILE),
    ):
        (output / filename).write_text(f"# syntax=docker/dockerfile:1.7\n{recipe}", encoding="utf-8")
        (output / f"{filename}.dockerignore").write_bytes(reuse.git_at(root, source, original + ".dockerignore"))

    labels = {"MARTY_UI_SHA": image_source, "MARTY_RELEASE_VERSION": "ci"}
    runtime = {
        "context": root.as_posix(),
        "platforms": ["linux/amd64"],
        "contexts": {COMPILED_CONTEXT: donor.as_posix()},
        "output": ["type=docker"],
    }
    targets = {
        "selfhost": {
            **runtime,
            "dockerfile": (output / "selfhost-runtime.Dockerfile").as_posix(),
            "args": labels if issuance_only else {**labels, "SERVICE_NAME": "issuance_native"},
            "tags": [cold_selfhost_image.TAG],
        },
    }
    for target, tag in dedicated_targets:
        targets[target] = {
            **runtime,
            "dockerfile": (output / "dedicated-runtime.Dockerfile").as_posix(),
            "target": target,
            "args": labels,
            "tags": [tag],
        }
    plan = {"group": {"default": {"targets": list(targets)}}, "target": targets}
    plan_path = output / "bake.json"
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    return plan_path


def first_party_pr_has_stale_event_base(root: Path, source: str) -> bool:
    """Both signed-donor paths reject an event base that differs from HEAD^1.

    Only select the existing shared *cold* route for a verified first-party
    candidate whose second parent is still the exact event head. This never
    accepts a stale base for signed donor reuse or changes the artifact identity.
    """
    if (
        os.environ.get("GITHUB_EVENT_NAME") != "pull_request"
        or os.environ.get("GITHUB_REPOSITORY_ID") != "1140864197"
        or os.environ.get("GITHUB_SHA") != source
    ):
        return False
    try:
        base, head, parents = reuse.first_party_pr_merge_identity(root, source)
        return (
            len(parents) == 2
            and re.fullmatch(reuse.SHA, parents[0]) is not None
            and parents[0] != base
            and parents[1] == head
        )
    except (KeyError, OSError, ValueError, TypeError, subprocess.SubprocessError):
        return False


def both_image_consumers_require_cold_build(root: Path, source: str) -> bool:
    """Select sharing only when both original image consumers require a cold build."""
    if not re.fullmatch(reuse.SHA, source) or reuse.command(root, "git", "rev-parse", "HEAD").decode().strip() != source:
        raise reuse.ReuseRejected("the cold preflight does not use the exact checkout")
    if first_party_pr_has_stale_event_base(root, source):
        try:
            # Preserve the existing supported-context checks. Compare only the
            # exact current candidate against itself; no old donor is admitted.
            dockerfile = reuse.git_at(root, source, reuse.DOCKERFILE).decode()
            reuse.require_same_inputs(root, source, source, dockerfile)
        except (KeyError, OSError, ValueError, TypeError, subprocess.SubprocessError):
            return False
        return True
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


def build(root: Path, output: Path, donor: Path, source: str, image_source: str, event: str,
          private_mode: str, builder: str, run_id: str, attempt: str) -> Path:
    reuse.require(private_mode == "true", "shared cold producer requires private runtime mode")
    reuse.require(not os.environ.get("PRIVATE_FORKS_READ_TOKEN"), "runtime assembly must not receive the private reader")
    reuse.require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", builder), "invalid BuildKit builder")
    reuse.require(re.fullmatch(r"[1-9][0-9]*", run_id) and re.fullmatch(r"[1-9][0-9]*", attempt),
                  "invalid CI invocation")
    plan = prepare(root, output, donor, source, image_source, event, private_mode)
    cold_selfhost_image.require_empty_image_tag()
    metadata = output / "buildkit-metadata.json"
    subprocess.run(
        ["docker", "buildx", "bake", "--builder", builder, "--file", str(plan),
         "--allow", f"fs.read={donor}", "--allow", f"fs.read={output}",
         "--metadata-file", str(metadata), "--progress=plain", "--provenance=false", "--sbom=false"],
        cwd=root, check=True,
    )
    record = output / "selfhost.json"
    identity = cold_selfhost_image.describe(metadata, source, image_source, run_id, attempt)
    with record.open("x", encoding="utf-8") as handle:
        json.dump(identity, handle, sort_keys=True)
        handle.write("\n")
    print(json.dumps(identity, sort_keys=True))
    return record


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--image-source", required=True)
    parser.add_argument("--event", required=True, choices=COLD_EVENTS)
    parser.add_argument("--private-mode", required=True, choices=("true", "false"))
    parser.add_argument("--donor", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--builder", help="Run the prepared graph using this existing BuildKit builder")
    args = parser.parse_args()
    inputs = (Path.cwd().resolve(), args.output.resolve(), args.donor.resolve(),
              args.source, args.image_source, args.event, args.private_mode)
    if args.builder:
        print(build(*inputs, args.builder, os.environ.get("GITHUB_RUN_ID", ""),
                    os.environ.get("GITHUB_RUN_ATTEMPT", "")))
    else:
        print(prepare(*inputs))


if __name__ == "__main__":
    main()
