#!/usr/bin/env python3
"""Reuse production runtime stages with separately compiled developer artifacts.

This renders recipes only. It neither builds images nor qualifies source/binaries.
The caller must supply local_binaries/local_assets build contexts and the exact
snapshot release/version arguments, then use the guarded prepared-image rollout.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


ISSUER_WORKER = "marty-oid4vcgo-issuer"
ISSUER_WORKER_COPY = (
    "COPY --from=oid4vcgo_issuer_builder --chmod=0555 "
    "/out/marty-oid4vcgo-issuer /usr/local/bin/marty-oid4vcgo-issuer"
)
# The shared image path may only carry forward this exact public, pinned
# builder. It receives neither the private reader nor Rust compiler state.
ISSUER_STAGE_SHA256 = "cf9bf0931c875f33f6d57bed48b128562245cce467e92480f11302e6df9623a6"


def issuer_worker_stage(source: str) -> str:
    stages = list(re.finditer(r"(?m)^FROM [^\n]+", source))
    matches = [i for i, stage in enumerate(stages)
               if stage[0].endswith(" AS oid4vcgo_issuer_builder")]
    if len(matches) != 1 or matches[0] + 1 >= len(stages):
        raise ValueError("OID4VCgo worker builder stage differs")
    i = matches[0]
    stage = source[stages[i].start():stages[i + 1].start()]
    if hashlib.sha256(stage.encode()).hexdigest() != ISSUER_STAGE_SHA256:
        raise ValueError("OID4VCgo worker builder stage is not reviewed")
    return stage


def application_runtime(source: str) -> str:
    stages = list(re.finditer(r"^FROM \S+(?: AS ([a-z0-9-]+))?$", source, re.MULTILINE))
    bases = [index for index, stage in enumerate(stages)
             if re.fullmatch(r"FROM \S+@sha256:[0-9a-f]{64} AS runtime-base", stage[0])]
    if len(bases) != 1:
        raise ValueError("Public UI runtime base is ambiguous")
    base = bases[0]
    targets = [index for index, stage in enumerate(stages) if stage[1] == "public"]
    if not targets:
        targets = [index for index, stage in enumerate(stages) if stage[1] == "application"]
    if len(targets) != 1 or targets[0] <= base:
        raise ValueError("Public UI runtime target is ambiguous")
    target = targets[0]
    if not stages[target][0].startswith("FROM runtime-base AS "):
        raise ValueError("Public UI runtime target does not use its reviewed base")
    stages_end = [stage.start() for stage in stages] + [len(source)]
    return (source[stages_end[base]:stages_end[base + 1]]
            + source[stages_end[target]:stages_end[target + 1]])


def service_runtime(source: str) -> str:
    stages = list(re.finditer(r"^FROM [^\n]+", source, re.MULTILINE))
    bases = [
        index for index, stage in enumerate(stages)
        if re.fullmatch(
            r"FROM ubuntu:26\.04@sha256:[0-9a-f]{64} AS rust-service-runtime", stage[0]
        )
    ]
    target = "FROM rust-service-runtime AS rust-service-runtime-full"
    if len(bases) != 1 or sum(stage[0] == target for stage in stages) != 1:
        raise ValueError("Production service runtime stages are ambiguous")
    if stages[-1][0] != target:
        raise ValueError("The full production service runtime must be the default stage")
    base = bases[0]
    return source[stages[base].start():stages[base + 1].start()] + source[stages[-1].end():]


def render(root: Path) -> tuple[dict[str, str], dict[str, list[str]]]:
    services = (root / "services/Dockerfile").read_text(encoding="utf8")
    migrations = (root / "services/Dockerfile.migrations").read_text(encoding="utf8")
    ui = (root / "docker/ui.Dockerfile").read_text(encoding="utf8")
    migration_marker = "\nFROM docker:29-cli@"
    if migrations.count(migration_marker) != 1:
        raise ValueError("Production migration runtime stage boundary is ambiguous")
    services = service_runtime(services)
    migrations = migrations[migrations.index(migration_marker) + 1:]
    ui = application_runtime(ui)
    bins = {}
    for role, source, builder in [
        ("services", services, "rust-service-builder"),
        ("migrations", migrations, "rust-migration-builder"),
    ]:
        pattern = rf"COPY --from={builder} /build/rust/target/release/([a-z0-9-]+) (/usr/local/bin/[a-z0-9-]+)"
        matches = list(re.finditer(pattern, source))
        if not matches:
            raise ValueError("Production runtime has no recognized executable inputs")
        bins[role] = [match[1] for match in matches]
        for match in matches:
            if match[2] != "/usr/local/bin/" + match[1]:
                raise ValueError("Production runtime renames an executable")
        source = re.sub(pattern, r"COPY --chmod=755 --from=local_binaries /\1 \2", source)
        if role == "services":
            services = source
        else:
            migrations = source
    helper = (root / "scripts/build-rust-service-binaries.sh").read_text(encoding="utf8")
    if set(re.findall(r"--bin ([a-z0-9-]+)", helper)) != set(bins["services"]):
        raise ValueError("Shared service build and runtime executable inventories differ")
    if services.count(ISSUER_WORKER_COPY) != 1:
        raise ValueError("Production service runtime must include exactly one OID4VCgo worker")
    services = services.replace(
        ISSUER_WORKER_COPY,
        f"COPY --chmod=555 --from=local_binaries /{ISSUER_WORKER} /usr/local/bin/{ISSUER_WORKER}",
    )
    # Local developers supply the separately built Go executable along with
    # the Rust binaries. Cargo's binary inventory above remains unchanged.
    bins["services"].append(ISSUER_WORKER)
    original = "COPY --from=builder /workspace/marty-ui/ui/dist-final /usr/share/nginx/html"
    if ui.count(original) != 1:
        raise ValueError("Public UI asset input is ambiguous")
    ui = ui.replace(original, "COPY --from=local_assets / /usr/share/nginx/html")
    recipes = {"services": services, "migrations": migrations, "ui": ui}
    for source in recipes.values():
        if "--from=builder" in source or "--from=rust-" in source:
            raise ValueError("A compiler stage remains in a runtime recipe")
    return recipes, bins


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.source.resolve()
    revision = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"]).decode().strip()
    recipes, bins = render(root)
    args.output.mkdir(parents=True, exist_ok=True)
    files = {}
    for role, text in recipes.items():
        data = ("# syntax=docker/dockerfile:1.7\n" + text).encode()
        path = args.output / (role + ".runtime.Dockerfile")
        if path.exists() and path.read_bytes() != data:
            raise ValueError("Use a new output directory for changed runtime recipes")
        path.write_bytes(data)
        files[role] = {"path": str(path.resolve()), "sha256": hashlib.sha256(data).hexdigest()}
    print(json.dumps({"scope": "RUNTIME_RECIPES_ONLY", "sourceRevision": revision,
                      "dockerfiles": files, "binaries": bins, "imagesBuilt": False}))


if __name__ == "__main__":
    main()
