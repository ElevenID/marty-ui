#!/usr/bin/env python3
"""Build the local Organization probe after the reviewed host dependency fetch.

Compilation receives no source-reader credentials. The separate image context
contains only its Dockerfile and this invocation's recorded test executable.
The approved production image recipe and its source contexts stay unchanged.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "rust/services/organization/Cargo.toml"
BASE_IMAGE = "marty-organization:ci"
PROBE_IMAGE = "marty-organization-contract-probe:ci"
EXECUTABLE = "/usr/local/bin/organization-grpc-contract"


def select_executable(records: list[dict], manifest: Path, target_dir: Path) -> Path:
    matches = {
        record["executable"]
        for record in records
        if record.get("reason") == "compiler-artifact"
        and record.get("manifest_path") == str(manifest.resolve())
        and record.get("package_id", "").rsplit("#", 1)[-1].split("@", 1)[0] == "marty-organization"
        and record.get("target", {}).get("name") == "grpc_kms_tls"
        and record.get("target", {}).get("kind") == ["test"]
        and record.get("profile", {}).get("test") is True
        and record.get("executable")
    }
    if len(matches) != 1:
        raise RuntimeError("expected one recorded Organization gRPC contract executable")
    executable = Path(matches.pop()).resolve()
    if (executable.parent != target_dir.resolve() / "debug/deps"
            or not executable.is_file() or not os.access(executable, os.X_OK)):
        raise RuntimeError("missing recorded Organization contract executable")
    return executable


def build_environment(values: dict[str, str], target_dir: Path) -> dict[str, str]:
    if any(values.get(name) for name in ("PRIVATE_FORKS_READ_TOKEN", "PRIVATE_FORKS_TOKEN_FILE")):
        raise RuntimeError("the probe compiler must run after the reader-bearing fetch step")
    environment = {name: values[name] for name in (
        "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL",
        "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN",
    ) if name in values}
    environment.update({
        "CARGO_TARGET_DIR": str(target_dir.resolve()),
        "CARGO_PROFILE_DEV_DEBUG": "0",
        "CARGO_PROFILE_TEST_DEBUG": "0",
        "CARGO_INCREMENTAL": "0",
        "CARGO_BUILD_JOBS": "2",
        "CARGO_TERM_COLOR": "never",
        "SCCACHE_GHA_ENABLED": "false",
    })
    return environment


def image_record(image: str) -> dict:
    result = subprocess.run(
        ["docker", "image", "inspect", image], check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
    )
    record, = json.loads(result.stdout)
    return record


def build(base_image: str, image: str) -> None:
    if base_image != BASE_IMAGE or image != PROBE_IMAGE:
        raise RuntimeError("select the exact locally built Organization fixture images")
    values = dict(os.environ)
    target_dir = Path(values.get("CARGO_TARGET_DIR", ROOT / "rust/target")).resolve()
    environment = build_environment(values, target_dir)
    base = image_record(base_image)
    if base["Config"]["User"] != "10001:10001":
        raise RuntimeError("the probe must inherit the actual unprivileged Organization image")
    if values.get("PRIVATE_FORKS_ENABLED") != "true":
        subprocess.run(["cargo", "fetch", "--locked"], cwd=ROOT / "rust",
                       env=environment, check=True, timeout=300)
    environment["CARGO_NET_OFFLINE"] = "true"
    with tempfile.TemporaryDirectory(prefix="organization-contract-build-") as temporary:
        directory = Path(temporary)
        directory.chmod(0o700)
        # Cargo metadata stays outside the minimal image context.
        artifacts = directory / "artifacts.json"
        with artifacts.open("w") as output:
            subprocess.run([
                "cargo", "test", "--locked", "--offline", "-p", "marty-organization",
                "--test", "grpc_kms_tls", "--no-run", "--message-format=json",
            ], cwd=ROOT / "rust", env=environment, stdout=output, check=True, timeout=900)
        records = [json.loads(line) for line in artifacts.read_text().splitlines()]
        executable = select_executable(records, MANIFEST, target_dir)
        context = directory / "context"
        context.mkdir(mode=0o700)
        copied = context / "organization-grpc-contract"
        shutil.copyfile(executable, copied)
        copied.chmod(0o555)
        (context / "Dockerfile").write_text(
            f"FROM {base_image}\n"
            f"COPY organization-grpc-contract {EXECUTABLE}\n"
            "HEALTHCHECK NONE\n"
            f"ENTRYPOINT [\"{EXECUTABLE}\"]\n"
        )
        # The daemon-integrated builder can resolve the already-loaded local
        # base. There are no RUN instructions, external frontend or credentials.
        subprocess.run([
            "docker", "build", "--builder", "default", "--pull=false", "--network", "none",
            "--tag", image, str(context),
        ], check=True, timeout=120)
    probe = image_record(image)
    if (image_record(base_image)["Id"] != base["Id"]
            or probe["Config"]["User"] != "10001:10001"
            or probe["Config"]["Entrypoint"] != [EXECUTABLE]):
        raise RuntimeError("the local probe image does not preserve its expected runtime identity")
    print("Built the local Organization contract probe without source-reader credentials.", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-image", required=True, choices=[BASE_IMAGE])
    parser.add_argument("--image", required=True, choices=[PROBE_IMAGE])
    args = parser.parse_args()
    build(args.base_image, args.image)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
