#!/usr/bin/env python3
"""Select the exact AMD64 scoped compiler and key its offline object cache."""
import hashlib
import os
from pathlib import Path
import platform
import re


def builder_reference(root: Path) -> str:
    dockerfile = (root / "services/Dockerfile").read_text(encoding="utf-8")
    references = re.findall(
        r"^FROM (\S+) AS rust-service-base$", dockerfile, re.MULTILINE
    )
    if len(references) != 1 or not re.fullmatch(
        r"ghcr[.]io/elevenid/marty-ui-oss/rust-build-base@sha256:[0-9a-f]{64}",
        references[0],
    ):
        raise ValueError("exact shared Ubuntu compiler digest required")
    return references[0]


def cache_key(root: Path, lane: str, arch: str) -> str:
    if lane not in {"flow", "selfhost"} or arch != "x86_64":
        raise ValueError("unsupported offline compiler scope")
    builder = builder_reference(root)
    digest = hashlib.sha256()
    digest.update(f"sccache-0.16.0\0{builder}\0{arch}\0".encode())
    paths = {"rust/Cargo.lock", ".github/workflows/ci.yml",
             "scripts/ci/rust_compiler_cache.py", "scripts/ci/rust-compiler-cache-env.sh"}
    paths.update(str(path.relative_to(root)) for path in (root / "rust").rglob("Cargo.toml")
                 if "target" not in path.relative_to(root / "rust").parts)
    paths.update(str(path.relative_to(root)) for path in (root / "rust/.cargo").glob("config*"))
    for name in sorted(paths):
        path = root / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"missing regular compiler input: {name}")
        digest.update(name.encode() + b"\0" + path.read_bytes() + b"\0")
    return f"ubuntu-rust-sccache-v1-{arch}-{digest.hexdigest()}"


if __name__ == "__main__":
    root = Path.cwd()
    key = cache_key(root, os.environ["RUST_LANE"], platform.machine())
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write(
            f"prefix={key}-\nkey={key}-{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}\n"
        )
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as stream:
        stream.write(f"MARTY_RUST_TEST_BUILD_IMAGE={builder_reference(root)}\n")
