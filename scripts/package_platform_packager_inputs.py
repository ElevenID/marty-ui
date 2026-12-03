"""Package the exact Application inputs used by Platform source-assembly CI."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
import zipfile


REPOSITORY_ID = 1140864197
REPOSITORIES = ("ElevenID/marty-ui", "ElevenID/application")
DESCRIPTOR = "deploy-config/bundles/selfhost.json"
TEST_INPUTS = (
    "deploy-config/compose/selfhost-cloudflare/compose.cloudflare.yml",
    "deploy-config/catalog/secrets.json",
    "deploy-config/stacks/selfhost-production.json",
    "release/stack-lock.json",
    "services/entrypoint.sh",
)
MANIFEST = "platform-packager-inputs.json"
MAX_INPUT_BYTES = 32 * 1024 * 1024


def git(root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(
        ["git", "-C", str(root), "--literal-pathspecs", *args],
        input=stdin,
        check=True,
        stdout=subprocess.PIPE,
    ).stdout


def relative_path(name: str) -> bool:
    path = PurePosixPath(name)
    return (
        bool(path.parts)
        and not path.is_absolute()
        and path.as_posix() == name
        and not any(part == ".." or part.casefold() == ".git" for part in path.parts)
        and not any(ord(char) < 32 or char in "\\:" for char in name)
    )


def select_inputs(root: Path, source: str) -> dict[str, tuple[str, str]]:
    descriptor = json.loads(git(root, "show", f"{source}:{DESCRIPTOR}"))
    assets = descriptor["assets"]
    if not isinstance(assets, list) or not assets:
        raise ValueError("self-host descriptor has no assets")
    if not all(isinstance(path, str) and relative_path(path) for path in assets):
        raise ValueError("self-host descriptor contains an invalid path")
    requested = sorted({DESCRIPTOR, *TEST_INPUTS, *assets})
    listing = git(root, "ls-tree", "-rz", "--full-tree", source, "--", *requested)
    selected = {}
    seen_paths = set()
    for entry in listing.rstrip(b"\0").split(b"\0"):
        metadata, path_raw = entry.split(b"\t", 1)
        mode, kind, oid = metadata.decode("ascii").split()
        path = path_raw.decode("utf-8")
        if (
            kind != "blob"
            or mode not in ("100644", "100755")
            or not relative_path(path)
            or path.casefold() in seen_paths
        ):
            raise ValueError(f"invalid raw packager input: {path}")
        selected[path] = (mode, oid)
        seen_paths.add(path.casefold())
    for path in requested:
        if path not in selected and not any(name.startswith(path + "/") for name in selected):
            raise ValueError(f"raw packager input is missing: {path}")
    if MANIFEST in seen_paths:
        raise ValueError("raw packager input collides with the archive manifest")
    return selected


def member(archive: zipfile.ZipFile, name: str, raw: bytes, mode: int) -> None:
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | mode) << 16
    archive.writestr(info, raw)


def package(root: Path, source: str, repository: str, output: Path) -> None:
    if repository not in REPOSITORIES or not re.fullmatch("[0-9a-f]{40}", source):
        raise ValueError("invalid Application source identity")
    if git(root, "rev-parse", "--verify", "HEAD").decode().strip() != source:
        raise ValueError("Application checkout does not match the selected source")
    selected = select_inputs(root, source)
    objects = "\n".join(oid for _, oid in selected.values()).encode("ascii") + b"\n"
    checks = git(root, "cat-file", "--batch-check=%(objectsize)", stdin=objects)
    sizes = [int(value) for value in checks.splitlines()]
    if len(sizes) != len(selected) or sum(sizes) > MAX_INPUT_BYTES:
        raise ValueError("raw packager input size exceeds its limit")
    blobs = io.BytesIO(git(root, "cat-file", "--batch", stdin=objects))
    with tempfile.TemporaryFile() as staged:
        records = []
        with zipfile.ZipFile(staged, "w") as archive:
            for (name, (mode, oid)), size in zip(selected.items(), sizes, strict=True):
                header = blobs.readline().decode("ascii").strip()
                raw = blobs.read(size)
                if header != f"{oid} blob {size}" or len(raw) != size or blobs.read(1) != b"\n":
                    raise ValueError("unexpected Git object stream")
                member(archive, name, raw, int(mode, 8) & 0o777)
                records.append({
                    "path": name,
                    "git_blob": oid,
                    "mode": mode,
                    "size": size,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                })
            if blobs.read(1):
                raise ValueError("unexpected trailing Git objects")
            manifest = {
                "schema": "elevenid.platform-packager-inputs/v1",
                "source": {"repository": repository, "repository_id": REPOSITORY_ID, "commit": source},
                "inputs": records,
            }
            member(archive, MANIFEST, (json.dumps(manifest, sort_keys=True) + "\n").encode(), 0o644)
        staged.seek(0)
        with output.open("xb") as destination:
            destination.write(staged.read())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--repository", required=True, choices=REPOSITORIES)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    package(Path(__file__).resolve().parents[1], args.source, args.repository, args.output)


if __name__ == "__main__":
    main()
