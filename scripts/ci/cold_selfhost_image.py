"""Bind a cold self-host runtime archive to the exact CI candidate."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile


TAG = "marty-selfhost-public:contract"
COMMIT = re.compile(r"[0-9a-f]{40}")
BLOB = re.compile(r"blobs/sha256/[0-9a-f]{64}")
MAX_METADATA = 1024 * 1024


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_metadata(archive: tarfile.TarFile, name: str) -> bytes:
    member = archive.getmember(name)
    require(member.isfile() and 0 < member.size <= MAX_METADATA, f"invalid Docker metadata file: {name}")
    with archive.extractfile(member) as stream:
        return stream.read()


def describe(archive_path: Path, checkout: str, image_source: str, run_id: str, attempt: str) -> dict[str, str]:
    require(COMMIT.fullmatch(checkout) and COMMIT.fullmatch(image_source), "invalid CI source identity")
    require(re.fullmatch(r"[1-9][0-9]*", run_id) and re.fullmatch(r"[1-9][0-9]*", attempt),
            "invalid CI invocation")
    with archive_path.open("rb") as stream:
        archive_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            members = archive.getmembers()
            files = {member.name for member in members if member.isfile()}
            require(len({member.name for member in members}) == len(members)
                    and all(member.isfile() or member.isdir() for member in members),
                    "Docker archive contains duplicate or special entries")
            manifest = json.loads(read_metadata(archive, "manifest.json"))
            require(isinstance(manifest, list) and len(manifest) == 1
                    and isinstance(manifest[0], dict) and manifest[0].get("RepoTags") == [TAG], "archive must contain one self-host runtime tag")
            entry, = manifest
            config_name = entry["Config"]
            require(BLOB.fullmatch(config_name),
                    "unexpected Docker image configuration path")
            image_config = read_metadata(archive, config_name)
            image_id = hashlib.sha256(image_config).hexdigest()
            require(Path(config_name).stem == image_id, "Docker image configuration digest mismatch")
            layers = entry["Layers"]
            require(isinstance(layers, list) and layers
                    and all(BLOB.fullmatch(layer) and layer in files
                            for layer in layers), "invalid self-host image layer references")
            manifest_digest = _oci_manifest_digest(archive, config_name, layers)
            manifest_path = "blobs/" + manifest_digest.replace(":", "/")
            image_files = {"manifest.json", "index.json", "oci-layout", "repositories",
                           config_name, manifest_path, *layers}
            require(files <= image_files, "Docker archive contains files outside the runtime image")
            config = json.loads(image_config)
            runtime = config["config"]
            labels = runtime["Labels"]
            require(config["architecture"] == "amd64" and config["os"] == "linux"
                    and labels.get("org.opencontainers.image.revision") == image_source
                    and labels.get("org.opencontainers.image.version") == "ci",
                    "unexpected self-host image platform or source")
            require(runtime.get("User") == "10001:10001" and runtime.get("Cmd") == ["/app/services/entrypoint.sh"]
                    and "SERVICE_NAME=issuance_native" in runtime.get("Env", []),
                    "archive does not contain the self-host acceptance runtime")
    return {
        "schema": "marty.cold-selfhost-image/v1",
        "run_id": run_id,
        "attempt": attempt,
        "checkout": checkout,
        "image_source": image_source,
        "archive_sha256": "sha256:" + archive_sha256,
        "config_digest": "sha256:" + image_id,
        "manifest_digest": manifest_digest,
    }


def _oci_manifest_digest(archive: tarfile.TarFile, config: str, layers: list[str]) -> str:
    index = json.loads(read_metadata(archive, "index.json"))
    descriptors = index["manifests"]
    require(len(descriptors) == 1, "an auxiliary OCI manifest is not allowed")
    digest = descriptors[0]["digest"]
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "invalid OCI manifest digest")
    path = "blobs/" + digest.replace(":", "/")
    content = read_metadata(archive, path)
    require("sha256:" + hashlib.sha256(content).hexdigest() == digest, "OCI manifest digest mismatch")
    manifest = json.loads(content)
    prefix = "blobs/"
    manifest_config = prefix + manifest["config"]["digest"].replace(":", "/")
    manifest_layers = [prefix + layer["digest"].replace(":", "/") for layer in manifest["layers"]]
    require(manifest_config == config and manifest_layers == layers,
            "OCI manifest disagrees with the Docker runtime image")
    return digest


def load_image(archive: Path, identity: dict[str, str]) -> None:
    inspect = ["docker", "image", "inspect", "--format", "{{.Id}}", TAG]
    existing = subprocess.run(inspect, capture_output=True, check=False)
    require(existing.returncode != 0, "a self-host runtime is already present on the consumer")
    subprocess.run(["docker", "load", "--input", str(archive)], check=True)
    loaded = subprocess.check_output(inspect, text=True).strip()
    require(loaded in {identity["config_digest"], identity["manifest_digest"]},
            "loaded self-host image does not match the reviewed archive")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("record", "verify", "load"))
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--record", type=Path, required=True)
    parser.add_argument("--checkout", required=True)
    parser.add_argument("--image-source", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--attempt", required=True)
    args = parser.parse_args()
    try:
        actual = describe(args.archive, args.checkout, args.image_source, args.run_id, args.attempt)
        if args.operation == "record":
            with args.record.open("x", encoding="utf-8") as output:
                json.dump(actual, output, sort_keys=True)
                output.write("\n")
        else:
            require(args.record.stat().st_size <= MAX_METADATA, "oversized self-host archive record")
            require(json.loads(args.record.read_text(encoding="utf-8")) == actual,
                    "self-host runtime archive does not match the exact CI record")
            if args.operation == "load":
                load_image(args.archive, actual)
        print(json.dumps({"config_digest": actual["config_digest"],
                          "manifest_digest": actual["manifest_digest"]}, sort_keys=True))
    except (OSError, subprocess.CalledProcessError, tarfile.TarError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"cold self-host image validation failed: {error}\n")


if __name__ == "__main__":
    main()
