import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile

import pytest

from scripts.ci.cold_selfhost_image import describe, load_image, TAG


CHECKOUT = "a" * 40
IMAGE_SOURCE = "b" * 40


def write_archive(path: Path, *, extra: bool = False, wrong_config: bool = False) -> tuple[str, str]:
    def pack(value):
        return json.dumps(value).encode()

    def blob(data):
        digest = hashlib.sha256(data).hexdigest()
        return "blobs/sha256/" + digest, "sha256:" + digest

    def add(archive, name, data):
        member = tarfile.TarInfo(name)
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))

    config = pack({"architecture": "amd64", "os": "linux",
                   "config": {"Labels": {"org.opencontainers.image.revision": IMAGE_SOURCE,
                                         "org.opencontainers.image.version": "ci"},
                              "User": "10001:10001", "Cmd": ["/app/services/entrypoint.sh"],
                              "Env": ["SERVICE_NAME=issuance_native"]}})
    config_path, config_digest = blob(config)
    layer = b"example layer"
    layer_path, layer_digest = blob(layer)
    oci_manifest = pack({"config": {"digest": layer_digest if wrong_config else config_digest},
                         "layers": [{"digest": layer_digest}]})
    manifest_path, manifest_digest = blob(oci_manifest)
    with tarfile.open(path, "w") as archive:
        add(archive, config_path, config)
        add(archive, layer_path, layer)
        add(archive, manifest_path, oci_manifest)
        add(archive, "manifest.json", pack([{"Config": config_path, "RepoTags": [TAG], "Layers": [layer_path]}]))
        add(archive, "index.json", pack({"manifests": [{"digest": manifest_digest}]}))
        if extra:
            add(archive, "unexpected-compiler-file", b"fixture")
    return config_digest, manifest_digest


def test_archive_binds_the_exact_runtime_and_invocation(tmp_path):
    archive = tmp_path / "image.tar"
    config, manifest = write_archive(archive)
    record = describe(archive, CHECKOUT, IMAGE_SOURCE, "123", "2")
    assert record["config_digest"] == config
    assert record["manifest_digest"] == manifest
    assert record["checkout"] == CHECKOUT
    assert record["attempt"] == "2"
    assert record["archive_sha256"] == "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest()


@pytest.mark.parametrize(("options", "image_source", "error"), [
    ({"extra": True}, IMAGE_SOURCE, "files outside the runtime"),
    ({"wrong_config": True}, IMAGE_SOURCE, "disagrees with the Docker runtime"),
    ({}, "c" * 40, "unexpected self-host image platform or source"),
])
def test_archive_rejects_a_different_runtime_or_compiler_files(tmp_path, options, image_source, error):
    archive = tmp_path / "image.tar"
    write_archive(archive, **options)
    with pytest.raises(ValueError, match=error):
        describe(archive, CHECKOUT, image_source, "123", "2")

@pytest.mark.parametrize("engine_digest", ["config_digest", "manifest_digest", "wrong", "existing"])
def test_loader_accepts_only_transport_identity(tmp_path, monkeypatch, engine_digest):
    archive = tmp_path / "image.tar"
    write_archive(archive)
    record = describe(archive, CHECKOUT, IMAGE_SOURCE, "123", "2")
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0 if engine_digest == "existing" else 1)

    def inspect(command, **kwargs):
        assert command == calls[0]
        return record.get(engine_digest, "sha256:" + "0" * 64) + "\n"

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "check_output", inspect)
    if engine_digest == "existing":
        with pytest.raises(ValueError, match="already present"):
            load_image(archive, record)
        assert len(calls) == 1
    elif engine_digest == "wrong":
        with pytest.raises(ValueError, match="does not match"):
            load_image(archive, record)
    else:
        load_image(archive, record)
    if engine_digest != "existing":
        assert calls[-1] == ["docker", "load", "--input", str(archive)]
