import json
import subprocess

import pytest

from scripts.ci.cold_selfhost_image import describe, require_empty_image_tag, TAG


CHECKOUT = "a" * 40
IMAGE_SOURCE = "b" * 40
MANIFEST = "sha256:" + "c" * 64
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"


@pytest.mark.parametrize(("field", "error"), [
    (None, None),
    ("unexpected_tag", "unexpected BuildKit"),
    ("index", "unexpected BuildKit"),
    ("unsupported_platform", "unexpected BuildKit"),
    ("descriptor_digest", "unexpected BuildKit"),
    ("engine_id", "does not match"),
    ("engine_descriptor", "does not match"),
    ("wrong_source", "unexpected self-host"),
    ("wrong_os", "unexpected self-host"),
    ("wrong_runtime", "does not contain"),
])
def test_loaded_image_binds_the_buildkit_runtime_and_invocation(tmp_path, monkeypatch, field, error):
    descriptor = {"digest": MANIFEST, "platform": {"architecture": "amd64", "os": "linux"},
                  "mediaType": MANIFEST_TYPE}
    metadata = {"containerimage.digest": MANIFEST, "containerimage.descriptor": descriptor,
                "image.name": f"docker.io/library/{TAG}"}
    engine = {"Id": MANIFEST, "Descriptor": {"digest": MANIFEST, "mediaType": MANIFEST_TYPE},
              "Os": "linux", "Architecture": "amd64",
              "Config": {"Labels": {"org.opencontainers.image.revision": IMAGE_SOURCE,
                                    "org.opencontainers.image.version": "ci"},
                         "User": "10001:10001", "Cmd": ["/app/services/entrypoint.sh"],
                         "Env": ["SERVICE_NAME=issuance_native"]}}
    if field == "unexpected_tag":
        metadata["image.name"] = "docker.io/library/other:latest"
    elif field == "index":
        descriptor["mediaType"] = "application/vnd.oci.image.index.v1+json"
    elif field == "unsupported_platform":
        descriptor["platform"]["architecture"] = "arm64"
    elif field == "descriptor_digest":
        descriptor["digest"] = "sha256:" + "d" * 64
    elif field == "engine_id":
        engine["Id"] = "sha256:" + "d" * 64
    elif field == "engine_descriptor":
        engine["Descriptor"]["digest"] = "sha256:" + "d" * 64
    elif field == "wrong_source":
        engine["Config"]["Labels"]["org.opencontainers.image.revision"] = CHECKOUT
    elif field == "wrong_os":
        engine["Os"] = "windows"
    elif field == "wrong_runtime":
        engine["Config"]["Env"] = ["SERVICE_NAME=other"]
    path = tmp_path / "metadata.json"
    path.write_text(json.dumps({"selfhost": metadata}), encoding="utf-8")

    def inspect(command):
        assert command == ["docker", "image", "inspect", TAG]
        return json.dumps([engine]).encode()

    monkeypatch.setattr(subprocess, "check_output", inspect)
    if error:
        with pytest.raises(ValueError, match=error):
            describe(path, CHECKOUT, IMAGE_SOURCE, "123", "2")
    else:
        assert describe(path, CHECKOUT, IMAGE_SOURCE, "123", "2") == {
            "schema": "marty.cold-selfhost-image/v2",
            "run_id": "123",
            "attempt": "2",
            "checkout": CHECKOUT,
            "image_source": IMAGE_SOURCE,
            "manifest_digest": MANIFEST,
        }


@pytest.mark.parametrize("existing", ["", TAG])
def test_empty_image_tag_check_rejects_an_existing_runtime(monkeypatch, existing):
    def images(command, *, text):
        assert command == ["docker", "image", "ls", "--filter", f"reference={TAG}", "--format", "{{.Repository}}:{{.Tag}}"]
        assert text
        return existing

    monkeypatch.setattr(subprocess, "check_output", images)
    if existing:
        with pytest.raises(ValueError, match="already present"):
            require_empty_image_tag()
    else:
        require_empty_image_tag()
