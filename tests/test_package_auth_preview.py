"""Contract tests for assembly only. The real packager and signer are external."""

import hashlib
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import zipfile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_auth_preview as admission  # noqa: E402
import package_auth_preview as preview  # noqa: E402
from produce_selfhost_product_descriptor import produce  # noqa: E402


@pytest.mark.parametrize("corrupt_lock", [False, True])
def test_package_checks_archive_and_emits_only_disposable_binding(tmp_path, monkeypatch, corrupt_lock):
    root = tmp_path.resolve()
    source = root / "source"
    (source / "release").mkdir(parents=True)
    (source / "release/stack-lock.json").write_text(json.dumps({"release": "marty-ui@1.2.3"}))
    packager, compose = root / "packager", root / "compose"
    for tool in (packager, compose):
        tool.touch()
    image = "localhost:5000/marty-auth-preview/services@sha256:" + "a" * 64
    plugin = "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm@sha256:" + "b" * 64
    lock = {"schema": "marty.selfhost-image-lock/v1", "release": "marty-ui@1.2.3",
            "services": {"app": image}, "openbao_didcomm_image": plugin}
    monkeypatch.setattr(preview, "check_host", lambda: ("engine", "compose"))
    monkeypatch.setattr(preview, "build_lock", lambda *_args, **_kwargs: lock)

    def run(cmd, **kwargs):
        assert kwargs["cwd"] == source
        assert kwargs["env"]["MARTY_KEYCLOAK_KMS_IMAGE"] == image
        if cmd[0] == str(compose):
            assert cmd[-3:] == ["config", "--format", "json"]
            return SimpleNamespace(stdout=b"{}")
        assert cmd[0] == str(packager) and "--nightly-candidate" not in cmd
        embedded = Path(cmd[cmd.index("--image-lock") + 1]).read_bytes()
        files = {
            ".marty-selfhost-images.json": embedded if not corrupt_lock else b"{}",
            "docker-compose.yml": json.dumps({"services": {"app": {"image": image}}}).encode(),
            "docker-compose.selfhost.openbao.yml": json.dumps({
                "services": {name: {"image": plugin} for name in (
                    "openbao", "openbao-tls-init", "openbao-unseal", "openbao-bootstrap")},
            }).encode(),
        }
        inventory = {"schema": "marty.selfhost-bundle-files/v1", "directories": [""],
                     "files": {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}}
        archive = Path(cmd[cmd.index("--archive") + 1]).with_suffix(".zip")
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("selfhost-prepared/", b"")
            for name, payload in files.items():
                bundle.writestr("selfhost-prepared/" + name, payload)
            bundle.writestr("selfhost-prepared/.marty-selfhost-bundle.json", json.dumps(inventory))
        return SimpleNamespace(stdout=b"")

    monkeypatch.setattr(preview.subprocess, "run", run)
    output = root / "output"
    revision = "c" * 40

    def package():
        return preview.package(source, output, revision, "123", "localhost:5000", {"keycloak": image}, {},
                               packager, compose)

    if corrupt_lock:
        with pytest.raises(ValueError, match="embedded image lock differs"):
            package()
        assert not list(output.iterdir())
        return

    retained_lock = package()
    assert retained_lock == lock
    assert (json.dumps(retained_lock, indent=2, sort_keys=True) + "\n").encode() == (output / preview.LOCK).read_bytes()
    binding = json.loads((output / preview.BINDING).read_text())
    assert binding["schema"] == "marty.auth-preview-preparation/v1"
    assert binding["source_sha"] == revision and binding["run_id"] == "123"
    assert set(binding["files"]) == {preview.ARCHIVE, preview.RECEIPT, preview.LOCK, preview.TRANSACTION}
    for name, digest in binding["files"].items():
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == digest
    with pytest.raises(ValueError):
        produce(*(output / name for name in (preview.ARCHIVE, preview.LOCK, preview.TRANSACTION, preview.RECEIPT)))
    def fake_signature(path, run_id, digest):
        assert path == output / preview.BINDING and run_id == "123"
        assert digest == hashlib.sha256(path.read_bytes()).hexdigest()

    monkeypatch.setattr(admission, "verify_producer", fake_signature)
    assert admission.verify_preview(output, revision, "123")["source_sha"] == revision
    with pytest.raises(ValueError, match="another source or producer"):
        admission.verify_preview(output, revision, "124")
    with (output / preview.ARCHIVE).open("ab") as bundle:
        bundle.write(b"untrusted trailer")
    with pytest.raises(ValueError, match="bytes differ"):
        admission.verify_preview(output, revision, "123")
    with pytest.raises(ValueError, match="must be fresh"):
        package()
