"""The disposable TLS helper may use only the staged preview lock."""

import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from provision_selfhost_disposable_tls import auth_preview_stage, exact_images  # noqa: E402


def test_loopback_tls_bootstrap_requires_matching_disposable_stage(tmp_path):
    root = tmp_path.resolve()
    bundle = root / "install/selfhost-prepared"
    bundle.mkdir(parents=True)
    image = "localhost:5000/marty-auth-preview/services@sha256:" + "a" * 64
    plugin = "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm@sha256:" + "b" * 64
    lock = bundle / ".marty-selfhost-images.json"
    model = {"schema": "marty.selfhost-image-lock/v1", "services": {"gateway": image, "signing-keys": image},
             "openbao_didcomm_image": plugin}
    lock.write_text(json.dumps(model))
    assert not auth_preview_stage(root, bundle)
    with pytest.raises(ValueError, match="reviewed installer image digests"):
        exact_images(bundle)

    marker = root / "stage.json"
    marker.write_text(json.dumps({
        "schema": "marty.selfhost-disposable-stage/v1", "qualification": "unqualified",
        "auth_preview_run_id": "123", "run_id": "123", "install_root": str(bundle),
        "image_lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
    }))
    assert auth_preview_stage(root, bundle)
    assert exact_images(bundle, auth_preview=True) == (image, plugin)
    lock.write_text(json.dumps(model, indent=2))
    with pytest.raises(ValueError, match="does not identify the selected lock"):
        auth_preview_stage(root, bundle)
