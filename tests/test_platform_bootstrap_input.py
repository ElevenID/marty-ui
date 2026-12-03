"""Exercise pinned installer bytes before staging and at release signing."""

from __future__ import annotations

from hashlib import sha256
from io import BytesIO
from pathlib import Path

import pytest
import yaml

from scripts import platform_bootstrap_input as bootstrap


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = b"#!/bin/sh\nprintf 'bootstrap fixture\n'\n"


@pytest.fixture
def pin(monkeypatch):
    monkeypatch.setattr(bootstrap, "BOOTSTRAP_BYTES", len(FIXTURE))
    monkeypatch.setattr(bootstrap, "BOOTSTRAP_SHA256", sha256(FIXTURE).hexdigest())


def serve(monkeypatch, content, *, redirected=False):
    class Response(BytesIO):
        def geturl(self):
            return "https://invalid.example/install.sh" if redirected else bootstrap.BOOTSTRAP_URL

    def open_url(url, *, timeout):
        assert url == f"https://raw.githubusercontent.com/ElevenID/platform/{bootstrap.PLATFORM_COMMIT}/install.sh"
        assert timeout == 30
        return Response(content)

    monkeypatch.setattr(bootstrap, "urlopen", open_url)


def test_stage_and_verify_require_pinned_bytes_and_preserve_existing_output(pin, monkeypatch, tmp_path):
    serve(monkeypatch, FIXTURE)
    path = tmp_path / "install.sh"
    bootstrap.stage_bootstrap(path)
    bootstrap.verify_bootstrap(path)
    assert path.read_bytes() == FIXTURE
    with pytest.raises(FileExistsError):
        bootstrap.stage_bootstrap(path)
    assert path.read_bytes() == FIXTURE

    path.write_bytes(b"x" + FIXTURE[1:])
    with pytest.raises(ValueError, match="pinned platform source"):
        bootstrap.verify_bootstrap(path)


@pytest.mark.parametrize("content,redirected,message", [
    (FIXTURE[:-1], False, "pinned platform source"),
    (b"x" + FIXTURE[1:], False, "pinned platform source"),
    (FIXTURE + b"x", False, "pinned platform source"),
    (FIXTURE, True, "unexpectedly redirected"),
])
def test_failed_stage_never_leaves_output(pin, monkeypatch, tmp_path, content, redirected, message):
    serve(monkeypatch, content, redirected=redirected)
    path = tmp_path / "install.sh"
    with pytest.raises(ValueError, match=message):
        bootstrap.stage_bootstrap(path)
    assert not path.exists()


def test_verify_refuses_linked_bootstrap(pin, tmp_path):
    source = tmp_path / "real.sh"
    source.write_bytes(FIXTURE)
    linked = tmp_path / "install.sh"
    linked.symlink_to(source)
    with pytest.raises(ValueError, match="regular file"):
        bootstrap.verify_bootstrap(linked)


def test_current_publishers_use_the_platform_pin_before_signing():
    stable = yaml.safe_load((ROOT / ".github/workflows/cd.yml").read_text())["jobs"]
    nightly = yaml.safe_load((ROOT / ".github/workflows/nightly-release.yml").read_text())["jobs"]
    stable_stage = next(step["run"] for step in stable["prepare-installer-inputs"]["steps"]
                        if step.get("name") == "Produce exact unqualified installer input inventory")
    stable_verify = next(step["run"] for step in stable["publish-manifest"]["steps"]
                         if step.get("name") == "Revalidate exact installer inputs before any publication signing")
    nightly_stage = next(step["run"] for step in nightly["prepare-installation"]["steps"]
                         if step.get("name") == "Record exact installer inputs from the source Compose service inventory")
    nightly_publisher = (ROOT / "scripts/publish_nightly_release.py").read_text()
    assert 'platform_bootstrap_input.py stage "$inputs/install.sh"' in stable_stage
    assert 'platform_bootstrap_input.py stage "$RUNNER_TEMP/prepared/install.sh"' in nightly_stage
    assert stable_verify.index('platform_bootstrap_input.py verify "$inputs/install.sh"') < stable_verify.index(
        'cp "$inputs/install.sh" install.sh'
    )
    assert 'verify_bootstrap(assets / "install.sh")' in nightly_publisher



def test_one_line_runbook_uses_same_bootstrap_as_publishers():
    runbook = (ROOT / "docs/selfhost-disposable-qualification-runbook.md").read_text()
    line, = (line for line in runbook.splitlines()
             if "raw.githubusercontent.com/ElevenID/platform/" in line and "/install.sh" in line)
    assert bootstrap.BOOTSTRAP_URL in line
    assert "setpriv --no-new-privs" in line
    assert "bash -o pipefail" in line
    assert "sh -s -- --channel nightly" in line
