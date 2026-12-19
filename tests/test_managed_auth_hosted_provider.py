"""Tests for the opt-in protected Supabase preview route."""

import hashlib
import shutil
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "scripts" / "ci")]
import probe_auth_vm_registry_handoff as handoff  # noqa: E402
import probe_hosted_managed_auth_supabase as supabase  # noqa: E402


@pytest.mark.parametrize("keep_images", [False, True])
def test_registry_handoff_keeps_exact_images_only_when_requested(tmp_path, monkeypatch, keep_images):
    registry_data = tmp_path / "data"
    (registry_data / "docker").mkdir(parents=True)
    (registry_data / "docker" / "blob").write_bytes(b"scoped-preview-data")
    expected = {"local-image@sha256:" + "a" * 64: {"id": "sha256:" + "b" * 64}}
    readiness = {"guest": {"docker_data_filesystem": {"free_bytes": 25 * 1024**3}}}
    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=25 * 1024**3))

    def transfer(archive, *_args, **options):
        raw = archive.read_bytes()
        assert options["keep_images"] is keep_images
        if keep_images:
            assert options["archive_identity"] == (hashlib.sha256(raw).hexdigest(), len(raw))
            assert options["expected"] == {reference: image["id"] for reference, image in expected.items()}
        else:
            assert options["archive_identity"] is None
            assert options["expected"] == expected
        return "verified-scope"

    monkeypatch.setattr(handoff, "transfer_registry_archive", transfer)
    assert handoff.transfer_registry(tmp_path, registry_data, tmp_path, tmp_path, {}, readiness,
                                     expected=expected, source="c" * 40,
                                     keep_images=keep_images) == "verified-scope"
    assert not (tmp_path / "registry-handoff.tar").exists()


def test_gateway_exposes_only_the_preview_auth_routes():
    config = supabase.gateway_configuration("sb_publishable_fixture")
    routes = {route["paths"][0]: service.get("plugins", []) for service in config["services"]
              for route in service["routes"]}
    assert routes == {
        "/auth/v1/.well-known/openid-configuration": [],
        "/auth/v1/.well-known/jwks.json": [],
        "/auth/v1/settings": [{"name": "key-auth", "config": {"key_names": ["apikey"]}}],
    }


def test_hosted_supabase_observation_stays_in_the_protected_preview():
    workflow = yaml.load((ROOT / ".github" / "workflows" / "selfhost-auth-preview.yml").read_text(encoding="utf-8"),
                         Loader=yaml.BaseLoader)
    assert workflow["on"]["workflow_dispatch"]["inputs"]["observe_supabase_route"]["default"] == "false"
    prepare = workflow["jobs"]["prepare"]
    assert "github.ref == 'refs/heads/main' && github.ref_protected" in prepare["if"]
    assert prepare["permissions"]["contents"] == "read"
    binding = next(step["run"] for step in prepare["steps"] if step.get("name") == "Bind the reviewed draft source")
    assert 'if [[ "$AUTH_PREVIEW_SUPABASE_ROUTE" == true ]]; then' in binding
    assert '[[ "$AUTH_PREVIEW_STAGE_ROOTLESS" == true && "$AUTH_PREVIEW_PR" == 2253 ]]' in binding
    proof = [step for step in prepare["steps"] if step.get("if") == "inputs.observe_supabase_route"]
    assert len(proof) == 2
    assert "attest-build-provenance@" in proof[0]["uses"] and "upload-artifact@" in proof[1]["uses"]
    assert proof[0]["with"]["subject-path"] == proof[1]["with"]["path"]
    assert proof[1]["with"]["if-no-files-found"] == "error"
