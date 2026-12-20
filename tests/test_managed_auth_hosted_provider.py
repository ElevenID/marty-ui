"""Tests for the opt-in protected Supabase preview route."""

import hashlib
import json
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
import verify_completed_auth_preview as preview  # noqa: E402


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


@pytest.fixture
def route_evidence():
    vm = "979a0580-f5fc-4b57-af2b-64d20357c9ec"
    rootless = {
        "source_sha": "a" * 40, "run_id": 123,
        "vm_boot": {"vm_id": vm},
        "rootless_observation": {
            "engine_id": "rootless-engine", "image_lock_sha256": "b" * 64,
            "images": {"localhost:5000/marty/services@sha256:" + "c" * 64: "sha256:" + "d" * 64},
        },
    }
    receipt = {
        "schema": "elevenid.managed-auth-hosted-supabase-route/v1", "vm_id": vm,
        "source_sha": rootless["source_sha"], "run_id": rootless["run_id"],
        "rootless_engine_id": rootless["rootless_observation"]["engine_id"],
        "observed_images": dict(rootless["rootless_observation"]["images"]),
        "image_lock_sha256": rootless["rootless_observation"]["image_lock_sha256"],
        "qemu_process_and_scratch_retired": True, "signed_bootstrap_qualified": False,
        "installed_journey_qualified": False,
        "provider": {
            "provider_images": {"postgres": supabase.POSTGRES, "auth": supabase.AUTH, "gateway": supabase.KONG},
            "provider_engine_id": "provider-engine", "provider_owner": "marty-supabase-" + vm,
            "retired_resources": [{"kind": kind, "id": str(index) * 64}
                                  for index, kind in enumerate(("container", "container", "container", "network"))],
            "tls_certificate_sha256": "e" * 64, "provider_listener_retired": True,
        },
        "guest_route": {
            "issuer": "https://10.0.2.2:39123/auth/v1", "missing_ca_refused": True,
            "publishable_key_required": True, "ca_sha256": "f" * 64,
            "discovery_sha256": "1" * 64, "jwks_sha256": "2" * 64,
        },
    }
    return receipt, rootless


def test_supabase_route_artifact_uses_the_same_protected_invocation(monkeypatch, route_evidence):
    receipt, rootless = route_evidence
    raw = json.dumps(receipt).encode()
    invocation = []
    monkeypatch.setattr(preview, "verified_artifact", lambda *_: ({"id": 44, "digest": "sha256:verified"}, b"archive"))
    monkeypatch.setattr(preview, "read_artifact", lambda *_, **__: {preview.SUPABASE_ROUTE: raw})
    monkeypatch.setattr(preview, "attest", lambda *args, **kwargs: invocation.append((args, kwargs)))
    producer = "3" * 40
    result = preview.verify_supabase_route({}, producer_sha=producer, run_id="123", rootless=rootless)
    assert invocation == [((raw, producer, "123"), {"subject_name": preview.SUPABASE_ROUTE})]
    assert result["observation"] == receipt
    assert result["observation_sha256"] == hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("changed", ["image", "vm", "scope", "missing-cleanup", "same-engine", "issuer", "tls"])
def test_supabase_route_refuses_mismatched_ownership_or_trust(route_evidence, changed):
    receipt, rootless = route_evidence
    if changed == "image":
        reference = next(iter(receipt["observed_images"]))
        receipt["observed_images"][reference] = "sha256:" + "7" * 64
    elif changed == "vm":
        receipt["vm_id"] = "fb374b75-a5b4-4c34-aba9-d5fac1d5255f"
    elif changed == "scope":
        receipt["signed_bootstrap_qualified"] = True
    elif changed == "missing-cleanup":
        receipt["provider"]["retired_resources"].pop()
    elif changed == "same-engine":
        receipt["provider"]["provider_engine_id"] = receipt["rootless_engine_id"]
    elif changed == "issuer":
        receipt["guest_route"]["issuer"] = "https://10.0.2.2:65536/auth/v1"
    elif changed == "tls":
        receipt["guest_route"]["missing_ca_refused"] = False
    with pytest.raises(ValueError, match="Supabase observation"):
        preview.verify_supabase_observation(json.dumps(receipt).encode(), rootless)
