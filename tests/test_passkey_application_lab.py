"""Failure containment for the opt-in real application qualification fixture."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("extra_flags", [[], ["--administrator"], ["--require-otp"]])
def test_retired_badge_probe_fails_before_filesystem_or_service_actions(
    tmp_path, monkeypatch, capsys, extra_flags,
):
    actions = []

    def forbidden(*args, **kwargs):
        actions.append((args, kwargs))
        raise AssertionError("Retired badge rehearsal must fail before side effects")

    kms = ModuleType("probe_keycloak_remote_rs256")
    kms.probe = forbidden
    monkeypatch.setitem(sys.modules, "probe_keycloak_remote_rs256", kms)
    spec = importlib.util.spec_from_file_location(
        "passkey_application_probe_test", ROOT / "scripts/probe_keycloak_passkey_application.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    output = tmp_path / "must-not-create"
    monkeypatch.setattr(sys, "argv", [
        "probe_keycloak_passkey_application.py", "--badge", *extra_flags,
        "--keycloak-image", "unused-keycloak", "--openbao-image", "unused-bao",
        "--application-image", "unused-application", "--nginx-image", "unused-nginx",
        "--ui-dist", str(tmp_path / "missing-ui"), "--output-dir", str(output),
    ])
    with monkeypatch.context() as guard:
        for name in ["resolve", "exists", "mkdir", "read_text", "write_text"]:
            guard.setattr(module.Path, name, forbidden)
        guard.setattr(module, "image_state", forbidden)
        guard.setattr(module, "load", forbidden)
        guard.setattr(module.subprocess, "run", forbidden)
        guard.setattr(module.subprocess, "check_output", forbidden)
        with pytest.raises(SystemExit) as error:
            module.main()
    assert error.value.code == 2
    assert "managed-fixture-migration-required" in capsys.readouterr().err
    assert actions == []
    assert not output.exists()


@pytest.mark.parametrize("flags,account_type,require_otp", [
    ([], "applicant", False),
    (["--administrator"], "administrator", False),
    (["--administrator", "--require-otp"], "administrator", True),
])
def test_ordinary_passkey_probe_keeps_qualified_dispatch_and_scoped_success_marker(
    tmp_path, monkeypatch, flags, account_type, require_otp,
):
    calls = []

    def probe(keycloak, bao, output, *, require_browser, qualify_ready):
        assert (keycloak, bao, require_browser) == ("keycloak-id", "bao-id", True)
        qualify_ready({"network": "owned-test-network"})
        calls.append("parent-custody-complete")

    monkeypatch.setitem(sys.modules, "probe_keycloak_remote_rs256", SimpleNamespace(probe=probe))
    spec = importlib.util.spec_from_file_location(
        "passkey_application_dispatch_test", ROOT / "scripts/probe_keycloak_passkey_application.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    ui = tmp_path / "ui"
    ui.mkdir()
    (ui / "marty-web-routes.json").write_text(json.dumps({"surface": "application", "source_sha": "source-match"}))
    output = tmp_path / "qualification"
    monkeypatch.setattr(sys, "argv", [
        "probe_keycloak_passkey_application.py", *flags,
        "--keycloak-image", "keycloak", "--openbao-image", "bao",
        "--application-image", "application", "--nginx-image", "nginx",
        "--ui-dist", str(ui), "--output-dir", str(output),
    ])
    monkeypatch.setattr(sys, "path", list(sys.path))
    for suffix in ["OUTPUT", "IMAGE", "NGINX_IMAGE", "KEYCLOAK_IMAGE", "UI_DIST"]:
        monkeypatch.setenv("MARTY_PASSKEY_APP_LAB_" + suffix, "before-test")
    monkeypatch.setattr(module, "image_state", lambda reference: {
        "Id": reference + "-id", "Config": {"Labels": {"marty.source": "source-match"}},
    })

    def source_check(command, **kwargs):
        assert command[:3] == ["git", "diff", "--exit-code"]
        assert kwargs["check"] is True
        calls.append("source-match-checked")

    monkeypatch.setattr(module.subprocess, "run", source_check)

    class LoginLab:
        def __init__(self, context):
            assert context == {"network": "owned-test-network"}

        def bootstrap(self):
            assert self.require_otp is require_otp
            calls.append("application-bootstrap")

    modules = {
        "model.py": SimpleNamespace(prepare=lambda: calls.append("model-prepared")),
        "login.py": SimpleNamespace(LoginLab=LoginLab),
        "workloads.py": SimpleNamespace(WorkloadMixin=type("WorkloadMixin", (), {})),
        "mfa.py": SimpleNamespace(MfaMixin=type("MfaMixin", (), {})),
    }
    monkeypatch.setattr(module, "load", lambda name, filename: modules[filename])
    module.main()
    assert calls == ["source-match-checked", "model-prepared", "application-bootstrap", "parent-custody-complete"]
    completed = json.loads((output / "qualification-complete.json").read_text())
    assert completed["account_type"] == account_type
    assert completed["privileged_otp_qualification"] is require_otp
    assert completed["parent_custody_checks"] is True
    assert "badge_login_and_native_email_enrollment" not in completed


def test_model_uses_managed_application_binding_without_inheriting_retired_settings(tmp_path, monkeypatch):
    selected = os.environ.get("MARTY_COMPOSE_RENDERER") or os.environ.get("MARTY_BASE_COMPOSE_BINARY")
    if selected:
        assert Path(selected).is_file(), "selected Compose renderer is missing"
        renderer = [selected]
    elif shutil.which("docker"):
        renderer = ["docker", "compose"]
    else:
        pytest.skip("Docker Compose local renderer is unavailable")

    config = ModuleType("config")
    config.ROOT, config.OUT = ROOT, tmp_path
    config.KEYCLOAK_IMAGE = "ghcr.io/elevenid/test/keycloak@sha256:" + "a" * 64
    monkeypatch.setitem(sys.modules, "config", config)
    spec = importlib.util.spec_from_file_location(
        "passkey_application_model_test", ROOT / "scripts/passkey_application_lab/model.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    removed = {
        "CREDENTIAL_LOGIN_" + suffix for suffix in (
            "MODE", "POLICY_ID", "TRUST_PROFILE_ID", "TRUST_FRAMEWORK_ID", "ISSUER_DID",
            "REQUIRE_EXISTING_KEYCLOAK_USER", "CREATE_USERS",
        )
    }
    for name in removed:
        monkeypatch.setenv(name, "unrelated-host-setting")
    run = subprocess.run

    def render(command, **kwargs):
        assert command[:2] == ["docker", "compose"]
        assert command[-3:] == ["config", "--format", "json"], "Model preparation must never start services"
        assert removed.isdisjoint(kwargs["env"])
        return run([*renderer, *command[2:]], timeout=15, **kwargs)

    monkeypatch.setattr(module.subprocess, "run", render)
    module.prepare()
    settings = json.loads((tmp_path / "generated-lab-settings.json").read_text())
    model = json.loads((tmp_path / "canonical-service-model.json").read_text())
    auth = model["auth"]["environment"]
    assert removed.isdisjoint(settings)
    assert removed.isdisjoint(auth)
    assert auth["CREDENTIAL_LOGIN_ORGANIZATION_ID"] == settings["MARTY_ORG_ID"]
    assert auth["CREDENTIAL_LOGIN_APPLICATION_ID"] == "credential-login"
    assert settings["MARTY_ISSUER_DID"] == "did:web:localhost:orgs:marty"
    assert settings["OID4VP_ISSUER_DID"] == "did:web:localhost:orgs:marty"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    (tmp_path / "generated-lab-settings.json").write_text("{}")
    config = ModuleType("config")
    config.ROOT, config.OUT, config.IMAGE = ROOT, tmp_path, "synthetic-image"
    monkeypatch.setitem(sys.modules, "config", config)
    spec = importlib.util.spec_from_file_location(
        "passkey_application_bootstrap_test",
        ROOT / "scripts/passkey_application_lab/bootstrap.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, module.ApplicationLab({"network": "marty-keycloak-kms-net-test"})


@pytest.mark.parametrize("mismatch", ["name", "label", "network"])
def test_cleanup_refuses_unowned_container(lab, monkeypatch, mismatch):
    module, fixture = lab
    name = fixture.prefix + "-gateway"
    state = {
        "Config": {"Labels": {"marty.test": "passkey-application"}},
        "NetworkSettings": {"Networks": {fixture.context["network"]: {}}},
    }
    if mismatch == "name":
        name = "unrelated-runtime"
    elif mismatch == "label":
        state["Config"]["Labels"]["marty.test"] = "another-owner"
    else:
        state["NetworkSettings"]["Networks"] = {"another-network": {}}
    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(
            returncode=0, stdout=json.dumps([state]), stderr=""
        ),
    )
    removed = []
    monkeypatch.setattr(module.native, "docker", lambda *a, **k: removed.append(a))
    with pytest.raises(AssertionError):
        fixture.cleanup_container(name)
    assert removed == []


def test_cleanup_accepts_removed_migration_but_reports_inspection_failure(
    lab, monkeypatch
):
    module, fixture = lab
    name = fixture.prefix + "-migration-bootstrap"
    result = SimpleNamespace(
        returncode=1, stdout="", stderr="No such container: " + name
    )
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: result)
    fixture.cleanup_container(name)
    result.stderr = "Cannot connect to the Docker daemon"
    with pytest.raises(RuntimeError, match="Could not inspect"):
        fixture.cleanup_container(name)


def test_timed_out_migration_is_registered_for_finally_cleanup(lab, monkeypatch):
    module, fixture = lab

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("docker", 180)

    monkeypatch.setattr(module.subprocess, "run", timeout)
    with pytest.raises(subprocess.TimeoutExpired):
        fixture.run_binary("marty-migration-bootstrap", {})
    assert fixture.created == [fixture.prefix + "-migration-bootstrap"]
