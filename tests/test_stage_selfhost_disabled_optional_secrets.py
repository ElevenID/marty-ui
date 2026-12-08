"""Only rendered-disabled integrations may receive empty Compose files."""

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import stage_selfhost_disabled_optional_secrets as optional  # noqa: E402
import run_selfhost_business_journey as journey  # noqa: E402

PROJECT = "marty-selfhost-qual-1234567890abcdef"


def disabled_model() -> dict:
    model = {"services": {
        "keycloak-configurator": {"environment": {
            "KEYCLOAK_SOCIAL_LOGIN_ENABLED": "false", "KEYCLOAK_SMTP_USERNAME": "",
        }},
        "notification": {"environment": {"SMTP_USERNAME": "", "NOTIFICATION_EMAIL_PROVIDER": "disabled", "NOTIFICATION_EMAIL_FROM": ""}},
    }}
    for owner, flags in journey.PASSPORT_DISABLED_FLAGS.items():
        model["services"][owner] = {"environment": {
            **{name: "false" for name in flags},
            "PASSPORT_TENANT_API_KEYS": "", "PASSPORT_TENANT_API_KEYS_FILE": "",
        }}
    model["services"]["issuance-native"]["environment"].update({
        **{name: "" for name in journey.BUREAU_UNUSED_SETTINGS},
    })
    return model


def setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    if os.name != "posix" or os.geteuid() != 0:
        pytest.skip("POSIX ownership fixture requires root in disposable test container")
    secret_root = tmp_path / "secrets"
    secret_root.mkdir(mode=0o700)
    os.chown(secret_root, 1000, 1000)
    install_root = tmp_path / "install"
    install_root.mkdir()
    (install_root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    env_file = tmp_path / "install.env"
    env_file.write_text("PREVIEW=1\n", encoding="utf-8")
    monkeypatch.setattr(optional, "render_model", lambda *_: disabled_model())
    monkeypatch.setattr(optional.os, "getuid", lambda: 1000)
    monkeypatch.setattr(optional.os, "geteuid", lambda: 1000)
    return secret_root, install_root, env_file


def test_creates_exact_seven_empty_private_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_root, install_root, env_file = setup(tmp_path, monkeypatch)
    assert optional.stage(secret_root, install_root, env_file, PROJECT) == len(journey.OPTIONAL_LOCAL_SECRET_NAMES)
    assert {path.name for path in secret_root.iterdir()} == journey.OPTIONAL_LOCAL_SECRET_NAMES
    for path in secret_root.iterdir():
        assert path.stat().st_size == 0
        assert stat.S_IMODE(path.stat().st_mode) == 0o444
    with pytest.raises(ValueError, match="overwrite"):
        optional.stage(secret_root, install_root, env_file, PROJECT)


def test_enabled_integration_cannot_receive_empty_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_root, install_root, env_file = setup(tmp_path, monkeypatch)
    for owner, setting, value, error in (
        ("keycloak-configurator", "KEYCLOAK_SOCIAL_LOGIN_ENABLED", "true",
         "retired global login configuration"),
        ("notification", "NOTIFICATION_EMAIL_PROVIDER", "resend",
         "not all optional integrations"),
    ):
        data = disabled_model()
        data["services"][owner]["environment"][setting] = value
        monkeypatch.setattr(optional, "render_model", lambda *_: data)
        with pytest.raises(ValueError, match=error):
            optional.stage(secret_root, install_root, env_file, PROJECT)
        assert not list(secret_root.iterdir())


def test_late_mode_failure_rolls_back_owned_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_root, install_root, env_file = setup(tmp_path, monkeypatch)
    real_fchmod = optional.os.fchmod
    calls = 0

    def fail_second(fd: int, mode: int) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("injected chmod failure")
        real_fchmod(fd, mode)

    monkeypatch.setattr(optional.os, "fchmod", fail_second)
    with pytest.raises(OSError, match="injected chmod failure"):
        optional.stage(secret_root, install_root, env_file, PROJECT)
    assert not list(secret_root.iterdir())


def test_renders_exact_installed_compose_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_root = tmp_path / "install"
    install_root.mkdir()
    compose = install_root / "docker-compose.yml"
    compose.write_text("services: {}\n", encoding="utf-8")
    env_file = tmp_path / "install.env"
    env_file.write_text("PREVIEW=1\n", encoding="utf-8")

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert argv == [
            "docker", "compose", "--project-name", PROJECT,
            "--env-file", str(env_file), "-f", str(compose),
            "--profile", "*", "config", "--format", "json",
        ]
        assert kwargs["cwd"] == install_root
        return subprocess.CompletedProcess(argv, 0, json.dumps({"name": PROJECT}), "")

    monkeypatch.setattr(optional.subprocess, "run", fake_run)
    assert optional.render_model(install_root, env_file, PROJECT)["name"] == PROJECT


def test_rejects_rendered_project_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_root = tmp_path / "install"
    install_root.mkdir()
    (install_root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    env_file = tmp_path / "install.env"
    env_file.write_text("PREVIEW=1\n", encoding="utf-8")
    monkeypatch.setattr(
        optional.subprocess, "run",
        lambda argv, **kwargs: subprocess.CompletedProcess(
            argv, 0, json.dumps({"name": "wrong-project"}), "",
        ),
    )
    with pytest.raises(ValueError, match="project differs"):
        optional.render_model(install_root, env_file, PROJECT)


def test_retired_connector_setting_is_rejected_before_file_staging(tmp_path, monkeypatch):
    secret_root, install_root, env_file = setup(tmp_path, monkeypatch)
    data = disabled_model()
    data["services"]["flow"]["environment"]["CANVAS_PORTABLE_INTEGRATION_ENABLED"] = "false"
    monkeypatch.setattr(optional, "render_model", lambda *_: data)
    with pytest.raises(ValueError, match="retired connector configuration"):
        optional.stage(secret_root, install_root, env_file, PROJECT)
    assert not list(secret_root.iterdir())
