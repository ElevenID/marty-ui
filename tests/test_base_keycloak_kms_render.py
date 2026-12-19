"""The base and conformance Compose graphs must render KMS-only Keycloak."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from scripts.check_beta_keycloak_kms import validate_model
from scripts.dev import worktree_stack

ROOT = Path(__file__).resolve().parents[1]
# The conformance launcher includes the beta workload/managed-auth overlay.
# Base alone is not the deployed managed Keycloak graph.
FILES = (
    "docker-compose.base.yml",
    "docker-compose.beta.yml",
    "docker-compose.profile.conformance-images.yml",
)


def render(tmp_path: Path, files: tuple[str, ...], settings: dict[str, str]) -> dict:
    renderer = os.environ.get("MARTY_COMPOSE_RENDERER")
    if renderer:
        command = [renderer]
    else:
        docker = shutil.which("docker")
        if docker is None or subprocess.run(
            [docker, "compose", "version"], capture_output=True, check=False, timeout=10
        ).returncode:
            pytest.skip("Docker Compose is unavailable")
        command = [docker, "compose"]

    required = set()
    inputs = (*files, "docker-compose.profile.issuance-native.yml")
    if "docker-compose.beta.yml" in files:
        # The beta native issuance service extends a separate service file.
        # Compose interpolates it as well as the explicitly supplied overlays.
        inputs += ("docker-compose.service.issuance-native.yml",)
    for name in inputs:
        required.update(re.findall(r"\$\{([A-Z][A-Z0-9_]*):\?", (ROOT / name).read_text(encoding="utf-8")))
    environment = os.environ.copy()
    for key in ("PUBLIC_API_URL", "PUBLIC_DOMAIN", "GATEWAY_HOST_PORT"):
        environment.pop(key, None)
    environment["COMPOSE_DISABLE_ENV_FILE"] = "1"
    for name in required:
        if name.endswith("_FILE"):
            source = tmp_path / name.lower()
            if name in {
                "OPENBAO_TLS_CA_CERT_FILE", "MARTY_WORKLOAD_IDENTITY_CA_CERT_FILE",
                "KEYCLOAK_MASTER_RS256_CERT_FILE", "KEYCLOAK_11ID_RS256_CERT_FILE",
            }:
                source.write_text(
                    "-----BEGIN CERTIFICATE-----\ncHVibGlj\n-----END CERTIFICATE-----\n"
                )
            else:
                source.write_text(f"synthetic-scoped-{name}-token-value")
            environment[name] = str(source)
        elif name == "KEYCLOAK_KMS_IMAGE_DIGEST":
            environment[name] = "sha256:" + "a" * 64
        elif name == "KEYCLOAK_KMS_ADDR" or name.endswith("_TLS_KMS_ADDR"):
            environment[name] = "https://openbao:8200"
        elif name == "KEYCLOAK_KMS_KEY_VERSION" or name.endswith("_TLS_KMS_KEY_VERSION"):
            environment[name] = "1"
        else:
            environment[name] = "synthetic-required-value"
    environment["MARTY_OPENBAO_DIDCOMM_IMAGE"] = (
        "example.invalid/openbao@sha256:" + "b" * 64
    )
    environment.update(settings)
    for name in files:
        command.extend(("--file", str(ROOT / name)))
    command.extend(("config", "--format", "json"))
    result = subprocess.run(
        command, cwd=ROOT, env=environment, capture_output=True, text=True,
        check=False, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_conformance_compose_keeps_keycloak_in_remote_custody(tmp_path: Path) -> None:
    origin = "https://gateway.example.test"
    validate_model(render(tmp_path, FILES, {
        "PUBLIC_API_URL": origin,
        "PUBLIC_DOMAIN": "gateway.example.test",
        "CORS_ORIGINS": origin,
    }), check_files=True)


@pytest.mark.parametrize(("profile", "settings", "origin"), [
    (None, {}, "http://localhost:8000"),
    (None, {"GATEWAY_HOST_PORT": "38107"}, "http://localhost:38107"),
    ("docker-compose.profile.tunnel.yml", {"PUBLIC_DOMAIN": "login.example.test"},
     "https://login.example.test"),
    ("docker-compose.profile.tunnel.yml", {"PUBLIC_DOMAIN": "site.example.test",
     "PUBLIC_API_URL": "https://gateway.example.test"}, "https://gateway.example.test"),
    ("docker-compose.worktree-dev.yml", {}, "http://127.0.0.1:28000"),
])
def test_wallet_and_browser_use_gateway_origin(tmp_path, profile, settings, origin):
    files = ("docker-compose.base.yml",)
    if profile == "docker-compose.worktree-dev.yml":
        files += ("docker-compose.profile.dev.yml", profile)
        settings = worktree_stack.environment(tmp_path, "marty-wt-test", 28000)
    elif profile:
        files += (profile,)
    services = render(tmp_path, files, {
        **settings, "KEYCLOAK_REALM": "campus", "KC_HOSTNAME": "backend.invalid",
        "OIDC_ISSUER_URL_EXTERNAL": "http://localhost:8180/realms/stale",
    })["services"]
    gateway = services["gateway"]["environment"]
    assert gateway["PUBLIC_API_URL"] == origin
    assert gateway["GATEWAY_KEYCLOAK_PUBLIC_REALM"] == "campus"
    assert gateway["KEYCLOAK_PUBLIC_SERVICE_URL"] == "http://keycloak:8080"
    assert services["keycloak"]["environment"]["KC_HOSTNAME"] == origin
    assert services["auth"]["environment"]["OIDC_EXTERNAL_ISSUER_URL"] == f"{origin}/realms/campus"
    assert services["flow"]["environment"]["PUBLIC_BASE_URL"] == origin
    if profile == "docker-compose.profile.tunnel.yml":
        assert gateway["ISSUER_BASE_URL"] == origin
    if profile:
        for owner in ("keycloak", "auth", "flow", "verification", "presentation-policy"):
            assert not services[owner].get("ports"), owner
