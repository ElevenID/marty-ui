"""Contract checks for loopback-registry Auth preview image locks."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_auth_preview_image_lock as preview  # noqa: E402


@pytest.fixture
def inputs(tmp_path):
    root = tmp_path.resolve()
    override = {
        "auth": "services", "flow": "services", "organization": "services", "event-stream": "services",
        "gateway": "services", "issuance": "services", "issuance-migrations": "services",
        "db-migrate": "db-migrate", "kms-initialize": "db-migrate", "ui": "ui-selfhost",
    }
    modeled = {name: {"image": f"ghcr.io/elevenid/marty-ui/{role}:1.2.3"}
               for name, role in override.items()}
    version = {"schema": "marty.stack-lock/v1", "release": "marty-ui@1.2.3"}
    external = {"postgres": "docker.io/library/postgres@sha256:" + "a" * 64}
    registry = "localhost:5000"
    for name in ("keycloak", "keycloak-configurator"):
        modeled[name] = {"image": f"{registry}/marty-auth-preview/keycloak@sha256:" + "4" * 64}
    modeled["postgres"] = {"image": "postgres:15-alpine"}
    source_files = {
        "release/stack-lock.json": version,
        "docker-compose.selfhost.prod.yml": {"services": modeled},
        "docker-compose.selfhost.bundle.override.yml": {
            "services": {name: modeled[name] for name in override},
        },
        "docker-compose.selfhost.openbao.yml": {"services": {}},
    }
    for name, value in source_files.items():
        path = root / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")

    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

    git("init", "-q")
    git("add", ".")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@localhost", "commit", "-qm", "preview")
    revision = git("rev-parse", "HEAD")
    images = {role: f"{registry}/marty-auth-preview/{role}@sha256:" + str(index) * 64
              for index, role in enumerate(preview.ROLES.values(), 1)}
    images["openbao-didcomm"] = "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm@sha256:" + "c" * 64

    def inspect(ref):
        return {"Os": "linux", "Architecture": "amd64", "RepoDigests": [ref],
                "Config": {"Labels": {"org.opencontainers.image.revision": revision},
                           "Env": ["MARTY_UI_SHA=" + revision]}}

    return dict(source=root, revision=revision, registry=registry, model={"services": modeled},
                images=images, external=external, inspect_image=inspect)


def test_preview_lock_binds_complete_local_image_roster(inputs):
    lock = preview.build_lock(**inputs)
    assert lock["release"] == "marty-ui@1.2.3"
    assert set(lock["services"]) == set(inputs["model"]["services"])
    assert lock["services"]["auth"] == inputs["images"]["services"]
    assert lock["services"]["kms-initialize"] == inputs["images"]["migrations"]
    assert lock["services"]["keycloak-configurator"] == inputs["images"]["keycloak"]
    assert lock["services"]["postgres"] == inputs["external"]["postgres"]
    assert lock["openbao_didcomm_image"] == inputs["images"]["openbao-didcomm"]


@pytest.mark.parametrize("fault", ["different-sha", "different-config", "wrong-platform", "wrong-digest"])
def test_preview_lock_rejects_mismatched_local_image(inputs, fault):
    inspect = inputs["inspect_image"]

    def incorrect(ref):
        record = inspect(ref)
        if ref == inputs["images"]["services"]:
            if fault == "different-sha":
                record["Config"]["Labels"]["org.opencontainers.image.revision"] = "0" * 40
            elif fault == "different-config":
                record["Config"]["Env"] = ["MARTY_UI_SHA=" + "0" * 40]
            elif fault == "wrong-platform":
                record["Architecture"] = "arm64"
            else:
                record["RepoDigests"] = []
        return record

    inputs["inspect_image"] = incorrect
    with pytest.raises((ValueError, RuntimeError)):
        preview.build_lock(**inputs)


@pytest.mark.parametrize("fault", ["nonlocal-registry", "different-registry", "external-repo", "dirty-source"])
def test_preview_lock_refuses_unowned_inputs(inputs, fault):
    if fault == "nonlocal-registry":
        inputs["registry"] = "registry.example:5000"
    elif fault == "different-registry":
        inputs["images"]["services"] = inputs["images"]["services"].replace("localhost:5000", "localhost:5001")
    elif fault == "external-repo":
        inputs["external"]["postgres"] = inputs["external"]["postgres"].replace("postgres", "redis")
    else:
        (inputs["source"] / "different-file").touch()
    with pytest.raises((ValueError, RuntimeError)):
        preview.build_lock(**inputs)
