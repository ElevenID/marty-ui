from __future__ import annotations

import re
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from packages.catalog_test_support import CatalogView


REPO_ROOT = Path(__file__).resolve().parents[1]
K8S_DIR = REPO_ROOT / "k8s" / "oracle"
MUTABLE_IMAGE_PATTERN = re.compile(
    r"image:\s+.*(?::latest|:-latest|:prod|:-prod|:main|:-main|:dev|:-dev)(?:\s|$|[}@])"
)
MUTABLE_TAG_ASSIGNMENT_PATTERN = re.compile(
    r"^(?:SELFHOST_IMAGE_TAG|IMAGE_TAG)=(?:latest|prod|main|dev)$",
    re.MULTILINE,
)
K8S_DEPLOYMENT_PATTERN = re.compile(
    r"^kind: Deployment\nmetadata:\n  name: (?P<name>[\w-]+)\n(?P<body>.*?)(?=^---|\Z)",
    re.MULTILINE | re.DOTALL,
)


def k8s_deployment_blocks(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    return {
        match.group("name"): match.group(0)
        for match in K8S_DEPLOYMENT_PATTERN.finditer(text)
    }


def test_kubernetes_manifests_do_not_use_mutable_image_tags():
    violations: list[str] = []
    for path in sorted(K8S_DIR.glob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        for pattern in (MUTABLE_IMAGE_PATTERN, MUTABLE_TAG_ASSIGNMENT_PATTERN):
            for match in pattern.finditer(text):
                line_no = text[: match.start()].count("\n") + 1
                violations.append(
                    f"{path.relative_to(REPO_ROOT)}:{line_no}: {match.group(0)}"
                )

    assert violations == []


def test_kubernetes_ui_uses_selfhost_image_variant():
    text = (K8S_DIR / "08-ui.yaml").read_text(encoding="utf-8")

    assert "${OCIR_REGISTRY}/marty-ui/ui-selfhost:${IMAGE_TAG}" in text
    assert "${OCIR_REGISTRY}/marty-ui/ui:${IMAGE_TAG}" not in text


def test_kubernetes_cloudflared_uses_release_wrapper_image():
    text = (K8S_DIR / "09-cloudflared.yaml").read_text(encoding="utf-8")

    assert "cloudflare/cloudflared:latest" not in text
    assert "${OCIR_REGISTRY}/marty-ui/cloudflared-wrapper:${IMAGE_TAG}" in text
    assert "imagePullSecrets:" in text


def test_kubernetes_app_deployments_have_no_commerce_license_gate():
    blocks = k8s_deployment_blocks(K8S_DIR / "07-microservices.yaml")

    assert blocks
    for name, block in blocks.items():
        assert "LICENSE_PUBLIC_KEY" not in block
        assert "LICENSE_KEY" not in block
        assert "envFrom:" in block, name
        assert "name: marty-config" in block, name


def test_kubernetes_update_script_updates_selfhost_image_variants():
    text = (REPO_ROOT / "scripts" / "deploy-kubernetes.sh").read_text(encoding="utf-8")

    assert "ui=${IMAGE_REGISTRY}/marty-ui/ui-selfhost:${IMAGE_TAG}" in text
    assert (
        "cloudflared=${IMAGE_REGISTRY}/marty-ui/cloudflared-wrapper:${IMAGE_TAG}"
        in text
    )
    assert 'services --group "$1" --field k8s_deployment' in text
    assert 'app_services="$(catalog_services app)"' in text
    assert 'done <<< "$app_services"' in text
    assert (
        'deployment/"${svc}" "${svc}=${IMAGE_REGISTRY}/marty-ui/${svc}:${IMAGE_TAG}"'
        in text
    )
    assert '[[ -z "$svc" || "$svc" == "issuance" ]] && continue' in text
    assert (
        "canvas-sync-worker=${IMAGE_REGISTRY}/marty-ui/issuance:${IMAGE_TAG}"
        not in text
    )
    assert "IMAGE_TAG=v1.1" not in text


@pytest.mark.parametrize("failure", ["exit", "empty"])
def test_registry_builder_rejects_catalog_failure_before_docker(tmp_path, failure):
    if os.name == "nt":
        git = shutil.which("git")
        assert git
        bash = str(Path(git).resolve().parents[1] / "bin/bash.exe")
    else:
        bash = shutil.which("bash")
    assert bash
    source_sha = subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"], text=True,
    ).strip()
    binary = tmp_path / "marty-deploy"
    service_result = "exit 97" if failure == "exit" else "exit 0"
    binary.write_bytes(
        ("#!/bin/sh\n"
         "if [ \"$1\" = --build-identity ]; then\n"
         f"  printf '%s\\n' '{source_sha}:v1.1.246'\n"
         "elif [ \"$3\" = validate ]; then\n"
         "  printf 'catalog valid\\n'\n"
         "elif [ \"$3\" = services ]; then\n"
         f"  {service_result}\n"
         "else\n"
         "  exit 98\n"
         "fi\n").encode()
    )
    binary.chmod(0o755)
    release_version_double = tmp_path / "release-version-double"
    release_version_double.write_bytes(b"#!/bin/sh\nprintf 'v1.1.246\\n'\n")
    release_version_double.chmod(0o755)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_bytes(b'#!/bin/sh\nprintf "DOCKER:%s\\n" "$1" >> "$DOCKER_CALLS"\nexit 99\n')
    docker.chmod(0o755)
    calls = tmp_path / "docker-calls.log"
    env = {
        **os.environ,
        "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
        "PYTHON_BIN": str(release_version_double),
        "IMAGE_REGISTRY": "synthetic.invalid/owned",
        "MARTY_DEPLOY_BIN": str(binary),
        "MARTY_DEPLOY_BIN_SHA256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "MARTY_DEPLOY_SOURCE_SHA": source_sha,
        "MARTY_DEPLOY_RELEASE_TAG": "v1.1.246",
        "MARTY_API_CORE_VERSION": "0.1.0",
        "MARTY_API_CORE_URI": "synthetic-api-core.tgz",
        "MARTY_API_CORE_DIGEST": "sha256:" + "a" * 64,
        "DOCKER_CALLS": str(calls),
    }
    env.pop("MARTY_UI_SHA", None)
    for value in ("MARTY_BLOG_VERSION", "MARTY_BLOG_URI", "MARTY_BLOG_DIGEST"):
        env.pop(value, None)
    result = subprocess.run(
        [bash, str(REPO_ROOT / "scripts/build-push-registry.sh")],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0
    assert "Deployment catalog" in result.stdout + result.stderr
    assert not calls.exists()


def test_kubernetes_platform_service_uses_catalog_native_per_service_image():
    catalog = CatalogView.load(REPO_ROOT)
    worker = "notification"
    assert worker in catalog.services_for_group("app")
    assert catalog.service_field(worker, "k8s_deployment") == worker
    assert catalog.service_field(worker, "image_name") == worker
    assert catalog.service_field(worker, "dockerfile") == "services/Dockerfile"
    assert catalog.service_field(worker, "service_name_env") == "notification"
    block = k8s_deployment_blocks(K8S_DIR / "07-microservices.yaml")[worker]
    assert f"image: ${{OCIR_REGISTRY}}/marty-ui/{worker}:${{IMAGE_TAG}}" in block
    assert "canvas-sync-worker" not in catalog.services_for_group("app")
    assert "canvas-sync-worker" not in k8s_deployment_blocks(K8S_DIR / "07-microservices.yaml")
    assert "image: ${MARTY_ISSUANCE_IMAGE}" not in block
    assert "/marty-ui/issuance:${IMAGE_TAG}" not in block


def test_kubernetes_rust_issuance_and_migration_keep_the_same_pin():
    api = k8s_deployment_blocks(K8S_DIR / "07-microservices.yaml")["issuance"]
    migration = (K8S_DIR / "06a-issuance-migrations.yaml").read_text(encoding="utf-8")
    for block in (api, migration):
        assert "image: ${MARTY_ISSUANCE_IMAGE}" in block
        assert "/marty-ui/issuance:${IMAGE_TAG}" not in block
        assert "/marty-ui/canvas-sync-worker:${IMAGE_TAG}" not in block
    catalog = CatalogView.load(REPO_ROOT)
    assert (
        catalog.service_field("issuance", "artifact_role")
        == "marty-ui-services"
    )
    assert (
        catalog.service_field("issuance-migrations", "artifact_role")
        == "marty-ui-services"
    )


def test_registry_build_script_publishes_selfhost_image_variants():
    text = (REPO_ROOT / "scripts" / "build-push-registry.sh").read_text(
        encoding="utf-8"
    )

    assert '"ui-selfhost"' in text
    assert "--build-arg UI_VARIANT=selfhost" in text
    assert '"cloudflared-wrapper"' in text


UI_PRODUCTION_COMMERCE_METADATA = (
    '      bun -e \'const p="dist-final/marty-ui-release.json"; '
    'const m=await Bun.file(p).json(); m.production_pages="full"; '
    'm.commerce_extension={repository:"ElevenID/marty-'
    'subscriptions",source_sha:process.env.MARTY_COMMERCE_SOURCE_SHA}; '
    'await Bun.write(p,JSON.stringify(m)+"\\n");\'; \\'
)


def _assert_ui_frozen_release_dependencies(
    dockerfile: str, registry_build_script: str, installer: str
) -> None:
    builder = dockerfile.split(" AS builder\n", maxsplit=1)[1]
    dependency_layer, build_layer = builder.split("RUN sh ./scripts/install-release-dependencies.sh", maxsplit=1)
    assert re.findall(r"^ARG ([A-Z_]+)", dependency_layer, re.MULTILINE) == [
        "MARTY_API_CORE_VERSION",
        "MARTY_API_CORE_URI",
        "MARTY_API_CORE_DIGEST",
    ]
    assert "MARTY_PRODUCTION_PAGES" not in installer
    assert '[ "$MARTY_PRODUCTION_PAGES" = public ] || [ "$MARTY_PRODUCTION_PAGES" = full ]' in build_layer
    assert "MARTY_API_CORE_DIGEST#sha256:" in installer
    assert "bun install --frozen-lockfile --linker=hoisted --no-env-file" in installer
    assert "Release SDK differs from the frozen application dependency" in installer
    assert "cp profiles/application/package.json profiles/application/bun.lock ./" in installer
    assert "MARTY_BLOG" not in installer
    assert "bun pm pkg set" not in installer
    assert "patch-prerenderer-ts-deepmerge.cjs" not in dockerfile
    assert "COPY ui/package.json ui/bun.lock ./" not in dockerfile
    lines = dockerfile.splitlines()
    assert lines.count(UI_PRODUCTION_COMMERCE_METADATA) == 1, (
        "expected exactly one reviewed commerce metadata statement"
    )
    remaining = "\n".join(
        line for line in lines if line != UI_PRODUCTION_COMMERCE_METADATA
    )
    for marker in ("marty-" "subscriptions", "@marty/" "subscriptions"):
        assert marker not in remaining, "private commerce dependency outside metadata"
        assert marker not in registry_build_script, "private commerce dependency in public builder"
        assert marker not in installer, "private commerce dependency in the dependency installer"
    assert "COPY ../" not in dockerfile
    assert "--build-context" not in registry_build_script
    assert "MARTY_API_CORE_URI" in registry_build_script
    assert "MARTY_API_CORE_DIGEST" in registry_build_script
    assert "MARTY_BLOG" not in registry_build_script
    assert registry_build_script.count("--build-arg MARTY_PRODUCTION_PAGES=public") == 2


def test_ui_docker_builds_use_only_verified_frozen_application_dependencies():
    dockerfile = (REPO_ROOT / "docker" / "ui.Dockerfile").read_text(encoding="utf-8")
    registry_build_script = (
        REPO_ROOT / "scripts" / "build-push-registry.sh"
    ).read_text(encoding="utf-8")

    installer = (REPO_ROOT / "scripts/ci/install-release-ui-dependencies.sh").read_text(encoding="utf-8")
    _assert_ui_frozen_release_dependencies(dockerfile, registry_build_script, installer)


def test_stable_selfhost_image_jobs_use_only_the_application_dependency_profile():
    jobs = yaml.safe_load((REPO_ROOT / ".github/workflows/cd.yml").read_text(encoding="utf-8"))["jobs"]
    assert not any(key.startswith("blog_") for key in jobs["validate-stack"]["outputs"])
    for job_name, step_id in (("build-ui", "build"), ("build-selfhost-lock-roles", "ui")):
        step = next(step for step in jobs[job_name]["steps"] if step.get("id") == step_id)
        data = step["with"]
        assert data["target"] == "selfhost"
        args = dict(line.split("=", maxsplit=1) for line in data["build-args"].splitlines())
        assert args["MARTY_PRODUCTION_PAGES"] == "public"
        assert all(key in args for key in ("MARTY_API_CORE_VERSION", "MARTY_API_CORE_URI", "MARTY_API_CORE_DIGEST"))
        assert not any(key.startswith("MARTY_BLOG_") for key in args)


@pytest.mark.parametrize("mutation", ["checkout", "package", "installer", "extend", "repeat"])
def test_ui_metadata_exception_does_not_allow_private_source_dependencies(mutation):
    dockerfile = (REPO_ROOT / "docker" / "ui.Dockerfile").read_text(encoding="utf-8")
    registry_build_script = (
        REPO_ROOT / "scripts" / "build-push-registry.sh"
    ).read_text(encoding="utf-8")
    installer = (REPO_ROOT / "scripts/ci/install-release-ui-dependencies.sh").read_text(encoding="utf-8")
    if mutation == "checkout":
        dockerfile += "\nRUN git clone https://github.com/ElevenID/marty-" "subscriptions\n"
    elif mutation == "package":
        dockerfile += "\nRUN bun add @marty/" "subscriptions\n"
    elif mutation == "installer":
        installer += "\ngit clone https://github.com/ElevenID/marty-" "subscriptions\n"
    elif mutation == "extend":
        dockerfile = dockerfile.replace(
            UI_PRODUCTION_COMMERCE_METADATA,
            UI_PRODUCTION_COMMERCE_METADATA + " fetch_private_source()",
            1,
        )
    else:
        dockerfile += "\n" + UI_PRODUCTION_COMMERCE_METADATA + "\n"

    with pytest.raises(AssertionError, match="commerce"):
        _assert_ui_frozen_release_dependencies(dockerfile, registry_build_script, installer)
