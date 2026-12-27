"""Render the real chart to protect installation and image/Secret boundaries.

Requires Helm 3 on PATH, or MARTY_HELM_BIN. Synthetic digests are test inputs,
not installable release artifacts; the release projection verifies provenance.
"""

from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy" / "helm" / "marty"
HELM = shutil.which(os.environ.get("MARTY_HELM_BIN", "helm"))
pytestmark = pytest.mark.skipif(HELM is None, reason="Helm 3 is required to render this chart")
RETIRED_CREDENTIAL_LOGIN_SETTINGS = (
    "CREDENTIAL_LOGIN_MODE", "CREDENTIAL_LOGIN_POLICY_ID",
    "CREDENTIAL_LOGIN_TRUST_PROFILE_ID", "CREDENTIAL_LOGIN_TRUST_FRAMEWORK_ID",
    "CREDENTIAL_LOGIN_ISSUER_DID", "CREDENTIAL_LOGIN_REQUIRE_EXISTING_KEYCLOAK_USER",
    "CREDENTIAL_LOGIN_CREATE_USERS",
)


class UniqueLoader(yaml.SafeLoader):
    """Kubernetes YAML must not silently overwrite a duplicate mapping key."""


def unique_mapping(loader: UniqueLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        assert key not in result, f"duplicate YAML key: {key}"
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def installation_values() -> dict:
    return {
        "images": {
            role: f"ghcr.io/elevenid/marty-ui-oss/{repository}@sha256:{letter * 64}"
            for role, repository, letter in (
                ("services", "services", "a"),
                ("ui", "ui-selfhost", "b"),
                ("migrations", "migrations", "c"),
                ("keycloak", "keycloak", "d"),
            )
        },
        "postgres": {"image": f"docker.io/library/postgres@sha256:{'e' * 64}"},
        "redis": {"image": f"docker.io/library/redis@sha256:{'f' * 64}"},
        "publicHost": "marty.example.test",
        "organization": {"adminEmail": "operator@elevenid.test"},
        "ingress": {"tlsSecretName": "customer-edge-tls"},
        "imagePullSecrets": [{"name": "customer-registry"}],
    }


def helm_command(values_file: Path, command: str = "template") -> list[str]:
    assert HELM
    base = [HELM, command]
    if command == "template":
        base += ["marty-test", str(CHART), "--namespace", "isolated-install"]
    else:
        base += ["--strict", str(CHART)]
    return base + ["-f", str(CHART / "values-k3s-dev.yaml"), "-f", str(values_file)]


def render(tmp_path: Path, values: dict | None = None) -> list[dict]:
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values or installation_values()), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True, check=True)
    return [doc for doc in yaml.load_all(result.stdout, Loader=UniqueLoader) if doc]


@pytest.fixture(scope="module")
def rendered(tmp_path_factory: pytest.TempPathFactory) -> list[dict]:
    return render(tmp_path_factory.mktemp("marty-helm"))


def resources(documents: list[dict], kind: str) -> dict[str, dict]:
    return {doc["metadata"]["name"]: doc for doc in documents if doc["kind"] == kind}


def pod_specs(documents: list[dict]):
    for doc in documents:
        if doc["kind"] in {"Deployment", "StatefulSet", "Job"}:
            yield doc, doc["spec"]["template"]["spec"]


def walk(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk(child)


def test_chart_lints_with_verified_image_shapes(tmp_path: Path) -> None:
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(installation_values()), encoding="utf-8")
    result = subprocess.run(helm_command(values_file, "lint"), capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_development_preflight_matches_rendered_native_readiness_services(rendered: list[dict]) -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    import check_kubernetes_dev_resume as preflight

    configured = [doc["data"]["GATEWAY_REQUIRED_READY_SERVICES"]
                  for doc in resources(rendered, "ConfigMap").values()
                  if "GATEWAY_REQUIRED_READY_SERVICES" in doc.get("data", {})]
    assert len(configured) == 1
    names = configured[0].split(",")
    assert len(names) == len(set(names)) == 9
    assert set(names) == {"auth", "organizations", "credential-templates", "trust-profiles",
                          "presentation-policies", "deployment-profiles", "signing-keys", "flows", "issuance-native"}
    assert preflight.CORE_READY_SERVICES == set(names)
    response = {"service": "api-gateway", "status": "ready", "services": {
        name: {"status": "healthy"} for name in names}}
    assert preflight.readiness_contract(200, "application/json", json.dumps(response).encode()) == {"healthyServices": 9}
    response["services"]["issuance-native"]["status"] = "unhealthy"
    with pytest.raises(preflight.CheckError, match="unhealthy"):
        preflight.readiness_contract(200, "application/json", json.dumps(response).encode())


def test_default_tls_store_removes_namespace_copy_without_disabling_https(tmp_path: Path) -> None:
    values = installation_values()
    values["publicHost"] = "192.0.2.20"
    values["ingress"] = {"useDefaultCertificate": True, "tlsSecretName": ""}
    docs = render(tmp_path, values)
    ingress = resources(docs, "Ingress")["marty"]
    assert ingress["spec"]["ingressClassName"] == "traefik"
    assert ingress["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.tls"] == "true"
    assert "tls" not in ingress["spec"]
    assert "host" not in ingress["spec"]["rules"][0]
    assert not resources(docs, "Secret")
    assert not resources(docs, "Certificate")
    assert not resources(docs, "TLSStore")


def test_default_tls_store_adds_explicit_tls_annotation(tmp_path: Path) -> None:
    values = installation_values()
    values["ingress"] = {
        "useDefaultCertificate": True, "tlsSecretName": "", "className": "traefik",
        "annotations": {"example.test/operator-note": "shared public certificate owner"},
    }
    values_file = tmp_path / "no-tls-annotation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    # Do not load the K3s overlay, which already supplies router.tls=true.
    result = subprocess.run([HELM, "template", "marty-test", str(CHART), "--namespace", "isolated-install",
                             "-f", str(values_file)], capture_output=True, text=True, check=True)
    docs = [doc for doc in yaml.load_all(result.stdout, Loader=UniqueLoader) if doc]
    ingress = resources(docs, "Ingress")["marty"]
    assert ingress["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.tls"] == "true"
    assert ingress["metadata"]["annotations"]["example.test/operator-note"] == "shared public certificate owner"
    assert ingress["spec"]["rules"][0]["host"] == "marty.example.test"


def test_existing_secret_ingress_remains_the_default(rendered: list[dict]) -> None:
    ingress = resources(rendered, "Ingress")["marty"]
    assert ingress["spec"]["tls"] == [{"secretName": "customer-edge-tls", "hosts": ["marty.example.test"]}]


def test_resume_preflight_discovers_real_chart_public_leaf_projections(rendered: list[dict]) -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    from check_kubernetes_dev_resume import public_cert_targets
    workloads = [doc for doc in rendered if doc["kind"] in {"Deployment", "StatefulSet"}]
    targets = public_cert_targets(workloads)
    assert len(targets) == 19  # 16 workload leaves, two Keycloak signing leaves, Redis.
    assert targets[("gateway-auth-tls", "tls.crt")] == ["gateway"]
    assert targets[("keycloak-kms", "keycloak-11id-rs256.crt")] == ["keycloak"]
    assert targets[("marty-redis-tls", "tls.crt")] == ["redis"]
    assert not any("token" in field for _, field in targets)


@pytest.mark.parametrize("override", [
    {"tlsSecretName": "stale-copy"},
    {"className": "nginx"},
    {"annotations": {"kubernetes.io/ingress.class": "nginx"}},
    {"annotations": {"traefik.ingress.kubernetes.io/router.tls": "false"}},
    {"annotations": {"traefik.ingress.kubernetes.io/router.tls.certresolver": "other-owner"}},
    {"annotations": {"traefik.ingress.kubernetes.io/router.tls.domains.0.main": "example.test"}},
    {"annotations": {"cert-manager.io/issuer": "other-owner"}},
    {"annotations": {"acme.cert-manager.io/http01-edit-in-place": "true"}},
    {"annotations": {"kubernetes.io/tls-acme": "true"}},
])
def test_default_tls_store_rejects_conflicting_ownership(tmp_path: Path, override: dict) -> None:
    values = installation_values()
    values["ingress"] = {"useDefaultCertificate": True, "tlsSecretName": "", **override}
    values_file = tmp_path / "conflict.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "ingress" in result.stderr


def test_default_tls_store_rejects_plaintext_origin(tmp_path: Path) -> None:
    values = installation_values()
    values["ingress"] = {"useDefaultCertificate": True, "tlsSecretName": ""}
    values["publicOrigin"] = "http://marty.example.test"
    values_file = tmp_path / "plaintext.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "publicOrigin" in result.stderr


def test_portable_namespace_and_complete_config_references(rendered: list[dict]) -> None:
    identities = [(doc["kind"], doc["metadata"]["name"]) for doc in rendered]
    assert len(identities) == len(set(identities))
    assert all(doc["metadata"]["namespace"] == "isolated-install" for doc in rendered)
    assert not resources(rendered, "Namespace")
    config_maps = resources(rendered, "ConfigMap")
    for obj in walk(rendered):
        if "configMapKeyRef" in obj:
            ref = obj["configMapKeyRef"]
            assert ref["key"] in config_maps[ref["name"]]["data"]
    config = config_maps["marty-config"]["data"]
    assert config["ISSUANCE_SERVICE_URL"] == "http://issuance-native:8005"
    assert config["GRPC_INSECURE_ALLOWED"] == "false"
    assert config["CREDENTIAL_LOGIN_APPLICATION_ID"] == "credential-login"
    assert config["CREDENTIAL_LOGIN_ORGANIZATION_ID"] == config["MARTY_ORG_ID"]
    assert not set(RETIRED_CREDENTIAL_LOGIN_SETTINGS).intersection(config)
    assert "marty-prod.svc" not in json.dumps(rendered)
    for _, pod in pod_specs(rendered):
        assert pod["imagePullSecrets"] == [{"name": "customer-registry"}]
        assert pod["automountServiceAccountToken"] is False
        for container in pod.get("containers", []) + pod.get("initContainers", []):
            names = [env["name"] for env in container.get("env", [])]
            assert len(names) == len(set(names)), container["name"]
            assert not set(RETIRED_CREDENTIAL_LOGIN_SETTINGS).intersection(names)


def test_one_native_owner_and_commands_exist_in_published_images(rendered: list[dict]) -> None:
    deployments = resources(rendered, "Deployment")
    assert "issuance-native" in deployments and "signing-keys" in deployments
    assert "issuance" not in deployments
    assert "rabbitmq" not in resources(rendered, "StatefulSet")
    assert "cloudflared" not in deployments
    source = (ROOT / "services" / "entrypoint.sh").read_text(encoding="utf-8")
    available_roles = set(re.findall(r'MODULE_NAME" = "([a-z_]+)"', source))
    values = installation_values()
    valid_images = set(values["images"].values()) | {
        values["postgres"]["image"], values["redis"]["image"]
    }
    for doc, pod in pod_specs(rendered):
        for container in pod.get("containers", []) + pod.get("initContainers", []):
            assert container["image"] in valid_images
        if doc["kind"] == "Deployment" and doc["metadata"]["name"] not in {"keycloak", "ui"}:
            container = pod["containers"][0]
            assert container["image"] == values["images"]["services"]
            assert container["command"] == ["/app/services/entrypoint.sh"]
            env = {entry["name"]: entry for entry in container["env"]}
            assert env["SERVICE_NAME"]["value"] in available_roles
            if "DATABASE_URL" in env:
                assert env["DATABASE_URL"]["valueFrom"]["secretKeyRef"]["key"] == "DATABASE_SYNC_URL"
    assert "https://issuance:" not in json.dumps(rendered)


def test_existing_secret_renames_cover_env_and_volumes(tmp_path: Path) -> None:
    values = installation_values()
    defaults = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
    values["existingSecrets"] = {
        name: f"owned-{name}" for name in defaults["existingSecrets"]
    }
    rendered = render(tmp_path, values)
    permitted_names = set(values["existingSecrets"].values())
    catalog = json.loads((ROOT / "deploy-config/catalog/kubernetes-secrets.json").read_text())
    keys = {item["name"]: set(item["fields"]) for item in catalog["secrets"]}
    keys.update({
        "marty-redis-tls": {"tls.crt", "tls.key", "ca.crt"},
        "marty-operator": {"password"},
    })
    for obj in walk(rendered):
        if "secretKeyRef" in obj:
            ref = obj["secretKeyRef"]
            assert ref["name"] in permitted_names
            assert ref.get("optional") or ref["key"] in keys[ref["name"].removeprefix("owned-")]
        if "secret" in obj and isinstance(obj["secret"], dict) and "secretName" in obj["secret"]:
            ref = obj["secret"]
            assert ref["secretName"] in permitted_names
            expected_keys = keys[ref["secretName"].removeprefix("owned-")]
            assert all(item["key"] in expected_keys for item in ref.get("items", []))
    assert not resources(rendered, "Secret")


def private_config_keys() -> set[str]:
    """Mirror the source contract, not a broad suffix guess such as *_KEY."""
    catalog = json.loads((ROOT / "deploy-config/catalog/secrets.json").read_text())
    private = {
        item["env"] for item in catalog["secrets"].values()
        if item.get("env") and item.get("no_log")
    }
    # Some integrations intentionally expose only a file input in the source
    # catalog. Their scalar runtime alias is still private when supplied in
    # config, including when env and file_env use different base names.
    private.update(
        item["file_env"].removesuffix("_FILE")
        for item in catalog["secrets"].values()
        if item.get("no_log") and item.get("file_env", "").endswith("_FILE")
    )
    kubernetes = json.loads((ROOT / "deploy-config/catalog/kubernetes-secrets.json").read_text())
    private.update(kubernetes["required"])
    for secret in kubernetes["secrets"]:
        for name, item in secret["fields"].items():
            if re.fullmatch(r"[A-Z][A-Z0-9_]*", name) and (
                item.get("env") in private
                or set(re.findall(r"\{([A-Z][A-Z0-9_]*)\}", item.get("template", ""))) & private
            ):
                private.add(name)
    # These runtime aliases and private loader inputs are outside the source
    # credential-store names. Verification's registry holds client API-key
    # hashes and is deliberately redacted by the runtime.
    private.update({
        "BAO_TOKEN", "KC_DB_PASSWORD", "KC_BOOTSTRAP_ADMIN_PASSWORD",
        "MARTY_ORG_ADMIN_PASSWORD", "KEYCLOAK_SMTP_PASSWORD",
        "OIDC_CLIENT_SECRET", "VERIFICATION_GOVERNANCE_JSON",
        # Native feature URLs are still private if supplied to the shared loader.
        "ISSUANCE_EXTERNAL_ASSOCIATION_DATABASE_URL",
        "ISSUANCE_EXTERNAL_OBSERVATION_DATABASE_URL",
    })
    workloads = yaml.safe_load((CHART / "files/workloads.yaml").read_text())
    for workload in workloads.values():
        for env in workload.get("env", []):
            reference = env.get("valueFrom", {}).get("secretKeyRef", {})
            if reference.get("key") in private:
                private.add(env["name"])
    return private


def test_private_configuration_key_contract_tracks_the_source_catalog() -> None:
    packaged = yaml.safe_load((CHART / "files/private-config-keys.yaml").read_text())
    assert packaged == sorted(private_config_keys())


def test_shared_loader_private_inputs_cannot_fall_outside_the_config_guard() -> None:
    catalog = json.loads((ROOT / "deploy-config/catalog/secrets.json").read_text())
    public = {
        item["env"] for item in catalog["secrets"].values()
        if item.get("env") and item.get("no_log") is False
    }
    loader = (ROOT / "scripts/load-secrets-env.sh").read_text()
    loaded = set(re.findall(r"^\s*load_secret_var ([A-Z][A-Z0-9_]*)\s*$", loader, re.MULTILINE))
    packaged = set(yaml.safe_load((CHART / "files/private-config-keys.yaml").read_text()))
    assert loaded - public <= packaged
    assert not public & packaged


def test_every_rendered_private_secret_alias_is_guarded(rendered: list[dict]) -> None:
    # A Secret can also carry nonsecret transport settings. Name these few
    # exceptions explicitly so a newly added credential is never inferred
    # public simply because it is absent from the source catalog.
    public_references = {
        ("marty-secrets", "KEYCLOAK_ADMIN"),
        ("marty-secrets", "KEYCLOAK_DB_URL"),
        ("marty-secrets", "SMTP_USERNAME"),
    }
    private_aliases = {
        obj["name"] for obj in walk(rendered)
        if (reference := obj.get("valueFrom", {}).get("secretKeyRef"))
        and (reference["name"], reference["key"]) not in public_references
    }
    packaged = set(yaml.safe_load((CHART / "files/private-config-keys.yaml").read_text()))
    assert {"PERSONALIZATION_BUREAU_API_KEY"} <= private_aliases
    assert not any(name.startswith("CANVAS_") for name in private_aliases)
    assert private_aliases <= packaged


@pytest.mark.parametrize("key", [
    "POSTGRES_PASSWORD", "MARTY_DB_PASSWORD", "DATABASE_URL", "DATABASE_SYNC_URL",
    "ISSUANCE_API_KEY", "TOKEN_HMAC_KEY", "MARTY_API_CLIENT_SECRET",
    "ISSUANCE_EXTERNAL_ASSOCIATION_DATABASE_URL",
    "ISSUANCE_EXTERNAL_OBSERVATION_DATABASE_URL",
    "KEYCLOAK_SIGNING_KMS_TOKEN", "BAO_TOKEN", "KC_DB_PASSWORD",
    "KC_BOOTSTRAP_ADMIN_PASSWORD", "MARTY_ORG_ADMIN_PASSWORD",
    "ISSUANCE_CREDENTIAL_SIGN_GRANT_MINT_TOKEN", "GOOGLE_CLIENT_SECRET",
    "SIGNING_KEYS_INTERNAL_API_KEY", "FLOW_WEBHOOK_SECRET",
    "OIDC_CLIENT_SECRET", "VERIFICATION_GOVERNANCE_JSON",
    "PERSONALIZATION_BUREAU_API_KEY", "HAIP_KMS_TOKEN", "PASSPORT_TENANT_API_KEYS",
    "SIGNING_KEYS_INTEGRATION_SECRET_TLS_CERT", "NORTHSTAR_RUN_SECRET",
])
@pytest.mark.parametrize("configurator_enabled", [True, False])
def test_private_config_values_are_refused_without_disclosing_them(
    tmp_path: Path, key: str, configurator_enabled: bool,
) -> None:
    values = installation_values()
    sentinel = "synthetic-private-setting-never-render-or-log"
    values["config"] = {key: sentinel}
    values["keycloak"] = {"configurator": {"enabled": configurator_enabled}}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert f"config.{key}" in result.stderr
    assert "existingSecrets" in result.stderr
    assert sentinel not in result.stdout + result.stderr
    assert "kind:" not in result.stdout


def test_nonsecret_key_names_and_private_file_paths_remain_configurable(tmp_path: Path) -> None:
    values = installation_values()
    settings = {
        "MARTY_ORG_NAME": "Canyon Skills Academy",
        "SMTP_USERNAME": "identity-mailer",
        "SIGNING_KEYS_TLS_KMS_KEY_NAME": "workload-tls-signing-keys-server",
        "SIGNING_KEYS_TLS_KMS_KEY_VERSION": "2",
        "FLOW_SIGN_GRANT_MINT_TOKEN_FILE": "/run/secrets/flow_sign_grant_mint_token",
        "OIDC_CLIENT_SECRET_FILE": "/run/secrets/oidc_client_secret",
        "HAIP_KMS_TOKEN_FILE": "/run/secrets/haip_kms_token",
    }
    values["config"] = settings
    config = resources(render(tmp_path, values), "ConfigMap")["marty-config"]["data"]
    assert all(config[name] == value for name, value in settings.items())


def test_ordered_bounded_migrations_wait_for_seeded_catalog(rendered: list[dict]) -> None:
    job = resources(rendered, "Job")["marty-migrate-1"]
    assert "helm.sh/hook" not in job["metadata"].get("annotations", {})
    assert job["spec"]["activeDeadlineSeconds"] <= 1800
    assert job["spec"]["backoffLimit"] <= 6
    pod = job["spec"]["template"]["spec"]
    names = [container["name"] for container in pod["initContainers"]]
    assert names.index("revocation-profile") < names.index("bootstrap-notification")
    assert names.index("organization") < names.index("credential-template")
    assert names.index("credential-template") < names.index("ready-credential-template")
    bootstrap = next(container for container in pod["initContainers"] if container["name"] == "bootstrap-notification")
    assert next(env["value"] for env in bootstrap["env"] if env["name"] == "REDIS_URL") == "rediss://redis:6379/2"
    for container in pod["initContainers"]:
        if container["name"].startswith("ready-"):
            assert "--retry-max-time" in container["command"]
            assert "--max-time" in container["command"]
    assert pod["containers"][0]["command"] == ["/usr/local/bin/marty-issuance-service", "migrate"]
    assert pod["restartPolicy"] == "OnFailure"


def test_keycloak_has_real_entrypoint_safe_realm_and_private_health(rendered: list[dict]) -> None:
    deployment = resources(rendered, "Deployment")["keycloak"]
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    assert container["command"] == ["/opt/keycloak/bin/kc.sh"]
    assert container["startupProbe"]["httpGet"]["port"] == "management"
    assert container["livenessProbe"]["httpGet"]["port"] == "management"
    assert container["readinessProbe"]["httpGet"]["path"].endswith("/.well-known/openid-configuration")
    assert all(port["port"] != 9000 for port in resources(rendered, "Service")["keycloak"]["spec"]["ports"])
    realm = json.loads(resources(rendered, "ConfigMap")["keycloak-realm-config"]["data"]["11id-realm.json"])
    assert realm["users"] and all(user.get("serviceAccountClientId") for user in realm["users"])
    assert not any(user.get("credentials") for user in realm["users"])
    client = next(client for client in realm["clients"] if client["clientId"] == "marty-api")
    assert client["secret"] == "${MARTY_API_CLIENT_SECRET}"
    assert resources(rendered, "ConfigMap")["marty-config"]["data"]["KEYCLOAK_SOCIAL_LOGIN_ENABLED"] == "false"
    for name in ["setup-keycloak.sh", "setup-keycloak-selfhost-production.sh", "load-secrets-env.sh"]:
        assert (CHART / "files/keycloak" / name).read_bytes() == (ROOT / "scripts" / name).read_bytes()


def test_disabling_keycloak_configurator_removes_only_its_job(
    tmp_path: Path, rendered: list[dict],
) -> None:
    job = resources(rendered, "Job")["marty-keycloak-1"]
    assert "helm.sh/hook" not in job["metadata"].get("annotations", {})
    values = installation_values()
    values["keycloak"] = {"configurator": {"enabled": False}}
    without_configurator = render(tmp_path, values)
    assert without_configurator == [doc for doc in rendered if doc is not job]


def test_keycloak_configurator_rejects_a_string_boolean(tmp_path: Path) -> None:
    values = installation_values()
    values["keycloak"] = {"configurator": {"enabled": "false"}}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert re.search(r"keycloak[./]configurator[./]enabled", result.stderr)
    assert "boolean" in result.stderr


def test_platform_deployments_exclude_retired_connector(rendered: list[dict]) -> None:
    assert "canvas-sync-worker" not in resources(rendered, "Deployment")
    config = resources(rendered, "ConfigMap")["marty-config"]["data"]
    assert not any(name.startswith("CANVAS_") for name in config)


@pytest.mark.parametrize("enabled", [True, False, "false", "true", 0, 1, None, {}, []])
def test_retired_worker_configuration_is_rejected(tmp_path: Path, enabled: object) -> None:
    values = installation_values()
    values["canvasWorker"] = {"enabled": enabled}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "kind:" not in result.stdout


@pytest.mark.parametrize("key", [
    "CANVAS_CREDENTIALS_API_TOKEN", "CANVAS_CREDENTIALS_API_TOKEN_FILE",
    "CANVAS_LTI_TOOL_PUBLIC_JWKS", "CANVAS_OAUTH_COMPLETION_REDIRECT_URL",
    "ISSUANCE_CANVAS_SIGN_GRANT_MINT_TOKEN", "ISSUANCE_READINESS_SIGN_GRANT_MINT_TOKEN",
    "KEYCLOAK_SEED_CANVAS_ADMIN_USER", "SIGN_GRANT_MINT_ISSUANCE_CANVAS_TOKEN",
])
@pytest.mark.parametrize("configurator_enabled", [True, False])
def test_retired_connector_configuration_is_rejected_without_disclosure(
    tmp_path: Path, key: str, configurator_enabled: bool,
) -> None:
    values = installation_values()
    sentinel = "synthetic-retired-secret-must-never-be-disclosed"
    values["config"] = {key: sentinel}
    values["keycloak"] = {"configurator": {"enabled": configurator_enabled}}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert f"config.{key}" in result.stderr
    assert sentinel not in result.stdout + result.stderr
    assert "kind:" not in result.stdout



def test_existing_ui_replay_preserves_explicit_issuer_without_setup_jobs(tmp_path: Path) -> None:
    values = installation_values()
    existing_did = "did:web:192.0.2.20%3A8443:orgs:existing-tenant"
    organization_id = "9ae932be-89ad-4cf7-9b4d-de41edd9d0da"
    values["organization"].update(id=organization_id, slug="existing-tenant", did=existing_did)
    values.update(publicHost="192.0.2.21", publicOrigin="https://192.0.2.21:8443")
    values["keycloak"] = {"configurator": {"enabled": False}}
    values["migrations"] = {"enabled": False}
    values["ui"] = {"development": {"enabled": True, "checkoutPath": "/opt/marty-ux"}}
    documents = render(tmp_path, values)
    assert not resources(documents, "Job")
    assert not resources(documents, "Secret")
    assert "keycloak" in resources(documents, "Deployment")
    config = resources(documents, "ConfigMap")["marty-config"]["data"]
    assert config["MARTY_ORG_ID"] == organization_id
    for name in ("MARTY_ISSUER_DID", "OID4VP_ISSUER_DID"):
        assert config[name] == existing_did
    assert config["CREDENTIAL_LOGIN_ORGANIZATION_ID"] == organization_id
    assert config["UI_BASE_URL"] == values["publicOrigin"]
    assert config["KC_HOSTNAME"] == values["publicOrigin"]


def test_production_redis_tls_preserves_public_trust_and_confines_private_key(rendered: list[dict]) -> None:
    config = resources(rendered, "ConfigMap")["marty-config"]["data"]
    assert config["ENVIRONMENT"] == "production"
    assert config["REDIS_URL"] == "rediss://redis:6379/0"
    redis = resources(rendered, "StatefulSet")["redis"]["spec"]["template"]["spec"]
    server = redis["containers"][0]
    assert "command" not in server  # Preserve upstream ownership/user-drop entrypoint.
    assert server["args"][server["args"].index("--port") + 1] == "0"
    assert server["args"][server["args"].index("--tls-port") + 1] == "6379"
    assert server["args"][server["args"].index("--maxmemory-policy") + 1] == "noeviction"
    assert server["args"][server["args"].index("--maxmemory") + 1] == "128mb"
    for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
        assert "--tls" in server[probe]["exec"]["command"]
        assert "--cacert" in server[probe]["exec"]["command"]
    assert resources(rendered, "Service")["redis"]["spec"]["publishNotReadyAddresses"] is True
    for doc, pod in pod_specs(rendered):
        if doc["metadata"]["name"] in {"redis", "postgres", "keycloak", "ui"} or doc["metadata"]["name"].startswith("marty-keycloak-"):
            continue
        trust = next(container for container in pod["initContainers"] if container["name"] == "redis-trust")
        assert "/etc/ssl/certs/ca-certificates.crt /redis-ca/ca.crt" in trust["command"][-1]
        ca = next(volume for volume in pod["volumes"] if volume["name"] == "redis-ca")
        assert ca["secret"]["items"] == [{"key": "ca.crt", "path": "ca.crt"}]
        for container in pod["containers"] + pod.get("initContainers", []):
            if container["name"] == "redis-trust" or container["name"].startswith("ready-"):
                continue
            env = {item["name"]: item for item in container.get("env", [])}
            assert env["SSL_CERT_FILE"]["value"] == "/etc/marty/trust/ca-certificates.crt"
            if "REDIS_URL" in env and "value" in env["REDIS_URL"]:
                assert env["REDIS_URL"]["value"].startswith("rediss://redis:6379/")
            assert any(mount["name"] == "redis-trust" and mount["readOnly"] for mount in container["volumeMounts"])
    assert "redis://redis:" not in json.dumps(rendered)


def test_flow_signer_transport_and_native_issuance_credentials(rendered: list[dict]) -> None:
    deployments = resources(rendered, "Deployment")
    flow = deployments["flow"]["spec"]["template"]["spec"]
    env = {item["name"]: item for item in flow["containers"][0]["env"]}
    assert env["SIGNING_KEYS_INTERNAL_URL"]["value"] == "https://signing-keys:8018/internal"
    trust = next(container for container in flow["initContainers"] if container["name"] == "redis-trust")
    assert "/signing-ca/ca.crt" in trust["command"][-1]
    ca = next(volume for volume in flow["volumes"] if volume["name"] == "signing-ca")
    assert ca["secret"]["secretName"] == "signing-keys-integration-secret-ca"
    assert ca["secret"]["items"] == [{"key": "ca.crt", "path": "ca.crt"}]
    for name, deployment in deployments.items():
        if name != "flow":
            assert all(volume["name"] != "signing-ca" for volume in deployment["spec"]["template"]["spec"].get("volumes", []))
    for name in ["presentation-policy", "applicant"]:
        container = deployments[name]["spec"]["template"]["spec"]["containers"][0]
        env = {item["name"]: item for item in container["env"]}
        assert env["ISSUANCE_API_KEY"]["valueFrom"]["secretKeyRef"] == {"name": "marty-secrets", "key": "ISSUANCE_API_KEY"}


def test_development_requests_leave_room_for_cluster_and_openbao(rendered: list[dict]) -> None:
    cpu = memory = 0
    for doc, pod in pod_specs(rendered):
        if doc["kind"] == "Job":
            continue
        replicas = doc["spec"]["replicas"]
        for container in pod["containers"]:
            request = container["resources"]["requests"]
            cpu += replicas * (float(request["cpu"][:-1]) if request["cpu"].endswith("m") else float(request["cpu"]) * 1000)
            memory += replicas * (float(request["memory"][:-2]) * (1024 if request["memory"].endswith("Gi") else 1))
    assert cpu < 1500, cpu
    assert memory < 4096, memory
    applicant = resources(rendered, "Deployment")["applicant"]
    assert applicant["spec"]["replicas"] == 1
    assert applicant["spec"]["strategy"] == {"type": "Recreate"}
    assert applicant["spec"]["template"]["spec"]["securityContext"]["fsGroup"] == 10001
    assert resources(rendered, "PersistentVolumeClaim")["applicant-data"]["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    for stateful in resources(rendered, "StatefulSet").values():
        assert stateful["spec"]["volumeClaimTemplates"]


def test_single_replica_apps_require_a_ready_pod_without_surge(rendered: list[dict]) -> None:
    # Helm 3 waits for replicas - MaxUnavailable. A one-replica rolling update
    # with maxUnavailable=1 therefore accepts zero Ready pods. Recreate keeps
    # the no-surge budget and requires the desired Ready replica instead.
    workloads = yaml.safe_load((CHART / "files/workloads.yaml").read_text())
    deployments = resources(rendered, "Deployment")
    for name in workloads:
        spec = deployments[name]["spec"]
        assert spec["replicas"] == 1, name
        assert spec["strategy"] == {"type": "Recreate"}, name


def test_multiple_replicas_retain_rolling_updates_and_applicant_single_writer(tmp_path: Path) -> None:
    values = installation_values()
    values["apps"] = {"replicas": 3}
    deployments = resources(render(tmp_path, values), "Deployment")
    workloads = yaml.safe_load((CHART / "files/workloads.yaml").read_text())
    for name in workloads:
        spec = deployments[name]["spec"]
        if name == "applicant":
            assert spec["replicas"] == 1
            assert spec["strategy"] == {"type": "Recreate"}
        else:
            assert spec["replicas"] == 3, name
            assert spec["strategy"] == {
                "type": "RollingUpdate",
                "rollingUpdate": {"maxUnavailable": 1, "maxSurge": 0},
            }, name


def test_ip_ingress_omits_disallowed_hosts_and_preserves_https_port(tmp_path: Path) -> None:
    values = installation_values()
    values.update(publicHost="192.0.2.20", publicOrigin="https://192.0.2.20:8443")
    rendered = render(tmp_path, values)
    ingress = resources(rendered, "Ingress")["marty"]["spec"]
    assert "host" not in ingress["rules"][0]
    assert "hosts" not in ingress["tls"][0]
    config = resources(rendered, "ConfigMap")["marty-config"]["data"]
    assert config["UI_BASE_URL"] == "https://192.0.2.20:8443"
    assert config["PUBLIC_DOMAIN"] == "192.0.2.20:8443"
    assert config["KC_HOSTNAME"] == "https://192.0.2.20:8443"
    assert config["MARTY_ISSUER_DID"] == "did:web:192.0.2.20%3A8443:orgs:marty"


@pytest.mark.parametrize("public_host, public_origin", [
    ("marty.example.test", "https://another.example.test"),
    ("192.0.2.20", "https://192.0.2.21:8443"),
])
def test_public_origin_must_use_the_installation_host(
    tmp_path: Path, public_host: str, public_origin: str,
) -> None:
    values = installation_values()
    values.update(publicHost=public_host, publicOrigin=public_origin)
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "publicOrigin must use publicHost" in result.stderr
    assert "kind: " not in result.stdout


@pytest.mark.parametrize("public_host", [
    "marty.example.test:8443", "192.0.2.20:8443", "2001:db8::1",
    "[2001:db8::1]", "marty..example.test", "-marty.example.test",
    "256.0.2.20", "192.00.2.20", "a" * 64 + ".example.test",
])
def test_public_host_rejects_invalid_or_unsupported_endpoint_shapes(
    tmp_path: Path, public_host: str,
) -> None:
    values = installation_values()
    values["publicHost"] = public_host
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "publicHost" in result.stderr


@pytest.mark.parametrize("public_origin", [
    "https://operator@marty.example.test", "https://marty.example.test:0",
    "https://marty.example.test:65536", "https://marty.example.test:",
    "https://marty.example.test/path", "http://marty.example.test",
])
def test_public_origin_rejects_unusable_authorities_and_ports(
    tmp_path: Path, public_origin: str,
) -> None:
    values = installation_values()
    values["publicOrigin"] = public_origin
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "publicOrigin" in result.stderr


@pytest.mark.parametrize("public_origin, selected_origin", [
    ("", "https://Marty.Example.Test"),
    ("https://MARTY.EXAMPLE.TEST:08443", "https://MARTY.EXAMPLE.TEST:08443"),
    ("https://Marty.Example.Test:443", "https://Marty.Example.Test:443"),
])
def test_equivalent_dns_hosts_preserve_selected_origin_and_issuer_identity(
    tmp_path: Path, public_origin: str, selected_origin: str,
) -> None:
    values = installation_values()
    values.update(publicHost="Marty.Example.Test", publicOrigin=public_origin)
    values["ui"] = {"development": {"enabled": True, "checkoutPath": "/opt/marty-ux"}}
    documents = render(tmp_path, values)
    config = resources(documents, "ConfigMap")["marty-config"]["data"]
    for key in ("PUBLIC_API_URL", "UI_BASE_URL", "KC_HOSTNAME", "CORS_ORIGINS", "ISSUER_BASE_URL"):
        assert config[key] == selected_origin
    assert config["OIDC_REDIRECT_URI"] == selected_origin + "/v1/auth/callback"
    assert config["MARTY_ORG_DOMAIN"] == "Marty.Example.Test"
    # URI equivalence does not authorize a change to an existing issuer ID.
    authority = selected_origin.removeprefix("https://").replace(":", "%3A")
    for key in ("MARTY_ISSUER_DID", "OID4VP_ISSUER_DID"):
        assert config[key] == f"did:web:{authority}:orgs:marty"
    ingress = resources(documents, "Ingress")["marty"]["spec"]
    assert ingress["rules"][0]["host"] == "marty.example.test"
    assert ingress["tls"][0]["hosts"] == ["marty.example.test"]
    pod = resources(documents, "Deployment")["ui"]["spec"]["template"]["spec"]
    for container in (pod["initContainers"][0], pod["containers"][1]):
        env = {item["name"]: item["value"] for item in container["env"]}
        assert env["VITE_DEV_PUBLIC_ORIGIN"] == selected_origin


@pytest.mark.parametrize("ingress_host", [
    "192.0.2.20", "proxy.example.test:8443", "proxy..example.test", "*.192.0.2.20",
])
def test_ingress_host_must_be_a_valid_dns_rule(tmp_path: Path, ingress_host: str) -> None:
    values = installation_values()
    values["ingress"]["host"] = ingress_host
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "ingress.host" in result.stderr


@pytest.mark.parametrize("ingress_host", ["proxy.example.test", "*.example.test"])
def test_explicit_proxy_dns_ingress_host_preserves_the_public_origin(
    tmp_path: Path, ingress_host: str,
) -> None:
    values = installation_values()
    values["ingress"]["host"] = ingress_host.upper()
    documents = render(tmp_path, values)
    ingress = resources(documents, "Ingress")["marty"]["spec"]
    assert ingress["rules"][0]["host"] == ingress_host
    assert ingress["tls"][0]["hosts"] == [ingress_host]
    config = resources(documents, "ConfigMap")["marty-config"]["data"]
    assert config["KC_HOSTNAME"] == "https://marty.example.test"


@pytest.mark.parametrize("length", [253, 254, 255])
def test_wildcard_ingress_length_includes_the_wildcard_prefix(
    tmp_path: Path, length: int,
) -> None:
    values = installation_values()
    host = "*." + ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * (length - 194)])
    assert len(host) == length
    values["ingress"]["host"] = host
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    if length > 253:
        assert result.returncode != 0
        assert "ingress.host" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        documents = list(yaml.load_all(result.stdout, Loader=UniqueLoader))
        assert resources(documents, "Ingress")["marty"]["spec"]["rules"][0]["host"] == host


@pytest.mark.parametrize("public_origin", [None, "https://192.0.2.20:8443"])
def test_platform_issuer_inherits_complete_public_origin(tmp_path: Path, public_origin: str | None) -> None:
    values = installation_values()
    if public_origin:
        values.update(publicHost="192.0.2.20", publicOrigin=public_origin)
    config = resources(render(tmp_path, values), "ConfigMap")["marty-config"]["data"]
    assert config["ISSUER_BASE_URL"] == (public_origin or "https://marty.example.test")


def test_explicit_issuer_url_preserves_generated_defaults(tmp_path: Path) -> None:
    values = installation_values()
    values.update(publicHost="192.0.2.20", publicOrigin="https://192.0.2.20:8443",
                  config={"ISSUER_BASE_URL": "https://issuer.example.test:9443"})
    config = resources(render(tmp_path, values), "ConfigMap")["marty-config"]["data"]
    assert config["ISSUER_BASE_URL"] == "https://issuer.example.test:9443"
    assert config["KC_HOSTNAME"] == "https://192.0.2.20:8443"


@pytest.mark.parametrize("development", [False, True])
def test_ui_organization_creation_uses_the_backend_setting(tmp_path: Path, development: bool) -> None:
    values = installation_values()
    if development:
        values["ui"] = {"development": {"enabled": True, "checkoutPath": "/opt/marty-ux"}}

    checksums = {}
    for choice in (None, "true", "false"):
        values["config"] = {} if choice is None else {"ORGANIZATION_CREATION_ENABLED": choice}
        documents = render(tmp_path, values)
        config_maps = resources(documents, "ConfigMap")
        deployments = resources(documents, "Deployment")
        ui_template = deployments["ui"]["spec"]["template"]
        ui = next(container for container in ui_template["spec"]["containers"] if container["name"] == "ui")
        gateway = deployments["gateway"]["spec"]["template"]["spec"]["containers"][0]

        # The startup hook receives this one public flag, not the server's full
        # configuration or any credentials. The gateway reads the same source.
        assert "envFrom" not in ui
        assert ui["env"] == [{
            "name": "ORGANIZATION_CREATION_ENABLED",
            "valueFrom": {"configMapKeyRef": {
                "name": "marty-config", "key": "ORGANIZATION_CREATION_ENABLED",
            }},
        }]
        reference = ui["env"][0]["valueFrom"]["configMapKeyRef"]
        assert {"configMapRef": {"name": reference["name"]}} in gateway["envFrom"]
        assert all(entry["name"] != reference["key"] for entry in gateway["env"])
        assert config_maps[reference["name"]]["data"][reference["key"]] == (choice or "false")
        checksums[choice] = ui_template["metadata"]["annotations"]["checksum/config"]

    # Changing the flag must restart nginx so its startup hook regenerates the
    # served runtime-config.js, in both static and live-reload deployments.
    assert checksums[None] == checksums["false"]
    assert checksums["true"] != checksums["false"]


@pytest.mark.parametrize("role", ["services", "ui", "migrations", "keycloak", "postgres", "redis"])
def test_mutable_image_tags_are_rejected(tmp_path: Path, role: str) -> None:
    values = installation_values()
    if role in {"postgres", "redis"}:
        values[role]["image"] = f"{role}:latest"
    else:
        values["images"][role] = f"ghcr.io/elevenid/marty-ui-oss/{role}:latest"
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "sha256" in result.stderr


@pytest.mark.parametrize("development", [False, True], ids=["normal", "ui-development"])
def test_idle_event_stream_has_a_dedicated_bounded_proxy_timeout(tmp_path: Path, development: bool) -> None:
    values = installation_values()
    if development:
        values["ui"] = {"development": {"enabled": True, "checkoutPath": "/opt/marty-ux"}}
    documents = render(tmp_path, values)
    nginx = resources(documents, "ConfigMap")["nginx-prod-config"]["data"]["default.conf"]
    stream = re.search(r"(?ms)^    location = /v1/notifications/events/push \{\n(.*?)^    \}", nginx)
    assert stream is not None, "Idle SSE must not inherit the ordinary API read timeout"
    directives = stream.group(1)
    assert "proxy_pass http://gateway:8000;" in directives
    assert "proxy_read_timeout 3600s;" in directives
    assert "proxy_buffering off;" in directives
    # A location-level header list would replace the server's forwarding headers.
    assert "proxy_set_header" not in directives


def test_public_protocol_ingress_uses_gateway_and_pins_managed_provider(rendered: list[dict]) -> None:
    maps = resources(rendered, "ConfigMap")
    config = maps["marty-config"]["data"]
    assert config["GATEWAY_KEYCLOAK_PUBLIC_ENABLED"] == "true"
    assert config["GATEWAY_KEYCLOAK_PUBLIC_REALM"] == "11id"
    assert config["KEYCLOAK_PUBLIC_SERVICE_URL"] == "http://keycloak:8080"
    assert config["PUBLIC_API_URL"] == "https://marty.example.test"
    nginx = maps["nginx-prod-config"]["data"]["default.conf"]
    assert "proxy_pass http://flow:" not in nginx
    assert "proxy_pass http://keycloak:" not in nginx
    assert "location ~ ^/(realms|resources)/ { proxy_pass http://gateway:8000; }" in nginx
    did = re.search(r"(?ms)^    location = /oid4vp/did.json \{\n(.*?)^    \}", nginx)
    assert did is not None and "proxy_pass http://gateway:8000;" in did.group(1)

    server_directives = "\n".join(re.findall(r"(?m)^    proxy_[^\n]+$", nginx))
    assert "proxy_http_version 1.1;" in server_directives
    assert "proxy_set_header Host $http_host;" in server_directives
    assert "proxy_set_header X-Forwarded-Proto https;" in server_directives
    assert "proxy_set_header X-Forwarded-Port $marty_forwarded_port;" in server_directives
    assert "proxy_read_timeout" not in server_directives
    api = re.search(r"(?ms)^    location ~ \^/\(api\|auth\|v1\|.*?\{\n(.*?)^    \}", nginx)
    assert api is not None
    assert "proxy_pass http://gateway:8000;" in api.group(1)
    assert "proxy_read_timeout" not in api.group(1)
    assert "proxy_buffering" not in api.group(1)


def test_development_ui_keeps_backend_tls_routes_and_public_ports_unchanged(tmp_path: Path) -> None:
    values = installation_values()
    values.update(publicHost="dev.example.test", publicOrigin="https://dev.example.test:8443")
    normal = render(tmp_path, values)
    values["ui"] = {"development": {"enabled": True, "checkoutPath": "/opt/marty-ux"}}
    development = render(tmp_path, values)
    normal_by_id = {(doc["kind"], doc["metadata"]["name"]): doc for doc in normal}
    dev_by_id = {(doc["kind"], doc["metadata"]["name"]): doc for doc in development}
    assert normal_by_id.keys() == dev_by_id.keys()
    for identity in normal_by_id:
        if identity not in {("Deployment", "ui"), ("ConfigMap", "nginx-prod-config")}:
            assert normal_by_id[identity] == dev_by_id[identity], identity

    development_spec = resources(development, "Deployment")["ui"]["spec"]
    ordinary_spec = resources(normal, "Deployment")["ui"]["spec"]
    # The explicit null clears the API-default rollingUpdate field on upgrade.
    assert development_spec["strategy"] == {"type": "Recreate", "rollingUpdate": None}
    assert "strategy" not in ordinary_spec
    pod = development_spec["template"]["spec"]
    ordinary_pod = ordinary_spec["template"]["spec"]
    ordinary_ui = ordinary_pod["containers"][0]
    development_ui = pod["containers"][0]
    assert len(ordinary_pod["containers"]) == 1
    assert ordinary_ui["readinessProbe"]["httpGet"]["path"] == "/health/ready"
    assert development_ui["readinessProbe"]["httpGet"]["path"] == "/edge-healthz"
    assert {key: value for key, value in ordinary_ui.items() if key != "readinessProbe"} == {
        key: value for key, value in development_ui.items() if key != "readinessProbe"
    }
    assert {**development_ui["readinessProbe"], "httpGet": ordinary_ui["readinessProbe"]["httpGet"]} == ordinary_ui["readinessProbe"]
    assert "initContainers" not in ordinary_pod
    assert all("hostPath" not in volume for volume in ordinary_pod["volumes"])
    assert pod["automountServiceAccountToken"] is False
    node = pod["containers"][1]
    assert node["command"] == ["npm", "run", "dev", "--", "--host", "127.0.0.1", "--port", "3000", "--strictPort"]
    assert node["resources"]["requests"]["memory"] == "256Mi"
    assert node["resources"]["limits"]["memory"] == "4096Mi"
    assert pod["initContainers"][0]["resources"]["requests"]["memory"] == "256Mi"
    assert pod["initContainers"][0]["resources"]["limits"]["memory"] == "1536Mi"
    assert "ports" not in node
    assert node["readinessProbe"]["exec"]["command"][0] == "node"
    assert "/@vite/client" in node["readinessProbe"]["exec"]["command"][-1]
    for container in (pod["initContainers"][0], node):
        assert "@sha256:" in container["image"]
        assert "envFrom" not in container
        assert container["securityContext"]["runAsNonRoot"] is True
        assert container["securityContext"]["readOnlyRootFilesystem"] is True
        env = {entry["name"]: entry["value"] for entry in container["env"]}
        assert "HOME" not in env
        assert env["NPM_CONFIG_CACHE"] == "/tmp/npm-cache"
        assert env["VITE_API_URL"] == ""
        assert env["VITE_DEV_PUBLIC_ORIGIN"] == values["publicOrigin"]
        assert env["VITE_UI_VARIANT"] == "selfhost"
        assert env["MARTY_DEV_CHECKER_OVERLAY"] == "0"
        mounts = {mount["name"]: mount for mount in container["volumeMounts"]}
        assert set(mounts) == {"ui-dev-source", "ui-dev-contracts", "ui-dev-dependencies", "ui-dev-tmp"}
        assert mounts["ui-dev-source"]["readOnly"] is True
        assert mounts["ui-dev-contracts"]["readOnly"] is True
    host_paths = [volume["hostPath"] for volume in pod["volumes"] if "hostPath" in volume]
    assert host_paths == [
        {"path": "/opt/marty-ux/ui", "type": "Directory"},
        {"path": "/opt/marty-ux/contracts", "type": "Directory"},
    ]

    def nginx_locations(documents):
        nginx = resources(documents, "ConfigMap")["nginx-prod-config"]["data"]["default.conf"]
        nginx = re.sub(r"(?m)^\s*#.*\n", "", nginx)
        return {name.strip(): body.strip() for name, body in re.findall(
            r"(?ms)^    location ([^\n{]+)\{(.*?)(?=^    location |^})", nginx,
        )}

    ordinary_locations = nginx_locations(normal)
    dev_locations = nginx_locations(development)
    ui_locations = {"/"}
    assert not any("/canvas/" in route for route in ordinary_locations | dev_locations)
    assert len(ordinary_locations) >= 15
    for route in ordinary_locations.keys() - ui_locations:
        assert ordinary_locations[route] == dev_locations[route], route
    for route in ui_locations:
        assert "proxy_pass http://127.0.0.1:3000;" in dev_locations[route]
        assert "proxy_set_header Upgrade $http_upgrade;" in dev_locations[route]
        assert "proxy_set_header Host $http_host;" in dev_locations[route]
        assert "proxy_set_header X-Forwarded-Proto https;" in dev_locations[route]
    assert "try_files $uri =404;" in dev_locations["= /runtime-config.js"]


@pytest.mark.parametrize("checkout", ["", "/", "relative/path", "/opt/../root", "/opt/./repo", "/opt/repo/", "/opt//repo"])
def test_development_ui_rejects_ambiguous_checkout_paths(tmp_path: Path, checkout: str) -> None:
    values = installation_values()
    values["ui"] = {"development": {"enabled": True, "checkoutPath": checkout}}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "ui.development.checkoutPath" in result.stderr


def test_development_ui_rejects_mutable_node_image(tmp_path: Path) -> None:
    values = installation_values()
    values["ui"] = {"development": {
        "enabled": True, "checkoutPath": "/opt/marty-ux", "nodeImage": "node:24",
    }}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "sha256" in result.stderr


def external_installation_values(confidential: bool = False) -> dict:
    values = installation_values()
    values["auth"] = {"provider": "external", "external": {
        "issuerUrl": "https://identity.example.test/oidc", "clientId": "marty-beta",
        "allowedAlgorithms": ["RS256"],
    }}
    if confidential:
        values["auth"]["external"]["clientSecret"] = {"name": "beta-oidc", "key": "client-secret"}
    return values


@pytest.mark.parametrize("confidential", [False, True])
def test_external_oidc_omits_managed_login_and_preserves_workload_custody(
    tmp_path: Path, rendered: list[dict], confidential: bool,
) -> None:
    values = external_installation_values(confidential)
    documents = render(tmp_path, values)
    deployments = resources(documents, "Deployment")
    assert set(deployments) == set(resources(rendered, "Deployment")) - {"keycloak"}
    assert "keycloak" not in resources(documents, "Service")
    assert not any(name.startswith("marty-keycloak-") for name in resources(documents, "Job"))
    maps = resources(documents, "ConfigMap")
    assert not any(name.startswith("keycloak-") for name in maps)
    assert not resources(documents, "Secret")
    config = maps["marty-config"]["data"]
    assert config["BAO_ADDR"] == "https://openbao:8200"
    assert config["OIDC_PROVIDER_MODE"] == "external"
    assert config["OIDC_SCOPES"] == "openid,profile,email"
    assert config["OIDC_CLIENT_ID"] == "marty-beta"
    assert config["OIDC_REDIRECT_URI"] == "https://marty.example.test/v1/auth/callback"
    assert config["KEYCLOAK_ADMIN_URL"] == ""
    for name in ("KEYCLOAK_TOKEN_EXCHANGE_ENABLED", "KEYCLOAK_PASSKEYS_ENABLED"):
        assert config[name] == "false"
    assert not set(RETIRED_CREDENTIAL_LOGIN_SETTINGS).intersection(config)
    assert config["CREDENTIAL_LOGIN_APPLICATION_ID"] == "credential-login"
    assert config["CREDENTIAL_LOGIN_ORGANIZATION_ID"] == config["MARTY_ORG_ID"]
    assert "KEYCLOAK_REALM" not in config and "KC_HOSTNAME" not in config
    assert config["GATEWAY_KEYCLOAK_PUBLIC_ENABLED"] == "false"
    assert "GATEWAY_KEYCLOAK_PUBLIC_REALM" not in config
    assert "KEYCLOAK_PUBLIC_SERVICE_URL" not in config
    selection = maps["marty-auth-selection"]
    raw = selection["data"]["selection.json"]
    assert selection["immutable"] is True
    digest = hashlib.sha256(raw.encode()).hexdigest()
    for name, deployment in deployments.items():
        if name == "ui":
            continue
        template = deployment["spec"]["template"]
        assert template["metadata"]["annotations"]["marty.elevenid.com/auth-selection-sha256"] == digest
        actual = template["spec"]
        original = resources(rendered, "Deployment")[name]["spec"]["template"]["spec"]
        expected_volumes = original["volumes"]
        assert [volume for volume in actual["volumes"] if volume["name"] != "external-oidc-client"] == expected_volumes
        actual_env = {entry["name"]: entry for entry in actual["containers"][0]["env"]}
        original_env = {entry["name"]: entry for entry in original["containers"][0]["env"]}
        for key, entry in original_env.items():
            if "KMS" in key or "TLS" in key or "SIGN_GRANT" in key:
                assert actual_env[key] == entry
        assert "keycloak-kms" not in json.dumps(actual)
        if name == "auth":
            assert "MARTY_API_CLIENT_ID" not in actual_env and "MARTY_API_CLIENT_SECRET" not in actual_env
            assert ("OIDC_CLIENT_SECRET_FILE" in actual_env) == confidential
        else:
            assert "beta-oidc" not in json.dumps(actual)
    postgres = resources(documents, "StatefulSet")["postgres"]["spec"]["template"]["spec"]["containers"][0]
    env = {entry["name"]: entry for entry in postgres["env"]}
    assert "KEYCLOAK_DB_PASSWORD" not in env
    assert env["MARTY_INITIALIZE_KEYCLOAK_DATABASE"]["value"] == "false"
    assert "keycloak" not in json.dumps(postgres["readinessProbe"])
    assert "keycloak" not in json.dumps(postgres["startupProbe"])
    assert "http://keycloak:8080" not in maps["nginx-prod-config"]["data"]["default.conf"]
    assert "MARTY_ORG_ADMIN_PASSWORD" not in json.dumps(documents)
    assert "marty-operator" not in json.dumps(documents)
    if confidential:
        pod = deployments["auth"]["spec"]["template"]["spec"]
        volume = next(entry for entry in pod["volumes"] if entry["name"] == "external-oidc-client")
        assert volume["secret"] == {"secretName": "beta-oidc", "defaultMode": 0o440,
                                    "items": [{"key": "client-secret", "path": "client-secret"}]}
    test_portable_namespace_and_complete_config_references(documents)


def test_external_oidc_preserves_literal_provider_values_and_custom_scopes(tmp_path: Path) -> None:
    values = external_installation_values()
    values["auth"]["external"].update(clientId="client$(SERVICE_NAME)",
        issuerUrl="https://identity.example.test/$(SERVICE_NAME)", scopes=["openid", "$(SERVICE_NAME)", "custom:account"])
    documents = render(tmp_path, values)
    config = resources(documents, "ConfigMap")["marty-config"]["data"]
    auth = resources(documents, "Deployment")["auth"]["spec"]["template"]["spec"]["containers"][0]
    env = {entry["name"]: entry.get("value") for entry in auth["env"]}
    for name in ("OIDC_CLIENT_ID", "OIDC_ISSUER_URL", "OIDC_SCOPES"):
        assert "$(SERVICE_NAME)" in config[name]
        assert env[name] == config[name].replace("$", "$$")


@pytest.mark.parametrize("method", ["none", "client_secret_post", "client_secret_basic"])
def test_external_oidc_compatibility_options_retain_typed_runtime_binding(tmp_path: Path, method: str) -> None:
    values = external_installation_values(confidential=method != "none")
    options = {"clientAuthMethod": method, "userinfoMode": "fallback", "prompt": [], "maxAge": "omit",
               "providerName": "Example Identity $(SERVICE_NAME)",
               "accountUrl": "https://identity.example.test/account?tab=security#sessions",
               "recoveryUrl": "https://identity.example.test/recover?client=$(SERVICE_NAME)"}
    values["auth"]["external"].update(options)
    documents = render(tmp_path, values)
    maps = resources(documents, "ConfigMap")
    selection = json.loads(maps["marty-auth-selection"]["data"]["selection.json"])
    assert {key: selection["external"][key] for key in options} == options
    config = maps["marty-config"]["data"]
    expected = {"OIDC_TOKEN_ENDPOINT_AUTH_METHOD": method, "OIDC_USERINFO_MODE": "fallback",
                "OIDC_PROMPT": "", "OIDC_MAX_AGE_SECONDS": "omit",
                "OIDC_PROVIDER_NAME": options["providerName"], "OIDC_ACCOUNT_URL": options["accountUrl"],
                "OIDC_RECOVERY_URL": options["recoveryUrl"]}
    auth = resources(documents, "Deployment")["auth"]["spec"]["template"]["spec"]["containers"][0]
    env = {entry["name"]: entry.get("value") for entry in auth["env"]}
    assert {key: config[key] for key in expected} == expected
    assert {key: env[key] for key in expected} == {key: value.replace("$", "$$") for key, value in expected.items()}
    sys.path.insert(0, str(ROOT / "scripts"))
    import activate_kubernetes_renewal_credentials as renewal
    for item in maps.values():
        item["metadata"].update(uid="fixture-" + item["metadata"]["name"], resourceVersion="10")
        item["metadata"].setdefault("annotations", {}).update({
            "meta.helm.sh/release-name": "marty-test", "meta.helm.sh/release-namespace": "isolated-install"})
    binding = renewal.authentication_selection(list(maps.values()), "isolated-install")
    assert binding["selection"] == selection
    renewal.external_auth_consumer(resources(documents, "Deployment")["auth"]["spec"]["template"]["spec"], binding)
    auth["env"].append({"name": "OIDC_UNOWNED_OVERRIDE", "value": "true"})
    with pytest.raises(renewal.bootstrap.BootstrapError, match="environment"):
        renewal.external_auth_consumer(resources(documents, "Deployment")["auth"]["spec"]["template"]["spec"], binding)


def test_external_oidc_omitted_compatibility_options_preserve_existing_selection(tmp_path: Path) -> None:
    documents = render(tmp_path, external_installation_values())
    maps = resources(documents, "ConfigMap")
    selected = json.loads(maps["marty-auth-selection"]["data"]["selection.json"])["external"]
    assert set(selected) == {"issuerUrl", "clientId", "allowedAlgorithms", "trustedEndpointOrigins", "scopes", "clientSecret"}
    for name in ("TOKEN_ENDPOINT_AUTH_METHOD", "USERINFO_MODE", "PROMPT", "MAX_AGE_SECONDS", "PROVIDER_NAME", "ACCOUNT_URL", "RECOVERY_URL"):
        assert "OIDC_" + name not in maps["marty-config"]["data"]


@pytest.mark.parametrize("field,value", [
    ("issuerUrl", "http://identity.example.test"), ("issuerUrl", "https://*.example.test/oidc"),
    ("issuerUrl", "https://%2A.example.test/oidc"), ("issuerUrl", "https://user@identity.example.test/oidc"),
    ("issuerUrl", "https://identity.example.test:65536"), ("issuerUrl", "https://identity.example.test?tenant=1"),
    ("issuerUrl", "https://identity.example.test/#fragment"), ("clientId", "client\nother"),
    ("issuerUrl", "https://identity.example.test/" + "é" * 1020), ("clientId", "é" * 129),
    ("allowedAlgorithms", []), ("allowedAlgorithms", ["ES512"]), ("allowedAlgorithms", ["RS256", "RS256"]),
    ("trustedEndpointOrigins", ["https://*.example.test"]), ("trustedEndpointOrigins", ["https://keys.example.test/path"]),
    ("trustedEndpointOrigins", ["https://keys.example.test", "https://keys.example.test/"]),
    ("trustedEndpointOrigins", ["https://KEYS.example.test"]), ("trustedEndpointOrigins", ["https://keys.example.test:443"]),
    ("trustedEndpointOrigins", ["https://keys.example.test:08443"]),
    ("scopes", []), ("scopes", ["profile", "email"]), ("scopes", ["openid", "openid"]),
    ("scopes", ["openid", "email profile"]), ("scopes", ["openid", "email,profile"]),
    ("scopes", ["openid", "scope'bad"]), ("scopes", ["openid", 'scope"bad']),
    ("scopes", ["openid", "scope\\bad"]), ("scopes", ["openid", "scopeé"]),
    ("scopes", ["openid"] + [str(index).ljust(128, "a") for index in range(17)]),
    ("clientSecret", {"name": "marty-secrets", "key": "password"}),
    ("clientSecret", {"name": "keycloak-kms", "key": "token"}),
    ("clientSecret", {"name": "beta-oidc"}),
    ("clientSecret", {"name": "beta-oidc", "key": "../key"}),
    ("clientSecret", {"name": "beta-oidc", "key": "client-secret", "value": "SYNTHETIC_PRIVATE_OIDC_CANARY"}),
    ("clientAuthMethod", "private_key_jwt"), ("clientAuthMethod", "client_secret_basic"),
    ("userinfoMode", "always"), ("prompt", "login"), ("prompt", ["none", "login"]),
    ("prompt", ["create"]), ("prompt", ["login", "login"]), ("maxAge", -1),
    ("maxAge", 86401), ("maxAge", True), ("maxAge", "0"),
    ("providerName", " "), ("providerName", "é" * 41), ("providerName", "Example\x85Name"),
    ("accountUrl", "http://identity.example.test/account"), ("accountUrl", "https://other.example.test/account"),
    ("recoveryUrl", "https://user:password@identity.example.test/recover"),
    ("recoveryUrl", "https://*.example.test/recover"),
])
def test_external_oidc_invalid_selection_fails_before_manifest_output(tmp_path: Path, field: str, value: object) -> None:
    values = external_installation_values()
    values["auth"]["external"][field] = value
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0
    assert "kind:" not in result.stdout
    assert "SYNTHETIC_PRIVATE_OIDC_CANARY" not in result.stdout + result.stderr


@pytest.mark.parametrize("key", ["OIDC_PROVIDER_MODE", "OIDC_CLIENT_SECRET", "OIDC_CLIENT_SECRET_FILE", "OIDC_SCOPES",
    "KEYCLOAK_ADMIN_URL", "MARTY_API_CLIENT_ID", "MARTY_API_CLIENT_SECRET_FILE", "KEYCLOAK_PASSKEYS_ENABLED",
    "GATEWAY_KEYCLOAK_PUBLIC_ENABLED", "GATEWAY_KEYCLOAK_PUBLIC_REALM", "KEYCLOAK_PUBLIC_SERVICE_URL",
    "MARTY_ORG_ADMIN_EMAIL", "MARTY_ORG_ADMIN_PASSWORD_FILE"])
def test_external_oidc_refuses_conflicting_arbitrary_config(tmp_path: Path, key: str) -> None:
    values = external_installation_values()
    values["config"] = {key: "SYNTHETIC_CONFLICT_CANARY"}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0 and key in result.stderr
    assert "SYNTHETIC_CONFLICT_CANARY" not in result.stdout + result.stderr


@pytest.mark.parametrize("external", [False, True])
@pytest.mark.parametrize("key", RETIRED_CREDENTIAL_LOGIN_SETTINGS)
@pytest.mark.parametrize("value", ["", "false", "managed"])
def test_credential_login_refuses_every_retired_setting(tmp_path: Path, external: bool, key: str, value: str) -> None:
    values = external_installation_values() if external else installation_values()
    values["config"] = {key: value}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0 and key in result.stderr and "retired" in result.stderr
    assert "kind:" not in result.stdout


@pytest.mark.parametrize("application", ["", "Customer", "-customer", "customer/path", "a" * 65])
def test_credential_login_requires_a_bounded_application_binding_key(tmp_path: Path, application: str) -> None:
    values = installation_values()
    values["config"] = {"CREDENTIAL_LOGIN_APPLICATION_ID": application}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0 and "CREDENTIAL_LOGIN_APPLICATION_ID" in result.stderr


def test_external_oidc_upgrade_without_retained_selection_is_refused(tmp_path: Path) -> None:
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(external_installation_values()))
    result = subprocess.run(helm_command(values_file) + ["--is-upgrade"], capture_output=True, text=True)
    assert result.returncode != 0 and "fresh installation" in result.stderr


def test_external_oidc_selection_writer_respects_renewal_reader_bound(tmp_path: Path) -> None:
    values = external_installation_values()
    values["organization"]["adminEmail"] = "operator@" + "a" * 16384 + ".test"
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0 and "16384-byte" in result.stderr


@pytest.mark.parametrize("provider", ["keycloak", "external"])
@pytest.mark.parametrize("annotation", ["marty.elevenid.com/auth-provider", "marty.elevenid.com/auth-selection-sha256"])
def test_authentication_selection_annotations_cannot_be_overridden(tmp_path: Path, provider: str, annotation: str) -> None:
    values = installation_values() if provider == "keycloak" else external_installation_values()
    values["podAnnotations"] = {annotation: "external"}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0 and annotation in result.stderr


@pytest.mark.parametrize("email", ["ADMIN@example.com", "user@example.com", "example@example.com", "Change-me-operator@example.test"])
def test_external_oidc_rejects_bootstrap_administrator_placeholders(tmp_path: Path, email: str) -> None:
    values = external_installation_values()
    values["organization"]["adminEmail"] = email
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0 and "organization.adminEmail" in result.stderr


def test_external_oidc_requires_typed_selection_and_keeps_verified_unused_image_requirement(tmp_path: Path) -> None:
    values = installation_values()
    values["config"] = {"OIDC_PROVIDER_MODE": "external"}
    values_file = tmp_path / "installation.yaml"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0 and "auth.provider" in result.stderr
    values = external_installation_values()
    values["images"]["keycloak"] = "keycloak:latest"
    values_file.write_text(yaml.safe_dump(values))
    result = subprocess.run(helm_command(values_file), capture_output=True, text=True)
    assert result.returncode != 0 and "sha256" in result.stderr


def test_policy_revocation_is_scoped_and_rotates_only_policy(tmp_path: Path, rendered: list[dict]) -> None:
    values = installation_values()
    file_key = "PRESENTATION_POLICY_CERTIFICATE_REVOCATION_FILE"
    digest_key = "PRESENTATION_POLICY_CERTIFICATE_REVOCATION_SHA256"
    default = resources(rendered, "Deployment")
    assert file_key not in json.dumps(rendered)
    assert digest_key not in json.dumps(rendered)
    for digest in ("a" * 64, "b" * 64):
        values["policyRevocation"] = {"configMapName": "public-evidence", "sha256": digest}
        docs = render(tmp_path, values)
        assert resources(docs, "ConfigMap") == resources(rendered, "ConfigMap")
        deployments = resources(docs, "Deployment")
        assert "presentation-policy" in deployments
        for name, deployment in deployments.items():
            if name != "presentation-policy":
                assert deployment == default[name]
                continue
            pod = deployment["spec"]["template"]["spec"]
            volume = next(v for v in pod["volumes"] if v["name"] == "policy-revocation")
            assert volume["configMap"] == {
                "name": "public-evidence", "optional": False,
                "items": [{"key": "evidence.json", "path": "evidence.json"}],
            }
            assert "policy-revocation" not in json.dumps(pod["initContainers"])
            container, = pod["containers"]
            mount = next(m for m in container["volumeMounts"] if m["name"] == volume["name"])
            assert mount == {"name": volume["name"], "readOnly": True, "mountPath": "/etc/marty/revocation"}
            env = {e["name"]: e.get("value") for e in container["env"]}
            assert env[file_key] == mount["mountPath"] + "/evidence.json"
            assert env[digest_key] == digest


@pytest.mark.parametrize("override", [
    {"policyRevocation": {"configMapName": "public-evidence"}},
    {"policyRevocation": {"sha256": "a" * 64}},
    {"policyRevocation": {"configMapName": "../bad", "sha256": "a" * 64}},
    {"policyRevocation": {"configMapName": "public-evidence", "sha256": "bad"}},
    {"config": {"PRESENTATION_POLICY_CERTIFICATE_REVOCATION_FILE": "/other/file"}},
    {"config": {"PRESENTATION_POLICY_CERTIFICATE_REVOCATION_SHA256": "a" * 64}},
])
def test_reject_partial_or_shared_revocation_configuration(tmp_path: Path, override: dict) -> None:
    values = installation_values()
    values.update(override)
    with pytest.raises(subprocess.CalledProcessError) as error:
        render(tmp_path, values)
    assert "policyRevocation" in error.value.stderr
