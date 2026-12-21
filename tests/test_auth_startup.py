"""Packaged startup contracts. Compose config only, no Docker runtime qualification."""

from copy import deepcopy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import auth_startup_issuer as startup_issuer  # noqa: E402
import smoke_auth_image as startup  # noqa: E402
from provision_selfhost_disposable_tls import ENV_PREFIX_ROLE, KEY_NAMES  # noqa: E402


@pytest.mark.parametrize("marker", ["$", "$$"])
def test_frozen_compose_escapes_the_literal_marker_once(marker):
    template = "postgresql://marty:" + marker + "{MARTY_DB_PASSWORD}@postgres:5432/marty"
    model = {"services": {"auth": {"environment": {"DATABASE_URL_TEMPLATE": template},
                                   "command": ["echo", marker + "literal"]}}}
    frozen = json.loads(startup.compose_bytes(model))["services"]["auth"]
    assert frozen["environment"]["DATABASE_URL_TEMPLATE"] == (
        "postgresql://marty:$${MARTY_DB_PASSWORD}@postgres:5432/marty")
    assert frozen["command"] == ["echo", "$$literal"]
    assert model["services"]["auth"]["environment"]["DATABASE_URL_TEMPLATE"] == template


def test_hosted_audit_retains_resource_identities_without_private_fixture_evidence():
    binding = {"flow_definition_id": "fixture-definition", "flow_definition_version": 1,
               "binding_revision": 1, "configuration_digest": "sha256:" + "a" * 64,
               "binding_enabled": True, "owner_binding_read_back": True}
    issuer = {"request_counts": {"discovery": 1, "jwks": 2},
              "documents": {"/jwks": "sha256:" + "b" * 64}, "ca_sha256": "c" * 64}
    auth = {"service": "auth", "container_id": "fixture-auth", "image_id": "locked-image"}
    outcome = {
        "source_sha": "d" * 40, "engine_id": "fixture-engine", "project": "fixture-project",
        "openbao_project": "fixture-openbao", "openbao_container_id": "fixture-bao-container",
        "openbao_image_id": "locked-openbao", "container_id": auth["container_id"],
        "startup_groups": [[{**auth, "diagnostics": "private-sentinel"}]],
        "owner": {**binding, "subject": "private-sentinel"},
        "issuer": {**issuer, "issuer": "private-sentinel"},
        "private_root": "private-sentinel",
    }
    record = startup.hosted_success_record(outcome, "12345")
    assert record["source_sha"] == outcome["source_sha"] and record["run_id"] == "12345"
    assert record["engine_id"] == outcome["engine_id"] and record["project"] == outcome["project"]
    assert record["openbao_project"] == outcome["openbao_project"] and record["fixture_retired"]
    assert record["openbao_container_id"] == outcome["openbao_container_id"]
    assert record["services"] == [auth] and record["auth_container_id"] == auth["container_id"]
    assert record["binding"] == binding and record["issuer"] == issuer
    assert "private-sentinel" not in json.dumps(record)


def test_docker_failure_keeps_only_the_operation_and_known_reason(monkeypatch):
    def fail(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 1, stdout=b"private-output",
                                           stderr=b"container is unhealthy private-stderr")

    monkeypatch.setattr(startup.subprocess, "run", fail)
    with pytest.raises(startup.FixtureCheckError) as exc:
        startup.docker("compose", "-f", "/private-config", "up", stdin=b"private-token")
    assert str(exc.value) == "Owned Docker compose operation failed (container unhealthy)"


def test_auth_startup_diagnostics_report_only_owned_state_and_fixed_checks(monkeypatch):
    image_ids = {"auth": "locked-image"}
    container_id = "a" * 64

    def owned_container(project, service, images):
        assert (project, service, images) == ("fixture", "auth", image_ids)
        return {"Id": container_id, "Config": {"Env": ["private-inspect"]},
                "State": {"Status": "exited", "ExitCode": 1, "OOMKilled": False,
                          "Health": {"Status": "unhealthy", "Log": ["private-health"]}}}

    def logs(*args, **kwargs):
        assert args == ("logs", "--tail", "64", container_id)
        assert kwargs == {"timeout": 10, "with_stderr": True}
        return b'Starting canonical Rust service: auth\nError: Grpc("private-log")'

    monkeypatch.setattr(startup, "owned_container", owned_container)
    monkeypatch.setattr(startup, "docker", logs)
    counts = {"discovery": 0, "jwks": 0}
    assert startup.auth_startup_diagnostics("fixture", image_ids, counts) == {
        "issuer_requests": counts, "container_verified": True, "container_state": "exited",
        "container_health": "unhealthy", "exit_code": 1, "oom_killed": False,
        "observed_checks": ["dispatcher_started", "grpc"],
    }


@pytest.mark.skipif(os.name != "posix" or not shutil.which("openssl"), reason="requires Linux OpenSSL")
def test_issuer_failure_counters_survive_tls_cleanup(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.setattr(startup_issuer, "PRIVATE_NETWORKS", (ipaddress.ip_network("127.0.0.0/8"),))
    with startup_issuer.issuer_fixture(tmp_path, "127.0.0.1") as issuer:
        counts = issuer.snapshot()["request_counts"]
        assert issuer.ca_certificate.is_file()
    assert not issuer.ca_certificate.exists()
    assert issuer.request_counts() == counts == {"discovery": 0, "jwks": 0, "rejected": 0}


def test_auth_startup_diagnostics_never_reads_logs_without_proving_ownership(monkeypatch):
    def unowned(*args):
        raise startup.FixtureCheckError("private-ownership-error")

    monkeypatch.setattr(startup, "owned_container", unowned)
    monkeypatch.setattr(startup, "docker", lambda *args: pytest.fail("unexpected Docker log read"))
    assert startup.auth_startup_diagnostics("fixture", {}, {}) == {
        "issuer_requests": {}, "container_verified": False,
    }


def test_preparation_requires_both_report_lineages_and_retains_exact_hashes(tmp_path):
    receipt = {"source_sha": "a" * 40, "run_id": "111", "archive_sha256": "b" * 64,
               "image_lock_sha256": "c" * 64, "transaction_sha256": "d" * 64}
    stage = {"schema": "marty.selfhost-disposable-stage/v1", "qualification": "unqualified",
             "install_root": str(tmp_path), **{k: v for k, v in receipt.items() if k != "transaction_sha256"}}
    preview = {"source_sha": receipt["source_sha"], "run_id": receipt["run_id"]}
    assert startup.preparation_evidence(receipt, stage, preview, tmp_path) == receipt
    for record in (stage, preview):
        for key in record.copy():
            value = record.pop(key)
            with pytest.raises(RuntimeError, match="lineage"):
                startup.preparation_evidence(receipt, stage, preview, tmp_path)
            record[key] = "different"
            with pytest.raises(RuntimeError, match="lineage"):
                startup.preparation_evidence(receipt, stage, preview, tmp_path)
            record[key] = value


@pytest.mark.parametrize("name", ["auth", "flow", "organization", "event-stream"])
def test_core_revision_cannot_come_from_compose(name):
    expected = "a" * 40
    services = {key: {"image": key, "environment": {"MARTY_UI_SHA": expected}}
                for key in ("auth", "flow", "organization", "event-stream")}
    records = {key: {"Config": {"Labels": {"org.opencontainers.image.revision": expected},
                                "Env": ["MARTY_UI_SHA=" + expected]}} for key in services}
    images = {name: service["image"] for name, service in services.items()}
    startup.check_core_revision(images, records, expected, model={"services": services})
    for change in ({"Labels": {}}, {"Env": []}, {"Env": ["MARTY_UI_SHA=unknown"]}):
        modified = deepcopy(records)
        modified[name]["Config"].update(change)
        with pytest.raises(RuntimeError, match="image source"):
            startup.check_core_revision(images, modified, expected)
    services[name]["environment"]["MARTY_UI_SHA"] = "another-revision"
    with pytest.raises(RuntimeError, match="image source"):
        startup.check_core_revision(images, records, expected, model={"services": services})


def test_input_check_requires_same_source_before_docker(tmp_path, monkeypatch):
    monkeypatch.setattr(startup, "docker", lambda *args: pytest.fail("unexpected Docker operation"))
    with pytest.raises(startup.InputError, match="prepared-selfhost-bundle.zip"):
        startup.check_inputs(tmp_path, "a" * 40)
    for name in ("prepared-selfhost-bundle.zip", "prepared-selfhost-images.json",
                 "selfhost-preparation-transaction.json", "prepared-selfhost-product-descriptor.json"):
        (tmp_path / name).touch()
    (tmp_path / "prepared-selfhost-bundle.json").write_text(json.dumps({"source_sha": "b" * 40}))
    with pytest.raises(startup.InputError, match="another source" if os.name == "posix" else "Linux/amd64 host"):
        startup.check_inputs(tmp_path, "a" * 40)


@pytest.fixture
def preview_host(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(sys, "argv", ["smoke_auth_image.py", "--check-host-only"])
    info = {"ID": "engine-1", "OSType": "linux", "Architecture": "x86_64",
            "SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"]}
    calls = []

    def docker(*args):
        calls.append(args[0])
        if args == ("context", "inspect", "--format", "{{.Endpoints.docker.Host}}"):
            return b"unix:///var/run/docker.sock"
        if args[:2] == ("info", "--format"):
            return json.dumps(info).encode()
        if args == ("compose", "version", "--short"):
            return b"5.6.1\n"
        pytest.fail("unexpected Docker operation during read-only host check")

    monkeypatch.setattr(startup, "docker", docker)
    return info, calls


def test_host_check_is_read_only_and_excludes_private_arguments(preview_host, capsys):
    _, calls = preview_host
    assert startup.main() == 0
    output = capsys.readouterr().out
    assert "engine-1" in output and "5.6.1" in output and "were not tested" in output
    for argument in ("--assets-dir", "--expected-source-sha", "--private-root", "--env-file"):
        sys.argv[2:] = [argument, "unused"]
        with pytest.raises(SystemExit, match="2"):
            startup.main()
    sys.argv[2:] = ["--check-inputs-only"]
    with pytest.raises(SystemExit, match="2"):
        startup.main()
    assert calls == ["context", "info", "compose"]


@pytest.mark.parametrize("setting", ["name=rootless", "name=rootless,driver=example"])
def test_rootless_host_refused_before_preview_or_private_input_access(preview_host, setting, capsys):
    info, calls = preview_host
    info["SecurityOptions"].append(setting)
    assert startup.main() == 2
    assert "same rootful daemon" in capsys.readouterr().err
    sys.argv[1:] = ["--assets-dir", "/unused", "--expected-source-sha", "a" * 40,
                    "--private-root", "/unused", "--env-file", "/unused/env"]
    assert startup.main() == 2
    assert "Rootless Docker" in capsys.readouterr().err
    assert calls == ["context", "info"] * 2


@pytest.mark.parametrize("change", [
    {"OSType": "windows"}, {"Architecture": "arm64"}, {"ID": "private/path"},
    {"SecurityOptions": None}, {"SecurityOptions": "name=rootless"},
])
def test_host_check_refuses_unknown_or_incompatible_engine(preview_host, change, capsys):
    info, calls = preview_host
    info.update(change)
    assert startup.main() == 2
    assert "private/path" not in capsys.readouterr().err
    assert calls == ["context", "info"]


def test_host_check_stops_before_contacting_an_overridden_endpoint(preview_host, monkeypatch):
    _, calls = preview_host
    monkeypatch.setenv("DOCKER_HOST", "tcp://private.invalid")
    with pytest.raises(startup.InputError, match="DOCKER_HOST"):
        startup.check_host()
    monkeypatch.delenv("DOCKER_HOST")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(startup.InputError, match="non-root Linux operator"):
        startup.check_host()
    assert not calls


def test_host_check_sanitizes_docker_failures(preview_host, monkeypatch, capsys):
    def failed(*args):
        if args[0] == "context":
            return b"unix:///var/run/docker.sock"
        if args[0] == "info":
            return json.dumps(preview_host[0]).encode()
        raise subprocess.TimeoutExpired("private command", 10)

    monkeypatch.setattr(startup, "docker", failed)
    assert startup.main() == 2
    error = capsys.readouterr().err
    assert "Docker Compose" in error and "private command" not in error


def test_host_check_does_not_contact_a_remote_context(preview_host, monkeypatch, capsys):
    def remote(*args):
        assert args[0] == "context"
        return b"ssh://private.invalid"

    monkeypatch.setattr(startup, "docker", remote)
    assert startup.main() == 2
    error = capsys.readouterr().err
    assert "Unix socket" in error and "private.invalid" not in error


@pytest.mark.skipif(os.name != "posix", reason="Unix Docker socket and POSIX input custody")
def test_input_check_inspects_full_lock_once_without_creating_resources(tmp_path, monkeypatch, capsys):
    expected = "a" * 40
    services, plugin, other = ["example.invalid/" + role + "@sha256:" + digit * 64
                               for role, digit in zip(("services", "plugin", "other"), "123")]
    raw = json.dumps({"openbao_didcomm_image": plugin}).encode()
    receipt = {"source_sha": expected, "image_lock_sha256": hashlib.sha256(raw).hexdigest(),
               "images": {**dict.fromkeys(startup.CORE_SERVICES, services), "other": other}}
    for name in ("prepared-selfhost-bundle.zip", "selfhost-preparation-transaction.json",
                 "prepared-selfhost-product-descriptor.json"):
        (tmp_path / name).touch()
    (tmp_path / "prepared-selfhost-bundle.json").write_text(json.dumps(receipt))
    (tmp_path / "prepared-selfhost-images.json").write_bytes(raw)
    calls = []

    def docker(*args):
        if args[0] == "context":
            return b"unix:///run/docker.sock"
        if args[0] == "info":
            return json.dumps({"OSType": "linux", "Architecture": "amd64", "ID": "engine-1",
                               "SecurityOptions": ["name=rootless"]}).encode()
        assert args[:2] == ("image", "inspect")
        ref = args[2]
        calls.append(ref)
        return json.dumps([{"Id": "sha256:" + "4" * 64, "Os": "linux", "Architecture": platform,
                            "RepoDigests": [ref], "Config": {"Env": ["MARTY_UI_SHA=" + expected],
                            "Labels": {"org.opencontainers.image.revision": expected}}}]).encode()

    platform = "amd64"
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(startup, "docker", docker)
    monkeypatch.setattr(startup, "verify_receipt", lambda *args: receipt)
    monkeypatch.setattr(startup, "verify_descriptor", lambda *args: calls.append("descriptor"))
    argv = ["smoke_auth_image.py", "--assets-dir", str(tmp_path), "--expected-source-sha", expected]
    monkeypatch.setattr(sys, "argv", [*argv, "--check-inputs-only"])
    assert startup.main() == 0
    assert "startup was not run" in capsys.readouterr().out
    assert calls == ["descriptor", *sorted([services, plugin, other])]
    calls.clear()
    with pytest.raises(startup.InputError, match="engine changed"):
        startup.check_inputs(tmp_path, expected, engine_id="engine-2")
    assert calls == ["descriptor"]
    platform = "arm64"
    assert startup.main() == 2
    assert "Cannot verify local Linux/amd64 image" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit, match="2"):
        startup.main()
    monkeypatch.setattr(sys, "argv", [*argv, "--check-inputs-only", "--private-root", str(tmp_path)])
    with pytest.raises(SystemExit, match="2"):
        startup.main()


def test_runtime_observations_require_real_health_or_completed_job_and_omit_logs():
    state = {"StartedAt": "start", "Running": True, "Health": {"Status": "healthy", "Log": ["private"]}}
    record = {"Id": "container", "Image": "image", "State": state, "Config": {"Env": ["private"]}}
    assert startup.runtime_observation("flow", record) == {
        "service": "flow", "container_id": "container", "image_id": "image",
        "started_at": "start", "health": "healthy"}
    for change in ({"Running": False}, {"Health": {}}, {"Health": {"Status": "starting"}}):
        with pytest.raises(RuntimeError):
            startup.runtime_observation("flow", {**record, "State": {**state, **change}})
    with pytest.raises(RuntimeError):
        startup.runtime_observation("db-migrate", record)
    record["State"] = {"StartedAt": "start", "Status": "exited", "FinishedAt": "end", "ExitCode": 1}
    with pytest.raises(RuntimeError):
        startup.runtime_observation("db-migrate", record)
    record["State"]["ExitCode"] = 0
    assert startup.runtime_observation("db-migrate", record) == {
        "service": "db-migrate", "container_id": "container", "image_id": "image",
        "started_at": "start", "finished_at": "end", "exit_code": 0}


@pytest.fixture(scope="module")
def rendered_stack(tmp_path_factory):
    """Render the actual source layers with isolated, synthetic file and image inputs."""
    if os.name != "posix" or not shutil.which("docker"):
        pytest.skip("the source Compose projection requires POSIX paths and Docker Compose")
    root = tmp_path_factory.mktemp("auth-startup").resolve()
    project = "marty-auth-startup-" + "b" * 16
    bundle, secret, state = (root / name for name in ("bundle", "secrets", "state"))
    inputs = secret / "auth-startup-inputs"
    for path in (bundle, secret, state, inputs, state / "postgres", state / "redis", state / "applicant"):
        path.mkdir(mode=0o700)
    files = ["docker-compose.selfhost.prod.yml", "docker-compose.selfhost.bundle.override.yml",
             "docker-compose.selfhost.openbao.yml",
             *(f"deploy-config/compose/selfhost-installer/compose.{part}.yml"
               for part in ("installer", "runtime", "oidc-registry", "oidc-qualification-trust"))]
    for relative in [*files, "docker-compose.service.issuance-native-runtime.yml", "docker/init-databases.sh",
                     "scripts/load-secrets-env.sh", "scripts/load-openbao-token-and-start.sh",
                     "scripts/installer-auth-registry-start.sh"]:
        (bundle / relative).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, bundle / relative)
    env = dict(PATH=os.environ["PATH"], HOME=str(root), SELFHOST_STATE_DIR=str(state),
               SELFHOST_SECRET_DIR=str(secret), SELFHOST_IMAGE_TAG="1.0.0",
               MARTY_INSTALLATION_DIR=str(root), MARTY_INSTALLER_ID="startup-test",
               MARTY_INSTALLER_HELPER_IMAGE="example.invalid/helper:1",
               MARTY_INSTALLER_APPLICANT_CONTAINER_GID="10001", MARTY_INSTALLER_HTTPS_PORT="8443",
               MARTY_INSTALLER_INGRESS_CONNECT_TO="test.invalid", MARTY_INSTALLER_NGINX_CONFIG=str(root / "test.conf"),
               MARTY_KEYCLOAK_KMS_IMAGE="example.invalid/keycloak:1", MARTY_OPENBAO_DIDCOMM_IMAGE="example.invalid/bao:1",
               MARTY_EXTERNAL_OIDC_ISSUER="https://issuer.invalid", MARTY_EXTERNAL_OIDC_CLIENT_ID="auth-startup",
               MARTY_EXTERNAL_OIDC_ALGORITHMS="EdDSA", BAO_ADDR="https://openbao:8200",
               **{prefix + "_TLS_KMS_ADDR": "https://openbao:8200" for prefix in ENV_PREFIX_ROLE})

    def render(args, data=None):
        result = subprocess.run(
            ["docker", "compose", "--project-name", project, "--project-directory", str(bundle),
             *args, "config", "--format", "json"],
            input=data, capture_output=True, check=True, timeout=30, cwd=bundle, env=env)
        return json.loads(result.stdout)

    env_file = ["--env-file", str(ROOT / ".env.selfhost.production.example")]
    # The packager coalesces the base and image-map layers before the installer
    # applies its runtime layers. Compose handles resets differently across
    # several environment overlays, so the fixture must use that same boundary.
    packaged = render([*env_file, "-f", files[0], "-f", files[1], "--profile", "*"])
    (bundle / "docker-compose.yml").write_bytes(startup.compose_bytes(packaged))
    source = render([*env_file, "-f", "docker-compose.yml",
                     *(arg for name in files[2:] for arg in ("-f", name)), "--profile", "*"])
    model = startup.project_model(source, project, inputs)
    for item in model["secrets"].values():
        assert Path(item["file"]).is_relative_to(secret)
        Path(item["file"]).touch()
    for name in ("oidc-provider-registry.json", "oidc-provider-credentials.json",
                 "native-publishable-key", "issuer-ca.pem"):
        (inputs / name).touch()
    (root / "selfhost-tls-kms-roles.json").write_text(json.dumps({
        "schema": "marty.selfhost-disposable-tls-keys/v1",
        "roles": [{"role": role, "key_name": key, "version": 1} for role, key in KEY_NAMES.items()],
    }))
    images, records = {}, {}
    for name, service in model["services"].items():
        repo = service["image"].split(":")[0]
        if "/" not in repo:
            repo = "docker.io/library/" + repo
        digest = "sha256:" + hashlib.sha256(repo.encode()).hexdigest()
        ref = repo + "@" + digest
        service["image"] = images[name] = ref
        config = {"Cmd": ["/app/services/entrypoint.sh"], "User": "10001:10001"}
        if name in ("db-migrate", "kms-initialize"):
            config = {"Cmd": ["/app/run-migrations-with-secrets.sh"], "User": "appuser"}
        records[ref] = {"Id": digest, "RepoDigests": [ref.removeprefix("docker.io/library/")],
                        "Os": "linux", "Architecture": "amd64", "Config": config}
    network = {"Id": "b" * 64, "Name": project + "-private", "Internal": True, "Driver": "bridge",
               "Labels": {startup.LABEL: project}, "IPAM": {"Config": [{"Gateway": "172.25.0.1"}]}}
    args = dict(project=project, install_root=bundle, secret_root=secret, state_root=state,
                expected_images=images, image_records=records, owned_network=network)
    return model, args, render


def test_packaged_qualification_layer_keeps_the_issuer_ca_scoped_to_auth(rendered_stack):
    model, args, _ = rendered_stack
    target = "/etc/marty/oidc-reviewed-issuer-ca.pem"
    auth = model["services"]["auth"]
    assert auth["environment"]["SSL_CERT_FILE"] == target
    paths = [mount for mount in auth["volumes"] if mount["target"] == target]
    assert paths == [{"type": "bind", "source": str(args["secret_root"] / "auth-startup-inputs" / "issuer-ca.pem"),
                      "target": target, "read_only": True, "bind": {"create_host_path": False}}]
    assert all(mount["target"] != target for role, service in model["services"].items() if role != "auth"
               for mount in service.get("volumes", []))


def test_real_layers_and_frozen_model_pass_full_inventory_without_startup(rendered_stack):
    model, args, render = rendered_stack
    inventory = startup.validate_stack(model, **args)
    assert inventory["qualification"] == "unqualified"
    order = inventory["startup_order"]
    assert order[:2] == ["postgres", "redis"]
    assert order.index("revocation-profile-migrate") < order.index("db-migrate") < order.index("kms-initialize")
    assert order.index("organization") < order.index("flow")
    assert order.index("issuance-migrations") < order.index("issuance-native") < order.index("flow")
    assert [entry["service"] for entry in inventory["images"]] == [*order, "auth"]
    frozen = render(["-f", "-"], startup.compose_bytes(model))
    legacy_auth_settings = {
        "OIDC_ISSUER_URL", "OIDC_EXTERNAL_ISSUER_URL", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET",
        "OIDC_CLIENT_SECRET_FILE", "OIDC_REDIRECT_URI", "OIDC_ALLOWED_ALGORITHMS",
        "OIDC_TRUSTED_ENDPOINT_ORIGINS", "OIDC_SCOPES", "OIDC_TOKEN_ENDPOINT_AUTH_METHOD",
        "OIDC_USERINFO_MODE", "OIDC_PROMPT", "OIDC_MAX_AGE_SECONDS", "OIDC_NATIVE_PROOF_MODE",
        "SUPABASE_AUTH_UI_ORIGIN", "SUPABASE_PUBLISHABLE_KEY",
    }
    for candidate in (model, frozen):
        environment = candidate["services"]["auth"]["environment"]
        assert not legacy_auth_settings.intersection(environment)
        assert environment["OIDC_PROVIDER_MODE"] == "registry"
        assert environment["OIDC_PROVIDER_REGISTRY_FILE"] == candidate["services"]["flow"]["environment"][
            "OIDC_PROVIDER_REGISTRY_FILE"]
    for name, service in model["services"].items():
        assert frozen["services"][name].get("environment") == service.get("environment")
    assert startup.validate_stack(frozen, **args) == inventory


@pytest.mark.parametrize("change", [
    "different-digest", "different-architecture", "malformed-repodigests", "wrong-repository",
    "wrong-state", "wrong-socket", "missing-secret", "different-kms", "different-authority-key",
    "different-registry", "different-deployment-key", "different-signing-key", "missing-command",
    "different-registry-path", "missing-bootstrap-token",
])
def test_stack_refuses_mismatched_prepared_inputs(rendered_stack, change):
    model, args, _ = rendered_stack
    model, args = deepcopy(model), deepcopy(args)
    services = model["services"]
    record = args["image_records"][services["postgres"]["image"]]
    if change == "different-digest":
        record["RepoDigests"] = ["postgres@sha256:" + "0" * 64]
    elif change == "different-architecture":
        record["Architecture"] = "arm64"
    elif change == "malformed-repodigests":
        record["RepoDigests"] = services["postgres"]["image"]
    elif change == "wrong-repository":
        record["RepoDigests"] = ["other.invalid/" + record["RepoDigests"][0]]
    elif change == "wrong-state":
        mount = next(item for item in services["postgres"]["volumes"] if item["target"] == "/var/lib/postgresql/data")
        mount["source"] = str(args["state_root"] / "applicant")
    elif change == "wrong-socket":
        services["flow"]["volumes"] = [item for item in services["flow"]["volumes"] if item["type"] != "volume"]
    elif change == "missing-secret":
        services["auth"]["secrets"] = [item for item in services["auth"]["secrets"]
                                         if item["source"] != "external_oidc_client_secret"]
    elif change == "different-kms":
        services["db-migrate"]["environment"]["BAO_ADDR"] = "https://localhost:8200"
    elif change == "missing-bootstrap-token":
        services["kms-initialize"]["secrets"] = [
            item for item in services["kms-initialize"]["secrets"] if item["source"] != "openbao_bootstrap_token"]
    elif change == "different-registry-path":
        services["flow"]["environment"]["OIDC_PROVIDER_REGISTRY_FILE"] = "/etc/marty/other.json"
    elif change == "different-authority-key":
        services["flow"]["environment"]["MANAGED_AUTHORITY_TLS_KMS_KEY_NAME"] = KEY_NAMES["flow-client"]
    elif change == "different-registry":
        mount = next(item for item in services["flow"]["volumes"] if item["target"].endswith("registry.json"))
        mount["source"] = str(args["secret_root"] / "auth-startup-inputs" / "issuer-ca.pem")
    elif change == "different-deployment-key":
        services["deployment-profile"]["environment"]["GRPC_WORKLOAD_TLS_KMS_KEY_NAME"] = KEY_NAMES["flow-client"]
    elif change == "different-signing-key":
        services["signing-keys"]["environment"]["SIGNING_KEYS_INTEGRATION_SECRET_TLS_KMS_KEY_VERSION"] = "2"
    elif change == "missing-command":
        del services["issuance-native"]["command"]
    else:
        pytest.fail("unknown fixture change")
    with pytest.raises(ValueError):
        startup.validate_stack(model, **args)


def test_cleanup_refuses_changed_engine_before_any_removal(monkeypatch):
    monkeypatch.setattr(startup, "local_engine", lambda: {"ID": "other"})
    monkeypatch.setattr(startup, "docker", lambda *args: pytest.fail("unexpected Docker command"))
    with pytest.raises(RuntimeError, match="engine changed before cleanup"):
        startup.cleanup("fixture", "bridge", "bao", False, engine_id="original")


@pytest.mark.parametrize("remaining", ["container", "network", "volume", "changed-engine", None])
def test_cleanup_verifies_retirement_on_original_engine(monkeypatch, remaining):
    engines = iter(["original", "other" if remaining == "changed-engine" else "original"])
    monkeypatch.setattr(startup, "local_engine", lambda: {"ID": next(engines)})
    monkeypatch.setattr(startup, "inspected", lambda kind, identity: {"Labels": {startup.LABEL: "fixture"}})
    calls = []

    def docker(*args):
        calls.append(args)
        if ("network", "rm", "bridge") in calls and args[-1] == "name=fixture":
            kind = "container" if args[0] == "ps" else args[0]
            if kind == remaining:
                return b"leftover"
        return b""

    monkeypatch.setattr(startup, "docker", docker)
    if remaining is None:
        startup.cleanup("fixture", "bridge", "bao", True, engine_id="original")
        assert ("network", "disconnect", "bridge", "bao") in calls
        assert ("network", "rm", "bridge") in calls
        assert next(engines, None) is None
    else:
        error = "engine changed during cleanup" if remaining == "changed-engine" else f"still has a {remaining}"
        with pytest.raises(RuntimeError, match=error):
            startup.cleanup("fixture", "bridge", "bao", True, engine_id="original")
