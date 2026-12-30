#!/usr/bin/env python3
"""Opt-in packaged Auth startup with real, disposable service owners.

Consume an exact prepared bundle and render its private Compose environment. The
existing preview OpenBao/TLS preparation must be complete; this runner reuses
that owned key service and creates fresh database/cache and service containers.
It is never called by ordinary installation or CI. Running it is an explicit
runtime operation, not a source check. See docs/packaged-auth-startup.md.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import zipfile

from auth_startup_issuer import CLIENT_ID, CREDENTIALS_REFERENCE, PROVIDER_ID, issuer_fixture
from auth_startup_owner import bootstrap_owner
from auth_startup_stack import IMAGE_ID, LABEL, RUST_SERVICES, SETUP_JOBS, dependency_closure, validate_stack
from build_selfhost_image_lock import EXACT_IMAGE
from check_prepared_selfhost_consumer import verify_descriptor, verify_extracted_bundle, verify_receipt
from check_selfhost_locked_image_platform import validate_locked_image
from provision_selfhost_disposable_tls import preview_openbao_owner
from verify_auth_preview import verify_preview


MAX_BYTES = 2 * 1024 * 1024
CORE_SERVICES = ("auth", "flow", "organization", "event-stream")
EXTERNAL_KMS = frozenset({"openbao", "openbao-unseal", "openbao-bootstrap", "openbao-tls-init"})
INITIALIZERS = ("revocation-profile-migrate", "db-migrate", "kms-initialize", "issuance-migrations")
AUTH_COMPONENTS = frozenset({
    "database", "session_cache", "auth_rate_limit", "oidc", "flow_grpc",
    "organization_grpc", "event_outbox", "event_stream_grpc", "http_listener", "grpc_listener",
})


class FixtureCheckError(RuntimeError):
    """An operator-facing check with a message chosen by the fixture."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise FixtureCheckError(message)


def read(path: Path, maximum: int = MAX_BYTES) -> bytes:
    require(path.is_absolute() and path.resolve() == path and not path.is_symlink(),
            "Fixture input path is not canonical")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= maximum,
                "Fixture input is not a bounded regular file")
        result = stream.read(maximum + 1)
    require(len(result) <= maximum, "Fixture input exceeds its limit")
    return result


def write(path: Path, value: dict | bytes, mode: int = 0o600) -> None:
    raw = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        os.fchmod(stream.fileno(), mode)


def docker(*arguments: str, stdin: bytes | None = None, timeout: int = 60, with_stderr: bool = False) -> bytes:
    result = subprocess.run(["docker", *arguments], input=stdin, capture_output=True, timeout=timeout)
    # Never print Docker arguments, environment, logs or stderr: these can
    # contain disposable credentials even when the product uses secret files.
    if result.returncode:
        stderr = result.stderr.lower()
        indicators = (
            (b"no space left on device", "storage exhausted"),
            (b"permission denied", "permission denied"),
            (b"unhealthy", "container unhealthy"),
            (b"dependency failed", "dependency failed"),
            (b"no such file or directory", "required path absent"),
        )
        reason = next((description for marker, description in indicators if marker in stderr),
                      "Docker returned an error")
        raise FixtureCheckError(f"Owned Docker {arguments[0]} operation failed ({reason})")
    output = result.stdout + result.stderr if with_stderr else result.stdout
    require(len(output) <= 16 * MAX_BYTES, "Docker response exceeded its limit")
    return output


def inspected(kind: str, identity: str) -> dict:
    values = json.loads(docker(*([kind] if kind != "container" else []), "inspect", identity))
    require(isinstance(values, list) and len(values) == 1 and isinstance(values[0], dict),
            "Docker identity inspection was ambiguous")
    return values[0]


def wait_for_postgres(container_id: str) -> None:
    # The packaged healthcheck can pass against initdb's temporary Unix socket.
    # Confirm the final TCP listener before issuing the one-shot freshness query.
    docker(
        "exec", container_id, "/bin/sh", "-ec",
        'for attempt in $(seq 1 30); do '
        'pg_isready -q -h 127.0.0.1 -U marty -d marty -t 1 && exit 0; '
        'sleep 1; done; exit 1',
        timeout=65,
    )


def project_empty(project: str, *, after_cleanup: bool = False) -> None:
    message = "Auth fixture still has" if after_cleanup else "Fresh Auth fixture already has"
    for kind, command in (("container", ("ps", "-aq")), ("network", ("network", "ls", "-q")),
                          ("volume", ("volume", "ls", "-q"))):
        for criterion in (f"label=com.docker.compose.project={project}", f"label={LABEL}={project}",
                          f"name={project}"):
            require(not docker(*command, "--filter", criterion).strip(),
                    f"{message} a {kind}")


def owned_container(project: str, service: str, image_ids: dict[str, str]) -> dict:
    raw = docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={project}",
                 "--filter", f"label=com.docker.compose.service={service}").decode().splitlines()
    require(len(raw) == 1, "Expected exactly one owned service container")
    record = inspected("container", raw[0])
    labels = record.get("Config", {}).get("Labels") or {}
    require(labels.get(LABEL) == project and record.get("Image") == image_ids[service]
            and re.fullmatch(r"[a-f0-9]{64}", record.get("Id", "")) is not None,
            "Runtime container differs from the fixture image or ownership")
    return record


def auth_startup_diagnostics(project: str, image_ids: dict[str, str], issuer_requests: dict) -> dict:
    """Report only bounded observations from the failed, owned Auth container."""
    details = {"issuer_requests": issuer_requests, "container_verified": False}
    try:
        auth = owned_container(project, "auth", image_ids)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return details

    state = auth.get("State") or {}
    details["container_verified"] = True
    status = state.get("Status")
    if status in ("created", "running", "exited", "dead", "restarting", "paused", "removing"):
        details["container_state"] = status
    health = (state.get("Health") or {}).get("Status")
    if health in ("starting", "healthy", "unhealthy", "none"):
        details["container_health"] = health
    exit_code = state.get("ExitCode")
    if type(exit_code) is int and 0 <= exit_code <= 255:
        details["exit_code"] = exit_code
    details["oom_killed"] = state.get("OOMKilled") is True

    try:
        # Stdout and stderr may contain secrets. Only the fixed labels below leave this function.
        logs = docker("logs", "--tail", "64", auth["Id"], timeout=10, with_stderr=True).lower()
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return details
    markers = {
        "dispatcher_started": b"starting canonical rust service: auth",
        "configuration": b"invalid auth configuration",
        "database": b"error: database(",
        "cache": b"error: cache(",
        "oidc": b"error: oidc(",
        "grpc": b"error: grpc(",
        "outbox": b"error: outbox(",
        "runtime": b"error: runtime(",
        "permission": b"permission denied",
        "certificate_trust": b"unknownissuer",
        "binding_required": b"managed_authentication_required",
    }
    details["observed_checks"] = [name for name, indicator in markers.items() if indicator in logs]
    return details


def project_model(source: dict, project: str, inputs: Path) -> dict:
    """Project only disposal/network/issuer inputs; keep product owner commands."""
    model = deepcopy(source)
    model["name"] = project
    services = model["services"]
    for name in EXTERNAL_KMS:
        services.pop(name, None)
    for name, service in services.items():
        # The already verified preview KMS stays alive in its own project.
        for dependency in EXTERNAL_KMS:
            service.get("depends_on", {}).pop(dependency, None)
        service["networks"] = {"default": None}
        service["ports"] = []
        service["restart"] = "no"
        service.pop("container_name", None)
        service.pop("profiles", None)
        service.setdefault("labels", {})[LABEL] = project
    # Runtime overlays remove completed jobs. A fresh DB still needs these
    # existing owners in their original order, including tenant KMS bootstrap.
    for job in INITIALIZERS:
        require(job in services, "Prepared model omits a required migration owner")
        services["flow"].setdefault("depends_on", {})[job] = {
            "condition": "service_completed_successfully", "required": True,
        }
    for name in RUST_SERVICES.intersection(services):
        for job in ("db-migrate", "kms-initialize"):
            services[name].setdefault("depends_on", {})[job] = {
                "condition": "service_completed_successfully", "required": True,
            }
    for name in ("issuance", "issuance-native"):
        services[name].setdefault("depends_on", {})["issuance-migrations"] = {
            "condition": "service_completed_successfully", "required": True,
        }
    for name in ("organization", "db-migrate", "kms-initialize"):
        services[name]["environment"]["MARTY_ORG_ADMIN_EMAIL"] = "auth-startup@fixture.invalid"
    for name in ("auth", "flow"):
        service = services[name]
        service["environment"]["OIDC_PROVIDER_REGISTRY_FILE"] = "/etc/marty/oidc-provider-registry.json"
        for mount in service.get("volumes", []):
            if mount.get("target") == "/etc/marty/oidc-provider-registry.json":
                mount["source"] = str(inputs / "oidc-provider-registry.json")
    auth = services["auth"]
    require(auth["environment"].get("OIDC_PROVIDER_MODE") == "registry",
            "Render the product external-OIDC and registry layers before this fixture")
    for mount in auth.get("volumes", []):
        if mount.get("target") == "/etc/marty/oidc-provider-credentials.json":
            mount["source"] = str(inputs / "oidc-provider-credentials.json")
        if mount.get("target") == "/etc/marty/oidc-native-publishable-key":
            mount["source"] = str(inputs / "native-publishable-key")
    ca_target = "/etc/marty/oidc-reviewed-issuer-ca.pem"
    ca_mounts = [mount for mount in auth.get("volumes", []) if mount.get("target") == ca_target]
    require(auth["environment"].get("SSL_CERT_FILE") == ca_target and len(ca_mounts) == 1
            and ca_mounts[0].get("type") == "bind" and ca_mounts[0].get("read_only") is True
            and ca_mounts[0].get("bind", {}).get("create_host_path") is False,
            "Prepared qualification layer must project the reviewed issuer trust into Auth")
    ca_mounts[0]["source"] = str(inputs / "issuer-ca.pem")
    model["secrets"]["external_oidc_client_secret"]["file"] = str(inputs / "client-secret")
    order = dependency_closure(model)
    model["services"] = {name: services[name] for name in order}
    model["networks"] = {"default": {"name": project + "-private", "external": True}}
    for category in ("secrets", "configs"):
        used = {item["source"] for service in model["services"].values()
                for item in service.get(category, [])}
        model[category] = {name: value for name, value in model.get(category, {}).items() if name in used}
    used_volumes = {mount["source"] for service in model["services"].values()
                    for mount in service.get("volumes", []) if mount.get("type") == "volume"}
    model["volumes"] = {name: {**value, "name": project + "_" + name,
                              "labels": {**value.get("labels", {}), LABEL: project}}
                        for name, value in model.get("volumes", {}).items() if name in used_volumes}
    return model


def compose_bytes(model: dict) -> bytes:
    # Some versions already escape every dollar in JSON output. Use the
    # bundle's validated, literal password marker to distinguish the formats.
    template = model["services"]["auth"]["environment"]["DATABASE_URL_TEMPLATE"]
    escaped = ":$${MARTY_DB_PASSWORD}@" in template
    require(escaped or ":${MARTY_DB_PASSWORD}@" in template, "Unknown Compose escaping")

    def escape(value):
        if isinstance(value, str):
            return value.replace("$", "$$")
        if isinstance(value, dict):
            return {key: escape(item) for key, item in value.items()}
        if isinstance(value, list):
            return [escape(item) for item in value]
        return value
    return (json.dumps(model if escaped else escape(model), sort_keys=True, indent=2) + "\n").encode()


def preparation_evidence(receipt: dict, stage: dict, preview: dict, bundle: Path) -> dict:
    """Match both staged reports to the recomputed preparation receipt."""
    require(isinstance(stage, dict) and stage.get("schema") == "marty.selfhost-disposable-stage/v1"
            and stage.get("qualification") == "unqualified" and stage.get("install_root") == str(bundle)
            and all(stage.get(key) == receipt[key] for key in (
                "source_sha", "run_id", "archive_sha256", "image_lock_sha256")),
            "Staged preview lineage differs")
    require(isinstance(preview, dict) and all(preview.get(key) == receipt[key]
            for key in ("source_sha", "run_id")), "OpenBao preparation lineage differs")
    return {key: receipt[key] for key in (
        "source_sha", "run_id", "archive_sha256", "image_lock_sha256", "transaction_sha256")}


def runtime_observation(name: str, record: dict) -> dict:
    """Keep only inspected identities, times and readiness, never logs or environment."""
    state = record["State"]
    result = {"service": name, "container_id": record["Id"], "image_id": record["Image"],
              "started_at": state["StartedAt"]}
    if name in SETUP_JOBS:
        require(state.get("Status") == "exited" and state.get("ExitCode") == 0,
                "Owner initializer did not complete successfully")
        return {**result, "finished_at": state["FinishedAt"], "exit_code": 0}
    require(state.get("Running") is True and state.get("Health", {}).get("Status") == "healthy",
            "Runtime dependency is not healthy")
    return {**result, "health": "healthy"}


class InputError(RuntimeError):
    """Public prerequisite diagnostic. Never include local paths or Docker output."""


def local_engine() -> dict:
    """Read only the daemon fields used for image and preview checks."""
    if os.environ.get("DOCKER_HOST"):
        raise InputError("Unset DOCKER_HOST and select a local Docker context")
    try:
        endpoint = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}").strip()
    except (OSError, RuntimeError, subprocess.SubprocessError):
        raise InputError("Cannot inspect the selected Docker context") from None
    if not endpoint.startswith(b"unix:///"):
        raise InputError("Select a local Docker daemon over a Unix socket")
    fields = ("ID", "OSType", "Architecture", "SecurityOptions")
    template = "{" + ",".join('"' + key + '":{{json .' + key + '}}' for key in fields) + "}"
    try:
        info = json.loads(docker("info", "--format", template))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        raise InputError("Cannot inspect the selected local Docker daemon") from None
    if (not isinstance(info, dict) or info.get("OSType") != "linux"
            or info.get("Architecture") not in ("x86_64", "amd64")):
        raise InputError("Select a local Linux/amd64 Docker daemon")
    return info


def check_host() -> tuple[str, str]:
    """Check the disposable preview operator's side without invoking sudo."""
    if sys.platform != "linux" or os.geteuid() == 0:
        raise InputError("Run the disposable preview as a non-root Linux operator")
    info = local_engine()
    engine = info.get("ID")
    options = info.get("SecurityOptions")
    if (not isinstance(engine, str) or not re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", engine)
            or not isinstance(options, list)
            or not all(isinstance(option, str) and option.startswith("name=") for option in options)):
        raise InputError("Cannot verify Docker engine identity and security options")
    if any(option.split(",", 1)[0] == "name=rootless" for option in options):
        raise InputError("Rootless Docker selected. Disposable OpenBao requires the operator "
                         "and privileged TLS helper to use the same rootful daemon")
    try:
        compose = docker("compose", "version", "--short").decode("ascii").strip()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        raise InputError("Cannot run Docker Compose on the selected host") from None
    if len(compose) > 128 or not re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+~-]*", compose):
        raise InputError("Cannot verify the Docker Compose version")
    return engine, compose


def check_core_revision(images: dict, records: dict, expected: str, *, model: dict | None = None) -> None:
    """Verify the build identity directly on the locked images before staging."""
    for name in CORE_SERVICES:
        config = records[images[name]]["Config"]
        revisions = [item for item in (config.get("Env") or []) if item.startswith("MARTY_UI_SHA=")]
        if ((config.get("Labels") or {}).get("org.opencontainers.image.revision") != expected
                or revisions != ["MARTY_UI_SHA=" + expected]):
            raise InputError(f"{name} image source differs from the selected revision")
        if model is not None:
            service = model["services"][name]
            require(service["image"] == images[name]
                    and service.get("environment", {}).get("MARTY_UI_SHA", expected) == expected,
                    "Compose changes the packaged image source")


def check_inputs(assets: Path, expected: str, *,
                 engine_id: str | None = None, auth_preview_run_id: str | None = None) -> tuple[dict, bytes, dict]:
    """Use the same preparation and image inventory for input checks and startup."""
    if not re.fullmatch(r"[a-f0-9]{40}", expected):
        raise InputError("Expected source revision must be exact")
    archive = assets / "prepared-selfhost-bundle.zip"
    lock = assets / "prepared-selfhost-images.json"
    transaction = assets / "selfhost-preparation-transaction.json"
    receipt_path = assets / "prepared-selfhost-bundle.json"
    descriptor = assets / "prepared-selfhost-product-descriptor.json"
    required = (archive, lock, transaction, receipt_path)
    if auth_preview_run_id is None:
        required += (descriptor,)
    missing = [path.name for path in required
               if not path.is_file() or path.is_symlink()]
    if missing:
        raise InputError("Missing regular preparation files: " + ", ".join(missing))
    if os.name != "posix":
        raise InputError("Use the local Linux/amd64 host for input verification")
    identity = json.loads(read(receipt_path))
    if not isinstance(identity, dict) or identity.get("source_sha") != expected:
        raise InputError("Preparation receipt belongs to another source revision")
    if auth_preview_run_id is None:
        receipt = verify_receipt(archive, lock, transaction, receipt_path, expected)
        verify_descriptor(archive, lock, transaction, receipt_path, descriptor)
    else:
        receipt = verify_preview(assets, expected, auth_preview_run_id)
    raw = read(lock)
    require(hashlib.sha256(raw).hexdigest() == receipt["image_lock_sha256"], "Prepared lock changed")
    images = receipt["images"]
    references = [*images.values(), json.loads(raw)["openbao_didcomm_image"]]
    if (not all(name in images for name in CORE_SERVICES)
            or not all(isinstance(ref, str) and EXACT_IMAGE.fullmatch(ref) for ref in references)):
        raise InputError("Prepared lock lacks core services or exact image digests")
    info = local_engine()
    if engine_id is not None and info.get("ID") != engine_id:
        raise InputError("Docker engine changed before image verification")
    records = {}
    for ref in sorted(set(references)):
        try:
            record = inspected("image", ref)
            validate_locked_image(ref, record)
            require(IMAGE_ID.fullmatch(record.get("Id", "")) is not None, "Missing inspected image ID")
        except (RuntimeError, ValueError, subprocess.SubprocessError):
            raise InputError(f"Cannot verify local Linux/amd64 image {ref}") from None
        records[ref] = record
    check_core_revision(images, records, expected)
    return receipt, raw, records


def curl(container: str, path: str, *, port: int, method: str = "GET",
         payload: bytes | None = None, headers: dict[str, str] | None = None) -> bytes:
    require(path.startswith("/") and not path.startswith("//") and "\n" not in path,
            "Owner request path is invalid")
    # A curl config on stdin keeps credentials out of Docker exec argv. HTTP is
    # confined to the inspected service's own loopback; peer gRPC remains mTLS.
    entries = {"url": f"http://127.0.0.1:{port}{path}", "request": method,
               "noproxy": "*", "max-time": "20", "max-filesize": str(MAX_BYTES),
               "write-out": "\\n%{http_code}"}
    def quote(value: str) -> str:
        require("\r" not in value and "\n" not in value and "\0" not in value,
                "Owner request contains an invalid header")
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    config = "silent\nshow-error\n" + "".join(key + " = " + quote(value) + "\n" for key, value in entries.items())
    config += "".join("header = " + quote(key + ": " + value) + "\n" for key, value in (headers or {}).items())
    if payload is not None:
        config += "data-binary = " + quote(payload.decode().rstrip("\n")) + "\n"
    raw = docker("exec", "--interactive", container, "curl", "--config", "-", stdin=config.encode(), timeout=25)
    body, separator, status = raw.rpartition(b"\n")
    require(separator and status == b"200" and len(body) <= MAX_BYTES,
            "Owned HTTP operation did not return bounded HTTP 200")
    return body


def cleanup(project: str, network_id: str, bao_id: str, attached: bool, *, engine_id: str) -> None:
    require(local_engine().get("ID") == engine_id, "Docker engine changed before cleanup")
    # Cleanup uses inspected immutable IDs and two ownership labels. It never
    # runs down against an operator-supplied Compose project or removes the KMS.
    ids = docker("ps", "-aq", "--filter", f"label={LABEL}={project}").decode().splitlines()
    for identity in ids:
        record = inspected("container", identity)
        labels = record.get("Config", {}).get("Labels") or {}
        require(labels.get(LABEL) == project and labels.get("com.docker.compose.project") == project,
                "Cleanup encountered a container outside its fixture")
        docker("rm", "--force", "--volumes", record["Id"])
    for name in docker("volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}").decode().splitlines():
        record = inspected("volume", name)
        require(record["Name"].startswith(project + "_") and not record.get("Options")
                and record.get("Labels", {}).get(LABEL) == project,
                "Cleanup encountered a volume outside its fixture")
        docker("volume", "rm", name)
    if attached:
        docker("network", "disconnect", network_id, bao_id)
    network = inspected("network", network_id)
    require(network.get("Labels", {}).get(LABEL) == project and not network.get("Containers"),
            "Cleanup bridge has unexpected consumers; retained for inspection")
    docker("network", "rm", network_id)
    project_empty(project, after_cleanup=True)
    require(local_engine().get("ID") == engine_id, "Docker engine changed during cleanup")


def execute(args) -> dict:
    engine_id, compose_version = check_host()
    root = args.private_root
    require(os.name == "posix" and root.is_absolute() and root.resolve() == root
            and root.is_dir() and not root.is_symlink() and root.stat().st_uid == os.getuid()
            and root.stat().st_mode & 0o077 == 0, "A private, owned staged root is required")
    bundle, secret_root, state_root = root / "install/selfhost-prepared", root / "secrets", root / "state"
    preview_run = args.auth_preview_run_id
    receipt, lock, records = check_inputs(args.assets_dir, args.expected_source_sha, engine_id=engine_id,
                                          auth_preview_run_id=preview_run)
    verify_extracted_bundle(args.assets_dir / "prepared-selfhost-bundle.zip", bundle)
    require(read(bundle / ".marty-selfhost-images.json") == lock, "Staged image lock differs")
    stage = json.loads(read(root / "stage.json"))
    require(stage.get("auth_preview_run_id") == preview_run, "Staging and startup preparation modes differ")
    preparation = preparation_evidence(receipt, stage, json.loads(read(root / "openbao.json")), bundle)
    expected_images = receipt["images"]
    project = "marty-auth-startup-" + secrets.token_hex(8)
    project_empty(project)
    require(args.env_file.is_relative_to(root) and args.env_file.stat().st_mode & 0o077 == 0,
            "Compose environment must be a private file in the staged root")
    env_bytes = read(args.env_file, 128 * 1024)
    # Render only the exact verified bundle's files. An arbitrary supplied JSON
    # model could replace an initializer while claiming it ran the normal owner.
    files = ("docker-compose.yml", "docker-compose.selfhost.openbao.yml",
             "deploy-config/compose/selfhost-installer/compose.installer.yml",
             "deploy-config/compose/selfhost-installer/compose.runtime.yml",
             "deploy-config/compose/selfhost-installer/compose.oidc-registry.yml",
             "deploy-config/compose/selfhost-installer/compose.oidc-qualification-trust.yml")
    render = ["compose", "--project-name", project, "--project-directory", str(bundle),
              "--env-file", str(args.env_file)]
    for relative in files:
        read(bundle / relative)
        render.extend(("-f", str(bundle / relative)))
    source_bytes = docker(*render, "--profile", "*", "config", "--format", "json")
    source = json.loads(source_bytes)
    bao_project, _ = preview_openbao_owner(root, root / "openbao-state", bundle)
    bao_ids = docker("ps", "-q", "--filter", f"label=com.docker.compose.project={bao_project}",
                     "--filter", "label=com.docker.compose.service=openbao").decode().splitlines()
    require(len(bao_ids) == 1, "The owned preview KMS is ambiguous")
    bao = inspected("container", bao_ids[0])
    bao_image = json.loads(lock)["openbao_didcomm_image"]
    require(bao["Config"]["Image"] == bao_image and bao["Image"] == records[bao_image]["Id"],
            "OpenBao does not use the inspected locked image")
    if local_engine().get("ID") != engine_id:
        raise InputError("Docker engine changed during OpenBao verification")
    evidence = root / "auth-startup-evidence"
    evidence.mkdir(mode=0o700, exist_ok=False)
    inputs = secret_root / "auth-startup-inputs"
    inputs.mkdir(mode=0o700, exist_ok=False)
    started = {"schema": "elevenid.packaged-auth-startup/v1", "status": "started",
               "project": project, "source_sha": args.expected_source_sha,
               "preparation": preparation, "engine_id": engine_id, "compose_version": compose_version,
               "openbao_project": bao_project, "openbao_container_id": bao["Id"],
               "openbao_image": bao["Config"]["Image"], "openbao_image_id": bao["Image"],
               "source_environment_sha256": hashlib.sha256(env_bytes).hexdigest(),
               "source_model_sha256": hashlib.sha256(source_bytes).hexdigest(),
               "signed_bootstrap_qualified": False, "installed_journey_qualified": False,
               "installation_ready": False, "automatic_replay_allowed": False}
    write(evidence / "started.json", started)
    network_id = docker("network", "create", "--internal", "--driver", "bridge", "--label",
                        f"{LABEL}={project}", project + "-private").decode().strip()
    attached = False
    outcome = None
    phase = "issuer_setup"
    service_name = None
    try:
        network = inspected("network", network_id)
        require(network.get("Name") == project + "-private" and network.get("Driver") == "bridge"
                and network.get("Internal") is True and network.get("Labels", {}).get(LABEL) == project
                and not network.get("Containers"), "Issuer bridge does not belong to the fresh fixture")
        gateway = network["IPAM"]["Config"][0]["Gateway"]
        with issuer_fixture(root, gateway) as issuer:
            organization_id = source["services"]["auth"]["environment"]["AUTH_ORGANIZATION_ID"]
            public_origin = source["services"]["auth"]["environment"]["AUTH_PUBLIC_API_ORIGIN"]
            write(inputs / "oidc-provider-registry.json", {"schema_version": 1, "registrations": [
                issuer.registration(organization_id, public_origin.rstrip("/") + "/v1/auth/callback")
            ]}, 0o444)
            write(inputs / "oidc-provider-credentials.json", {"schema_version": 1, "credentials": [{
                "reference": CREDENTIALS_REFERENCE, "provider_registration_id": PROVIDER_ID,
                "provider_registration_revision": 1, "issuer": issuer.issuer, "client_id": CLIENT_ID,
                "client_secret_file": "/run/marty-oidc-private/client-secret",
            }]}, 0o444)
            write(inputs / "client-secret", secrets.token_hex(32).encode(), 0o444)
            write(inputs / "native-publishable-key", b"", 0o444)
            write(inputs / "issuer-ca.pem", read(issuer.ca_certificate), 0o444)
            phase = "compose_validation"
            model = project_model(source, project, inputs)
            validation = dict(project=project, install_root=bundle, secret_root=secret_root,
                              state_root=state_root, expected_images=expected_images,
                              image_records=records, owned_network=network)
            inventory = validate_stack(model, **validation)
            check_core_revision(expected_images, records, args.expected_source_sha, model=model)
            image_ids = {name: records[service["image"]]["Id"] for name, service in model["services"].items()}
            write(evidence / "configuration.json", inventory)
            frozen = evidence / "runtime.compose.json"
            write(frozen, compose_bytes(model))
            compose = ("compose", "--project-name", project, "--project-directory", str(bundle), "-f", str(frozen))
            # Round-trip the frozen model before starting a product container.
            rendered = json.loads(docker(*compose, "config", "--format", "json"))
            require(rendered["services"].keys() == model["services"].keys()
                    and validate_stack(rendered, **validation) == inventory,
                    "Frozen Compose service inventory changed during interpolation")
            for name in model["services"]:
                require(rendered["services"][name].get("environment", {}) == model["services"][name].get("environment", {}),
                        "Frozen Compose environment changed during interpolation")
            phase = "openbao_network_attachment"
            docker("network", "connect", "--alias", "openbao", network_id, bao["Id"])
            attached = True
            phase = "storage_startup"
            docker(*compose, "up", "--detach", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "90", "postgres", "redis", timeout=100)

            def container(name: str) -> dict:
                return owned_container(project, name, image_ids)

            # The first Compose operation starts both stores together. Each
            # later group is inspected before starting the next dependency.
            groups = []
            observed_ids = {}

            def observe(*names: str, waited_id: str | None = None) -> dict:
                records = {name: container(name) for name in names}
                if waited_id is not None:
                    require(len(names) == 1 and records[names[0]]["Id"] == waited_id,
                            "Initializer identity changed after wait")
                group = [runtime_observation(name, record) for name, record in records.items()]
                write(evidence / f"runtime-{len(groups) + 1:02d}.json", {"services": group})
                groups.append(group)
                observed_ids.update({name: record["Id"] for name, record in records.items()})
                return records

            phase = "storage_freshness"
            stores = observe("postgres", "redis")
            postgres, redis = stores["postgres"], stores["redis"]
            wait_for_postgres(postgres["Id"])

            def sql(query: str) -> bytes:
                return docker("exec", postgres["Id"], "psql", "-U", "marty", "-d", "marty", "-At", "-c", query).strip()
            require(sql("SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema')") == b"0",
                    "The packaged fixture database is not fresh")
            keyspace = docker("exec", redis["Id"], "redis-cli", "-s", "/data/run/redis.sock",
                              "--raw", "INFO", "keyspace").strip()
            require(keyspace == b"# Keyspace", "The packaged fixture cache is not fresh")
            write(evidence / "fresh-storage.json", {"postgres_image_id": postgres["Image"],
                                                    "redis_image_id": redis["Image"], "application_tables": 0,
                                                    "redis_nonempty_databases": 0})
            # Initializers are original image owners, run once with retained
            # containers; no direct schema or active-binding SQL is performed.
            for name in dependency_closure(model):
                if name in {"postgres", "redis", "auth"}:
                    continue
                service_name = name
                phase = "owner_initializer" if name in SETUP_JOBS else "dependency_startup"
                if name in SETUP_JOBS:
                    docker(*compose, "up", "--detach", "--no-build", "--no-deps", "--pull", "never", name)
                    record = container(name)
                    require(docker("wait", record["Id"], timeout=240).strip() == b"0", "An owner initializer failed")
                    observe(name, waited_id=record["Id"])
                else:
                    # Compose waits for the image's declared readiness without
                    # replacing it. Its timeout is bounded per real dependency.
                    docker(*compose, "up", "--detach", "--no-build", "--no-deps", "--pull", "never",
                           "--wait", "--wait-timeout", "90", name, timeout=100)
                    observe(name)

            def organization_command(command: str, payload: bytes) -> bytes:
                require(command in {"oidc-bootstrap-inspect", "oidc-identity-link"}, "Unsupported owner command")
                return docker("exec", "--interactive", observed_ids["organization"], "/bin/sh", "-ec",
                              '. /app/load-secrets-env.sh; exec /usr/local/bin/marty-organization "$1"',
                              "auth-startup-owner", command, stdin=payload)

            def flow_request(method, path, payload, headers):
                encoded = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
                return curl(observed_ids["flow"], path, port=8011, method=method, payload=encoded, headers=headers)

            phase = "owner_binding"
            service_name = None
            owner = bootstrap_owner(organization_id=organization_id, issuer=issuer.issuer,
                                    provider_subject="owned-startup-" + secrets.token_hex(12),
                                    provider_id=PROVIDER_ID, provider_revision=1, client_id=CLIENT_ID,
                                    service_token=read(secret_root / "grpc_service_token", 4096).decode().strip(),
                                    organization_command=organization_command, flow_request=flow_request,
                                    evidence_dir=evidence / "owner")
            before = issuer.snapshot()
            phase = "auth_startup"
            service_name = "auth"
            docker(*compose, "up", "--detach", "--no-build", "--no-deps", "--pull", "never",
                   "--wait", "--wait-timeout", "90", "auth", timeout=100)
            phase = "auth_observation"
            auth = observe("auth")["auth"]
            require(docker("exec", auth["Id"], "id", "-u").strip() == b"10001",
                    "Auth did not retain its healthy runtime identity")
            health = json.loads(curl(auth["Id"], "/health", port=8001))
            ready = json.loads(curl(auth["Id"], "/ready", port=8001))
            version = json.loads(curl(auth["Id"], "/version", port=8001))
            require(health.get("status") == "healthy" and AUTH_COMPONENTS <= set(health.get("components", {}))
                    and all(health["components"][name].get("status") == "healthy" for name in AUTH_COMPONENTS)
                    and ready.get("ready") is True and ready.get("required_components_healthy") is True
                    and version.get("service") == "auth" and version.get("build_revision") == args.expected_source_sha,
                    "Auth did not report the exact healthy production build")
            after = issuer.snapshot()
            require(all(after["request_counts"][key] > before["request_counts"][key] for key in ("discovery", "jwks")),
                    "Auth startup did not read the owned HTTPS discovery and JWKS")
            require(sql("SELECT to_regclass('auth_service.audit_logs') IS NOT NULL AND to_regclass('auth_service.session_history') IS NOT NULL") == b"t",
                    "Auth schema was not established")
            outcome = {**started, "status": "startup_observed", "packaged_startup_observed": True,
                       "image_id": auth["Image"], "container_id": auth["Id"], "runtime_uid": 10001,
                       "health": health, "readiness": ready, "version": version,
                       "startup_groups": groups, "issuer_before_auth": before,
                       "owner": owner, "issuer": after, "auth_schema_present": True}
            write(evidence / "startup-observed.json", outcome)
    except BaseException as error:
        failure = {"phase": phase, "service": service_name, "error_class": type(error).__name__}
        if isinstance(error, FixtureCheckError):
            failure["check"] = str(error)
        if phase == "auth_startup":
            try:
                failure["auth"] = auth_startup_diagnostics(project, image_ids, issuer.request_counts())
            except Exception:
                # Diagnostics are best effort and must not obscure the original startup failure.
                failure["auth_diagnostics_unavailable"] = True
        if preview_run:
            print("PACKAGED_AUTH_HOSTED_FAILURE " + json.dumps(failure, sort_keys=True), file=sys.stderr)
        write(evidence / "failure.json", {**started, "status": "failed", **failure})
        raise
    finally:
        try:
            cleanup(project, network_id, bao["Id"], attached, engine_id=engine_id)
            write(evidence / "cleanup.json", {"project": project, "engine_id": engine_id,
                                               "owned_containers_removed": True, "owned_volumes_removed": True,
                                               "owned_network_removed": True, "preview_kms_retained": True,
                                               "private_state_retained": True})
        except BaseException:
            write(evidence / "cleanup-required.json", {"project": project, "engine_id": engine_id,
                                                        "network_id": network_id,
                                                        "preview_kms_container": bao["Id"]})
            raise
    require(outcome is not None, "Startup produced no observation")
    return outcome


def hosted_success_record(outcome: dict, run_id: str) -> dict:
    # Retain identities and observations on the ephemeral runner. Owner bodies,
    # environment values and private paths stay in its private evidence tree.
    owner = outcome["owner"]
    issuer = outcome["issuer"]
    return {
        "schema": "elevenid.packaged-auth-hosted-audit/v1",
        "source_sha": outcome["source_sha"],
        "run_id": run_id,
        "engine_id": outcome["engine_id"],
        "project": outcome["project"],
        "openbao_project": outcome["openbao_project"],
        "openbao_container_id": outcome["openbao_container_id"],
        "openbao_image_id": outcome["openbao_image_id"],
        "services": [
            {key: service[key] for key in ("service", "container_id", "image_id")}
            for group in outcome["startup_groups"] for service in group
        ],
        "auth_container_id": outcome["container_id"],
        "binding": {key: owner[key] for key in ("flow_definition_id", "flow_definition_version",
                                               "binding_revision", "configuration_digest",
                                               "binding_enabled", "owner_binding_read_back")},
        "issuer": {key: issuer[key] for key in ("request_counts", "documents", "ca_sha256")},
        "fixture_retired": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--check-host-only", action="store_true",
                        help="inspect the local preview operator, Docker and Compose without bundle inputs")
    checks.add_argument("--check-inputs-only", action="store_true",
                        help="verify preparation and local images without staging or starting services")
    parser.add_argument("--private-root", type=Path)
    parser.add_argument("--assets-dir", type=Path)
    parser.add_argument("--env-file", type=Path,
                        help="private environment for the exact prepared self-host bundle")
    parser.add_argument("--expected-source-sha")
    parser.add_argument("--auth-preview-run-id", help="Admit a separately attested disposable Auth preview")
    args = parser.parse_args()
    if args.check_host_only:
        if any(value is not None for value in (
                args.private_root, args.env_file, args.assets_dir, args.expected_source_sha, args.auth_preview_run_id)):
            parser.error("--check-host-only takes no preparation or private inputs")
    elif args.assets_dir is None or args.expected_source_sha is None:
        parser.error("provide --assets-dir and --expected-source-sha")
    elif args.check_inputs_only:
        if args.private_root or args.env_file:
            parser.error("--check-inputs-only takes no private root or environment")
    elif not args.private_root or not args.env_file:
        parser.error("startup requires --private-root and --env-file")
    try:
        if args.check_host_only:
            engine, compose = check_host()
            print(f"Operator Docker engine {engine}, Compose {compose}. "
                  "Verify the privileged helper uses this same engine. "
                  "Bridge binding and packaged startup were not tested.")
            return 0
        if args.check_inputs_only:
            _, _, records = check_inputs(args.assets_dir, args.expected_source_sha,
                                         auth_preview_run_id=args.auth_preview_run_id)
            print(f"Verified preparation and {len(records)} local images. Packaged startup was not run.")
            return 0
        outcome = execute(args)
        if args.auth_preview_run_id:
            print("PACKAGED_AUTH_HOSTED_AUDIT " + json.dumps(
                hosted_success_record(outcome, args.auth_preview_run_id), sort_keys=True))
    except InputError as error:
        print(f"Packaged Auth prerequisite failed: {error}", file=sys.stderr)
        return 2
    except FixtureCheckError as error:
        print(f"Packaged Auth fixture check failed: {error}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        print(f"Packaged Auth startup stopped ({type(error).__name__}); retain its private evidence.", file=sys.stderr)
        return 2
    print("Packaged Auth startup observed; installed login and signed bootstrap remain unqualified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
