#!/usr/bin/env python3
"""Read-only inventory of a disposable packaged Auth startup topology.

The caller verifies and extracts the prepared self-host bundle, provisions its
existing full workload identity inventory and renders Compose before calling
this module. It does not generate a substitute stack, provision identities,
start containers or grant installer activation. Docker inspection records must
come from the local daemon, not from an operator-supplied evidence document.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

if __package__:
    from .check_selfhost_locked_image_platform import validate_locked_image
    from .compose_config_model import native_dispatcher_model
    from .provision_selfhost_disposable_tls import KEY_NAMES, verified_key_metadata
else:
    from check_selfhost_locked_image_platform import validate_locked_image
    from compose_config_model import native_dispatcher_model
    from provision_selfhost_disposable_tls import KEY_NAMES, verified_key_metadata


LABEL = "marty.auth-startup-fixture"
PROJECT = re.compile(r"marty-auth-startup-[0-9a-f]{16}\Z")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
SERVICE_COMMAND = ["/app/services/entrypoint.sh"]
REGISTRY_COMMAND = ["/bin/sh", "/app/installer-auth-registry-start.sh"]
ROOTS = ("db-migrate", "kms-initialize", "issuance-migrations", "auth",
         "flow", "organization", "event-stream")
SETUP_JOBS = frozenset({
    "db-migrate", "revocation-profile-migrate", "issuance-migrations",
    "kms-initialize",
})
RUST_SERVICES = frozenset({
    "auth", "flow", "organization", "event-stream",
    "credential-template", "presentation-policy", "issuance",
    "issuance-native", "signing-keys", "trust-profile", "deployment-profile",
    "revocation-profile", "applicant", "notification", "compliance-profile",
    "verification", "device-registration", "gateway",
})
# Flow connects these peers eagerly, even when an OIDC-only binding is selected.
# Compose's explicit depends_on graph alone is not a sufficient startup closure.
TARGETS = {
    "auth": {
        "FLOW_GRPC_TARGET": "https://flow:9011",
        "ORG_GRPC_TARGET": "https://organization:19002",
        "ES_GRPC_TARGET": "https://event-stream:9015",
    },
    "flow": {
        "ORG_GRPC_TARGET": "https://organization:9002",
        "CT_GRPC_TARGET": "https://credential-template:9003",
        "PP_GRPC_TARGET": "https://presentation-policy:9009",
        "ISSUANCE_GRPC_TARGET": "https://issuance-native:9005",
        "ISSUANCE_SERVICE_URL": "http://issuance:8005",
        "ISSUANCE_NATIVE_SERVICE_URL": "http://issuance-native:8005",
        "SIGNING_KEYS_INTERNAL_URL": "http://signing-keys:8017/internal",
        "CREDENTIAL_TEMPLATE_SERVICE_URL": "http://credential-template:8003",
        "TRUST_PROFILE_SERVICE_URL": "http://trust-profile:8004",
        "DEPLOYMENT_PROFILE_SERVICE_URL": "http://deployment-profile:8010",
    },
    "organization": {"ES_GRPC_TARGET": "https://event-stream:9015"},
}
TLS_ROLES = {
    "auth": (("GRPC_WORKLOAD_TLS_CLIENT", "auth-client"),
             ("GRPC_WORKLOAD_TLS_SERVER", "auth-server")),
    "flow": (("GRPC_WORKLOAD_TLS_CLIENT", "flow-client"),
             ("GRPC_WORKLOAD_TLS_SERVER", "flow-server"),
             ("MANAGED_AUTHORITY_TLS", "flow-server")),
    "signing-keys": (("SIGNING_KEYS_INTEGRATION_SECRET_TLS", "signing-keys-server"),),
    "deployment-profile": (("GRPC_WORKLOAD_TLS", "deployment-profile-client"),),
    "organization": (("GRPC_WORKLOAD_TLS_SERVER", "organization-server"),),
    "event-stream": (("GRPC_WORKLOAD_TLS_SERVER", "event-stream-server"),),
    "credential-template": (("GRPC_WORKLOAD_TLS_SERVER", "credential-template-server"),),
    "presentation-policy": (("GRPC_WORKLOAD_TLS_SERVER", "pp-server"),),
    "issuance-native": (("GRPC_WORKLOAD_TLS_SERVER", "issuance-server"),),
    "revocation-profile": (("GRPC_WORKLOAD_TLS_SERVER", "revocation-profile-server"),),
}


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _environment(service: dict) -> dict[str, str]:
    values = service.get("environment", {})
    require(isinstance(values, dict) and all(
        isinstance(name, str) and isinstance(value, (str, type(None)))
        for name, value in values.items()), "Compose environment is not rendered")
    return {name: value for name, value in values.items() if value is not None}


def dependency_closure(model: dict, *, externally_satisfied: frozenset[str] = frozenset()) -> tuple[str, ...]:
    """Return the real dependency order, with Auth admitted only after owners."""
    services = model.get("services")
    require(isinstance(services, dict), "Compose services are missing")
    require(externally_satisfied <= {"openbao", "openbao-unseal", "openbao-bootstrap", "openbao-tls-init"},
            "Only the verified external OpenBao lifecycle can be satisfied separately")
    order: list[str] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(name: str) -> None:
        if name in externally_satisfied:
            return
        if name in visited:
            return
        require(name not in visiting, "Auth startup dependency graph has a cycle")
        service = services.get(name)
        require(isinstance(service, dict), "A real startup dependency is missing")
        visiting.add(name)
        explicit = service.get("depends_on", {})
        require(isinstance(explicit, dict), "Compose dependencies are not rendered")
        dependencies = set(explicit)
        for rule in explicit.values():
            require(isinstance(rule, dict) and rule.get("required", True) is True,
                    "Startup dependencies cannot be optional")
        environment = _environment(service)
        for variable, expected in TARGETS.get(name, {}).items():
            require(environment.get(variable) == expected,
                    "A startup peer differs from the canonical service target")
            dependencies.add(urlsplit(expected).hostname)
        if name in {"auth", "flow", "organization"}:
            dependencies.update(("postgres", "redis"))
        for dependency in sorted(dependencies):
            visit(dependency)
        visiting.remove(name)
        visited.add(name)
        order.append(name)

    for root in ROOTS:
        visit(root)
    # Auth cannot become an incidental dependency of a provider before its
    # organization-owned binding has been approved and activated.
    require(order[-1] == "auth", "A startup provider depends on Auth")
    return tuple(order)


def _directory(path: Path, *, private: bool) -> Path:
    require(path.is_absolute() and not path.is_symlink() and path.is_dir()
            and path.resolve() == path, "Fixture directory is not canonical")
    state = path.stat()
    require(state.st_uid == os.getuid() and not state.st_mode & 0o022,
            "Fixture directory has an unsafe owner or write mode")
    if private:
        require(stat.S_IMODE(state.st_mode) == 0o700, "Fixture directory is not private")
    return path


def _input_file(path: Path, maximum: int = 2 * 1024 * 1024) -> bytes:
    require(path.is_absolute() and not path.is_symlink() and path.resolve() == path,
            "Fixture input path is not canonical")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(path, flags)
    try:
        state = os.fstat(descriptor)
        require(stat.S_ISREG(state.st_mode) and state.st_size <= maximum,
                "Fixture input is not a bounded regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            contents = source.read(maximum + 1)
        require(len(contents) <= maximum, "Fixture input changed size")
        return contents
    finally:
        os.close(descriptor)


def _network(model: dict, project: str, owned_network: dict | None,
             openbao_container_id: str | None) -> str:
    networks = model.get("networks")
    require(isinstance(networks, dict) and len(networks) == 1,
            "Startup requires one private fixture network")
    key, network = next(iter(networks.items()))
    require(isinstance(network, dict), "Fixture network is invalid")
    expected = project + "-private"
    require(network.get("name") == expected, "Fixture network name is not owned")
    if network.get("external"):
        require(isinstance(owned_network, dict), "External fixture network lacks ownership")
        containers = owned_network.get("Containers") or {}
        require(isinstance(containers, dict) and (not containers or
                openbao_container_id is not None
                and re.fullmatch(r"[0-9a-f]{64}", openbao_container_id) is not None
                and set(containers) == {openbao_container_id}),
                "Fixture bridge contains an unrelated container")
        require(owned_network.get("Name") == expected
                and re.fullmatch(r"[0-9a-f]{64}", owned_network.get("Id", "")) is not None
                and owned_network.get("Driver") == "bridge"
                and owned_network.get("Internal") is True
                and owned_network.get("Labels", {}).get(LABEL) == project,
                "External fixture network is not a fresh owned internal bridge")
        ipam = owned_network.get("IPAM", {}).get("Config", [])
        require(len(ipam) == 1 and isinstance(ipam[0], dict), "Fixture bridge IPAM is invalid")
        gateway = ipaddress.ip_address(ipam[0].get("Gateway", ""))
        require(gateway.version == 4 and gateway.is_private and not gateway.is_loopback,
                "Fixture issuer needs its owned private IPv4 gateway")
    else:
        require(network.get("internal") is True and network.get("driver", "bridge") == "bridge",
                "Fixture network is not an internal bridge")
    return key


def _input_target(target: str) -> None:
    require(isinstance(target, str) and target.startswith("/") and target != "/"
            and ".." not in Path(target).parts,
            "Service input target is not absolute and canonical")
    require(not any(target == path or target.startswith(path + "/")
                    for path in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/app/services")),
            "Fixture input replaces a packaged executable")


def validate_stack(
    model: dict, *, project: str, install_root: Path, secret_root: Path,
    state_root: Path, expected_images: dict[str, str], image_records: dict[str, dict],
    owned_network: dict | None = None,
    openbao_container_id: str | None = None,
    allowed_host_ports: dict[str, dict[int, int]] | None = None,
) -> dict:
    """Validate rendered source and inspected images before any service startup.

    expected_images comes from the already verified prepared bundle image lock.
    Provision TLS using the existing full self-host bootstrap first; its public
    KEY_METADATA_FILE must be retained in secret_root.parent. The caller must
    also establish Docker project freshness immediately before startup. This
    inventory is configuration evidence, never a pass.
    """
    require(os.name == "posix" and PROJECT.fullmatch(project) is not None
            and model.get("name") == project, "Fixture project identity is invalid")
    install_root = _directory(install_root, private=False)
    secret_root = _directory(secret_root, private=True)
    state_root = _directory(state_root, private=True)
    roots = (install_root, secret_root, state_root)
    require(all(left != right and not left.is_relative_to(right) and not right.is_relative_to(left)
                for index, left in enumerate(roots) for right in roots[index + 1:]),
            "Fixture source, secret and state roots overlap")
    tls_metadata = verified_key_metadata(secret_root.parent)
    order = dependency_closure(model)
    network_key = _network(model, project, owned_network, openbao_container_id)
    secrets = model.get("secrets", {})
    configs = model.get("configs", {})
    volumes = model.get("volumes", {})
    require(isinstance(secrets, dict) and isinstance(configs, dict) and isinstance(volumes, dict),
            "Compose storage is invalid")
    for volume in volumes.values():
        require(isinstance(volume, dict) and not volume.get("external")
                and volume.get("name", "").startswith(project + "_")
                and not volume.get("driver_opts") and volume.get("driver", "local") == "local",
                "Fixture volume is external or has host driver options")
    secret_files: dict[str, Path] = {}
    for name, secret in secrets.items():
        require(isinstance(secret, dict) and set(secret) <= {"file", "name"}
                and isinstance(secret.get("file"), str), "Fixture secret is not a local file")
        path = Path(secret["file"])
        require(path.is_relative_to(secret_root), "Fixture secret is outside its private root")
        _input_file(path, 64 * 1024)
        secret_files[name] = path
    config_files: dict[str, Path] = {}
    for name, config in configs.items():
        require(isinstance(config, dict) and set(config) <= {"file", "name"}
                and isinstance(config.get("file"), str), "Fixture config is not a local file")
        path = Path(config["file"])
        require(path.is_relative_to(install_root) or path.is_relative_to(secret_root),
                "Fixture config is outside its source or private input root")
        _input_file(path)
        config_files[name] = path
    # PostgreSQL and Redis storage must be owned and empty before this journey.
    for service_name, target in (("postgres", "/var/lib/postgresql/data"), ("redis", "/data")):
        directory = state_root / service_name
        mounts = [item for item in model["services"][service_name].get("volumes", [])
                  if item.get("target") == target]
        require(len(mounts) == 1 and mounts[0].get("type") == "bind"
                and mounts[0].get("source") == str(directory) and not mounts[0].get("read_only")
                and not directory.is_symlink() and directory.is_dir() and not any(directory.iterdir()),
                "Startup database/cache state is not fresh")

    inventory: list[dict] = []
    projections: dict[str, dict[str, Path]] = {}
    for name in order:
        require(name in RUST_SERVICES | SETUP_JOBS | {"postgres", "redis"},
                "Startup closure contains an unsupported service")
        service = model["services"][name]
        image = service.get("image")
        require(isinstance(image, str) and expected_images.get(name) == image,
                "Service image differs from prepared lock")
        record = image_records.get(image)
        validate_locked_image(image, record)
        require(IMAGE_ID.fullmatch(record.get("Id", "")) is not None, "Missing inspected image ID")
        config = record.get("Config", {})
        require(isinstance(config, dict), "Image configuration is missing")
        require(not service.get("build") and not service.get("privileged")
                and not any(service.get(field) for field in (
                    "network_mode", "pid", "ipc", "devices", "cap_add", "volumes_from")),
                "Fixture has a build or host privilege override")
        require(service.get("networks") == {network_key: None},
                "Service is not confined to the fixture bridge")
        ports = service.get("ports", [])
        allowed = (allowed_host_ports or {}).get(name, {})
        require(isinstance(ports, list) and len(ports) == len(allowed), "Unexpected published port")
        for port in ports:
            require(isinstance(port, dict) and port.get("host_ip") == "127.0.0.1"
                    and port.get("protocol", "tcp") == "tcp"
                    and allowed.get(port.get("target")) == int(port.get("published", 0)),
                    "Fixture port is not its selected loopback endpoint")
        environment = _environment(service)
        if name in {"auth", "flow", "organization"}:
            template = environment.get("DATABASE_URL_TEMPLATE", "")
            require("DATABASE_URL" not in environment and template in {
                f"{scheme}://marty:{marker}{{MARTY_DB_PASSWORD}}@postgres:5432/marty"
                for scheme in ("postgresql", "postgresql+asyncpg") for marker in ("$", "$$")
            } and environment.get("MARTY_DB_PASSWORD_FILE") == "/run/secrets/marty_db_password",
                    "Startup database is not the owned fresh PostgreSQL service")
            require(environment.get("REDIS_URL", "").split("?", 1)[0]
                    == "unix:///run/marty-redis/redis.sock",
                    "Startup cache must use the owned Redis socket volume")
        if name in RUST_SERVICES:
            require(config.get("User") == "10001:10001" and not config.get("Entrypoint")
                    and config.get("Cmd") == SERVICE_COMMAND
                    and service.get("user", "10001:10001") == "10001:10001",
                    "Runtime must retain its packaged UID and entrypoint")
            command = service.get("command")
            entrypoint = service.get("entrypoint")
            if name == "issuance-native" and entrypoint == SERVICE_COMMAND:
                # The supported Compose renderers preserve the explicit empty
                # command as either [] or null. Reuse the bundle gate's exact
                # dispatcher/key/selector checks without changing the model.
                try:
                    command = native_dispatcher_model(service)["command"]
                except AssertionError:
                    raise ValueError("Native issuance command differs from its packaged dispatcher") from None
            ordinary = entrypoint is None and (command is None or command == SERVICE_COMMAND)
            registry = name == "auth" and entrypoint is None and command == REGISTRY_COMMAND
            native_issuance = (name == "issuance-native" and entrypoint == SERVICE_COMMAND
                               and command == [])
            issuance_alias = (name == "issuance" and entrypoint
                              == ["/bin/sh", "/app/load-openbao-token-and-start.sh"]
                              and command == ["/usr/local/bin/marty-issuance-service"])
            require(ordinary or registry or native_issuance or issuance_alias,
                    "Runtime service command replaces the normal entrypoint")
            dispatch = "issuance-native" if name == "issuance" else name
            image_environment = dict(value.split("=", 1) for value in config.get("Env", [])
                                     if isinstance(value, str) and "=" in value)
            require(environment.get("SERVICE_NAME", image_environment.get("SERVICE_NAME", ""))
                    .replace("_", "-") == dispatch,
                    "Packaged runtime dispatch names a different service")
            require(environment.get("ENVIRONMENT") == "production", "Runtime is not deployed mode")
        elif name in SETUP_JOBS:
            require(service.get("restart", "no") == "no", "Setup job must not restart")
            require(service.get("user") is None and not config.get("Entrypoint"),
                    "Setup job changes its packaged user or entrypoint")
            if name in {"db-migrate", "kms-initialize"}:
                migration_command = ["/app/run-migrations-with-secrets.sh"]
                require(config.get("Cmd") == migration_command
                        and service.get("entrypoint") is None
                        and service.get("command") in (None, migration_command)
                        and environment.get("MARTY_KMS_BOOTSTRAP_ENABLED")
                        == ("true" if name == "kms-initialize" else "false"),
                        "Database/KMS initializer differs from the packaged owner")
                if name == "kms-initialize":
                    require(environment.get("BAO_TOKEN_FILE") == "/run/secrets/openbao_bootstrap_token",
                            "KMS initializer lacks its scoped bootstrap credential")
            else:
                require(config.get("User") == "10001:10001" and config.get("Cmd") == SERVICE_COMMAND,
                        "Schema initializer differs from the packaged runtime")
                if name == "revocation-profile-migrate":
                    require(service.get("entrypoint") is None
                            and service.get("command") in (None, SERVICE_COMMAND)
                            and environment.get("RP_MIGRATE_ONLY") == "true"
                            and environment.get("SERVICE_NAME", "").replace("_", "-") == "revocation-profile",
                            "Revocation schema initializer differs from its owner")
                else:
                    command = service.get("command")
                    require(service.get("entrypoint") == ["/bin/sh", "-c"]
                            and isinstance(command, list) and len(command) == 1
                            and command[0].strip() == ". /app/load-secrets-env.sh\nexec /usr/local/bin/marty-issuance-service migrate",
                            "Issuance schema initializer differs from its owner")

        if name == "redis" or "REDIS_URL" in environment:
            socket_target = "/data/run" if name == "redis" else "/run/marty-redis"
            sockets = [item for item in service.get("volumes", []) if item.get("target") == socket_target]
            require(len(sockets) == 1 and sockets[0].get("type") == "volume"
                    and sockets[0].get("source") == "redis-socket"
                    and sockets[0].get("read_only", False) is (name != "redis"),
                    "Service does not share the owned Redis socket")
        mounted: dict[str, Path] = {}
        for category, files, default_root in (("secrets", secret_files, "/run/secrets/"),
                                               ("configs", config_files, "/")):
            for item in service.get(category, []):
                require(isinstance(item, dict) and item.get("source") in files,
                        "Service input projection is invalid")
                target = item.get("target", item["source"])
                target = target if target.startswith("/") else default_root + target
                _input_target(target)
                require(target not in mounted, "Service input target is duplicated")
                mounted[target] = files[item["source"]]
        for mount in service.get("volumes", []):
            require(isinstance(mount, dict) and isinstance(mount.get("target"), str),
                    "Service mount is not rendered")
            target = mount["target"]
            _input_target(target)
            if mount.get("type") == "volume":
                require(mount.get("source") in volumes, "Service volume is not owned")
                continue
            require(mount.get("type") == "bind" and isinstance(mount.get("source"), str),
                    "Service mount type is unsupported")
            source = Path(mount["source"])
            require(source.is_absolute() and not source.is_symlink() and source.resolve() == source
                    and source.exists(), "Service bind source is absent or linked")
            if not mount.get("read_only", False):
                require(source.is_relative_to(state_root), "Writable mount is outside fixture state")
            else:
                require(source.is_relative_to(install_root) or source.is_relative_to(secret_root)
                        or source.is_relative_to(state_root), "Read-only mount is outside fixture inputs")
                require(not source.is_relative_to(secret_root) or source.is_file(),
                        "Private inputs must be projected as individual files")
            require(target not in mounted, "Service input target is duplicated")
            mounted[target] = source
        projections[name] = mounted
        for target, source in mounted.items():
            if target == "/app/data" or target.startswith("/app/data/"):
                continue
            if target.startswith("/app/"):
                bundled_helpers = {
                    "/app/load-secrets-env.sh": "scripts/load-secrets-env.sh",
                    "/app/load-openbao-token-and-start.sh": "scripts/load-openbao-token-and-start.sh",
                    "/app/installer-auth-registry-start.sh": "scripts/installer-auth-registry-start.sh",
                }
                require(target in bundled_helpers and source == install_root / bundled_helpers[target],
                        "Startup helper projection differs from the verified bundle")
        if name == "issuance-migrations":
            require(mounted.get("/app/load-secrets-env.sh") == install_root / "scripts/load-secrets-env.sh",
                    "Issuance schema loader differs from the verified bundle")
        if name == "issuance":
            require(mounted.get("/app/load-openbao-token-and-start.sh")
                    == install_root / "scripts/load-openbao-token-and-start.sh",
                    "Issuance token projection wrapper differs from the verified bundle")
        if name in {"db-migrate", "kms-initialize", "flow", "signing-keys", "issuance", "issuance-native"}:
            require(environment.get("BAO_ADDR") == "https://openbao:8200"
                    and environment.get("BAO_CACERT") == "/run/secrets/openbao_tls_ca_cert"
                    and environment["BAO_CACERT"] in mounted,
                    "Service KMS address or CA differs from the fixture OpenBao owner")
        for prefix, role in TLS_ROLES.get(name, ()):
            require(environment.get(prefix + "_KMS_KEY_NAME") == KEY_NAMES[role]
                    and environment.get(prefix + "_KMS_KEY_VERSION") == "1",
                    "Workload signer differs from the existing bootstrap role")
            cert, ca = "_CERT", "_KMS_CA_CERT"
            if prefix in {"MANAGED_AUTHORITY_TLS", "SIGNING_KEYS_INTEGRATION_SECRET_TLS"}:
                cert, ca = "_CERT_FILE", "_KMS_CA_CERT_FILE"
            elif prefix == "GRPC_WORKLOAD_TLS":
                cert = "_CLIENT_CERT"
            for suffix in (cert, ca, "_KMS_TOKEN_FILE"):
                require(environment.get(prefix + suffix) in mounted,
                        "Workload identity is not projected into its service")
            require(environment.get(prefix + "_KMS_ADDR") == "https://openbao:8200",
                    "Workload signer is outside the fixture OpenBao owner")
        inventory.append({"service": name, "image": image, "image_id": record["Id"],
                          "image_revision": (config.get("Labels") or {}).get(
                              "org.opencontainers.image.revision"),
                          "image_user": config.get("User"),
                          "entrypoint": service.get("entrypoint") if service.get("entrypoint") is not None
                          else config.get("Entrypoint"),
                          "command": service.get("command") if service.get("command") is not None
                          else config.get("Cmd")})

    registry_target = "/etc/marty/oidc-provider-registry.json"
    auth, flow = projections["auth"], projections["flow"]
    require(registry_target in auth and auth.get(registry_target) == flow.get(registry_target),
            "Auth and Flow must consume the identical public provider registry")
    for name in ("auth", "flow"):
        registry_mounts = [mount for mount in model["services"][name].get("volumes", [])
                           if mount.get("target") == registry_target]
        require(len(registry_mounts) == 1 and registry_mounts[0].get("read_only") is True
                and _environment(model["services"][name]).get("OIDC_PROVIDER_REGISTRY_FILE") == registry_target,
                "Provider registry must be an individual read-only input")
    auth_env = _environment(model["services"]["auth"])
    organization_env = _environment(model["services"]["organization"])
    flow_env = _environment(model["services"]["flow"])
    require(auth_env.get("AUTH_APPLICATION_ID") == "oidc-login"
            and auth_env.get("AUTH_ORGANIZATION_ID") == organization_env.get("MARTY_ORG_ID")
            == flow_env.get("MARTY_ORG_ID") and bool(auth_env.get("AUTH_ORGANIZATION_ID")),
            "Auth and its owners do not share the selected organization/application scope")
    require(organization_env.get("ORGANIZATION_AUTH_GRPC_ADDR") == "0.0.0.0:19002"
            and organization_env.get("ORGANIZATION_AUTH_GRPC_CA_CERT")
            == "/run/secrets/workload_identity_ca_cert",
            "Organization private Auth listener is not configured")
    require(auth_env.get("OIDC_PROVIDER_MODE") == "registry"
            and auth_env.get("OIDC_PROVIDER_CREDENTIALS_FILE")
            == "/run/marty-oidc-private/credentials.json"
            and model["services"]["auth"].get("command") == REGISTRY_COMMAND,
            "Auth registry input projection differs from the shipped startup wrapper")
    private_targets = ("/etc/marty/oidc-provider-credentials.json",
                       "/etc/marty/oidc-native-publishable-key")
    require(all(target in auth for target in private_targets), "Auth private provider inputs are missing")
    private_sources = {auth[target] for target in private_targets}
    require(all(path.is_relative_to(secret_root) for path in private_sources),
            "Auth provider credentials are outside the private input root")
    private_secret = secret_files.get("external_oidc_client_secret")
    require(private_secret is not None and auth.get("/run/secrets/external_oidc_client_secret") == private_secret,
            "Auth client secret projection is missing")
    private_sources.add(private_secret)
    bootstrap_secret = secret_files.get("openbao_bootstrap_token")
    require(bootstrap_secret is not None
            and projections["kms-initialize"].get("/run/secrets/openbao_bootstrap_token") == bootstrap_secret,
            "KMS initialization token projection is missing")
    for name, mounts in projections.items():
        require(name == "auth" or not private_sources.intersection(mounts.values()),
                "Provider credentials are mounted outside Auth")
        require(name == "kms-initialize" or bootstrap_secret not in mounts.values(),
                "A runtime service receives the privileged KMS bootstrap credential")
    wrapper = auth.get("/app/installer-auth-registry-start.sh")
    require(wrapper == install_root / "scripts/installer-auth-registry-start.sh",
            "Auth registry wrapper is not from the verified bundle")
    tmpfs = model["services"]["auth"].get("tmpfs", [])
    require(isinstance(tmpfs, list) and len([item for item in tmpfs if isinstance(item, str)
            and item.startswith("/run/marty-oidc-private:")]) == 1,
            "Auth credential projection requires its private tmpfs")
    private_tmpfs = next(item for item in tmpfs if item.startswith("/run/marty-oidc-private:"))
    require(set(private_tmpfs.split(":", 1)[1].split(","))
            == {"uid=10001", "gid=10001", "mode=0700", "nosuid", "nodev", "noexec", "size=65536"},
            "Auth credential tmpfs does not retain its private UID and mode")
    return {
        "schema": "marty.auth-startup-stack/v1", "qualification": "unqualified",
        "project": project, "startup_order": list(order[:-1]), "auth_service": "auth",
        "images": inventory,
        "registry_sha256": hashlib.sha256(_input_file(auth[registry_target])).hexdigest(),
        "registry_wrapper_sha256": hashlib.sha256(_input_file(wrapper)).hexdigest(),
        "workload_role_inventory_sha256": hashlib.sha256(json.dumps(
            tls_metadata, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "workload_roles": sorted(KEY_NAMES),
    }
