#!/usr/bin/env python3
"""Qualify the packaged Organization private listener with owned native signers.

Run through with_disposable_policy_owner_kms.py --profile organization-auth.
The real service keeps its image entrypoint and uid 10001. A separate CI probe
image contains the existing Rust contract executable; no server or TLS adapter
is substituted. Docker must be local Linux so loopback keeps the native KMS
and disposable database/cache inside this fixture.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
POSTGRES_IMAGE = "postgres:15-alpine@sha256:3d0f7584ed7d04e27fa050d6683a74746608faf21f202be78460d679cc56461f"
REDIS_IMAGE = "redis:7-alpine@sha256:e7723ff73d963f5cc6d9c4643ea3d989527a402a319239054e9472a7fb9219a2"
DATABASE = "marty_organization_image_tls_test"
TEST = "packaged_auth_lookup_requires_kms_backed_mutual_tls_and_service_token"
MOUNT = "/run/organization-contract"
CLIENT = "MARTY_TEST_ORGANIZATION_AUTH_CLIENT_TLS_"
SERVER = "MARTY_TEST_ORGANIZATION_GRPC_SERVER_TLS_"
LABEL = "marty.organization-auth-image-fixture"


def docker(*args: str, check: bool = True, timeout: int = 45,
           stdin: bytes | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run(
        ["docker", *args], input=stdin, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=timeout,
    )
    if check and result.returncode:
        # Docker arguments and daemon diagnostics may contain fixture secrets.
        raise RuntimeError(f"Docker {args[0]} failed (exit {result.returncode})")
    return result


def output(*args: str, **kwargs) -> str:
    return docker(*args, **kwargs).stdout.decode("utf-8").strip()


def regular_file(values: dict[str, str], name: str) -> bytes:
    path = Path(values.get(name, ""))
    if not path.is_absolute() or not stat.S_ISREG(path.lstat().st_mode):
        raise RuntimeError(f"{name} must identify a regular native fixture file")
    if path.stat().st_size > 64 * 1024:
        raise RuntimeError(f"{name} exceeds the fixture file limit")
    data = path.read_bytes()
    if not data:
        raise RuntimeError(f"{name} is empty")
    return data


def signer(values: dict[str, str], prefix: str) -> dict[str, str]:
    settings = {name: values.get(prefix + name, "") for name in (
        "KMS_ADDR", "KMS_KEY_NAME", "KMS_KEY_VERSION", "KMS_PROVIDER",
    )}
    uri = urlsplit(settings["KMS_ADDR"])
    if (uri.scheme != "https" or uri.hostname not in {"127.0.0.1", "localhost"}
            or not uri.port or uri.username is not None or uri.password is not None
            or uri.path not in {"", "/"} or uri.query or uri.fragment):
        raise RuntimeError("the native signer must use its owned HTTPS loopback endpoint")
    if (settings["KMS_PROVIDER"] != "openbao-transit"
            or settings["KMS_KEY_VERSION"] != "1"
            or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", settings["KMS_KEY_NAME"])):
        raise RuntimeError("unexpected native workload signer configuration")
    return settings


def materials(values: dict[str, str], database_url: str, service_token: str,
              ordinary_port: int, private_port: int):
    if values.get("MARTY_TEST_NATIVE_WORKLOAD_PROFILE") != "organization-auth":
        raise RuntimeError("the native organization-auth workload profile is required")
    client, server = signer(values, CLIENT), signer(values, SERVER)
    if client["KMS_ADDR"] != server["KMS_ADDR"]:
        raise RuntimeError("both workload signers must belong to this native fixture")
    common = {
        "workload-ca.pem": regular_file(values, "MARTY_TEST_ORGANIZATION_WORKLOAD_CA_CERT"),
        "service-token": service_token.encode("ascii"),
    }
    server_files = {**common,
        "identity.pem": regular_file(values, SERVER + "CERT_FILE"),
        "kms-ca.pem": regular_file(values, SERVER + "KMS_CA_CERT_FILE"),
        "signer-token": regular_file(values, SERVER + "KMS_TOKEN_FILE"),
        "database-url": database_url.encode("ascii"),
    }
    client_files = {**common,
        "identity.pem": regular_file(values, CLIENT + "CERT_FILE"),
        "wrong-uri.pem": regular_file(values, "MARTY_TEST_ORGANIZATION_AUTH_CLIENT_WRONG_URI_CERT_FILE"),
        "kms-ca.pem": regular_file(values, CLIENT + "KMS_CA_CERT_FILE"),
        "signer-token": regular_file(values, CLIENT + "KMS_TOKEN_FILE"),
    }
    if server_files["signer-token"] == client_files["signer-token"]:
        raise RuntimeError("the server and client must have distinct scoped signer tokens")
    service = {
        "ENVIRONMENT": "test",
        "DATABASE_URL_FILE": f"{MOUNT}/database-url",
        "GRPC_SERVICE_TOKEN_FILE": f"{MOUNT}/service-token",
        "ORGANIZATION_HTTP_ADDR": "127.0.0.1:8002",
        "ORGANIZATION_GRPC_ADDR": f"127.0.0.1:{ordinary_port}",
        "ORGANIZATION_AUTH_GRPC_ADDR": f"127.0.0.1:{private_port}",
        "ORGANIZATION_AUTH_GRPC_CA_CERT": f"{MOUNT}/workload-ca.pem",
        "GRPC_WORKLOAD_TLS_SERVER_CERT": f"{MOUNT}/identity.pem",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_CA_CERT": f"{MOUNT}/kms-ca.pem",
        "GRPC_WORKLOAD_TLS_SERVER_KMS_TOKEN_FILE": f"{MOUNT}/signer-token",
        "ES_GRPC_TARGET": "127.0.0.1:1",
        "ES_GRPC_TIMEOUT_SECONDS": "1",
    }
    service.update({"GRPC_WORKLOAD_TLS_SERVER_" + key: server[key]
                    for key in ("KMS_ADDR", "KMS_KEY_NAME", "KMS_KEY_VERSION")})
    probe = {
        "MARTY_TEST_NATIVE_WORKLOAD_PROFILE": "organization-auth",
        "MARTY_TEST_ORGANIZATION_PACKAGED_FIXTURE": "1",
        "MARTY_TEST_ORGANIZATION_PACKAGED_PRIVATE_TARGET": f"https://127.0.0.1:{private_port}",
        "MARTY_TEST_ORGANIZATION_PACKAGED_ORDINARY_TARGET": f"https://127.0.0.1:{ordinary_port}",
        "MARTY_TEST_ORGANIZATION_PACKAGED_SERVICE_TOKEN_FILE": f"{MOUNT}/service-token",
        "ORGANIZATION_POSTGRES_TEST_URL": database_url,
        "MARTY_TEST_ORGANIZATION_WORKLOAD_CA_CERT": f"{MOUNT}/workload-ca.pem",
        CLIENT + "CERT_FILE": f"{MOUNT}/identity.pem",
        CLIENT + "KMS_CA_CERT_FILE": f"{MOUNT}/kms-ca.pem",
        CLIENT + "KMS_TOKEN_FILE": f"{MOUNT}/signer-token",
        "MARTY_TEST_ORGANIZATION_AUTH_CLIENT_WRONG_URI_CERT_FILE": f"{MOUNT}/wrong-uri.pem",
    }
    probe.update({CLIENT + key: value for key, value in client.items()})
    return server_files, client_files, service, probe


def archive(files: dict[str, bytes]) -> bytes:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as bundle:
        for name, contents in files.items():
            if not re.fullmatch(r"[a-z-]+(?:\.pem)?", name):
                raise RuntimeError("unexpected fixture file name")
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(contents), 0o400
            entry.uid = entry.gid = 10001
            bundle.addfile(entry, io.BytesIO(contents))
    return data.getvalue()


def env_file(path: Path, values: dict[str, str]) -> Path:
    for name, value in values.items():
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", name) or any(c in value for c in "\r\n\0"):
            raise RuntimeError("invalid fixture environment entry")
    path.write_text("".join(f"{name}={value}\n" for name, value in values.items()))
    path.chmod(0o600)
    return path


def remove_container(name: str, marker: str) -> None:
    result = docker("inspect", name, check=False)
    if result.returncode:
        return
    record, = json.loads(result.stdout)
    if (record["Name"] != "/" + name
            or record["Config"].get("Labels", {}).get(LABEL) != marker
            or not re.fullmatch(r"[a-f0-9]{64}", record["Id"])):
        raise RuntimeError("refusing to remove a container not owned by this fixture")
    docker("rm", "--force", "--volumes", record["Id"], timeout=20)


def remove_volume(name: str, marker: str) -> None:
    record, = json.loads(output("volume", "inspect", name))
    if record["Name"] != name or record.get("Labels", {}).get(LABEL) != marker:
        raise RuntimeError("refusing to remove a volume not owned by this fixture")
    docker("volume", "rm", name, timeout=20)


def diagnostics(names: list[str], marker: str, secret_values: list[str]):
    def report(error_type, _error, _traceback):
        if error_type is not None:
            for name in names:
                try:
                    result = docker("inspect", name, check=False)
                    if result.returncode:
                        continue
                    record, = json.loads(result.stdout)
                    if (record["Name"] != "/" + name
                            or (record["Config"].get("Labels") or {}).get(LABEL) != marker
                            or not re.fullmatch(r"[a-f0-9]{64}", record["Id"])):
                        continue
                    logs = docker("logs", "--tail", "60", record["Id"], check=False)
                    text = (logs.stdout + logs.stderr).decode("utf-8", errors="replace")
                    for value in filter(None, secret_values):
                        text = text.replace(value, "[fixture secret]")
                    print(text[-16000:], file=sys.stderr)
                except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
                    # Diagnostics must not replace the qualification failure.
                    print(f"Could not collect owned fixture logs for {name}.", file=sys.stderr)
        return False
    return report


def provision_volume(stack: ExitStack, image: str, name: str, marker: str,
                     files: dict[str, bytes]) -> str:
    if docker("volume", "inspect", name, check=False).returncode == 0:
        raise RuntimeError("refusing to reuse a pre-existing fixture volume")
    output("volume", "create", "--label", f"{LABEL}={marker}", name)
    stack.callback(remove_volume, name, marker)
    initializer = name + "-init"
    stack.callback(remove_container, initializer, marker)
    docker("run", "--name", initializer, "--label", f"{LABEL}={marker}",
           "--interactive", "--network", "none", "--user", "0:0",
           "--mount", f"type=volume,source={name},target={MOUNT}",
           "--entrypoint", "/bin/sh", image, "-c",
           f"set -eu; umask 077; tar -xf - -C {MOUNT}; "
           f"chown 10001:10001 {MOUNT}; chmod 0700 {MOUNT}",
           stdin=archive(files))
    remove_container(initializer, marker)
    return f"type=volume,source={name},target={MOUNT},readonly"


def wait_for(check, description: str, seconds: int = 45) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.25)
    raise RuntimeError(f"timed out waiting for {description}")


def wait_for_stores(postgres: str, redis: str) -> None:
    # The entrypoint starts a socket-only server during initdb and then stops it.
    # Wait for the final TCP listener before running the one-shot freshness check.
    wait_for(
        lambda: docker("exec", postgres, "pg_isready", "-h", "127.0.0.1",
                       "-U", "marty", "-d", DATABASE, check=False).returncode == 0
        and docker("exec", redis, "redis-cli", "ping", check=False).stdout.strip() == b"PONG",
        "owned PostgreSQL and Redis",
    )


def image_identity(image: str) -> dict:
    record, = json.loads(output("image", "inspect", image))
    if record["Config"]["User"] != "10001:10001":
        raise RuntimeError("the image must retain its unprivileged runtime identity")
    return record["Config"]


def qualify(image: str, probe_image: str) -> None:
    values = dict(os.environ)
    if values.get("MARTY_TEST_NATIVE_WORKLOAD_PROFILE") != "organization-auth":
        raise RuntimeError("run with the native organization-auth workload profile")
    endpoint = (output("context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
                if values.get("DOCKER_CONTEXT") else values.get("DOCKER_HOST") or output(
                    "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"))
    if not endpoint.startswith("unix://") or output("info", "--format", "{{.OSType}}") != "linux":
        raise RuntimeError("this fixture requires a local Linux Docker daemon")
    config = image_identity(image)
    if config["Entrypoint"] != ["/bin/sh", "-c", ". /usr/local/bin/load-secrets-env.sh && exec /usr/local/bin/marty-organization"]:
        raise RuntimeError("the Organization image must use its normal secret-loading entrypoint")
    if image_identity(probe_image)["Entrypoint"] != ["/usr/local/bin/organization-grpc-contract"]:
        raise RuntimeError("unexpected Organization contract probe image")
    listed = output("run", "--rm", "--network", "none", probe_image,
                    TEST, "--ignored", "--exact", "--list")
    if listed.splitlines().count(f"{TEST}: test") != 1:
        raise RuntimeError("the probe image does not contain the exact packaged contract")
    selected = []
    for pinned in (POSTGRES_IMAGE, REDIS_IMAGE):
        result = subprocess.run(["bash", str(ROOT / "scripts/ci/pull-pinned-dockerhub-image.sh"), pinned],
                                check=True, capture_output=True, text=True, timeout=90)
        selected.append(result.stdout.strip())
    marker = secrets.token_hex(12)
    prefix = "organization-auth-image-" + marker
    names = {role: prefix + "-" + role for role in ("postgres", "redis", "service", "probe")}
    password, token = secrets.token_hex(24), secrets.token_hex(32)
    with ExitStack() as stack, tempfile.TemporaryDirectory(prefix=prefix + "-") as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        for name in names.values():
            stack.callback(remove_container, name, marker)
        stack.push(diagnostics([names["postgres"], names["redis"]], marker, [password]))
        docker("run", "--detach", "--name", names["postgres"], "--label", f"{LABEL}={marker}",
               "--env", "POSTGRES_USER=marty", "--env", f"POSTGRES_PASSWORD={password}",
               "--env", f"POSTGRES_DB={DATABASE}", "--publish", "127.0.0.1::5432", selected[0])
        docker("run", "--detach", "--name", names["redis"], "--label", f"{LABEL}={marker}",
               "--publish", "127.0.0.1::6379", selected[1])
        wait_for_stores(names["postgres"], names["redis"])
        if output("exec", names["postgres"], "psql", "-U", "marty", "-d", DATABASE, "-At",
                  "-c", "SELECT to_regnamespace('organization_service') IS NULL") != "t":
            raise RuntimeError("the packaged test requires a fresh Organization database")
        ports = [int(output("inspect", "--format", '{{(index (index .NetworkSettings.Ports "' + port + '/tcp") 0).HostPort}}',
                            names[role])) for role, port in (("postgres", "5432"), ("redis", "6379"))]
        with ExitStack() as reservations:
            for port in (8002, 0, 0):
                listener = reservations.enter_context(socket.socket())
                listener.bind(("127.0.0.1", port))
                ports.append(listener.getsockname()[1])
        database_url = f"postgresql://marty:{password}@127.0.0.1:{ports[0]}/{DATABASE}"
        server_files, client_files, service, probe = materials(values, database_url, token, ports[3], ports[4])
        service["REDIS_URL"] = f"redis://127.0.0.1:{ports[1]}"
        server_mount = provision_volume(stack, image, prefix + "-server", marker, server_files)
        client_mount = provision_volume(stack, image, prefix + "-client", marker, client_files)
        # Register these again after the volumes so containers are removed first.
        stack.callback(remove_container, names["service"], marker)
        stack.callback(remove_container, names["probe"], marker)
        secret_values = [password, token, server_files["signer-token"].decode().strip(),
                         client_files["signer-token"].decode().strip()]
        stack.push(diagnostics([names["service"], names["probe"]], marker, secret_values))
        docker("run", "--detach", "--name", names["service"], "--label", f"{LABEL}={marker}",
               "--network", "host", "--env-file", str(env_file(root / "service.env", service)),
               "--mount", server_mount, image)

        def healthy() -> bool:
            if output("inspect", "--format", "{{.State.Running}}", names["service"]) != "true":
                raise RuntimeError("the packaged Organization process exited before readiness")
            try:
                with urlopen("http://127.0.0.1:8002/health", timeout=2) as response:
                    health = json.load(response)
                with urlopen("http://127.0.0.1:8002/version", timeout=2) as response:
                    version = json.load(response)
                return (health.get("status") in {"healthy", "degraded"}
                        and version.get("service") == "organization"
                        and output("inspect", "--format", "{{.State.Health.Status}}", names["service"]) == "healthy")
            except (URLError, TimeoutError, ValueError):
                return False

        wait_for(healthy, "the image healthcheck and Organization version", seconds=60)
        if output("exec", names["service"], "id", "-u") != "10001":
            raise RuntimeError("the Organization process must retain the image user")
        result = docker("run", "--name", names["probe"], "--label", f"{LABEL}={marker}",
                        "--network", "host", "--env-file", str(env_file(root / "probe.env", probe)),
                        "--mount", client_mount, probe_image, TEST, "--ignored", "--exact", "--nocapture",
                        check=False, timeout=110)
        transcript = (result.stdout + result.stderr).decode("utf-8", errors="replace")
        for secret in secret_values:
            transcript = transcript.replace(secret, "[fixture secret]")
        print(transcript, end="", flush=True)
        if result.returncode or "test result: ok. 1 passed; 0 failed; 0 ignored;" not in transcript:
            raise RuntimeError("the exact packaged Organization contract did not pass")
        print("Packaged Organization private Auth listener qualified with its normal entrypoint and uid 10001.", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--probe-image", required=True)
    args = parser.parse_args()
    qualify(args.image, args.probe_image)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
