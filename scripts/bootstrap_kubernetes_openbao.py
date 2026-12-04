#!/usr/bin/env python3
"""Bootstrap a fresh, disposable Kubernetes development namespace with OpenBao.

This transports existing tools: the official Helm chart, bao CLI, the signed
workload TLS producer, and the signed marty-deploy operator. It has no server,
controller, custom crypto, template renderer, or implicit retry of initialization.
Root/recovery material stays in a new private operator directory. Only public
certificates and scoped credentials are published as application Secrets.

The selected runtime artifacts are authenticated again before any cluster write.
The development identity profile expires after eight hours. This command neither
renews credentials nor upgrades/adopts an existing installation.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import uuid

sys.dont_write_bytecode = True
import installer_release as release
from installer_candidate_authorize import read_record
from installer_candidate_dispatch import private_file
from passport_remote_tls import SELFHOST_TLS_FILES, SELFHOST_CERT_FILES, accept_remote_tls
from prepare_kubernetes_helm_values import prepare
from provision_selfhost_disposable_tls import verified_key_metadata


ROOT = Path(__file__).resolve().parents[1]
# Protected Platform c6bc5c4a21c19dd07eed4c26987d9f2b3edfb790.
OPENBAO_PROFILE_SHA256 = "17d200867a8fcebd7860a0f1a0253ad830d0e2e911ef52b0ea3385bb08d61b7b"
OPENBAO_UPSTREAM_SHA256 = "f5a196ec7b0321e62ca48880559dfbdbeb1d6a0ecdccf923bc8c516aeb8fb08a"
PLATFORM_STAGER_REVISION = "c88beb61757093cd4531702d39f7bc3731e79db8"
PLATFORM_STAGER_FILES = {
    "stage_kubernetes_openbao_inputs.py": "ed009fbf49634e28b67a413f22a5637d2997d325989f16ed06628f4942762cd6",
    "prepare_kubernetes_helm_values.py": "0af36fcfce33e6705155dc3a1dd6d2aa709a37824ae78dd9cd5bb78faf3e1e95",
    "stage_operator_product_inputs.py": "b38dcd01e79eaef0f5ea1624281adbed7f71963f497a15fd27400219fb4c989a",
    "verify_installer_provenance.py": "92ecfc1aa9078451724cdcdede64f448490efa471bc94de1e7c9d6a0b62532b5",
    "verify_stable_installer.py": "376112e63e01b554c58816e173912c471b73c70323fd94d9b92b6c78bc11e5a2",
    "verify_product_candidate.py": "782ebe820e1731d7d3c0d57f024316f554f64e20da2c61bad93337661c38af16",
    "product_package_identity.py": "dd276c5023ff3b745ff8cf093a417e562988ee6dbe8a49d98b37f55420ae2952",
}
NAMESPACE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
SECRET_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,255}\Z")
PUBLICATION_SCHEMA = "marty.kubernetes-secret-publication/v1"
PUBLICATION_CONTRACT_LIMIT = 128 * 1024
APPLICATION_TOKEN_CATALOG = "deploy-config/catalog/kubernetes-application-tokens.json"
PUBLICATION_CATALOG = "deploy-config/catalog/kubernetes-secrets.json"
APPLICATION_TOKEN_SPEC = release.decode((ROOT / APPLICATION_TOKEN_CATALOG).read_bytes())
APPLICATION_IDENTITY_FILES = {
    "application-role-id", "application-secret-id", "application-binding.json",
}
APPLICATION_IDENTITY_ARCHIVE_LIMIT = 64 * 1024
APPLICATION_IDENTITY_LIMITS = {
    "application-role-id": 1025, "application-secret-id": 1025,
    "application-binding.json": 4097,
}
RENEWAL_IDENTITY_LIMITS = {
    "renewal-role-id": 1025, "renewal-secret-id": 1025,
    "renewal-leaf-policies.json": 4097,
}
RENEWAL_IDENTITY_FILES = set(RENEWAL_IDENTITY_LIMITS)
RENEWAL_IDENTITY_ARCHIVE_LIMIT = 64 * 1024
RENEWAL_ENROLLMENT_LIMITS = {
    "pending.json": 65536, "binding.json": 4096, "completed.json": 4096,
}
RENEWAL_ENROLLMENT_ARCHIVE_LIMIT = 128 * 1024
PRODUCER_DEADLINE_SECONDS = 1200
NATIVE_EXPORT_DIRECTORIES = {
    "/tmp/application-identity", "/tmp/application-operation",
    "/tmp/application-operation/inputs", "/tmp/application-candidate",
    "/tmp/renewal-identity", "/tmp/renewal-enrollment",
    "/tmp/renewal-operation", "/tmp/renewal-candidate",
}
REMOTE_ARCHIVE_COMMAND = (
    'umask 077; set -C; : > "$3"; trap \'rm -f "$3"\' 0; '
    'tar -cf "$3" -C "$1" .; size=$(wc -c < "$3"); '
    '[ "$size" -gt 0 ]; [ "$size" -le "$2" ]; cat "$3"'
)
KEYCLOAK_FILES = {
    "keycloak_signing_kms_token", "keycloak_master_rs256_cert", "keycloak_11id_rs256_cert",
    "keycloak_master_cookie_token", "keycloak_master_ciba_token",
    "keycloak_11id_cookie_token", "keycloak_11id_ciba_token",
}
SCALAR_CREDENTIALS = (
    "POSTGRES_PASSWORD", "KEYCLOAK_DB_PASSWORD", "MARTY_DB_PASSWORD",
    "KEYCLOAK_ADMIN_PASSWORD", "MARTY_API_CLIENT_SECRET", "RABBITMQ_PASSWORD",
    "RABBITMQ_ERLANG_COOKIE", "SESSION_SECRET_KEY", "ISSUANCE_API_KEY",
    "TOKEN_HMAC_KEY", "SIGNING_KEYS_ISSUER_SIGN_KEY",
    "SIGNING_KEYS_SERVICE_SIGN_GATEWAY_KEY", "SIGNING_KEYS_INTEGRATION_SECRET_KEY",
    "GRPC_SERVICE_TOKEN", "DEVICE_REGISTRATION_GATEWAY_KEY",
    "DEVICE_REGISTRATION_SIGNING_KEYS_KEY", "NOTIFICATION_WEBHOOK_SECRET",
    "NOTIFICATION_APPLICANT_EVENT_TOKEN", "FLOW_WEBHOOK_SECRET",
    "FLOW_APPLICATION_EVENT_HMAC_KEY",
)
# Policy contents remain owned by the signed initializer. The native token
# catalog is the sole inventory of ordinary inputs, policies and lifetimes.
TOKEN_POLICIES = {
    entry["input"]: tuple(entry["policies"]) for entry in APPLICATION_TOKEN_SPEC["tokens"]
}
TOKEN_FILES = {entry["input"]: entry["file"] for entry in APPLICATION_TOKEN_SPEC["tokens"]}


class BootstrapError(RuntimeError):
    pass


class RetainProducerError(BootstrapError):
    """The bounded pod may hold the only evidence or still be mutating authority."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BootstrapError(message)


def write_new(path: Path, contents: bytes, mode: int = 0o600) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, mode)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(contents)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def encoded(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def private_directory(path: Path) -> None:
    require(path.is_absolute() and path.resolve() == path, "state path must be absolute and canonical")
    require(not path.exists() and not path.is_symlink(), "state directory already exists; reconcile the previous attempt")
    require(path.parent.is_dir(), "state parent directory must already exist")
    path.mkdir(mode=0o700)
    require(stat.S_IMODE(path.stat().st_mode) == 0o700, "state directory must be private")


def helm_executable(path: Path) -> Path:
    """Check the selected CLI before retaining state or touching the cluster."""
    require(path.is_file() and os.access(path, os.X_OK),
            "--helm must select an existing executable Helm 3 binary")
    # An explicitly supplied relative path must not be resolved again via PATH.
    selected = path.resolve(strict=True)
    try:
        result = subprocess.run([str(selected), "version", "--short"],
                                stdin=subprocess.DEVNULL, capture_output=True,
                                check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BootstrapError("selected Helm executable could not complete its version check") from error
    require(result.returncode == 0 and len(result.stdout) <= 256
            and re.fullmatch(rb"v3\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?", result.stdout.strip()) is not None,
            "selected Helm executable must report a supported Helm 3 version")
    return selected


def validate_image_pull_secret_names(names: list[str]) -> None:
    require(len(names) <= 16 and len(names) == len(set(names)),
            "select at most 16 unique image pull Secret names")
    require(all(0 < len(name) <= 253 and SECRET_NAME.fullmatch(name) is not None for name in names),
            "image pull Secret names must be Kubernetes DNS subdomain names")


class Transport:
    def __init__(self, state: Path, kubeconfig: Path, namespace: str, kubectl: str):
        self.state = state
        self.base = [kubectl, "--kubeconfig", str(kubeconfig), "--namespace", namespace]
        self.namespace = namespace
        self.step = 0

    def run(self, operation: str, command: list[str], *, data: bytes | None = None,
            timeout: int = 300, env: dict[str, str] | None = None) -> bytes:
        self.step += 1
        try:
            result = subprocess.run(command, input=data, capture_output=True,
                                    timeout=timeout, env=env, check=False)
        except subprocess.TimeoutExpired as error:
            raise BootstrapError(f"{operation} timed out; preserve the namespace and private state") from error
        if result.returncode:
            # Diagnostics can include remote response bodies. Keep them private.
            write_new(self.state / f"failure-{self.step}.stderr", result.stderr[:1024 * 1024])
            raise BootstrapError(f"{operation} failed; private diagnostics retained")
        return result.stdout

    def kubectl(self, operation: str, *args: str, data: bytes | None = None,
                timeout: int = 300) -> bytes:
        return self.run(operation, [*self.base, *args], data=data, timeout=timeout)

    def create(self, document: dict) -> None:
        self.kubectl("Kubernetes resource creation", "create", "-f", "-", data=encoded(document))

    def execute(self, pod: str, command: list[str], *, data: bytes | None = None,
                timeout: int = 300) -> bytes:
        args = ["exec"]
        if data is not None:
            args.append("-i")
        args += [pod, "--", *command]
        return self.kubectl("Kubernetes command", *args, data=data, timeout=timeout)

    def upload(self, pod: str, destination: str, contents: bytes, *, executable: bool = False) -> None:
        # Contents travel on private stdin, never in argv, logs or Helm values.
        command = 'umask 077; set -C; cat > "$1"; chmod "$2" "$1"'
        self.execute(pod, ["/bin/sh", "-ec", command, "--", destination,
                           "700" if executable else "600"], data=contents)


def preflight_image_pull_secrets(transport: Transport, names: list[str]) -> None:
    """Observe only selected Secret names/types before any bootstrap mutation."""
    for name in names:
        summary = transport.kubectl(
            "image pull Secret preflight", "get", "secret", name,
            "--ignore-not-found", "--request-timeout=10s",
            '-o=jsonpath={.metadata.name}{"\\t"}{.type}', timeout=15)
        require(bool(summary.strip()),
                f"image pull Secret {name!r} is missing from namespace {transport.namespace!r}; provision it before bootstrap")
        require(summary.strip() in {
            (name + "\tkubernetes.io/dockerconfigjson").encode(),
            (name + "\tkubernetes.io/dockercfg").encode(),
        }, f"image pull Secret {name!r} must use kubernetes.io/dockerconfigjson or kubernetes.io/dockercfg")


def root_command(transport: Transport, token: str, command: list[str], *, timeout: int = 300) -> bytes:
    return transport.execute(
        "openbao-0",
        ["/bin/sh", "-ec", 'IFS= read -r BAO_TOKEN; export BAO_TOKEN; exec "$@"', "--", *command],
        data=(token + "\n").encode(), timeout=timeout,
    )


def stage_platform_bootstrap_inputs(args: argparse.Namespace, state: Path) -> Path:
    """Run the verified Platform stager from a private snapshot of its pinned files."""
    tools = state / "platform-openbao-tools"
    private_directory(tools)
    for name, expected in PLATFORM_STAGER_FILES.items():
        result = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(args.platform_checkout), "show",
             f"{PLATFORM_STAGER_REVISION}:scripts/{name}"],
            capture_output=True, check=False, timeout=15,
        )
        require(result.returncode == 0 and hashlib.sha256(result.stdout).hexdigest() == expected,
                f"Platform bootstrap source differs from the pin: {name}")
        write_new(tools / name, result.stdout)

    staged = state / "platform-openbao-inputs"
    result = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(tools / "stage_kubernetes_openbao_inputs.py"),
         "--assets", str(args.assets), "--gh", str(args.gh), "--cosign", str(args.cosign),
         "--runtime-source-sha", args.runtime_source_sha, "--release-tag", args.release_tag,
         "--build-run-id", str(args.build_run_id), "--build-run-attempt", str(args.build_run_attempt),
         "--output", str(staged)],
        capture_output=True, check=False, timeout=300,
    )
    require(result.returncode == 0, "Platform refused signed OpenBao bootstrap staging")
    return staged


def authenticated_bootstrap_inputs(assets: Path, identity: dict, staged: Path) -> tuple[bytes, bytes, dict, dict]:
    """Bind the Platform output to the release already selected for Helm."""
    inventory_bytes = read_record(assets / "installer-inventory.json")
    require(hashlib.sha256(inventory_bytes).hexdigest() == identity["inventorySha256"],
            "authenticated installer inventory changed")
    inventory = release.decode(inventory_bytes)
    bundle = next(entry for entry in inventory["artifacts"]
                  if entry["name"] == "prepared-selfhost-bundle.zip")
    receipt_path = staged / "openbao-bootstrap-inputs.json"
    receipt_digest, _ = private_file(receipt_path, 65536)
    receipt_bytes = read_record(receipt_path)
    require(hashlib.sha256(receipt_bytes).hexdigest() == receipt_digest,
            "Platform bootstrap receipt changed")
    receipt = release.decode(receipt_bytes)
    expected = {
        "schema": "elevenid.openbao-bootstrap-inputs/v1",
        "producer_repository": inventory["repository"],
        "source_sha": identity["runtimeSourceSha"],
        "release_tag": identity["tag"],
        "build_run_id": identity["buildRunId"],
        "build_run_attempt": identity["buildRunAttempt"],
        "inventory_sha256": identity["inventorySha256"],
        "bundle_sha256": bundle["sha256"],
    }
    require(set(receipt) == {*expected, "inputs"} and
            all(receipt[key] == value for key, value in expected.items()),
            "Platform bootstrap receipt differs from the selected release")
    limits = {
        "marty-deploy-linux-amd64": release.ARTIFACT_MAX_BYTES["marty-deploy-linux-amd64"],
        "docker/openbao-init.sh": 1024 * 1024,
        PUBLICATION_CATALOG: 1024 * 1024,
        APPLICATION_TOKEN_CATALOG: 1024 * 1024,
    }
    entries = receipt["inputs"]
    require(isinstance(entries, list) and len(entries) == len(limits) and
            all(isinstance(entry, dict) and set(entry) == {"path", "sha256", "size"}
                and isinstance(entry["path"], str) for entry in entries)
            and {entry["path"] for entry in entries} == set(limits),
            "Platform bootstrap input roster differs")
    consumed = {}
    for entry in entries:
        name = entry["path"]
        path = staged / name
        digest, size = private_file(path, limits[name])
        require(size > 0 and type(entry["size"]) is int and size == entry["size"]
                and digest == entry["sha256"], f"Platform bootstrap input changed: {name}")
        with path.open("rb") as stream:
            content = stream.read(size + 1)
        require(len(content) == size and hashlib.sha256(content).hexdigest() == digest,
                f"Platform bootstrap input changed during read: {name}")
        consumed[name] = content
    operator = consumed["marty-deploy-linux-amd64"]
    require(hashlib.sha256(operator).hexdigest() == identity["operatorSha256"],
            "Platform bootstrap operator differs from the selected release")
    return (operator, consumed["docker/openbao-init.sh"], release.decode(consumed[PUBLICATION_CATALOG]),
            release.decode(consumed[APPLICATION_TOKEN_CATALOG]))


def unique_json_members(pairs: list[tuple[str, object]]) -> dict:
    members: dict = {}
    for key, value in pairs:
        if key in members:
            raise ValueError("duplicate metadata member")
        members[key] = value
    return members


def compiled_contract(operator: Path, command: str, expected: dict, description: str) -> dict:
    """Compare public compiled metadata without repository, credential or cluster input."""
    try:
        result = subprocess.run([str(operator), command],
            stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=10, env={})
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BootstrapError(f"signed operator {description} is unavailable; "
                             "select a compatible signed runtime") from error
    require(result.returncode == 0,
            f"signed operator does not provide the required {description}; "
            "select a compatible signed runtime")
    require(0 < len(result.stdout) <= PUBLICATION_CONTRACT_LIMIT,
            f"signed operator {description} is empty or oversized")
    try:
        observed = json.loads(result.stdout, object_pairs_hook=unique_json_members)
        # Canonical bytes preserve JSON types (in particular true versus 1).
        # Exact mappings, required inputs, optional destinations and templates
        # must agree; Secret counts or input names alone are not capabilities.
        matches = encoded(observed) == encoded(expected)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise BootstrapError(f"signed operator {description} is malformed") from error
    require(matches, f"signed operator {description} differs from this installer; "
            "select a compatible signed runtime")
    return observed


def publication_contract(operator: Path, *, signed_catalog: dict | None = None) -> dict:
    checkout = release.decode((ROOT / PUBLICATION_CATALOG).read_bytes())
    if signed_catalog is not None:
        require(encoded(signed_catalog) == encoded(checkout),
                "signed Kubernetes publication catalog differs from the legacy publisher checkout")
    return compiled_contract(operator, "kubernetes-secrets-contract", {
        "schema": PUBLICATION_SCHEMA,
        "catalog": checkout if signed_catalog is None else signed_catalog,
    }, "Kubernetes publication contract")


def application_token_contract(operator: Path, *, signed_catalog: dict | None = None) -> dict:
    if signed_catalog is not None:
        require(encoded(signed_catalog) == encoded(APPLICATION_TOKEN_SPEC),
                "signed Kubernetes application token catalog differs from this installer")
    return compiled_contract(operator, "kubernetes-application-token-contract",
                             APPLICATION_TOKEN_SPEC if signed_catalog is None else signed_catalog,
                             "Kubernetes application token contract")


def renewal_contract(operator: Path) -> dict:
    # Inventories come from the existing producer contracts. Native code owns
    # authority, issuance and live verification; this only admits its capability.
    return compiled_contract(operator, "kubernetes-renewal-contract", {
        "schema": "marty.kubernetes-renewal/v1",
        "enrollmentOperation": "kubernetes-renewal-enroll",
        "stagingOperation": "kubernetes-renewal-stage",
        "bindingSchema": "marty.kubernetes-renewal-binding/v1",
        "identityFiles": sorted(RENEWAL_IDENTITY_FILES),
        "minimumTtlSeconds": 3600, "operationBudgetSeconds": 900,
        "renewableFiles": sorted(set(SELFHOST_TLS_FILES) | KEYCLOAK_FILES),
        "unchangedFiles": ["workload_identity_ca_cert"], "changedFiles": 39,
        "scopedLeafTokens": 21, "tlsMetadataFile": "selfhost-tls-kms-roles.json",
    }, "Kubernetes renewal contract")


def remote_archive(transport: Transport, pod: str, directory: str, maximum: int) -> bytes:
    # A separate successful tar step is required: POSIX sh pipelines otherwise
    # report only the final reader's status and can mask a failed tar producer.
    # This private temporary file is outside the fixed exported directories.
    require(directory in NATIVE_EXPORT_DIRECTORIES and 0 < maximum <= 26 * 1024 * 1024,
            "private native archive request is invalid")
    temporary = "/tmp/marty-native-export-" + secrets.token_hex(12) + ".tar"
    payload = transport.execute(pod, ["/bin/sh", "-ec",
        REMOTE_ARCHIVE_COMMAND, "--", directory, str(maximum), temporary])
    require(0 < len(payload) <= maximum, "private native output archive is empty or oversized")
    return payload


def private_archive(payload: bytes, expected: dict[str, int], *, maximum: int,
                    modes: set[int], directories: set[str], complete: bool,
                    allow_empty: bool) -> dict[str, tuple[bytes, int]]:
    """Validate bounded transport custody, including the complete tar terminator.

    A partial native operation may contain partial files. Their bytes remain
    opaque private evidence; only names, types, modes and bounds are checked.
    """
    require(0 < len(payload) <= maximum, "private output archive is empty or oversized")
    found: dict[str, tuple[bytes, int]] = {}
    seen: set[str] = set()
    tail = 0
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for entry in archive:
            name = entry.name.removeprefix("./")
            if name == "":
                name = "."
            require(name not in seen, "private output archive inventory differs")
            seen.add(name)
            tail = max(tail, entry.offset_data + ((entry.size + 511) // 512) * 512)
            if entry.isdir():
                require(name in directories and entry.mode == 0o700 and entry.size == 0,
                        "private output archive directory custody differs")
                continue
            require(entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and name in expected
                    and entry.mode in modes and 0 <= entry.size <= expected[name]
                    and (allow_empty or entry.size > 0),
                    "private output archive inventory or custody differs")
            stream = archive.extractfile(entry)
            require(stream is not None, "private output archive member is unreadable")
            value = stream.read(expected[name] + 1)
            require(len(value) == entry.size, "private output archive member is truncated")
            found[name] = (value, entry.mode)
    require(len(payload) % 512 == 0 and len(payload) >= tail + 1024
            and not any(payload[tail:]), "private output archive terminator is incomplete")
    require(not complete or set(found) == set(expected), "private output archive is incomplete")
    return found


def flat_archive(payload: bytes, expected: set[str], *, maximum: int,
                 modes: set[int], allow_empty: bool = False) -> dict[str, tuple[bytes, int]]:
    """Check a complete bounded flat inventory before any destination write."""
    return private_archive(payload, dict.fromkeys(expected, 65536), maximum=maximum,
        modes=modes, directories={"."}, complete=True, allow_empty=allow_empty)


def application_binding(value: object) -> dict[str, str]:
    require(isinstance(value, dict) and set(value) == {
        "namespace", "namespaceUid", "openbaoClusterId", "workloadProject",
    } and all(isinstance(item, str) for item in value.values()),
            "application authority binding is invalid")
    require(NAMESPACE.fullmatch(value["namespace"]) is not None
            and value["namespace"] not in {"default", "kube-system", "kube-public", "kube-node-lease"}
            and re.fullmatch(r"marty-selfhost-disposable-k8s-[0-9a-f]{12}",
                             value["workloadProject"]) is not None,
            "application authority binding is invalid")
    try:
        require(all(str(uuid.UUID(value[key])) == value[key]
                    for key in ("namespaceUid", "openbaoClusterId")),
                "application authority binding is invalid")
    except ValueError as error:
        raise BootstrapError("application authority binding is invalid") from error
    return dict(value)


def check_application_binding(transport: Transport, binding: dict) -> None:
    binding = application_binding(binding)
    require(namespace_identity(transport) == {
        "name": binding["namespace"], "uid": binding["namespaceUid"],
    }, "Kubernetes namespace differs from application authority binding")
    require(openbao_cluster_identity(transport) == binding["openbaoClusterId"],
            "OpenBao cluster differs from application authority binding")


def take_application_identity(payload: bytes, output: Path, binding: dict,
                              root_token: str | None = None, *,
                              modes: set[int] | None = None) -> None:
    members = private_archive(payload, APPLICATION_IDENTITY_LIMITS,
        maximum=APPLICATION_IDENTITY_ARCHIVE_LIMIT, modes=modes or {0o600},
        directories={"."}, complete=True, allow_empty=False)
    observed = json.loads(members["application-binding.json"][0],
                          object_pairs_hook=unique_json_members)
    require(application_binding(observed) == application_binding(binding),
            "exported application authority binding differs")
    identifiers = []
    for name in ("application-role-id", "application-secret-id"):
        value = members[name][0].removesuffix(b"\n")
        require(20 <= len(value) <= 1024 and all(33 <= byte <= 126 for byte in value)
                and (root_token is None or root_token.encode() not in value),
                "exported application authority identity is invalid")
        identifiers.append(value)
    require(identifiers[0] != identifiers[1], "exported application authority identifiers are shared")
    for name, (value, mode) in members.items():
        write_new(output / name, value, mode)


def renewal_binding(value: object, binding: dict) -> dict:
    expected = {
        "schema": "marty.kubernetes-renewal-binding/v1",
        "binding": application_binding(binding),
        "producerNonce": binding["workloadProject"].removeprefix("marty-selfhost-disposable-k8s-"),
    }
    require(encoded(value) == encoded(expected), "retained renewal authority binding differs")
    return expected


def take_renewal_identity(payload: bytes, output: Path, root_token: str | None = None, *,
                          modes: set[int] | None = None) -> None:
    members = private_archive(payload, RENEWAL_IDENTITY_LIMITS,
        maximum=RENEWAL_IDENTITY_ARCHIVE_LIMIT, modes=modes or {0o600},
        directories={"."}, complete=True, allow_empty=False)
    identifiers = []
    for name in ("renewal-role-id", "renewal-secret-id"):
        value = members[name][0].removesuffix(b"\n")
        require(20 <= len(value) <= 1024 and all(33 <= byte <= 126 for byte in value)
                and (root_token is None or root_token.encode() not in value),
                "exported renewal authority identity is invalid")
        identifiers.append(value)
    require(identifiers[0] != identifiers[1], "exported renewal authority identifiers are shared")
    policies = json.loads(members["renewal-leaf-policies.json"][0],
                          object_pairs_hook=unique_json_members)
    require(isinstance(policies, list) and len(policies) == 21 and all(
        isinstance(name, str) and re.fullmatch(r"[a-z0-9-]{1,160}", name)
        and not name.startswith("installer-ingress-") for name in policies)
        and len(set(policies)) == 21 and policies == sorted(policies),
        "exported renewal policy inventory is invalid")
    for name, (value, mode) in members.items():
        require(root_token is None or root_token.encode() not in value,
                "exported renewal authority contains bootstrap material")
        write_new(output / name, value, mode)


def take_tls_outputs(payload: bytes, output: Path) -> None:
    expected = set(SELFHOST_TLS_FILES) | {"selfhost-tls-kms-roles.json"}
    require(len(payload) <= 2 * 1024 * 1024, "TLS output archive is oversized")
    observed: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for entry in archive:
            if entry.isdir() and entry.name in (".", "./"):
                continue
            name = entry.name.removeprefix("./")
            require(entry.isfile() and name in expected and name not in observed
                    and 0 < entry.size < 65536, "TLS producer output inventory differs")
            observed.add(name)
            stream = archive.extractfile(entry)
            require(stream is not None, "TLS producer output could not be read")
            write_new(output / name, stream.read())
    require(observed == expected, "TLS producer output is incomplete")


def namespace_identity(transport: Transport) -> dict[str, str]:
    observed = json.loads(transport.kubectl("namespace identity", "get", "namespace",
                                            transport.namespace, "-o", "json"))
    metadata = observed.get("metadata") if isinstance(observed, dict) else None
    require(isinstance(metadata, dict) and metadata.get("name") == transport.namespace,
            "Kubernetes namespace identity differs")
    uid = metadata.get("uid")
    require(isinstance(uid, str) and IDENTIFIER.fullmatch(uid) is not None,
            "Kubernetes namespace UID is missing or invalid")
    return {"name": transport.namespace, "uid": uid}


def openbao_cluster_identity(transport: Transport) -> str:
    observed = json.loads(transport.execute("openbao-0", ["bao", "status", "-format=json"]))
    require(isinstance(observed, dict) and observed.get("initialized") is True
            and observed.get("sealed") is False and observed.get("type") == "static"
            and observed.get("storage_type") == "raft", "OpenBao identity status differs")
    cluster_id = observed.get("cluster_id")
    require(isinstance(cluster_id, str) and IDENTIFIER.fullmatch(cluster_id) is not None,
            "OpenBao cluster ID is missing or invalid")
    return cluster_id


def ordinary_token_requests() -> list[dict]:
    """The closed ordinary-token request inventory, excluding native TLS/Keycloak outputs.

    These are requested settings, not observed expiry or live lookup results.
    The same entries drive issuance and the successful bootstrap receipt.
    """
    return [{"input": entry["input"], "requestedPolicies": list(entry["policies"]),
             "requestedTtl": (str(entry["ttlSeconds"] // 3600) + "h"
                              if entry["ttlSeconds"] % 3600 == 0
                              else str(entry["ttlSeconds"]) + "s"),
             "requestedRenewable": False, "requestedOrphan": True,
             "requestedNoDefaultPolicy": True}
            for entry in APPLICATION_TOKEN_SPEC["tokens"]]


def provision_application_tokens(transport: Transport, root_token: str,
                                 credential_dir: Path, files: dict[str, Path]) -> list[dict]:
    requests = ordinary_token_requests()
    for request in requests:
        name = request["input"]
        command = ["bao", "token", "create"]
        for field, flag in (("requestedNoDefaultPolicy", "-no-default-policy"),
                            ("requestedOrphan", "-orphan")):
            if request[field]:
                command.append(flag)
        command += ["-ttl=" + request["requestedTtl"],
                    "-renewable=" + str(request["requestedRenewable"]).lower(), "-field=token",
                    *["-policy=" + policy for policy in request["requestedPolicies"]]]
        token = root_command(transport, root_token, command).strip()
        require(20 <= len(token) <= 1024 and b"\n" not in token and b"\r" not in token
                and token != root_token.encode(), "OpenBao scoped token output differs")
        path = credential_dir / TOKEN_FILES[name]
        write_new(path, token)
        files[name] = path
    return requests


def prepare_namespace(transport: Transport, bootstrap_id: str, publication: dict) -> dict[str, str]:
    found = transport.kubectl("namespace inspection", "get", "namespace",
                              transport.namespace, "--ignore-not-found", "-o", "json")
    if found.strip():
        workloads = json.loads(transport.kubectl(
            "namespace workload inspection", "get",
            "deployments,statefulsets,jobs,pods,persistentvolumeclaims", "-o", "json"))
        require(not workloads["items"], "namespace must have no existing workloads or PVCs")
        destinations = {entry["name"] for entry in publication["catalog"]["secrets"]} | {
            "marty-openbao-seal", "marty-operator",
        }
        existing = transport.kubectl("namespace Secret inspection", "get", "secret",
                                    *sorted(destinations), "--ignore-not-found", "-o", "name")
        require(not existing.strip(), "namespace already contains Marty credentials")
    else:
        transport.create({"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": transport.namespace,
                "labels": {"app.kubernetes.io/part-of": "marty-development",
                           "marty.elevenid.com/bootstrap-id": bootstrap_id}}})
    namespace = namespace_identity(transport)
    write_new(transport.state / "namespace.json", encoded({**namespace, "bootstrapId": bootstrap_id}))
    return namespace


def create_producer_pod(transport: Transport, *, image: str, nonce: str,
                        pull_secrets: list[str], purpose: str = "bootstrap") -> str:
    require(re.fullmatch(r"[0-9a-f]{12}", nonce) is not None
            and purpose in {"bootstrap", "application-stage", "application-activation",
                            "renewal-stage", "renewal-activation"},
            "native transport identity is invalid")
    pod = "marty-kms-" + purpose + "-" + nonce
    # A bounded disposable transport pod runs the existing native producers.
    # No authority is present in its spec; private inputs arrive over exec stdin.
    # fsGroup makes the volume setgid. Numeric chmod 700 preserves that bit on
    # GNU systems, so explicitly clear special bits before native custody checks.
    transport.create({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": pod},
        "spec": {
            "restartPolicy": "Never", "activeDeadlineSeconds": PRODUCER_DEADLINE_SECONDS,
            "automountServiceAccountToken": False,
            "securityContext": {"runAsUser": 10001, "runAsGroup": 10001,
                "fsGroup": 10001, "runAsNonRoot": True,
                "seccompProfile": {"type": "RuntimeDefault"}},
            "imagePullSecrets": [{"name": name} for name in pull_secrets],
            "containers": [{"name": "native-producers", "image": image,
                "imagePullPolicy": "IfNotPresent",
                "command": ["/bin/sh", "-ec",
                    "umask 077; mkdir /tmp/workload-tls; chmod u=rwx,go=,a-s,a-t /tmp/workload-tls; exec sleep 1200"],
                "resources": {"requests": {"cpu": "50m", "memory": "64Mi"},
                              "limits": {"cpu": "750m", "memory": "512Mi"}},
                "securityContext": {"allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                "volumeMounts": [{"name": "private", "mountPath": "/tmp"}]}],
            "volumes": [{"name": "private", "emptyDir": {"medium": "Memory", "sizeLimit": "128Mi"}}],
        }})
    return pod


def retain_producer_pointer(transport: Transport, pod: str) -> None:
    write_new(transport.state / "transport-pod.json", encoded({
        "schema": "marty.kubernetes-native-transport/v1",
        "namespace": transport.namespace, "pod": pod,
        "activeDeadlineSeconds": PRODUCER_DEADLINE_SECONDS,
        "storage": "memory-backed-emptyDir", "durableRecovery": False,
        "recoveryWindow": "only the remaining original pod lifetime; native work may still be running",
    }))


def enroll_application_authority(transport: Transport, pod: str, *, root_token: str,
                                 binding: dict, files: dict[str, Path]) -> dict:
    binding = application_binding(binding)
    output = transport.state / "application-identity"
    private_directory(output)
    current = "/tmp/application-current"
    identity = "/tmp/application-identity"
    transport.execute(pod, ["/bin/sh", "-ec",
        'umask 077; mkdir "$1" "$2"; chmod u=rwx,go=,a-s,a-t "$1" "$2"', "--", current, identity])
    for entry in APPLICATION_TOKEN_SPEC["tokens"]:
        path = files[entry["input"]]
        digest, size = private_file(path, 1025)
        value = path.read_bytes()
        require(len(value) == size and hashlib.sha256(value).hexdigest() == digest,
                "ordinary application input changed before enrollment")
        transport.upload(pod, current + "/" + entry["file"], value)
    write_new(transport.state / "application-authority-requested.json", encoded({
        "schema": "marty.kubernetes-application-authority-request/v1",
        "binding": binding, "operation": "approle-bootstrap application",
        "identityDirectory": "application-identity",
        "transportPod": pod, "transportDeadlineSeconds": PRODUCER_DEADLINE_SECONDS,
        "ordinaryInputs": [entry["input"] for entry in APPLICATION_TOKEN_SPEC["tokens"]],
    }))
    check_application_binding(transport, binding)
    outcome_uncertain = True
    try:
        response = transport.execute(pod, ["/tmp/marty-deploy", "operator", "approle-bootstrap",
            "application", "https://openbao:8200", "/tmp/ca.crt", identity],
            data=encoded({"root_token": root_token, "binding": binding, "current": current}),
            timeout=600)
        outcome_uncertain = False
        require(len(response) <= 4096 and encoded(json.loads(response,
                object_pairs_hook=unique_json_members)) == encoded({"ready": True}),
                "native application authority enrollment did not confirm readiness")
        take_application_identity(remote_archive(transport, pod, identity,
            APPLICATION_IDENTITY_ARCHIVE_LIMIT), output, binding, root_token)
    except Exception as error:
        # Only this identity directory is exported, never /tmp/root.token. Its
        # partial native outputs are private recovery material, not a retry plan.
        try:
            archive = remote_archive(transport, pod, identity, APPLICATION_IDENTITY_ARCHIVE_LIMIT)
            private_archive(archive, APPLICATION_IDENTITY_LIMITS,
                maximum=APPLICATION_IDENTITY_ARCHIVE_LIMIT, modes={0o600},
                directories={"."}, complete=False, allow_empty=True)
            write_new(transport.state / "application-authority-recovery.tar", archive)
        except Exception as export_error:
            raise RetainProducerError("application authority enrollment requires recovery; "
                "private evidence export failed and authority may exist; native pod retained only within "
                "its remaining 1200-second total lifetime; inspect transport-pod.json and do not replay") from export_error
        if outcome_uncertain:
            raise RetainProducerError("application authority enrollment outcome is uncertain; "
                "private evidence is only a snapshot and native work may still be running; "
                "native pod retained only within its remaining 1200-second total lifetime; "
                "inspect transport-pod.json and do not replay") from error
        raise BootstrapError("application authority enrollment requires recovery; "
            "private evidence retained and authority may exist; do not replay enrollment") from error
    return {
        "schema": "marty.kubernetes-application-authority/v1", "binding": binding,
        "identityDirectory": "application-identity", "files": sorted(APPLICATION_IDENTITY_FILES),
    }


def enroll_renewal_authority(transport: Transport, pod: str, *, root_token: str,
                             binding: dict, current: Path | None = None) -> dict:
    # Share the same bounded, private generation custody as routine staging.
    # Import lazily: application staging already imports this bootstrap module.
    from stage_kubernetes_application_credentials import current_snapshot, archive_snapshot

    binding = application_binding(binding)
    source = transport.state / "credentials" if current is None else current
    current = "/tmp/renewal-current"
    identity = "/tmp/renewal-identity"
    evidence = "/tmp/renewal-enrollment"
    output = transport.state / "renewal-identity"
    private_directory(output)
    snapshot = current_snapshot(source)
    require(set(SELFHOST_TLS_FILES) | KEYCLOAK_FILES <= set(snapshot),
            "initial renewal generation is incomplete")
    transport.execute(pod, ["/bin/sh", "-ec",
        'umask 077; mkdir "$1" "$2" "$3"; chmod u=rwx,go=,a-s,a-t "$1" "$2" "$3"',
        "--", current, identity, evidence])
    transport.execute(pod, ["tar", "-xf", "-", "-C", current], data=archive_snapshot(snapshot))
    write_new(transport.state / "renewal-authority-requested.json", encoded({
        "schema": "marty.kubernetes-renewal-authority-request/v1", "binding": binding,
        "operation": "kubernetes-renewal-enroll", "identityDirectory": "renewal-identity",
        "bindingFile": "renewal-binding.json", "transportPod": pod,
        "transportDeadlineSeconds": PRODUCER_DEADLINE_SECONDS, "currentFiles": len(snapshot),
    }))
    check_application_binding(transport, binding)
    outcome_uncertain = True
    try:
        response = transport.execute(pod, ["/tmp/marty-deploy", "operator",
            "kubernetes-renewal-enroll", "https://openbao:8200", "/tmp/ca.crt", identity],
            data=encoded({"root_token": root_token, "current": current,
                          "output": evidence, "binding": binding}), timeout=930)
        outcome_uncertain = False
        require(len(response) <= 4096 and encoded(json.loads(response,
            object_pairs_hook=unique_json_members)) == encoded({
                "ready": True, "identity": identity, "binding": evidence + "/binding.json", "count": 3,
            }), "native renewal authority enrollment did not confirm readiness")
        identity_archive = remote_archive(transport, pod, identity, RENEWAL_IDENTITY_ARCHIVE_LIMIT)
        evidence_archive = remote_archive(transport, pod, evidence, RENEWAL_ENROLLMENT_ARCHIVE_LIMIT)
        members = private_archive(evidence_archive, RENEWAL_ENROLLMENT_LIMITS,
            maximum=RENEWAL_ENROLLMENT_ARCHIVE_LIMIT, modes={0o600},
            directories={"."}, complete=True, allow_empty=False)
        receipt = renewal_binding(json.loads(members["binding.json"][0],
            object_pairs_hook=unique_json_members), binding)
        completed = json.loads(members["completed.json"][0], object_pairs_hook=unique_json_members)
        require(encoded(completed) == encoded({
            "schema": "marty.kubernetes-renewal-enrollment/v1", "binding": binding,
            "producerNonce": receipt["producerNonce"], "identityFiles": sorted(RENEWAL_IDENTITY_FILES),
            "scopedLeafTokens": 21, "enrolled": True, "activated": False,
        }), "native renewal enrollment evidence is incomplete")
        require(all(root_token.encode() not in value for value, _ in members.values()),
                "renewal enrollment evidence contains bootstrap material")
        require(current_snapshot(source) == snapshot, "initial generation changed during renewal enrollment")
        take_renewal_identity(identity_archive, output, root_token)
        write_new(transport.state / "renewal-binding.json", encoded(receipt))
        write_new(transport.state / "renewal-enrollment-evidence.tar", evidence_archive)
    except Exception as error:
        # Capture each closed directory independently. Do not export the root
        # token or discard the only recovery copy when exec/export is uncertain.
        try:
            for remote, limits, maximum, name in (
                (identity, RENEWAL_IDENTITY_LIMITS, RENEWAL_IDENTITY_ARCHIVE_LIMIT,
                 "renewal-authority-recovery.tar"),
                (evidence, RENEWAL_ENROLLMENT_LIMITS, RENEWAL_ENROLLMENT_ARCHIVE_LIMIT,
                 "renewal-enrollment-recovery.tar"),
            ):
                archive = remote_archive(transport, pod, remote, maximum)
                private_archive(archive, limits, maximum=maximum, modes={0o600},
                    directories={"."}, complete=False, allow_empty=True)
                write_new(transport.state / name, archive)
        except Exception as export_error:
            raise RetainProducerError("renewal authority enrollment requires recovery; private evidence "
                "export failed and authority may exist; native pod retained only within its remaining "
                "1200-second total lifetime; inspect transport-pod.json and do not replay") from export_error
        if outcome_uncertain:
            raise RetainProducerError("renewal authority enrollment outcome is uncertain; private evidence "
                "is only a snapshot and native work may still be running; native pod retained only within "
                "its remaining 1200-second total lifetime; inspect transport-pod.json and do not replay") from error
        raise BootstrapError("renewal authority enrollment requires recovery; private evidence retained "
                             "and authority may exist; do not replay enrollment") from error
    return {
        "schema": "marty.kubernetes-renewal-authority/v1", "binding": binding,
        "identityDirectory": "renewal-identity", "files": sorted(RENEWAL_IDENTITY_FILES),
        "bindingFile": "renewal-binding.json",
    }


def provision_workload_identity(transport: Transport, *, image: str, operator: Path,
                               root_token: str, ca: bytes, nonce: str, workload_project: str,
                               files: dict[str, Path], pull_secrets: list[str], binding: dict) -> dict:
    require(re.fullmatch(r"[0-9a-f]{12}", nonce) is not None
            and workload_project == "marty-selfhost-disposable-k8s-" + nonce
            and binding["workloadProject"] == workload_project,
            "native producer identity differs from the retained bootstrap project")
    pod = create_producer_pod(transport, image=image, nonce=nonce, pull_secrets=pull_secrets)
    retain_pod = False
    try:
        retain_producer_pointer(transport, pod)
        transport.kubectl("native producer readiness", "wait", "--for=condition=Ready",
                          "pod/" + pod, "--timeout=300s", timeout=330)
        transport.upload(pod, "/tmp/root.token", root_token.encode())
        transport.upload(pod, "/tmp/ca.crt", ca)
        transport.upload(pod, "/tmp/marty-deploy", operator.read_bytes(), executable=True)
        copied = transport.execute(pod, ["sha256sum", "/tmp/marty-deploy"]).split()[0].decode()
        require(copied == hashlib.sha256(operator.read_bytes()).hexdigest(),
                "copied native operator digest differs")
        transport.execute(pod, ["env",
            "MARTY_TLS_BOOTSTRAP_PROFILE=selfhost-disposable",
            "MARTY_SELFHOST_DISPOSABLE_OPENBAO=1",
            "MARTY_SELFHOST_PROJECT=" + workload_project,
            "BAO_ADDR=https://openbao:8200", "BAO_CACERT=/tmp/ca.crt",
            "BAO_ROOT_TOKEN_FILE=/tmp/root.token", "SELFHOST_TLS_OUTPUT_DIR=/tmp/workload-tls",
            "/usr/local/bin/marty-passport-tls-bootstrap"], timeout=600)
        output = transport.state / "tls-output"
        output.mkdir(mode=0o700)
        take_tls_outputs(transport.execute(pod, ["tar", "-cf", "-", "-C", "/tmp/workload-tls", "."]), output)
        verified_key_metadata(output)
        (output / "selfhost-tls-kms-roles.json").rename(transport.state / "tls-key-metadata.json")
        destination = transport.state / "credentials"
        accept_remote_tls(output, destination, root_token,
                          expected_files=SELFHOST_TLS_FILES, certificate_files=SELFHOST_CERT_FILES)
        for name in SELFHOST_TLS_FILES:
            key = "MARTY_WORKLOAD_IDENTITY_CA_CERT" if name == "workload_identity_ca_cert" else name.upper()
            files[key] = destination / name
        context = {"token": root_token, "renew": False, "pki_mount": "keycloak-pki", "nonce": nonce}
        outputs = json.loads(transport.execute(pod, ["/tmp/marty-deploy", "operator", "keycloak-provision",
            "https://openbao:8200", "/tmp/ca.crt"], data=encoded(context), timeout=600))
        require(isinstance(outputs, dict) and set(outputs) == KEYCLOAK_FILES,
                "Keycloak producer output inventory differs")
        tokens = []
        for name, value in outputs.items():
            require(isinstance(value, str) and value and "PRIVATE KEY" not in value
                    and root_token not in value and len(value) < 65536,
                    "Keycloak producer output is invalid")
            if name.endswith("_token"):
                require(20 <= len(value) <= 1024 and "\n" not in value and "\r" not in value,
                        "Keycloak scoped token is invalid")
                tokens.append(value)
            else:
                require("BEGIN CERTIFICATE" in value, "Keycloak public certificate is invalid")
            path = destination / name
            write_new(path, value.encode())
            files[name.upper()] = path
        require(len(tokens) == len(set(tokens)) == 5, "Keycloak scoped tokens are shared")
        application = enroll_application_authority(transport, pod, root_token=root_token,
                                                   binding=binding, files=files)
        renewal = enroll_renewal_authority(transport, pod, root_token=root_token, binding=binding)
        return {"applicationAuthority": application, "renewalAuthority": renewal}
    except RetainProducerError:
        retain_pod = True
        raise
    finally:
        # All authority in this pod lives in its memory-backed temporary volume.
        # Keep its remaining bounded lifetime when an exec outcome or evidence
        # retention is uncertain. This is not durable on-cluster recovery.
        if not retain_pod:
            transport.kubectl("native producer cleanup", "delete", "pod", pod,
                              "--wait=true", "--timeout=120s", timeout=150)


def publish_credentials(transport: Transport, operator: Path, files: dict[str, Path]) -> None:
    environment = {key: os.environ[key] for key in ("PATH", "HOME", "SSL_CERT_FILE") if key in os.environ}
    environment["KUBECONFIG"] = str(transport.state / "kubeconfig")
    environment.update({name + "_FILE": str(path) for name, path in files.items()})
    transport.run("native Kubernetes credential publication",
        [str(operator), "--repo-root", str(ROOT), "kubernetes-secrets",
         "kubernetes-production", transport.namespace], env=environment)
    # The initial organization login remains bootstrap-owned. Workload and
    # OpenBao credentials, including Notification TLS, have one native owner.
    transport.kubectl("application credential publication", "create", "secret", "generic",
                      "marty-operator", f"--from-file=password={files['MARTY_ORG_ADMIN_PASSWORD']}")


def checked_openbao_input(path: Path, expected_sha256: str) -> bytes:
    require(path.is_file(), f"missing Platform OpenBao input: {path.name}")
    with path.open("rb") as stream:
        contents = stream.read(64 * 1024 + 1)
    require(len(contents) <= 64 * 1024 and hashlib.sha256(contents).hexdigest() == expected_sha256,
            f"Platform OpenBao input differs from the pinned bytes: {path.name}")
    return contents


def bootstrap(args: argparse.Namespace) -> None:
    require(os.name == "posix", "this development bootstrap requires Linux")
    require(NAMESPACE.fullmatch(args.namespace) is not None
            and args.namespace not in {"default", "kube-system", "kube-public", "kube-node-lease"},
            "select a dedicated development namespace")
    require(args.context and len(args.context) <= 256, "an explicit kubeconfig context is required")
    require(args.kubeconfig.is_file(), "explicit kubeconfig is unavailable")
    kubectl = shutil.which("kubectl")
    require(kubectl is not None, "kubectl must be installed")
    validate_image_pull_secret_names(args.image_pull_secret)
    helm = helm_executable(args.helm)
    profile_bytes = checked_openbao_input(args.openbao_profile_dir / "values-k3s-dev.yaml", OPENBAO_PROFILE_SHA256)
    lock_bytes = checked_openbao_input(args.openbao_profile_dir / "upstream.json", OPENBAO_UPSTREAM_SHA256)
    upstream = json.loads(lock_bytes)
    require(args.chart_package.is_file()
            and hashlib.sha256(args.chart_package.read_bytes()).hexdigest() == upstream["sha256"],
            "official OpenBao chart archive differs from pinned upstream")
    private_directory(args.state_dir)
    state = args.state_dir
    profile = state / "openbao-platform-values.yaml"
    write_new(profile, profile_bytes)
    write_new(state / "openbao-platform-upstream.json", lock_bytes)
    values, _ = prepare(assets=args.assets, runtime_source_sha=args.runtime_source_sha,
        release_tag=args.release_tag, build_run_id=args.build_run_id,
        build_run_attempt=args.build_run_attempt, chart_source_sha=args.chart_source_sha,
        gh=args.gh, cosign=args.cosign, output=state / "marty-images.json",
        openbao_output=state / "openbao-images.json")
    staged = stage_platform_bootstrap_inputs(args, state)
    operator_bytes, init_script_bytes, publication_input, application_input = authenticated_bootstrap_inputs(
        args.assets, values["release"], staged)
    operator = state / "marty-deploy"
    write_new(operator, operator_bytes, 0o700)
    # The signed runtime identity is intentionally separate from chart HEAD.
    identity = subprocess.run([str(operator), "--build-identity"], capture_output=True, check=False, timeout=10)
    require(identity.returncode == 0
            and identity.stdout.strip().decode() == args.runtime_source_sha + ":" + args.release_tag,
            "signed operator build identity differs")
    publication = publication_contract(operator, signed_catalog=publication_input)
    application = application_token_contract(operator, signed_catalog=application_input)
    renewal = renewal_contract(operator)
    write_new(state / "kubernetes-secret-publication.json", encoded(publication))
    write_new(state / "kubernetes-application-tokens.json", encoded(application))
    write_new(state / "kubernetes-renewal.json", encoded(renewal))
    scoped = subprocess.run([kubectl, "--kubeconfig", str(args.kubeconfig), "--context", args.context,
        "config", "view", "--minify", "--flatten", "--raw", "-o", "json"],
        capture_output=True, check=False, timeout=30)
    require(scoped.returncode == 0, "explicit Kubernetes context could not be selected")
    selected = json.loads(scoped.stdout)
    require(selected.get("current-context") == args.context and len(selected.get("contexts", [])) == 1,
            "Kubernetes context selection is ambiguous")
    write_new(state / "kubeconfig", scoped.stdout)
    transport = Transport(state, state / "kubeconfig", args.namespace, kubectl)
    preflight_image_pull_secrets(transport, args.image_pull_secret)
    bootstrap_id = str(uuid.uuid4())
    nonce = secrets.token_hex(6)
    workload_project = "marty-selfhost-disposable-k8s-" + nonce
    namespace = prepare_namespace(transport, bootstrap_id, publication)
    seal = secrets.token_bytes(32)
    write_new(state / "static.key", seal, 0o400)
    transport.create({"apiVersion": "v1", "kind": "Secret",
        "metadata": {"name": "marty-openbao-seal", "namespace": args.namespace},
        "type": "Opaque", "immutable": True,
        "data": {"static.key": base64.b64encode(seal).decode()}})
    del seal
    pull_values = {"imagePullSecrets": [{"name": name} for name in args.image_pull_secret]}
    # Both releases consume the same checked selection. Keep this installation
    # input separate from the authenticated image-inventory projections.
    write_new(state / "marty-pull-secrets.json", encoded(pull_values))
    write_new(state / "openbao-pull-secrets.json", encoded({"global": pull_values}))
    transport.run("official OpenBao Helm installation",
        [str(helm), "--kubeconfig", str(state / "kubeconfig"), "install", "openbao",
         str(args.chart_package), "--namespace", args.namespace,
         "--values", str(profile), "--values", str(state / "openbao-images.json"),
         "--values", str(state / "openbao-pull-secrets.json"), "--timeout", "5m"], timeout=330)
    transport.kubectl("OpenBao container startup", "wait",
        "--for=jsonpath={.status.phase}=Running", "pod/openbao-0", "--timeout=300s", timeout=330)
    # A fresh server returns status exit code 2 while sealed. Bound the one
    # initial connection race; native initialization below is never retried.
    status = json.loads(transport.execute("openbao-0", ["/bin/sh", "-ec",
        'for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do '
        'code=0; status=$(bao status -format=json 2>/dev/null) || code=$?; '
        'if [ "$code" = 0 ] || [ "$code" = 2 ]; then printf "%s" "$status"; exit 0; fi; '
        'sleep 2; done; exit 1'], timeout=45))
    require(status.get("initialized") is False and status.get("type") == "static",
            "OpenBao must be fresh and use the selected static seal")
    write_new(state / "initialize-requested.json", encoded({
        "bootstrapId": bootstrap_id, "namespace": args.namespace,
        "namespaceUid": namespace["uid"], "producerNonce": nonce,
        "workloadProject": workload_project,
        "operation": "bao operator init", "recoveryShares": 1, "recoveryThreshold": 1,
    }))
    initialized = transport.execute("openbao-0", [
        "bao", "operator", "init", "-recovery-shares=1", "-recovery-threshold=1", "-format=json"],
        timeout=180)
    # Persist before interpretation. An uncertain response must not be replayed.
    write_new(state / "openbao-initialization.json", initialized, 0o400)
    material = json.loads(initialized)
    root_token = material.get("root_token")
    require(isinstance(root_token, str) and 20 <= len(root_token) <= 256
            and "\n" not in root_token and "\r" not in root_token
            and len(material.get("recovery_keys_b64", [])) == 1,
            "native OpenBao initialization output differs")
    transport.kubectl("unsealed OpenBao readiness", "wait", "--for=condition=Ready",
                      "pod/openbao-0", "--timeout=180s", timeout=210)
    openbao_cluster_id = openbao_cluster_identity(transport)
    ca = transport.execute("openbao-0", ["cat", "/bao/data/tls/ca.crt"])
    require(b"BEGIN CERTIFICATE" in ca and b"PRIVATE KEY" not in ca, "OpenBao public CA is invalid")
    credential_dir = state / "credentials"
    credential_dir.mkdir(mode=0o700)
    ca_path = credential_dir / "openbao_tls_ca_cert"
    write_new(ca_path, ca)
    files: dict[str, Path] = {"OPENBAO_TLS_CA_CERT": ca_path}
    init_script = "/tmp/marty-openbao-init-" + nonce + ".sh"
    transport.upload("openbao-0", init_script, init_script_bytes)
    root_command(transport, root_token, ["env", "DIDCOMM_KMS_PLUGIN_REQUIRED=true",
                                       "/bin/sh", init_script], timeout=600)
    token_requests = provision_application_tokens(transport, root_token, credential_dir, files)
    for name in SCALAR_CREDENTIALS:
        path = credential_dir / name.lower()
        write_new(path, ("Aa1!" + secrets.token_hex(24) if name == "KEYCLOAK_ADMIN_PASSWORD"
                         else secrets.token_hex(32)).encode())
        files[name] = path
    operator_password = credential_dir / "marty_org_admin_password"
    write_new(operator_password, ("Aa1!" + secrets.token_hex(24)).encode())
    files["MARTY_ORG_ADMIN_PASSWORD"] = operator_password
    authorities = provision_workload_identity(transport, image=values["images"]["services"],
        operator=operator, root_token=root_token, ca=ca, nonce=nonce,
        workload_project=workload_project, files=files, pull_secrets=args.image_pull_secret,
        binding={"namespace": namespace["name"], "namespaceUid": namespace["uid"],
                 "openbaoClusterId": openbao_cluster_id, "workloadProject": workload_project})
    publish_credentials(transport, operator, files)
    require(namespace_identity(transport) == namespace,
            "Kubernetes namespace changed during bootstrap; completion withheld")
    require(openbao_cluster_identity(transport) == openbao_cluster_id,
            "OpenBao cluster changed during bootstrap; completion withheld")
    write_new(state / "bootstrap-complete.json", encoded({
        "bootstrapId": bootstrap_id, "namespace": args.namespace,
        "openbaoClusterId": openbao_cluster_id, "openbaoChart": upstream["version"],
        "runtimeSourceSha": args.runtime_source_sha, "chartSourceSha": args.chart_source_sha,
        "openbaoImage": values["images"]["openbao_didcomm"],
        "status": "openbao-and-application-credentials-ready",
        "credentialLifetimeHours": 8, "migrationBootstrapLifetimeHours": 2,
        "credentialPublication": publication,
        "applicationTokenContract": application,
        "applicationAuthority": authorities["applicationAuthority"],
        "renewalContract": renewal,
        "renewalAuthority": authorities["renewalAuthority"],
        "imagePullSecrets": list(args.image_pull_secret),
        "credentialLifecycle": {
            "schema": "marty.kubernetes-credential-lifecycle/v1",
            "namespaceUid": namespace["uid"], "producerNonce": nonce,
            "workloadProject": workload_project, "ordinaryTokens": token_requests,
        },
    }))
    print("OpenBao is initialized and unsealed; application credentials are installed.")
    print("Keep the private state directory. Finish first-install migrations within two hours.")
    print("This development credential set expires after eight hours; scoped manual renewal staging is enrolled.")
    print("Staging does not activate replacements; automatic renewal is not installed.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kubeconfig", "state-dir", "assets", "gh", "cosign", "helm", "chart-package",
                 "openbao-profile-dir", "platform-checkout"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("context", "namespace", "runtime-source-sha", "chart-source-sha", "release-tag"):
        parser.add_argument("--" + name, required=True)
    for name in ("build-run-id", "build-run-attempt"):
        parser.add_argument("--" + name, required=True, type=int)
    parser.add_argument("--image-pull-secret", action="append", default=[],
                        help="existing same-namespace registry Secret; may be repeated")
    args = parser.parse_args(argv)
    try:
        bootstrap(args)
    except (BootstrapError, ValueError, OSError, subprocess.TimeoutExpired,
            KeyError, tarfile.TarError) as error:
        # Never echo native stdout, credentials, shell commands or API bodies.
        detail = str(error) if isinstance(error, BootstrapError) else type(error).__name__
        parser.exit(1, f"Kubernetes OpenBao bootstrap stopped: {detail}. "
                    "Retain the namespace and private state; initialization is never replayed.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
