"""Qualify the shipped signing-keys ACL against disposable pinned OpenBao.

Creates only a labeled dev container, synthetic Transit keys and short-lived
tokens. It never contacts an existing OpenBao deployment or reads host secrets.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager, ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from pathlib import Path

if __package__:
    from . import public_demo_grant_probe
    from .pinned_openbao_image import require_pinned_openbao
    from .qualify_selfhost_migrations import (
        PRIVATE_KEY_CONTENT_QUERY,
        PRIVATE_KEY_SCHEMA_QUERY,
    )
else:
    import public_demo_grant_probe
    from pinned_openbao_image import require_pinned_openbao
    from qualify_selfhost_migrations import (
        PRIVATE_KEY_CONTENT_QUERY,
        PRIVATE_KEY_SCHEMA_QUERY,
    )


ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "deploy-config/passport-supported-disposable-infra-images.json"
OPENBAO = json.loads(CATALOG.read_text(encoding="utf-8"))["images"]["openbao"]
IMAGE = OPENBAO["reference"]
REDIS_IMAGE = json.loads(CATALOG.read_text(encoding="utf-8"))["images"]["redis"][
    "reference"
]
POSTGRES_IMAGE = json.loads(CATALOG.read_text(encoding="utf-8"))["images"][
    "postgres"
]["reference"]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def docker(*args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout, check=False
    )


def require_docker(*args: str, timeout: int = 120) -> str:
    result = docker(*args, timeout=timeout)
    if result.returncode:
        # Provider/bootstrap output may contain credentials; keep errors generic.
        raise RuntimeError(f"Disposable Docker operation failed: {args[0]}")
    return result.stdout.strip()


def pull_pinned_openbao() -> None:
    """Retry only the public, immutable image fetch; never replay a policy operation."""
    require_pinned_openbao(IMAGE, runner=docker, pause=time.sleep)


def ensure(condition: bool, operation: str) -> None:
    if not condition:
        raise RuntimeError(f"Scoped signing-keys policy failed: {operation}")


_RUST_TEST_RESULT = re.compile(
    r"^test result: ok\. ([1-9][0-9]*) passed; 0 failed; "
    r"[0-9]+ ignored; [0-9]+ measured; [0-9]+ filtered out; "
    r"finished in [0-9.]+s$",
    re.MULTILINE,
)


def rust_test_succeeded(result: subprocess.CompletedProcess[str]) -> bool:
    """Reject a successful Cargo invocation that selected no Rust tests."""
    return result.returncode == 0 and bool(_RUST_TEST_RESULT.search(result.stdout))


def assert_holder_runtime_custody(postgres_name: str) -> tuple[int, int, int]:
    """Audit persisted holder writes before the disposable database is removed."""

    def psql(query: str) -> str:
        return require_docker(
            "exec", postgres_name, "psql", "-X", "-v", "ON_ERROR_STOP=1",
            "-U", "postgres", "-d", "marty_holder_test", "-Atqc", query,
        )

    counts = tuple(map(int, psql(
        "SELECT (SELECT count(*) FROM device_registration_service.device_registrations),"
        "(SELECT count(*) FROM device_registration_service.device_holder_credentials),"
        "(SELECT count(*) FROM device_registration_service.device_holder_keys)"
    ).split("|")))
    ensure(len(counts) == 3 and all(count > 0 for count in counts),
           "holder runtime writes were not retained for custody audit")
    ensure(not psql(PRIVATE_KEY_SCHEMA_QUERY), "holder runtime private-key schema")
    psql(PRIVATE_KEY_CONTENT_QUERY)
    return counts


MDOC_TEST_CASE = "managed_mdoc_chain_has_real_remote_signatures_and_profile_bound_attachment"
MDOC_FIXTURE_OWNER = "android_wallet_demos"


def mdoc_contact_response(path: str, nonce: str) -> tuple[int, dict]:
    if path == "/contact":
        return 200, {"schema": "marty.disposable-mdoc-contact/v1", "owner": MDOC_FIXTURE_OWNER,
                     "nonce": nonce, "purpose": "isolated certificate-producer fixture", "crl_published": False}
    return 404, {"scope": "isolated certificate-producer fixture", "crl_published": False}


@contextmanager
def mdoc_contact_origin(nonce: str):
    """Owned loopback metadata only; deliberately no fake or qualified CRL."""
    class ContactHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, value = mdoc_contact_response(self.path, nonce)
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), ContactHandler) as server:
        ensure(server.server_address[0] == "127.0.0.1", "fixture contact must be loopback")
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join(timeout=5)
            ensure(not worker.is_alive(), "fixture contact listener must stop")


def mdoc_test_command(*, discovery: bool = False) -> list[str]:
    return ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j1", "-p", "marty-signing-keys",
            "--test", "mdoc_managed_certificate_live_kms", MDOC_TEST_CASE, "--", "--ignored", "--exact",
            "--list" if discovery else "--nocapture"]


def mdoc_test_discovered(result: subprocess.CompletedProcess[str]) -> bool:
    selected = [line.strip() for line in result.stdout.splitlines() if line.strip().endswith(": test")]
    return result.returncode == 0 and selected == [f"{MDOC_TEST_CASE}: test"] and "1 test, 0 benchmarks" in result.stdout


def mdoc_test_succeeded(result: subprocess.CompletedProcess[str]) -> bool:
    return result.returncode == 0 and bool(re.search(
        r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in [0-9.]+s$",
        result.stdout, re.MULTILINE))


def remove_owned_mdoc_backend(name: str, container_id: str) -> None:
    if not require_docker("ps", "-aq", "--filter", f"id={container_id}"):
        return
    observed = json.loads(require_docker("inspect", container_id))
    ensure(len(observed) == 1, "owned MDOC backend inspection")
    actual = observed[0]
    labels = actual.get("Config", {}).get("Labels", {}) or {}
    ensure(actual.get("Id") == container_id and actual.get("Name") == f"/{name}"
           and labels.get("codex.owner") == MDOC_FIXTURE_OWNER
           and labels.get("codex.purpose") == "mdoc-certificate-fixture",
           "refuse cleanup of an unowned/rebound MDOC backend")
    require_docker("rm", "-f", "-v", container_id, timeout=30)
    ensure(not require_docker("ps", "-aq", "--filter", f"id={container_id}"),
           "owned MDOC backend must be absent after cleanup")


def run_managed_mdoc_case(*, endpoint: str, ca_file: Path, root_token: str,
                          managed: str, call, redis_name: str, runner=subprocess.run) -> dict:
    """Selected test only. The outer controller retains cleanup ownership.

    A bounded Windows operator can inject the existing bounded Cargo runner;
    keep this controller outside the killed-on-close compiler Job Object.
    """
    redis_id = require_docker("run", "--rm", "-d", "--name", redis_name,
        "--label", "marty.disposable=kms-signing-policy",
        "--label", f"codex.owner={MDOC_FIXTURE_OWNER}",
        "--label", "codex.purpose=mdoc-certificate-fixture",
        "--memory", "128m", "--memory-swap", "128m", "--tmpfs", "/data:rw,mode=700",
        "-p", "127.0.0.1::6379", REDIS_IMAGE)
    try:
        redis_port = int(require_docker("port", redis_name, "6379/tcp").splitlines()[0].rsplit(":", 1)[1])
        for _ in range(40):
            ready = docker("exec", redis_name, "redis-cli", "ping")
            if ready.returncode == 0 and ready.stdout.strip() == "PONG":
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("Disposable MDOC Redis did not become healthy")
        redis_nonce, bao_nonce, contact_nonce = (uuid.uuid4().hex for _ in range(3))
        require_docker("exec", redis_name, "redis-cli", "-n", "13", "SET", "marty:tests:disposable-guard", redis_nonce)
        status, _ = call("POST", "secret/data/marty-test-disposable-guard", root_token, {"data": {"nonce": bao_nonce}})
        ensure(status in (200, 204), "write owned MDOC OpenBao sentinel")
        with mdoc_contact_origin(contact_nonce) as origin:
            environment = dict(os.environ, CARGO_BUILD_JOBS="1", CARGO_NET_OFFLINE="true",
                MARTY_TEST_OPENBAO_URL=endpoint.removesuffix("/v1"), BAO_ADDR=endpoint.removesuffix("/v1"),
                BAO_CACERT=str(ca_file), MARTY_TEST_OPENBAO_ROOT_TOKEN=root_token,
                MARTY_TEST_OPENBAO_DISPOSABLE_NONCE=bao_nonce, MARTY_TEST_OPENBAO_TOKEN=managed,
                BAO_TOKEN=managed, MARTY_TEST_REDIS_URL=f"redis://127.0.0.1:{redis_port}/13",
                MARTY_TEST_REDIS_DISPOSABLE_NONCE=redis_nonce,
                MARTY_TEST_MDOC_FIXTURE_ORIGIN=origin, MARTY_TEST_MDOC_FIXTURE_NONCE=contact_nonce,
                MARTY_TEST_MDOC_ISSUER_CONTACT_URI=f"{origin}/contact",
                MARTY_TEST_MDOC_CRL_DISTRIBUTION_URI=f"{origin}/mdoc.crl")
            command = mdoc_test_command()
            result = runner(command, cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False)
            if not mdoc_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]").replace(managed, "[scoped]")
                raise RuntimeError(f"Selected managed MDOC chain failed (no qualification):\n{detail[-2000:]}")
        return {"scope": "REAL_REMOTE_KMS_CERTIFICATE_CHAIN_ONLY", "test": MDOC_TEST_CASE,
                "passed": 1, "ignored": 0, "redisContainerId": redis_id,
                "crlFixtureStatus": 404, "crlPublicationQualified": False,
                "walletQualified": False, "isoQualified": False}
    finally:
        remove_owned_mdoc_backend(redis_name, redis_id)


@contextmanager
def public_demo_postgres(environment):
    """Fresh marked loopback database; never accept a caller's database URL."""
    name = f"public-demo-postgres-{uuid.uuid4().hex[:12]}"
    password = uuid.uuid4().hex
    nonce = uuid.uuid4().hex
    container_id = require_docker("run", "--rm", "-d", "--name", name,
        "--label", "marty.disposable=kms-signing-policy",
        "--label", "codex.purpose=public-demo-grant-fixture",
        "--memory", "256m", "--memory-swap", "256m", "--tmpfs", "/var/lib/postgresql/data:rw,mode=700",
        "-e", f"POSTGRES_PASSWORD={password}", "-e", "POSTGRES_DB=marty_public_verification_test",
        "-p", "127.0.0.1::5432", POSTGRES_IMAGE)
    receipt = {"postgresContainerId":container_id,"postgresRemoved":False}
    try:
        for _ in range(80):
            ready = docker("exec", container_id, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", "marty_public_verification_test")
            if ready.returncode == 0:
                break
            time.sleep(.25)
        else:
            raise RuntimeError("Disposable public demo PostgreSQL not ready")
        require_docker("exec", container_id, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-U", "postgres",
            "-d", "marty_public_verification_test", "-c",
            f"CREATE TABLE public.marty_disposable_guard(nonce text NOT NULL); INSERT INTO public.marty_disposable_guard VALUES ('{nonce}')")
        port = int(require_docker("port", container_id, "5432/tcp").splitlines()[0].rsplit(":", 1)[1])
        yield dict(environment, FLOW_PUBLIC_VERIFICATION_TEST_URL=f"postgres://postgres:{password}@127.0.0.1:{port}/marty_public_verification_test",
            MARTY_TEST_POSTGRES_DISPOSABLE_NONCE=nonce), receipt
    finally:
        remove_owned_demo_grant_backend(name, container_id)
        receipt["postgresRemoved"] = True


def run_public_demo_grant_case(*, endpoint, ca_file, root_token, call, redis_name,
                               runner=subprocess.run, browser=False):
    result = None
    redis_id = require_docker("run", "--rm", "-d", "--name", redis_name,
        "--label", "marty.disposable=kms-signing-policy",
        "--label", "codex.purpose=public-demo-grant-fixture",
        "--memory", "128m", "--memory-swap", "128m", "--tmpfs", "/data:rw,mode=700",
        "-p", "127.0.0.1::6379", REDIS_IMAGE,
        "redis-server", "--save", "", "--appendonly", "no")
    try:
        port = int(require_docker("port", redis_id, "6379/tcp").splitlines()[0].rsplit(":", 1)[1])
        for _ in range(40):
            ready = docker("exec", redis_id, "redis-cli", "ping")
            if ready.returncode == 0 and ready.stdout.strip() == "PONG":
                break
            time.sleep(.25)
        else:
            raise RuntimeError("Disposable demo-grant Redis not ready")
        nonce = uuid.uuid4().hex
        require_docker("exec", redis_id, "redis-cli", "-n", "13", "SET", "marty:tests:disposable-guard", nonce)
        bao_nonce = uuid.uuid4().hex
        ensure(call("POST", "secret/data/marty-test-disposable-guard", root_token,
                    {"data": {"nonce": bao_nonce}})[0] in (200, 204), "demo fixture guard")
        environment = dict(os.environ, MARTY_TEST_PUBLIC_DEMO_BROWSER="1" if browser else "0", MARTY_TEST_OPENBAO_URL=endpoint.removesuffix("/v1"),
            BAO_ADDR=endpoint.removesuffix("/v1"), BAO_CACERT=str(ca_file),
            MARTY_TEST_OPENBAO_ROOT_TOKEN=root_token, MARTY_TEST_OPENBAO_DISPOSABLE_NONCE=bao_nonce,
            MARTY_TEST_REDIS_URL=f"redis://127.0.0.1:{port}/13", MARTY_TEST_REDIS_DISPOSABLE_NONCE=nonce)
        with public_demo_postgres(environment) as (environment, receipt):
            result = public_demo_grant_probe.qualify(call, root_token, environment, runner=runner)
        result.update(receipt)
        result["redisContainerId"] = redis_id
        return result
    finally:
        remove_owned_demo_grant_backend(redis_name, redis_id)
        if result is not None:
            result["redisRemoved"] = True


def remove_owned_demo_grant_backend(name, container_id):
    ensure(re.fullmatch(r"[0-9a-f]{64}", container_id) is not None, "demo fixture container ID")
    if not require_docker("ps", "-aq", "--filter", f"id={container_id}"):
        return
    actual = json.loads(require_docker("inspect", container_id))[0]
    ensure(actual["Id"] == container_id and actual["Name"] == f"/{name}"
           and actual["Config"]["Labels"].get("codex.purpose") == "public-demo-grant-fixture"
           and actual["Config"]["Labels"].get("marty.disposable") == "kms-signing-policy",
           "refuse unowned demo fixture cleanup")
    require_docker("rm", "-f", "-v", container_id, timeout=30)
    ensure(not require_docker("ps", "-aq", "--filter", f"id={container_id}"), "demo fixture removal")


def remove_owned_holder_backend(name, cid):
    ensure(isinstance(cid, str) and re.fullmatch(r"[a-f0-9]{64}", cid), "owned holder container identity required")
    if not require_docker("ps", "-aq", "--filter", f"id={cid}"):
        return
    actual = json.loads(require_docker("inspect", cid))[0]
    labels = actual["Config"].get("Labels") or {}
    ensure(actual["Id"] == cid and actual["Name"] == f"/{name}"
        and labels.get("marty.disposable") == "kms-signing-policy"
        and labels.get("codex.purpose") == "holder-lifecycle-fixture", "refuse unowned holder fixture cleanup")
    require_docker("rm", "-f", "-v", cid)
    ensure(not require_docker("ps", "-aq", "--filter", f"id={cid}"), "holder fixture cleanup not verified")


@contextmanager
def holder_issuer_tls(nonce, endpoint, ca_file, root_token):
    parsed = urllib.parse.urlsplit(endpoint)
    ensure(parsed.scheme == "https" and parsed.hostname == "127.0.0.1" and parsed.port
           and parsed.path in ("", "/v1") and not parsed.query and not parsed.fragment
           and not parsed.username and not parsed.password, "owned TLS OpenBao origin required")
    ensure(re.fullmatch(r"[a-f0-9]{32,64}", nonce), "owned fixture nonce required")
    if __package__:
        from .selfhost_openbao_client import Bao
        from .with_disposable_policy_owner_kms import owner_environment
    else:
        from selfhost_openbao_client import Bao
        from with_disposable_policy_owner_kms import owner_environment
    origin = endpoint.removesuffix("/v1")
    bao = Bao(origin, ca_file, root_token)
    ensure(bao.request("GET", "secret/data/marty-test-disposable-guard")["data"]["data"]["nonce"] == nonce,
           "refuse unmarked owner TLS provisioning")
    with tempfile.TemporaryDirectory(prefix="marty-holder-real-owner-") as directory:
        private = Path(directory)
        os.chmod(private, 0o700)
        (private / "vault-ca.pem").write_bytes(Path(ca_file).read_bytes())
        # A new fixture PKI mount leaves the initialized service CA untouched.
        yield owner_environment(bao, private, origin, reuse_transit=True,
                                pki_mount="holder-owner-pki-" + uuid.uuid4().hex[:16])


def qualify(*, rust_adapter: bool = False, grant_verifier: bool = False,
            managed_mdoc: bool = False, mdoc_runner=subprocess.run,
            public_demo_grant: bool = False, grant_runner=subprocess.run,
            public_demo_browser: bool = False, holder_test_binary: Path | None = None,
            native_wallet_test_binary: Path | None = None,
            public_demo_owned_by_browser: bool = False) -> dict | None:
    ensure(not public_demo_owned_by_browser or grant_verifier,
           "public demo browser ownership requires the grant verifier mode")
    holder_lifecycle = holder_test_binary is not None
    ensure(native_wallet_test_binary is None or holder_lifecycle, "native wallet qualification requires the holder artifact")
    ensure(sum((rust_adapter, grant_verifier, managed_mdoc, public_demo_grant, public_demo_browser, holder_lifecycle)) <= 1, "select one Rust adapter mode")
    if holder_lifecycle:
        if __package__:
            from .qualify_wallet_verifier_pairing import discover
        else:
            from qualify_wallet_verifier_pairing import discover
        holder_case = ("native_receipt_uses_real_owner_device_and_remote_holder" if native_wallet_test_binary is not None
                       else "registration_provision_sign_and_deactivate_delete_remote_key")
        holder_test_binary = discover(holder_test_binary, "holder_remote_live_kms", holder_case)
        if native_wallet_test_binary is not None:
            native_wallet_test_binary = discover(native_wallet_test_binary, "marty_authenticator_bridge",
                "operations::verified_issuance::joined_device_tests::actual_device_authority_and_remote_holder_qualify_receipt")
    rust_adapter = rust_adapter or holder_lifecycle
    public_demo_grant = public_demo_grant or public_demo_browser
    if public_demo_browser:
        browser_check=grant_runner(["node",str(ROOT / "ui/scripts/public-verification-browser.mjs"),"--check"],
            cwd=ROOT,capture_output=True,text=True,timeout=60,check=False)
        ensure(browser_check.returncode==0 and json.loads(browser_check.stdout).get("browserAvailable") is True,
               "browser dependencies before backend creation")
    if public_demo_grant:
        for custody, admission in ((False, False), (True, False), (False, True)):
            discovery = grant_runner(public_demo_grant_probe.command(discovery=True, custody=custody, admission=admission), cwd=ROOT / "rust",
                env=dict(os.environ, CARGO_BUILD_JOBS="1", CARGO_NET_OFFLINE="true"),
                capture_output=True, text=True, timeout=600, check=False)
            ensure(public_demo_grant_probe.discovered(discovery, custody=custody, admission=admission), "exact native demo grant test discovery before backend creation")
    if managed_mdoc:
        discovery = mdoc_runner(mdoc_test_command(discovery=True), cwd=ROOT / "rust",
            env=dict(os.environ, CARGO_BUILD_JOBS="1", CARGO_NET_OFFLINE="true"),
            capture_output=True, text=True, timeout=600, check=False)
        ensure(mdoc_test_discovered(discovery), "exact ignored MDOC test discovery before backend creation")
    pull_pinned_openbao()
    version = require_docker("run", "--rm", IMAGE, "version")
    ensure(
        f"OpenBao v{OPENBAO['version']}" in version
        and OPENBAO["source_revision"] in version,
        "pinned image metadata",
    )
    name = f"kms-signing-policy-{uuid.uuid4().hex[:12]}"
    redis_name = f"kms-signing-redis-{uuid.uuid4().hex[:12]}"
    postgres_name = f"kms-holder-postgres-{uuid.uuid4().hex[:12]}"
    root_token = f"disposable-root-{uuid.uuid4().hex}"
    postgres_password = f"disposable-holder-{uuid.uuid4().hex}"
    ca_directory = tempfile.TemporaryDirectory(prefix="marty-signing-policy-ca-")
    ca_file = Path(ca_directory.name) / "openbao-public-ca.pem"
    init_script = ROOT / "docker/openbao-init.sh"
    started = False
    primary_id = redis_id = postgres_id = None
    redis_started = False
    postgres_started = False
    public_demo_result = None
    try:
        primary_id = require_docker(
            "run",
            "--rm",
            "-d",
            "--name",
            name,
            *(["--label", f"codex.owner={MDOC_FIXTURE_OWNER}", "--label", "codex.purpose=mdoc-certificate-fixture",
               "--memory", "512m", "--memory-swap", "512m"] if managed_mdoc else []),
            "--label",
            "marty.disposable=kms-signing-policy",
            *(["--label", "codex.purpose=holder-lifecycle-fixture", "--memory", "256m", "--memory-swap", "256m"] if holder_lifecycle else []),
            *(["--label", "codex.purpose=public-demo-grant-fixture", "--memory", "512m", "--memory-swap", "512m"] if public_demo_grant else []),
            "--tmpfs",
            "/tmp/bao-tls:rw,mode=1777",
            "-e",
            f"BAO_DEV_ROOT_TOKEN_ID={root_token}",
            "-e",
            "BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200",
            "-v",
            f"{init_script}:/scripts/openbao-init.sh:ro",
            "-p",
            "127.0.0.1::8200",
            IMAGE,
            "server",
            "-dev",
            "-dev-tls",
            "-dev-tls-cert-dir=/tmp/bao-tls",
        )
        started = True
        mapping = require_docker("port", name, "8200/tcp")
        port = int(mapping.splitlines()[0].rsplit(":", 1)[1])
        endpoint = f"https://127.0.0.1:{port}/v1"

        for _ in range(40):
            candidate = docker("exec", name, "cat", "/tmp/bao-tls/vault-ca.pem")
            if candidate.returncode == 0 and "BEGIN CERTIFICATE" in candidate.stdout:
                ca_file.write_text(candidate.stdout, encoding="ascii")
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("Disposable OpenBao public CA was not available")
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(
                context=ssl.create_default_context(cafile=str(ca_file))
            ),
            NoRedirect(),
        )

        def call(
            method: str, path: str, token: str, body: dict | None = None
        ) -> tuple[int, dict]:
            payload = None if body is None else json.dumps(body).encode()
            request = urllib.request.Request(
                f"{endpoint}/{path}",
                data=payload,
                method=method,
                headers={"X-Vault-Token": token, "Content-Type": "application/json"},
            )
            try:
                with opener.open(request, timeout=10) as response:
                    raw = response.read()
                    return response.status, json.loads(raw) if raw else {}
            except urllib.error.HTTPError as error:
                error.read()
                return error.code, {}

        for _ in range(40):
            try:
                status, _ = call("GET", "sys/health", root_token)
                if status == 200:
                    break
            except OSError:
                pass
            time.sleep(0.25)
        else:
            raise RuntimeError("Disposable OpenBao did not become healthy")

        require_docker(
            "exec",
            "-e",
            "BAO_ADDR=https://127.0.0.1:8200",
            "-e",
            "BAO_CACERT=/tmp/bao-tls/vault-ca.pem",
            "-e",
            f"BAO_TOKEN={root_token}",
            name,
            "/bin/sh",
            "/scripts/openbao-init.sh",
        )

        def issue(policies: list[str]) -> str:
            status, response = call(
                "POST",
                "auth/token/create",
                root_token,
                {"policies": policies, "no_default_policy": True},
            )
            ensure(status == 200, "issue token")
            return response["auth"]["client_token"]

        if public_demo_grant:
            public_demo_result = run_public_demo_grant_case(endpoint=endpoint, ca_file=ca_file,
                root_token=root_token, call=call, redis_name=redis_name, runner=grant_runner, browser=public_demo_browser)
            public_demo_result.update(openbaoContainerId=primary_id, openbaoImage=IMAGE)
            return public_demo_result

        managed = issue(["credential-service", "signing-keys-managed"])
        plain = "" if managed_mdoc else issue(["credential-service"])
        status, lookup = call(
            "POST", "auth/token/lookup", root_token, {"token": managed}
        )
        ensure(status == 200, "look up managed token")
        ensure(
            set(lookup["data"]["policies"])
            == {"credential-service", "signing-keys-managed"},
            "managed token policy isolation",
        )

        if managed_mdoc:
            # Early selection reuses TLS/bootstrap/policies/finally, without the
            # unrelated policy, holder/Postgres or signing-grant test matrices.
            return run_managed_mdoc_case(endpoint=endpoint, ca_file=ca_file,
                root_token=root_token, managed=managed, call=call,
                redis_name=redis_name, runner=mdoc_runner)

        cases = (
            ("cred-issuer-probe", "ecdsa-p256"),
            ("cred-dsc-probe", "ecdsa-p521"),
            ("cred-holder-probe", "ed25519"),
            ("cred-presenter-probe", "ecdsa-p256"),
            ("lti-tool-probe", "rsa-2048"),
            ("oid4vp-verifier-probe", "ecdsa-p256"),
        )
        for reference, algorithm in cases:
            path = f"transit/keys/{reference}"
            ensure(
                call("POST", path, managed, {"type": algorithm})[0] == 200,
                f"create {reference}",
            )
            ensure(
                call("POST", f"{path}/rotate", managed, {})[0] == 200,
                f"rotate {reference}",
            )
            status, metadata = call("GET", path, managed)
            ensure(status == 200, f"read {reference}")
            data = metadata["data"]
            ensure(
                data["latest_version"] == 2 and data["type"] == algorithm,
                f"metadata {reference}",
            )
            for flag in (
                "exportable",
                "allow_plaintext_backup",
                "deletion_allowed",
                "imported_key",
            ):
                ensure(data[flag] is False, f"{reference} {flag}")
            ensure(
                call(
                    "POST", f"transit/sign/{reference}", managed, {"input": "dGVzdA=="}
                )[0]
                == 200,
                f"sign {reference}",
            )
            ensure(
                call(
                    "POST",
                    f"{path}/import",
                    managed,
                    {"type": algorithm, "public_key": "invalid"},
                )[0]
                == 403,
                f"deny import {reference}",
            )
            ensure(
                call("POST", f"{path}/config", managed, {"exportable": True})[0] == 403,
                f"deny exportable {reference}",
            )

        for reference in ("cred-holder-probe", "cred-presenter-probe"):
            path = f"transit/keys/{reference}"
            status, _ = call("POST", f"{path}/config", managed, {"deletion_allowed": True})
            ensure(
                status in (200, 204),
                f"allow scoped holder revocation {reference}: HTTP {status}",
            )
            ensure(
                call("DELETE", path, managed)[0] in (200, 204),
                f"delete retired holder key {reference}",
            )
            ensure(call("GET", path, managed)[0] == 404, f"retired {reference} absent")
        ensure(
            call("POST", "transit/keys/cred-issuer-probe/config", managed,
                 {"deletion_allowed": True})[0] == 403,
            "deny issuer deletion enablement",
        )
        ensure(
            call("DELETE", "transit/keys/cred-issuer-probe", managed)[0] == 403,
            "deny issuer deletion",
        )

        ensure(
            call(
                "POST", "transit/keys/cred-issuer-plain", plain, {"type": "ecdsa-p256"}
            )[0]
            == 403,
            "plain token create",
        )
        ensure(
            call("POST", "transit/keys/cred-issuer-probe/rotate", plain, {})[0] == 403,
            "plain token rotate",
        )
        ensure(
            call(
                "POST",
                "transit/keys/cred-issuer-probe/import_version",
                managed,
                {"ciphertext": "invalid"},
            )[0]
            == 403,
            "deny import version",
        )
        ensure(
            call("GET", "transit/export/signing-key/cred-issuer-probe", managed)[0]
            == 403,
            "deny private export",
        )
        ensure(
            call("POST", "transit/keys/auth-session-es256/rotate", managed, {})[0]
            == 403,
            "deny unrelated rotation",
        )
        supported_callback = issue(["passport-provider-callback-service"])
        beta_callback = issue(["passport-callback-hmac-service"])
        provider_profile = "provider-policy-probe"
        provider_key = "passport-provider-callback-" + hashlib.sha256(
            provider_profile.encode("ascii")
        ).hexdigest()
        ensure(
            call("POST", f"transit/keys/{provider_key}", root_token,
                 {"type": "hmac", "key_size": 32, "exportable": False})[0] == 200,
            "create synthetic provider HMAC key",
        )
        status, hmac_response = call(
            "POST", f"transit/hmac/{provider_key}", root_token,
            {"input": "ZXhhY3QtcHJvdmlkZXItYm9keQ=="},
        )
        ensure(status == 200, "root generates synthetic provider HMAC")
        signature = hmac_response["data"]["hmac"]
        status, verified = call(
            "POST", f"transit/verify/{provider_key}", supported_callback,
            {"input": "ZXhhY3QtcHJvdmlkZXItYm9keQ==", "hmac": signature},
        )
        ensure(status == 200 and verified.get("data", {}).get("valid") is True,
               "supported token verifies provider HMAC")
        status, tampered = call(
            "POST", f"transit/verify/{provider_key}", supported_callback,
            {"input": "dGFtcGVyZWQ=", "hmac": signature},
        )
        ensure(status == 200 and tampered.get("data", {}).get("valid") is False,
               "provider HMAC rejects tampered body")
        for method, path, body in (
            ("POST", f"transit/hmac/{provider_key}",
             {"input": "ZXhhY3QtcHJvdmlkZXItYm9keQ=="}),
            ("GET", f"transit/keys/{provider_key}", None),
            ("GET", f"transit/export/hmac-key/{provider_key}", None),
            ("POST", "transit/verify/passport-bureau-callback-marty-hmac",
             {"input": "ZXhhY3QtcHJvdmlkZXItYm9keQ==", "hmac": signature}),
        ):
            ensure(call(method, path, supported_callback, body)[0] == 403,
                   f"supported callback token denies {path}")
        ensure(
            call("POST", f"transit/verify/{provider_key}", beta_callback,
                 {"input": "ZXhhY3QtcHJvdmlkZXItYm9keQ==", "hmac": signature})[0]
            == 403,
            "beta callback token cannot verify provider HMAC",
        )
        grant_origins = (
            "gateway-service", "gateway-issuer-did", "flow-wallet",
            "issuance-credential",
             "issuance-passport",
        )
        grant_mint_tokens = {
            origin: issue([f"sign-grant-mint-{origin}"])
            for origin in grant_origins
        }
        grant_verify_token = issue(["sign-grant-verify"])
        grant_input = base64.b64encode(b"exact scoped signing operation").decode()
        for origin in grant_origins:
            key = f"marty-sign-grant-{origin}-v1"
            status, metadata = call("GET", f"transit/keys/{key}", root_token)
            ensure(status == 200, f"read {origin} grant key")
            ensure(
                metadata["data"]["type"] == "hmac"
                and metadata["data"]["exportable"] is False
                and metadata["data"]["allow_plaintext_backup"] is False,
                f"{origin} grant key custody",
            )
            status, minted = call(
                "POST", f"transit/hmac/{key}/sha2-256",
                grant_mint_tokens[origin], {"input": grant_input},
            )
            ensure(status == 200, f"mint {origin} grant")
            hmac = minted["data"]["hmac"]
            status, verified = call(
                "POST", f"transit/verify/{key}/sha2-256",
                grant_verify_token, {"input": grant_input, "hmac": hmac},
            )
            ensure(
                status == 200 and verified.get("data", {}).get("valid") is True,
                f"verify {origin} grant",
            )
            ensure(
                call("POST", f"transit/verify/{key}/sha2-256",
                     grant_mint_tokens[origin],
                     {"input": grant_input, "hmac": hmac})[0] == 403,
                f"{origin} mint token cannot verify",
            )
            ensure(
                call("POST", f"transit/hmac/{key}/sha2-256",
                     grant_verify_token, {"input": grant_input})[0] == 403,
                f"verify token cannot mint {origin}",
            )
            ensure(
                call("GET", f"transit/export/hmac-key/{key}",
                     grant_mint_tokens[origin])[0] == 403,
                f"{origin} mint token cannot export",
            )
            for other in grant_origins:
                if other == origin:
                    continue
                other_key = f"marty-sign-grant-{other}-v1"
                ensure(
                    call("POST", f"transit/hmac/{other_key}/sha2-256",
                         grant_mint_tokens[origin], {"input": grant_input})[0]
                    == 403,
                    f"{origin} mint token cannot mint {other}",
                )
                status, wrong_origin = call(
                    "POST", f"transit/verify/{other_key}/sha2-256",
                    grant_verify_token, {"input": grant_input, "hmac": hmac},
                )
                ensure(
                    status == 200
                    and wrong_origin.get("data", {}).get("valid") is False,
                    f"{origin} grant cannot verify as {other}",
                )
        if grant_verifier:
            require_docker(
                "run", "--rm", "-d", "--name", redis_name,
                "--label", "marty.disposable=kms-signing-policy",
                "-p", "127.0.0.1::6379", REDIS_IMAGE,
            )
            redis_started = True
            redis_port = int(
                require_docker("port", redis_name, "6379/tcp")
                .splitlines()[0].rsplit(":", 1)[1]
            )
            redis_nonce = uuid.uuid4().hex
            for _ in range(40):
                ready = docker("exec", redis_name, "redis-cli", "ping")
                if ready.returncode == 0 and ready.stdout.strip() == "PONG":
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("Disposable Redis did not become healthy")
            require_docker(
                "exec", redis_name, "redis-cli", "-n", "13", "SET",
                "marty:tests:disposable-guard", redis_nonce,
            )
            nonce = uuid.uuid4().hex
            status, _ = call(
                "POST", "secret/data/marty-test-disposable-guard",
                root_token, {"data": {"nonce": nonce}},
            )
            ensure(status in (200, 204), "write disposable grant verifier guard")
            environment = os.environ.copy()
            environment.update({
                "MARTY_TEST_OPENBAO_URL": endpoint.removesuffix("/v1"),
                "BAO_ADDR": endpoint.removesuffix("/v1"),
                "BAO_CACERT": str(ca_file),
                "MARTY_TEST_OPENBAO_ROOT_TOKEN": root_token,
                "MARTY_TEST_OPENBAO_DISPOSABLE_NONCE": nonce,
                "MARTY_TEST_OPENBAO_TOKEN": root_token,
                "BAO_TOKEN": root_token,
                "MARTY_TEST_GRANT_MINT_TOKEN": grant_mint_tokens["gateway-service"],
                "MARTY_TEST_GRANT_ORIGIN": "gateway_service",
                "MARTY_TEST_GRANT_ISSUER_MINT_TOKEN": grant_mint_tokens["gateway-issuer-did"],
                "MARTY_TEST_GRANT_PASSPORT_MINT_TOKEN": grant_mint_tokens["issuance-passport"],
                "MARTY_TEST_GRANT_VERIFY_TOKEN": grant_verify_token,
                "MARTY_TEST_REDIS_URL": f"redis://127.0.0.1:{redis_port}/13",
                "MARTY_TEST_REDIS_DISPOSABLE_NONCE": redis_nonce,
            })
            result = subprocess.run(
                ["cargo", "+1.95.0", "test", "-p", "marty-signing-grant",
                 "--lib", "--locked", "--offline", "-j1",
                 "live_grant_verification_is_one_use_before_kms_signing",
                 "--", "--ignored", "--nocapture"],
                cwd=ROOT / "rust", env=environment, capture_output=True,
                text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(grant_verify_token, "[verify]")
                detail = detail.replace(
                    grant_mint_tokens["gateway-service"], "[mint]",
                )
                raise RuntimeError(f"Rust live grant verifier failed:\n{detail[-2000:]}")
            if not public_demo_owned_by_browser:
                demo_config = dict(environment, MARTY_TEST_PUBLIC_DEMO_BROWSER="0")
                with public_demo_postgres(demo_config) as (demo_environment, _receipt):
                    public_demo_grant_probe.qualify(call, root_token, demo_environment)
            result = subprocess.run(
                ["cargo", "+1.95.0", "test", "-p", "marty-signing-keys",
                 "--test", "service_certificate_live_kms", "--locked", "--offline",
                 "-j1", "registered_service_csr_is_signed_by_kms_through_public_rust_route",
                 "--", "--ignored", "--nocapture"],
                cwd=ROOT / "rust", env=environment, capture_output=True,
                text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[managed]")
                detail = detail.replace(grant_verify_token, "[verify]")
                detail = detail.replace(
                    grant_mint_tokens["gateway-service"], "[mint]",
                )
                raise RuntimeError(f"Rust live Signing Keys route failed:\n{detail[-2000:]}")
            result = subprocess.run(
                ["cargo", "+1.95.0", "test", "-p", "marty-service-acceptance",
                 "--test", "passport_managed_kms_chain", "--locked", "--offline",
                 "-j1", "managed_passport_chain_issues_and_verifies_sod_without_exporting_private_keys",
                 "--", "--ignored", "--exact", "--nocapture"],
                cwd=ROOT / "rust", env=environment, capture_output=True,
                text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(grant_verify_token, "[verify]")
                for token in grant_mint_tokens.values():
                    detail = detail.replace(token, "[mint]")
                raise RuntimeError(f"Rust live managed passport chain failed:\n{detail[-2000:]}")
        if rust_adapter:
            redis_id = require_docker(
                "run",
                "--rm",
                "-d",
                "--name",
                redis_name,
                "--label",
                "marty.disposable=kms-signing-policy",
                *(["--label", "codex.purpose=holder-lifecycle-fixture", "--memory", "64m", "--memory-swap", "64m"] if holder_lifecycle else []),
                "-p",
                "127.0.0.1::6379",
                REDIS_IMAGE,
            )
            redis_started = True
            redis_port = int(
                require_docker("port", redis_name, "6379/tcp")
                .splitlines()[0]
                .rsplit(":", 1)[1]
            )
            redis_nonce = uuid.uuid4().hex
            for _ in range(40):
                ready = docker("exec", redis_name, "redis-cli", "ping")
                if ready.returncode == 0 and ready.stdout.strip() == "PONG":
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("Disposable Redis did not become healthy")
            require_docker(
                "exec",
                redis_name,
                "redis-cli",
                "-n",
                "13",
                "SET",
                "marty:tests:disposable-guard",
                redis_nonce,
            )
            postgres_id = require_docker(
                "run", "--rm", "-d", "--name", postgres_name,
                "--label", "marty.disposable=kms-signing-policy",
                *(["--label", "codex.purpose=holder-lifecycle-fixture", "--memory", "256m", "--memory-swap", "256m"] if holder_lifecycle else []),
                "-e", f"POSTGRES_PASSWORD={postgres_password}",
                "-e", "POSTGRES_DB=marty_holder_test",
                "-p", "127.0.0.1::5432", POSTGRES_IMAGE,
            )
            postgres_started = True
            postgres_port = int(
                require_docker("port", postgres_name, "5432/tcp")
                .splitlines()[0].rsplit(":", 1)[1]
            )
            for _ in range(80):
                ready = docker(
                    "exec", postgres_name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres",
                    "-d", "marty_holder_test",
                )
                if ready.returncode == 0:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("Disposable holder PostgreSQL did not become healthy")
            nonce = uuid.uuid4().hex
            require_docker("exec", postgres_id, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "marty_holder_test",
                "-c", f"CREATE TABLE public.marty_disposable_guard(nonce text NOT NULL); INSERT INTO public.marty_disposable_guard VALUES ('{nonce}')")
            status, _ = call(
                "POST",
                "secret/data/marty-test-disposable-guard",
                root_token,
                {"data": {"nonce": nonce}},
            )
            ensure(status in (200, 204), "write disposable Rust guard")
            environment = os.environ.copy()
            environment.update(
                {
                    "MARTY_TEST_OPENBAO_URL": endpoint.removesuffix("/v1"),
                    "BAO_ADDR": endpoint.removesuffix("/v1"),
                    "BAO_CACERT": str(ca_file),
                    "MARTY_TEST_OPENBAO_TOKEN": managed,
                    "MARTY_TEST_OPENBAO_ROOT_TOKEN": root_token,
                    "MARTY_TEST_OPENBAO_DISPOSABLE_NONCE": nonce,
                    "BAO_TOKEN": managed,
                    "MARTY_TEST_GRANT_MINT_TOKEN": grant_mint_tokens["gateway-service"],
                    "MARTY_TEST_GRANT_ISSUER_MINT_TOKEN": grant_mint_tokens["gateway-issuer-did"],
                    "MARTY_TEST_GRANT_VERIFY_TOKEN": grant_verify_token,
                    "MARTY_TEST_REDIS_URL": f"redis://127.0.0.1:{redis_port}/13",
                    "MARTY_TEST_REDIS_DISPOSABLE_NONCE": redis_nonce,
                    "DEVICE_REGISTRATION_POSTGRES_TEST_URL": (
                        f"postgres://postgres:{postgres_password}@127.0.0.1:"
                        f"{postgres_port}/marty_holder_test"
                    ),
                }
            )
            if holder_lifecycle:
                with ExitStack() as joined_context:
                    trust_environment = joined_context.enter_context(holder_issuer_tls(nonce, endpoint, ca_file, root_token))
                    if native_wallet_test_binary is not None:
                        if __package__:
                            from .holder_native_receipt_fixture import serve
                            from .selfhost_openbao_client import Bao
                        else:
                            from holder_native_receipt_fixture import serve
                            from selfhost_openbao_client import Bao
                        native_environment = joined_context.enter_context(serve(Bao(endpoint.removesuffix("/v1"), ca_file, root_token), nonce))
                        trust_environment.update(native_environment,
                            MARTY_TEST_JOINED_NATIVE_BINARY=str(native_wallet_test_binary))
                    holder = subprocess.run([str(holder_test_binary),
                        holder_case, "--ignored", "--exact", "--nocapture"],
                        cwd=ROOT / "rust", env=dict(environment, **trust_environment),
                        capture_output=True, text=True, timeout=150, check=False)
                    detail = holder.stdout + holder.stderr
                    for secret in (root_token, managed, postgres_password, nonce):
                        detail = detail.replace(secret, "[fixture-private]")
                    if not rust_test_succeeded(holder) or "1 passed; 0 failed; 0 ignored;" not in holder.stdout:
                        raise RuntimeError("Owned holder lifecycle failed:\n" + detail[-6000:])
                    if native_wallet_test_binary is not None:
                        ensure("joined_native_consumer=1_passed_0_ignored" in holder.stdout,
                               "actual native consumer success receipt missing")
                print(detail, end="")
                return {"holderLifecyclePassed": 1, "ignored": 0, "issuerOwner": "actual PostgreSQL Trust Profile over production keyless HTTPS and Device HTTP",
                    "nativeConsumerPassed": int(native_wallet_test_binary is not None),
                    "scope": "actual holder provision/sign/rotate/revoke and issuer owner/Device chain with owned PostgreSQL/Redis/TLS OpenBao; controlled PDP/public issuer metadata, not installed wallet or deployed control plane"}
            migration_transport = subprocess.run(
                ["cargo", "+1.95", "test", "-p", "marty-signing-keys",
                 "--lib", "--locked", "--offline", "-j2",
                 "bootstrap_runtime::tests::live_migration_openbao_transport_is_ca_verified",
                 "--", "--ignored", "--exact"],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if (migration_transport.returncode
                or "test result: ok. 1 passed; 0 failed" not in migration_transport.stdout):
                detail = (migration_transport.stdout + migration_transport.stderr)
                detail = detail.replace(root_token, "[root]").replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust migration OpenBao HTTPS transport failed:\n{detail[-2000:]}"
                )
            envelope_key = "integration-secret-envelope-marty-aes256"
            status, _ = call(
                "POST", f"transit/keys/{envelope_key}", root_token,
                {"type": "aes256-gcm96", "exportable": False,
                 "allow_plaintext_backup": False},
            )
            ensure(status in (200, 204), "create non-exportable credential envelope")
            envelope_policy = "\n".join(
                f'path "transit/{operation}/{envelope_key}" '
                '{ capabilities = ["create", "update"] }'
                for operation in ("encrypt", "decrypt")
            ) + f'\npath "transit/keys/{envelope_key}" {{ capabilities = ["read"] }}'
            status, _ = call(
                "PUT", "sys/policies/acl/kms-public-contract-envelope", root_token,
                {"policy": envelope_policy},
            )
            ensure(status in (200, 204), "install scoped envelope policy")
            public_contract_token = issue(["kms-public-contract-envelope"])
            issuer_rebind_keys = (
                "kms-public-contract-issuer-a",
                "kms-public-contract-issuer-b",
            )
            for reference in issuer_rebind_keys:
                status, _ = call(
                    "POST", f"transit/keys/{reference}", root_token,
                    {"type": "ed25519", "exportable": False,
                     "allow_plaintext_backup": False},
                )
                ensure(status == 200, f"create non-exportable {reference}")
                status, metadata = call("GET", f"transit/keys/{reference}", root_token)
                ensure(status == 200 and metadata["data"]["type"] == "ed25519"
                       and metadata["data"]["exportable"] is False,
                       f"verify non-exportable {reference}")
            issuer_policy = "\n".join(
                f'path "transit/keys/{reference}" {{ capabilities = ["read"] }}'
                for reference in issuer_rebind_keys
            )
            status, _ = call(
                "PUT", "sys/policies/acl/kms-issuer-rebind-public", root_token,
                {"policy": issuer_policy},
            )
            ensure(status in (200, 204), "install scoped issuer read policy")
            issuer_rebind_token = issue(["kms-issuer-rebind-public"])
            public_contract_environment = dict(
                environment,
                MARTY_TEST_OPENBAO_TOKEN=public_contract_token,
                BAO_TOKEN=public_contract_token,
                MARTY_TEST_ISSUER_REBIND_TOKEN=issuer_rebind_token,
                MARTY_TEST_ISSUER_REBIND_KEY_A=issuer_rebind_keys[0],
                MARTY_TEST_ISSUER_REBIND_KEY_B=issuer_rebind_keys[1],
            )
            for suite, expected in (
                ("vdsnc_registration_live_contract", 2),
                ("public_key_metadata_live_contract", 2),
                ("issuer_profile_storage_contract", 3),
            ):
                result = subprocess.run(
                    ["cargo", "+1.95", "test", "-p", "marty-signing-keys",
                     "--test", suite, "--locked", "--offline", "-j2",
                     "--", "--ignored", "--test-threads=1"],
                    cwd=ROOT / "rust", env=public_contract_environment,
                    capture_output=True, text=True, timeout=600, check=False,
                )
                if result.returncode or f"test result: ok. {expected} passed; 0 failed" not in result.stdout:
                    detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                    detail = detail.replace(public_contract_token, "[envelope]")
                    detail = detail.replace(issuer_rebind_token, "[issuer-read]")
                    raise RuntimeError(
                        f"Rust public Signing Keys contract {suite} failed:\n"
                        f"{detail[-2000:]}"
                    )
            for suite, expected in (
                ("public_config_resolve_mock_contract", 2),
                ("service_rotation_mock_contract", 2),
                ("registry::tests::persisted_registry_credentials_use_real_openbao_ciphertext", 1),
            ):
                result = subprocess.run(
                    ["cargo", "+1.95", "test", "-p", "marty-signing-keys",
                     "--lib", "--locked", "--offline", "-j2", suite,
                     "--", "--ignored", "--test-threads=1"],
                    cwd=ROOT / "rust", env=public_contract_environment,
                    capture_output=True, text=True, timeout=600, check=False,
                )
                if result.returncode or f"test result: ok. {expected} passed; 0 failed" not in result.stdout:
                    detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                    detail = detail.replace(public_contract_token, "[envelope]")
                    raise RuntimeError(
                        f"Rust Signing Keys mock regression {suite} failed:\n"
                        f"{detail[-2000:]}"
                    )
            provider_environment = dict(environment)
            provider_environment.update({
                "MARTY_TEST_PROVIDER_CALLBACK_TOKEN": supported_callback,
                "MARTY_TEST_PROVIDER_PROFILE_ID": provider_profile,
                "MARTY_TEST_PROVIDER_CALLBACK_BODY_B64": "ZXhhY3QtcHJvdmlkZXItYm9keQ==",
                "MARTY_TEST_PROVIDER_CALLBACK_HMAC_HEX": base64.b64decode(
                    signature.split(":", 2)[2], validate=True
                ).hex(),
            })
            result = subprocess.run(
                ["cargo", "+1.95", "test", "-p", "marty-signing-keys",
                 "--test", "provider_callback_live_kms", "--locked", "--offline",
                 "-j2", "--", "--ignored", "--nocapture"],
                cwd=ROOT / "rust", env=provider_environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(supported_callback, "[scoped]")
                raise RuntimeError(f"Rust provider HMAC verifier failed:\n{detail[-2000:]}")
            result = subprocess.run(
                [
                    "cargo",
                    "+1.95",
                    "test",
                    "-p",
                    "marty-signing-keys",
                    "--test",
                    "managed_policy_live_kms",
                    "--locked",
                    "--offline",
                    "-j2",
                    "--",
                    "--ignored",
                    "--nocapture",
                ],
                cwd=ROOT / "rust",
                env=environment,
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust managed-key adapter failed:\n{detail[-2000:]}"
                )
            for algorithm, key_type in (
                ("es256", "ecdsa-p256"),
                ("es384", "ecdsa-p384"),
                ("es512", "ecdsa-p521"),
            ):
                reference = f"cred-dsc-csr-contract-{algorithm}"
                ensure(
                    call("POST", f"transit/keys/{reference}", managed,
                         {"type": key_type})[0] == 200,
                    f"create non-exportable CSR key {algorithm}",
                )
                status, metadata = call("GET", f"transit/keys/{reference}", managed)
                ensure(
                    status == 200
                    and metadata["data"]["type"] == key_type
                    and metadata["data"]["exportable"] is False
                    and metadata["data"]["allow_plaintext_backup"] is False,
                    f"non-exportable CSR key metadata {algorithm}",
                )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-signing-keys",
                    "--test", "certificate_csr_live_kms", "--locked", "--offline",
                    "-j2", "csr_is_signed_and_verified_for_every_passport_ecdsa_curve_in_kms",
                    "--", "--ignored", "--exact", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(f"Rust live CSR custody failed:\n{detail[-2000:]}")
            with holder_issuer_tls(nonce, endpoint, ca_file, root_token) as trust_environment:
                result = subprocess.run(
                    [
                        "cargo", "+1.95", "test", "-p", "marty-service-acceptance",
                        "--test", "holder_remote_live_kms", "--locked", "--offline",
                        "-j2", "registration_provision_sign_and_deactivate_delete_remote_key",
                        "--", "--ignored", "--exact", "--nocapture",
                    ],
                    cwd=ROOT / "rust", env=dict(environment, **trust_environment),
                    capture_output=True, text=True, timeout=600, check=False,
                )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                detail = detail.replace(postgres_password, "[postgres]")
                raise RuntimeError(
                    f"Rust holder service/DB/OpenBao lifecycle failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-device-registration",
                    "--test", "holder_credential_persistence", "--locked", "--offline",
                    "-j2", "--", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                detail = detail.replace(postgres_password, "[postgres]")
                raise RuntimeError(
                    f"Rust holder credential durability failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-device-registration",
                    "--test", "postgres_custody", "--locked", "--offline", "-j2",
                    "--", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(postgres_password, "[postgres]")
                raise RuntimeError(
                    f"Rust fresh keyless schema custody failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-device-registration",
                    "--test", "pairing_ticket_redis", "--locked", "--offline",
                    "-j2", "--", "--ignored", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                detail = detail.replace(postgres_password, "[postgres]")
                raise RuntimeError(
                    f"Rust one-time pairing Redis contract failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo",
                    "+1.95",
                    "test",
                    "-p",
                    "marty-signing-keys",
                    "--test",
                    "public_service_sign_live_kms",
                    "--locked",
                    "--offline",
                    "-j2",
                    "managed_openbao_rs256_signature_matches_jose_pkcs1_profile",
                    "--",
                    "--ignored",
                    "--nocapture",
                ],
                cwd=ROOT / "rust",
                env=environment,
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(f"Rust live RS256 profile failed:\n{detail[-2000:]}")
            result = subprocess.run(
                [
                    "cargo",
                    "+1.95",
                    "test",
                    "-p",
                    "marty-signing-keys",
                    "--test",
                    "public_service_sign_live_kms",
                    "--locked",
                    "--offline",
                    "-j2",
                    "live_managed_alias_requires_tenant_purpose_and_algorithm_before_kms_sign",
                    "--",
                    "--ignored",
                    "--nocapture",
                ],
                cwd=ROOT / "rust",
                env=environment,
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust cross-tenant route check failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo",
                    "+1.95",
                    "test",
                    "-p",
                    "marty-signing-keys",
                    "--test",
                    "public_service_sign_live_kms",
                    "--locked",
                    "--offline",
                    "-j2",
                    "live_managed_provider_rejects_foreign_profile_for_explicit_and_default_signing",
                    "--",
                    "--ignored",
                    "--nocapture",
                ],
                cwd=ROOT / "rust",
                env=environment,
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust live-provider tenant check failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-signing-keys",
                    "--test", "public_service_sign_live_kms", "--locked", "--offline",
                    "-j2", "public_service_sign_uses_registered_kms_key_and_rejects_unbound_selection",
                    "--", "--ignored", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust registered-service signing check failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-signing-keys",
                    "--test", "managed_profile_real_openbao", "--locked", "--offline",
                    "-j1", "--", "--ignored", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if result.returncode:
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust real OpenBao managed-profile route failed:\n{detail[-2000:]}"
                )
            print("Real OpenBao managed issuer profile route passed over verified HTTPS")
            mock_environment = dict(environment, BAO_TOKEN="test-only")
            result = subprocess.run(
                [
                    "cargo",
                    "+1.95",
                    "test",
                    "-p",
                    "marty-signing-keys",
                    "--lib",
                    "--locked",
                    "--offline",
                    "-j1",
                    "managed_key_create_mock_contract",
                    "--",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ],
                cwd=ROOT / "rust",
                env=mock_environment,
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust managed-profile route check failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-service-acceptance",
                    "--test", "gateway_signing_acceptance", "--locked", "--offline",
                    "-j2", "authenticated_gateway_reaches_rust_managed_key_route_without_custody",
                    "--", "--ignored", "--exact", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust Gateway managed-key route check failed:\n{detail[-2000:]}"
                )
            envelope_environment = dict(
                environment, MARTY_TEST_OPENBAO_TOKEN=plain, BAO_TOKEN=plain,
            )
            for test_name in (
                "authenticated_gateway_reaches_remaining_rust_signing_handlers",
                "authenticated_gateway_rotates_only_a_dedicated_signing_service",
            ):
                result = subprocess.run(
                    [
                        "cargo", "+1.95", "test", "-p", "marty-service-acceptance",
                        "--test", "gateway_signing_acceptance", "--locked", "--offline",
                        "-j2", test_name, "--", "--ignored", "--exact", "--nocapture",
                    ],
                    cwd=ROOT / "rust", env=envelope_environment,
                    capture_output=True, text=True, timeout=600, check=False,
                )
                if not rust_test_succeeded(result):
                    detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                    detail = detail.replace(managed, "[scoped]")
                    detail = detail.replace(plain, "[envelope]")
                    raise RuntimeError(
                        f"Rust Gateway scoped envelope case {test_name} failed:\n{detail[-2000:]}"
                    )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-service-acceptance",
                    "--test", "gateway_signing_acceptance", "--locked", "--offline",
                    "-j2", "authenticated_gateway_generates_profile_scoped_passport_csrs_in_openbao",
                    "--", "--ignored", "--exact", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust Gateway profile CSR check failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-service-acceptance",
                    "--test", "gateway_signing_acceptance", "--locked", "--offline",
                    "-j2", "authenticated_gateway_generates_a_dedicated_service_csr_in_openbao",
                    "--", "--ignored", "--exact", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust Gateway real-provider sign/CSR check failed:\n{detail[-2000:]}"
                )
            result = subprocess.run(
                [
                    "cargo", "+1.95", "test", "-p", "marty-service-acceptance",
                    "--test", "gateway_signing_acceptance", "--locked", "--offline",
                    "-j2", "authenticated_gateway_issues_dsc_with_operator_grant_and_dedicated_key",
                    "--", "--ignored", "--exact", "--nocapture",
                ],
                cwd=ROOT / "rust", env=environment,
                capture_output=True, text=True, timeout=600, check=False,
            )
            if not rust_test_succeeded(result):
                detail = (result.stdout + result.stderr).replace(root_token, "[root]")
                detail = detail.replace(managed, "[scoped]")
                raise RuntimeError(
                    f"Rust Gateway managed DSC ceremony failed:\n{detail[-2000:]}"
                )
            registrations, credentials, keys = assert_holder_runtime_custody(
                postgres_name
            )
            print(
                "Holder runtime custody scan passed after "
                f"{registrations} registrations, {credentials} credentials "
                f"and {keys} remote key records"
            )
        print(
            "Scoped signing-keys policy passed against disposable OpenBao for six managed prefixes, isolated provider HMAC verification, and seven origin-bound signing-grant keys"
        )
        if rust_adapter:
            print(
                "Rust managed-key adapter, ES256/ES384/ES512 CSR custody, holder service/DB/OpenBao lifecycle, credential durability, Redis pairing tickets, tenant routes, and managed-profile routes passed"
            )
        if grant_verifier:
            print("Rust grant verifier, Signing Keys public CSR route, and managed passport CSCA/DSC/SOD chain passed with scoped grants and disposable Redis")
    finally:
        if holder_lifecycle:
            cleanup_errors = []
            for active, backend_name, cid in ((postgres_started, postgres_name, postgres_id),
                    (redis_started, redis_name, redis_id), (started, name, primary_id)):
                if active:
                    try:
                        remove_owned_holder_backend(backend_name, cid)
                    except Exception as error:
                        cleanup_errors.append(type(error).__name__)
            ca_directory.cleanup()
            if cleanup_errors:
                raise RuntimeError("Owned holder cleanup incomplete: " + ",".join(cleanup_errors))
        else:
            if postgres_started:
                docker("rm", "-f", postgres_name, timeout=30)
            if redis_started:
                docker("rm", "-f", redis_name, timeout=30)
            if started:
                if public_demo_grant:
                    remove_owned_demo_grant_backend(name, primary_id)
                    if public_demo_result is not None:
                        public_demo_result["openbaoRemoved"] = True
                elif managed_mdoc:
                    remove_owned_mdoc_backend(name, primary_id)
                else:
                    docker("rm", "-f", name, timeout=30)
            ca_directory.cleanup()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-adapter", action="store_true")
    parser.add_argument("--grant-verifier", action="store_true")
    parser.add_argument("--public-demo-owned-by-browser", action="store_true",
                        help="With --grant-verifier, leave demo-holder checks to the required browser run")
    parser.add_argument("--public-demo-grant", action="store_true", help="Only isolated demo-holder MAC, policy and native one-use grant qualification; no deployment")
    parser.add_argument("--public-demo-browser", action="store_true", help="Owned loopback application/Chromium plus canonical remote example fixture; no deployment")
    parser.add_argument("--managed-mdoc", action="store_true", help="Run only the isolated real managed MDOC certificate-chain case; no CRL/wallet qualification")
    parser.add_argument("--holder-test-binary", type=Path, help="Execute only the discovered holder lifecycle on bounded owned fixtures")
    parser.add_argument("--native-wallet-test-binary", type=Path, help="Join the exact native Authenticator consumer artifact to the real owner/Device/holder chain")
    args = parser.parse_args()
    result = qualify(
        rust_adapter=args.rust_adapter,
        grant_verifier=args.grant_verifier,
        managed_mdoc=args.managed_mdoc,
        public_demo_grant=args.public_demo_grant,
        public_demo_browser=args.public_demo_browser,
        holder_test_binary=args.holder_test_binary,
        native_wallet_test_binary=args.native_wallet_test_binary,
        public_demo_owned_by_browser=args.public_demo_owned_by_browser,
    )
    if result is not None:
        print(json.dumps(result, sort_keys=True))
