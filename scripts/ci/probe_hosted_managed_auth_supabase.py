"""Disposable upstream Supabase route for the protected rootless Auth preview."""

from __future__ import annotations

from contextlib import contextmanager
import base64
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
import uuid

# Versions and Linux/amd64 images exercised by the local direct-provider fixture.
POSTGRES = "docker.io/library/postgres@sha256:16bc17c64a573ef34162af9298258d1aec548232985b33ed7b1eac33ba35c229"
AUTH = "public.ecr.aws/supabase/gotrue@sha256:1736a63078f5922b198c4cbe50f80ab9a2d3b54fe8b7b6cfb2e9dc5dbbc12c6b"
KONG = "public.ecr.aws/supabase/kong@sha256:e21b0b793879ab96720ed4188f9441260273f4bf775bcbff8d435e019ffb759a"
HOST_ADDRESS = "10.0.2.2"
OWNER_LABEL = "com.elevenid.qualification.owner"
DISCOVERY = "/.well-known/openid-configuration"
JWKS = "/.well-known/jwks.json"
MAX_DOCUMENT = 65_536
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C"}
OPENSSL = "/usr/bin/openssl"


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


class FixtureEngine:
    """Limit administrative Docker operations to resources created for this trial."""

    def __init__(self, config: Path, vm_id: str):
        self.prefix = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "--config", str(config)]
        self.resources = []
        self.owner = f"marty-supabase-{vm_id}"
        self.engine = self.docker("info", "--format", "{{.ID}}").stdout.strip()
        require(bool(self.engine), "Trusted provider Docker engine identity unavailable")

    def docker(self, *args: str, variables=None, check=True, timeout=30):
        result = subprocess.run([*self.prefix, *args], capture_output=True, text=True,
                                timeout=timeout, env={**ENV, **(variables or {})})
        require(not check or result.returncode == 0, f"Owned provider Docker operation failed: {args[0]}")
        return result

    def create(self, kind: str, *args: str, variables=None) -> str:
        identifier = self.docker(*args, variables=variables, timeout=60).stdout.strip()
        require(re.fullmatch("[a-f0-9]{64}", identifier) is not None, "Provider resource identity unavailable")
        self.resources.append((kind, identifier))
        return identifier

    def container(self, role, image, network, flags, variables) -> str:
        options = ["run", "--detach", "--pull", "never", "--name", f"{self.owner}-{role}",
                   "--label", f"{OWNER_LABEL}={self.owner}", "--network", network,
                   "--network-alias", role, *flags]
        for name in variables:
            options += ["--env", name]
        return self.create("container", *options, image, variables=variables)

    def port(self, identifier: str, port: int) -> int:
        value = self.docker("port", identifier, f"{port}/tcp").stdout.strip()
        require(re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", value) is not None, "Provider backend is not loopback-only")
        return int(value.rsplit(":", 1)[1])

    def retire(self) -> list[dict]:
        require(self.docker("info", "--format", "{{.ID}}").stdout.strip() == self.engine,
                "Provider engine identity changed before retirement")
        retired = []
        for kind, identifier in reversed(self.resources):
            item = json.loads(self.docker(kind, "inspect", identifier).stdout)[0]
            labels = item.get("Labels") if kind == "network" else item["Config"]["Labels"]
            require(item["Id"] == identifier and labels.get(OWNER_LABEL) == self.owner,
                    "Refused retirement outside the owned provider fixture")
            if kind == "container":
                if item["State"]["Running"]:
                    self.docker("stop", "--time", "6", identifier)
                self.docker("rm", "--volumes", identifier)
            else:
                self.docker("network", "rm", identifier)
            require(self.docker(kind, "inspect", identifier, check=False).returncode != 0,
                    "Owned provider resource remains registered after retirement")
            retired.append({"kind": kind, "id": identifier})
        return retired


def openssl(*args, key: bytes | None = None) -> bytes:
    process = subprocess.run([OPENSSL, *map(str, args)], input=key, capture_output=True, env=ENV, timeout=20)
    require(process.returncode == 0, "OpenSSL could not prepare disposable provider fixture material")
    return process.stdout


def tls(directory: Path) -> tuple[ssl.SSLContext, str, str]:
    ca, ca_key = directory / "fixture-ca.pem", directory / "fixture-ca-key.pem"
    leaf, leaf_key, csr = (directory / filename for filename in ("issuer.pem", "issuer-key.pem", "issuer.csr"))
    config = directory / "request.cnf"
    config.write_text("[req]\ndistinguished_name = subject\n[subject]\n", encoding="ascii")
    openssl("req", "-config", config, "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
            "-subj", "/CN=Owned Supabase preview CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", ca_key, "-out", ca)
    openssl("req", "-config", config, "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-subj", f"/CN={HOST_ADDRESS}", "-keyout", leaf_key, "-out", csr)
    extensions = directory / "issuer.ext"
    extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                          "extendedKeyUsage=serverAuth\n"
                          f"subjectAltName=IP:{ipaddress.ip_address(HOST_ADDRESS)}\n", encoding="ascii")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "1",
            "-extfile", extensions, "-out", leaf)
    ca_key.unlink()
    root = ca.read_bytes()
    chain = directory / "tls-chain.pem"
    chain.write_bytes(leaf.read_bytes() + root)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(chain, leaf_key)
    leaf_key.unlink()
    return context, root.decode("ascii"), hashlib.sha256(openssl("x509", "-in", leaf, "-outform", "DER")).hexdigest()


def signing_jwk() -> dict:
    encoded = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
    rendered = openssl("pkey", "-text", "-noout", key=encoded).decode("ascii").replace("\r\n", "\n")
    # Translate OpenSSL's named P-256 key to the serialized JWK accepted by GoTrue.
    components = re.fullmatch(r"Private-Key: \(256 bit\)\npriv:\n([\s0-9a-f:]+)pub:\n([\s0-9a-f:]+)"
                              r"ASN1 OID: prime256v1\nNIST CURVE: P-256\n?", rendered)
    require(components is not None, "OpenSSL did not return the selected P-256 key representation")
    private, public = [bytes.fromhex(re.sub(r"[:\s]", "", value)) for value in components.groups()]
    require(len(private) == 32 and len(public) == 65 and public[0] == 4,
            "OpenSSL returned a different P-256 point or scalar representation")

    def encode(value):
        return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")

    return {"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "key_ops": ["sign", "verify"],
            "kid": str(uuid.uuid4()), "x": encode(public[1:33]), "y": encode(public[33:]),
            "d": encode(private)}


class AuthRoutes(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path not in {"/auth/v1" + part for part in (DISCOVERY, JWKS, "/settings")}:
            self.send_error(404)
            return
        if not self.server.backend_port:
            self.send_error(503)
            return
        upstream = http.client.HTTPConnection("127.0.0.1", self.server.backend_port, timeout=6)
        headers = {"Accept": "application/json", "X-Forwarded-Proto": "https"}
        if "apikey" in self.headers:
            headers["apikey"] = self.headers["apikey"]
        try:
            upstream.request("GET", self.path, headers=headers)
            response = upstream.getresponse()
            data = response.read(MAX_DOCUMENT + 1)
            require(len(data) <= MAX_DOCUMENT, "Oversized disposable Auth response")
            self.send_response(response.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (OSError, ValueError, http.client.HTTPException):
            self.send_error(503)
        finally:
            upstream.close()


def wait_for(check) -> None:
    deadline = time.monotonic() + 50
    while not check():
        require(time.monotonic() < deadline, "Disposable provider did not become ready")
        time.sleep(1)


def gateway_configuration(publishable_key: str) -> dict:
    services = [{"name": f"auth-public-{index}", "url": f"http://auth:9999{path}",
                 "routes": [{"name": f"auth-public-{index}", "paths": [f"/auth/v1{path}"], "strip_path": True}]}
                for index, path in enumerate((DISCOVERY, JWKS))]
    services.append({"name": "auth-client", "url": "http://auth:9999/settings",
                     "routes": [{"name": "auth-client-settings", "paths": ["/auth/v1/settings"], "strip_path": True}],
                     "plugins": [{"name": "key-auth", "config": {"key_names": ["apikey"]}}]})
    return {"_format_version": "2.1", "services": services,
            "consumers": [{"username": "disposable-client", "keyauth_credentials": [{"key": publishable_key}]}]}


def prepare(directory: Path, engine: FixtureEngine, server: HTTPServer, issuer: str) -> tuple[str, str]:
    for image in (POSTGRES, AUTH, KONG):
        engine.docker("pull", "--platform", "linux/amd64", image, timeout=150)
        require(engine.docker("image", "inspect", image, "--format", "{{.Os}}/{{.Architecture}}").stdout.strip()
                == "linux/amd64", "Provider fixture image platform differs")
    network = engine.create("network", "network", "create", "--label", f"{OWNER_LABEL}={engine.owner}", engine.owner)
    password = secrets.token_urlsafe(32)
    database = engine.container("db", POSTGRES, network,
                                ["--tmpfs", "/var/lib/postgresql/data:rw,size=384m", "--memory", "384m"],
                                {"POSTGRES_PASSWORD": password, "POSTGRES_DB": "postgres"})
    wait_for(lambda: engine.docker("exec", database, "pg_isready", "-h", "127.0.0.1", "-U", "postgres",
                                   check=False, timeout=5).returncode == 0)
    engine.docker("exec", database, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                  "CREATE SCHEMA auth; CREATE ROLE authenticated NOLOGIN; CREATE ROLE anon NOLOGIN; "
                  "CREATE ROLE service_role NOLOGIN; ALTER ROLE postgres SET search_path = auth, public;")
    signing = signing_jwk()
    engine.container("auth", AUTH, network, ["--memory", "256m"], {
        "GOTRUE_DB_DRIVER": "postgres", "DB_NAMESPACE": "auth",
        "GOTRUE_DB_DATABASE_URL": f"postgres://postgres:{password}@db:5432/postgres?sslmode=disable",
        "GOTRUE_API_HOST": "0.0.0.0", "GOTRUE_API_PORT": "9999", "API_EXTERNAL_URL": issuer,
        "GOTRUE_SITE_URL": issuer.removesuffix("/auth/v1"), "GOTRUE_JWT_SECRET": secrets.token_urlsafe(48),
        "GOTRUE_JWT_KEYS": json.dumps([signing]), "GOTRUE_JWT_ISSUER": issuer,
        "GOTRUE_JWT_AUD": "authenticated", "GOTRUE_JWT_DEFAULT_GROUP_NAME": "authenticated",
        "GOTRUE_JWT_ADMIN_ROLES": "service_role", "GOTRUE_JWT_EXP": "300", "GOTRUE_DISABLE_SIGNUP": "true",
        "GOTRUE_EXTERNAL_EMAIL_ENABLED": "true", "GOTRUE_MFA_TOTP_ENROLL_ENABLED": "true",
        "GOTRUE_MFA_TOTP_VERIFY_ENABLED": "true", "GOTRUE_OAUTH_SERVER_ENABLED": "true",
        "GOTRUE_OAUTH_SERVER_AUTHORIZATION_PATH": "/oauth/consent",
        "GOTRUE_OAUTH_SERVER_ALLOW_DYNAMIC_REGISTRATION": "false",
    })
    publishable_key = "sb_publishable_" + secrets.token_urlsafe(24)
    context = directory / "kong.json"
    context.write_text(json.dumps(gateway_configuration(publishable_key)), encoding="utf-8")
    context.chmod(0o644)  # Kong reads this non-secret configuration as its container user.
    kong = engine.container("gateway", KONG, network,
                            ["--memory", "256m", "--publish", "127.0.0.1::8000", "--mount",
                             f"type=bind,source={context},target=/qualification-kong.json,readonly"], {
        "KONG_DATABASE": "off", "KONG_DECLARATIVE_CONFIG": "/qualification-kong.json",
        "KONG_PROXY_LISTEN": "0.0.0.0:8000", "KONG_ADMIN_LISTEN": "off",
        "KONG_NGINX_WORKER_PROCESSES": "1", "KONG_LOG_LEVEL": "warn",
    })
    server.backend_port = engine.port(kong, 8000)

    def discovery_ready():
        client = http.client.HTTPConnection("127.0.0.1", server.backend_port, timeout=4)
        try:
            client.request("GET", "/auth/v1" + DISCOVERY)
            return client.getresponse().status == 200
        except (OSError, http.client.HTTPException):
            return False
        finally:
            client.close()

    wait_for(discovery_ready)
    return signing["kid"], publishable_key


@contextmanager
def fixture(root: Path, vm_id: str):
    """Keep the exact issuer up only for the guest observation in this run."""
    with tempfile.TemporaryDirectory(prefix="supabase-route-", dir=root) as name:
        directory = Path(name)
        config = directory / "docker-config"
        config.mkdir(mode=0o700)
        engine = FixtureEngine(config, vm_id)
        context, ca, certificate = tls(directory)
        outcome = {"provider_images": {"postgres": POSTGRES, "auth": AUTH, "gateway": KONG},
                   "provider_engine_id": engine.engine, "provider_owner": engine.owner}
        try:
            with HTTPServer(("127.0.0.1", 0), AuthRoutes) as server:
                server.backend_port = None
                server.socket = context.wrap_socket(server.socket, server_side=True)
                issuer = f"https://{HOST_ADDRESS}:{server.server_port}/auth/v1"
                kid, key = prepare(directory, engine, server, issuer)
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    yield ({"issuer": issuer, "ca": ca, "kid": kid, "publishable_key": key}, outcome)
                finally:
                    server.shutdown()
                    worker.join(timeout=8)
                    require(not worker.is_alive(), "Owned issuer listener did not retire")
        finally:
            outcome["retired_resources"] = engine.retire()
        outcome.update(tls_certificate_sha256=certificate, provider_listener_retired=True)


def guest_observe(contract: dict) -> None:
    """Read the real upstream over TLS from the rooted-in-evidence isolated guest."""
    import hashlib
    import http.client
    import json
    import os
    import ssl
    from urllib.parse import urlsplit

    if os.geteuid() != 1001:
        raise ValueError("Unexpected disposable guest user")
    issuer = contract["issuer"]
    address = urlsplit(issuer)
    if address.scheme != "https" or address.hostname != "10.0.2.2" or address.path != "/auth/v1":
        raise ValueError("Unexpected disposable provider endpoint")

    def fetch(path, context, key=None):
        connection = http.client.HTTPSConnection(address.hostname, address.port, context=context, timeout=8)
        headers = {"Accept": "application/json"}
        if key is not None:
            headers["apikey"] = key
        try:
            connection.request("GET", address.path + path, headers=headers)
            response = connection.getresponse()
            data = response.read(65_537)
            if len(data) > 65_536:
                raise ValueError("Provider response exceeded bound")
            return response.status, data
        finally:
            connection.close()

    discovery_path = "/.well-known/openid-configuration"
    try:
        fetch(discovery_path, ssl.create_default_context())
    except ssl.SSLCertVerificationError:
        pass
    else:
        raise ValueError("Provider was accepted without its approved fixture root")
    trust = ssl.create_default_context(cadata=contract["ca"])
    status, discovery = fetch(discovery_path, trust)
    metadata = json.loads(discovery)
    if (status != 200 or metadata["issuer"] != issuer
            or metadata["jwks_uri"] != issuer + "/.well-known/jwks.json"
            or "none" not in metadata["token_endpoint_auth_methods_supported"]):
        raise ValueError("Provider OAuth discovery differs from the proposed issuer")
    status, keys = fetch("/.well-known/jwks.json", trust)
    if status != 200 or not any(k.get("kid") == contract["kid"] and k.get("alg") == "ES256" and "d" not in k
                                for k in json.loads(keys)["keys"]):
        raise ValueError("Expected public Supabase signing key unavailable")
    if fetch("/settings", trust)[0] != 401 or fetch("/settings", trust, contract["publishable_key"])[0] != 200:
        raise ValueError("Supabase gateway publishable-key enforcement differs")
    print(json.dumps({"issuer": issuer, "missing_ca_refused": True, "publishable_key_required": True,
                      "ca_sha256": hashlib.sha256(contract["ca"].encode()).hexdigest(),
                      "discovery_sha256": hashlib.sha256(discovery).hexdigest(),
                      "jwks_sha256": hashlib.sha256(keys).hexdigest()}, sort_keys=True))
