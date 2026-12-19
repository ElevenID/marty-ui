"""Owned HTTPS discovery/JWKS fixture for packaged Auth startup only.

The caller owns and validates the disposable Docker bridge before passing its
gateway address here. This adapter binds exactly that private address, issues a
matching one-day TLS certificate, and exposes discovery plus a fresh public key.
It never issues tokens or accepts a login. The registration's required capability
declarations are fixture configuration, not provider-journey evidence.

Mount ``ca_certificate`` into Auth and set its ``SSL_CERT_FILE`` to that file.
The normal Reqwest/native-roots certificate and hostname checks remain enabled.
No product transport, public trust store, service identity or installer gate is
changed. Workload TLS keys remain owned by the separate keyless fixture.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit
import uuid


PROVIDER_ID = "auth-startup"
CLIENT_ID = "auth-startup"
CREDENTIALS_REFERENCE = "auth-startup-credentials"
REALM_PATH = "/realms/auth-startup"
PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
))


def _openssl(*arguments: str | Path) -> bytes:
    result = subprocess.run(
        ["openssl", *map(str, arguments)], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30,
    )
    if result.returncode:
        raise RuntimeError("owned startup issuer material generation failed")
    return result.stdout


def _materials(root: Path, address: str) -> tuple[Path, Path, Path, dict]:
    ca, ca_key, leaf, leaf_key, csr = (root / name for name in (
        "ca.pem", "ca-key.pem", "leaf.pem", "leaf-key.pem", "leaf.csr",
    ))
    # Match the repository's holder_issuer_tls_fixture lifecycle: private local
    # material, OpenSSL CA/leaf, explicit SAN, no external certificate service.
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=Owned Auth startup issuer CA",
             "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-keyout", ca_key, "-out", ca)
    _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
             "-subj", "/CN=Owned Auth startup issuer", "-keyout", leaf_key,
             "-out", csr)
    extension = root / "leaf.ext"
    extension.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=IP:{address}\n", encoding="ascii",
    )
    _openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
             "-set_serial", str(secrets.randbits(127) + 1), "-days", "1",
             "-sha256", "-extfile", extension, "-out", leaf)
    ca_key.chmod(0o600)
    leaf_key.chmod(0o600)
    # Generate an actual public signing key, then remove its private key before
    # listening. The adapter cannot mint a token even if a token path is called.
    signing_key = root / "discovery-key.pem"
    try:
        _openssl("genpkey", "-algorithm", "ED25519", "-out", signing_key)
        signing_key.chmod(0o600)
        public = _openssl("pkey", "-in", signing_key, "-pubout", "-outform", "DER")
    finally:
        signing_key.unlink(missing_ok=True)
    prefix = bytes.fromhex("302a300506032b6570032100")
    if len(public) != len(prefix) + 32 or not public.startswith(prefix):
        raise RuntimeError("unexpected Ed25519 public-key encoding")
    jwk = {
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
        "kid": secrets.token_hex(16),
        "x": base64.urlsafe_b64encode(public[len(prefix):]).rstrip(b"=").decode("ascii"),
    }
    ca_key.unlink()
    return ca, leaf, leaf_key, jwk


@dataclass
class StartupIssuer:
    issuer: str
    ca_certificate: Path
    _documents: dict[str, bytes] = field(repr=False)
    _counts: dict[str, int] = field(default_factory=lambda: {
        "discovery": 0, "jwks": 0, "rejected": 0,
    }, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def registration(self, organization_id: str, redirect_uri: str) -> dict:
        organization = uuid.UUID(organization_id)
        callback = urlsplit(redirect_uri)
        if (organization.int == 0 or str(organization) != organization_id
                or callback.scheme != "https" or not callback.hostname
                or callback.username is not None or callback.password is not None
                or callback.query or callback.fragment
                or callback.path != "/v1/auth/callback"):
            raise ValueError("startup registration requires canonical owner and HTTPS callback")
        return {
            "id": PROVIDER_ID,
            "revision": 1,
            "display_name": "Disposable Auth startup metadata fixture",
            "adapter": "keycloak",
            "issuer": self.issuer,
            "client_id": CLIENT_ID,
            "redirect_uri": redirect_uri,
            "client_authentication": "client_secret_basic",
            "credentials_reference": CREDENTIALS_REFERENCE,
            "scopes": ["openid"],
            "allowed_algorithms": ["EdDSA"],
            "leeway_seconds": 0,
            "jwks_cache_seconds": 60,
            "qualified_capabilities": [
                "authorization_code_pkce", "signed_id_token",
                "fresh_authentication", "existing_member_login",
            ],
            "authorized_scopes": [{
                "organization_id": organization_id, "application_id": "oidc-login",
            }],
        }

    def request_counts(self) -> dict[str, int]:
        """Return counters even after the fixture has retired its TLS files."""
        with self._lock:
            return self._counts.copy()

    def snapshot(self) -> dict:
        return {
            "issuer": self.issuer,
            "scope": "discovery_and_jwks_only",
            "login_qualified": False,
            "request_counts": self.request_counts(),
            "documents": {
                path: "sha256:" + hashlib.sha256(body).hexdigest()
                for path, body in self._documents.items()
            },
            "ca_sha256": hashlib.sha256(self.ca_certificate.read_bytes()).hexdigest(),
        }


@contextmanager
def issuer_fixture(private_dir: Path, bind_address: str, port: int = 0):
    """Serve only on the caller's owned bridge; remove all TLS state on exit."""
    private_dir = Path(private_dir)
    mode = private_dir.lstat()
    address = ipaddress.IPv4Address(bind_address)
    if (not private_dir.is_absolute() or not stat.S_ISDIR(mode.st_mode)
            or mode.st_mode & 0o077 or mode.st_uid != os.geteuid()
            or str(address) != bind_address
            or not any(address in network for network in PRIVATE_NETWORKS)
            or isinstance(port, bool) or not isinstance(port, int)
            or port != 0 and not 1024 <= port <= 65535):
        raise ValueError("startup issuer requires a private directory and owned bridge address")
    with tempfile.TemporaryDirectory(prefix="auth-startup-issuer-", dir=private_dir) as directory:
        root = Path(directory)
        ca, leaf, leaf_key, jwk = _materials(root, bind_address)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(leaf, leaf_key)
        fixture = StartupIssuer("", ca, {})

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                body = fixture._documents.get(self.path)
                permitted = self.headers.get_all("Host") == [urlsplit(fixture.issuer).netloc]
                key = ("discovery" if self.path.endswith("openid-configuration") else "jwks")
                with fixture._lock:
                    fixture._counts[key if body is not None and permitted else "rejected"] += 1
                self.close_connection = True
                payload = body if body is not None and permitted else b'{"error":"startup_metadata_only"}'
                self.send_response(200 if body is not None and permitted else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self):
                with fixture._lock:
                    fixture._counts["rejected"] += 1
                self.close_connection = True
                self.send_response(405)
                self.send_header("Allow", "GET")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True
            block_on_close = False

            def __init__(self, *args):
                self.active_lock = threading.Lock()
                self.connections = set()
                self.workers = set()
                super().__init__(*args)

            def get_request(self):
                connection, peer = self.socket.accept()
                connection.settimeout(3)
                try:
                    secured = context.wrap_socket(connection, server_side=True)
                    with self.active_lock:
                        self.connections.add(secured)
                    return secured, peer
                except BaseException:
                    connection.close()
                    raise

            def process_request(self, request, peer):
                worker = threading.Thread(
                    target=self.process_request_thread, args=(request, peer), daemon=True,
                )
                with self.active_lock:
                    self.workers.add(worker)
                worker.start()

            def process_request_thread(self, request, peer):
                try:
                    super().process_request_thread(request, peer)
                finally:
                    with self.active_lock:
                        self.connections.discard(request)
                        self.workers.discard(threading.current_thread())

            def close_requests(self):
                with self.active_lock:
                    connections, workers = tuple(self.connections), tuple(self.workers)
                for connection in connections:
                    try:
                        connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    connection.close()
                deadline = time.monotonic() + 5
                for worker in workers:
                    worker.join(timeout=max(0, deadline - time.monotonic()))
                if any(worker.is_alive() for worker in workers):
                    raise RuntimeError("owned startup issuer requests did not stop")

            def handle_error(self, _request, _client_address):
                # No raw request or exception diagnostics from an auth endpoint.
                with fixture._lock:
                    fixture._counts["rejected"] += 1

        with Server((bind_address, port), Handler) as server:
            fixture.issuer = f"https://{bind_address}:{server.server_port}{REALM_PATH}"
            protocol = fixture.issuer + "/protocol/openid-connect"
            documents = {
                REALM_PATH + "/.well-known/openid-configuration": {
                    "issuer": fixture.issuer,
                    "authorization_endpoint": protocol + "/auth",
                    "token_endpoint": protocol + "/token",
                    "jwks_uri": protocol + "/certs",
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code"],
                    "subject_types_supported": ["public"],
                    "scopes_supported": ["openid"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                    "code_challenge_methods_supported": ["S256"],
                    "id_token_signing_alg_values_supported": ["EdDSA"],
                    "prompt_values_supported": ["consent", "login"],
                },
                REALM_PATH + "/protocol/openid-connect/certs": {"keys": [jwk]},
            }
            fixture._documents = {
                path: json.dumps(value, separators=(",", ":"), sort_keys=True).encode("ascii")
                for path, value in documents.items()
            }
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                yield fixture
            finally:
                server.shutdown()
                server.close_requests()
                worker.join(timeout=5)
                if worker.is_alive():
                    raise RuntimeError("owned startup issuer did not stop")
