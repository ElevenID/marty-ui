"""Acceptance-only guest bootstrap for an exact public GitHub release.

The controller transfers this fixed harness and signed grants, never release
payloads. Authenticate the public operator before its first execution. Failed
or uncertain attempts retain all private evidence and cannot be resumed here.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from urllib.parse import urlsplit, urlunsplit

REPO = "ElevenID/marty-ui"
REPOSITORY_ID = "1140864197"
REPOSITORY_NODE = "R_kgDORAA0xQ"
DOWNLOAD_REPOSITORIES = (REPO, "ElevenID/application")
REF = "refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
ACCEPTANCE = ".github/workflows/installer-acceptance.yml"
PINS = {
    "gh": ("cbfdc94f3a5c0713c0d6df3e0a1d88a59a76b0c52332aad7d21d112f9da2cc0e", 41070752),
    "cosign": ("424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa", 145688404),
}
ASSETS = ("installer-inventory.json", "marty-deploy-linux-amd64")
SUFFIXES = ("", ".sigstore.json", ".provenance.jsonl")


def require(ok, reason="public candidate bootstrap refused"):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def record(raw):
    require(0 < len(raw) <= 65536)
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result)
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=pairs)
    require(type(value) is dict)
    return value


def exact(value, fields):
    require(type(value) is dict and set(value) == set(fields))


def sha(value, length=64):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None)


def positive(value):
    require(type(value) is int and 0 < value < 2**53)


def private_directory(path):
    require(path.is_absolute() and path.resolve() == path)
    for item in (path, *path.parents):
        info = item.lstat()
        require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode))
        require(info.st_uid in (0, os.geteuid()))
        require(not info.st_mode & 0o022 or info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
    info = path.lstat()
    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    same_directory(fd, path)
    return fd


def same_directory(fd, path):
    held, named = os.fstat(fd), path.lstat()
    require(stat.S_ISDIR(named.st_mode) and not stat.S_ISLNK(named.st_mode))
    require((held.st_dev, held.st_ino) == (named.st_dev, named.st_ino))


def private_file(path, maximum, mode=0o600):
    parent = private_directory(path.parent)
    try:
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode
                and 0 < info.st_size <= maximum)
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            current = os.fstat(fd)
            require(stat.S_ISREG(current.st_mode) and (info.st_dev, info.st_ino, info.st_size) ==
                    (current.st_dev, current.st_ino, current.st_size))
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(maximum + 1)
            require(len(raw) == info.st_size)
            same_directory(parent, path.parent)
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def private_digest(path, maximum, mode=0o600):
    parent = private_directory(path.parent)
    try:
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode
                and 0 < info.st_size <= maximum)
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            current = os.fstat(fd)
            require(stat.S_ISREG(current.st_mode) and (info.st_dev, info.st_ino, info.st_size) ==
                    (current.st_dev, current.st_ino, current.st_size))
            hashed, total = hashlib.sha256(), 0
            with os.fdopen(fd, "rb", closefd=False) as stream:
                for chunk in iter(lambda: stream.read(65536), b""):
                    total += len(chunk)
                    require(total <= maximum)
                    hashed.update(chunk)
            require(total == info.st_size)
            same_directory(parent, path.parent)
            return hashed.hexdigest(), total
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def exclusive(fd, parent, name, raw):
    same_directory(fd, parent)
    handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=fd)
    try:
        with os.fdopen(handle, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
        os.fsync(handle)
        os.fsync(fd)
    finally:
        os.close(handle)
    same_directory(fd, parent)


def bounded_command(argv, *, executable_fd, env, cwd, timeout=120, limit=4 * 1024 * 1024):
    """Run a pinned open executable and bound both streams; kill its whole group."""
    process = None
    try:
        process = subprocess.Popen(argv, executable=f"/proc/self/fd/{executable_fd}",
            pass_fds=(executable_fd,), env=env, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        streams = {process.stdout: bytearray(), process.stderr: bytearray()}
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            for stream in streams:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map():
                require(time.monotonic() < deadline, "verifier timed out")
                for key, _ in selector.select(0.1):
                    chunk = os.read(key.fileobj.fileno(), 8192)
                    if chunk:
                        streams[key.fileobj].extend(chunk)
                        require(sum(map(len, streams.values())) <= limit,
                                "verifier output exceeded bound")
                    else:
                        selector.unregister(key.fileobj)
            while os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                require(time.monotonic() < deadline, "verifier timed out")
                time.sleep(0.01)
            os.killpg(process.pid, signal.SIGKILL)
            require(process.wait() == 0, "verifier failed")
        return bytes(streams[process.stdout])
    except BaseException as error:
        if process is not None and process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        if not isinstance(error, Exception):
            raise
        raise ValueError("bounded verifier command failed") from None
    finally:
        if process is not None:
            process.stdout.close()
            process.stderr.close()


def open_pinned_tool(tools, directory_fd, name):
    same_directory(directory_fd, tools)
    expected = PINS[name]
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory_fd)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o700
                and info.st_size == expected[1])
        hashed = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                hashed.update(chunk)
        require((hashed.hexdigest(), info.st_size) == expected, "verifier pin differs")
        require(private_digest(tools / name, expected[1], 0o700) == expected)
        same_directory(directory_fd, tools)
        return fd
    except BaseException:
        os.close(fd)
        raise


def allowed(url):
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https" or p.username or p.password or p.fragment or p.port not in (None, 443):
        return False
    if p.hostname == "github.com":
        return p.path.startswith(tuple(f"/{name}/releases/download/" for name in DOWNLOAD_REPOSITORIES))
    return p.hostname in {"release-assets.githubusercontent.com", "objects.githubusercontent.com",
                          "github-releases.githubusercontent.com"}


class Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(allowed(newurl), "public release redirect refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def current_release_repository():
    """Resolve the public download route without changing the expected signer."""
    endpoint = f"https://api.github.com/repositories/{REPOSITORY_ID}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirects())
    request = urllib.request.Request(endpoint, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "marty-candidate-public-bootstrap",
    })
    with opener.open(request, timeout=30) as response:
        require(response.status == 200 and response.url == endpoint, "public repository lookup refused")
        identity = record(response.read(65537))
    require(identity.get("id") == int(REPOSITORY_ID)
            and identity.get("node_id") == REPOSITORY_NODE
            and identity.get("full_name") in DOWNLOAD_REPOSITORIES,
            "public repository identity differs")
    return identity["full_name"]


class IncompletePublicDownload(ValueError):
    pass


def download(url, output, parent_fd, limit):
    _download(url, output, parent_fd, limit, read=lambda response, size: response.read(size))


def _download(url, output, parent_fd, limit, *, read, expected_size=None):
    require(allowed(url))
    require(expected_size is None or type(expected_size) is int and 0 < expected_size <= limit)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirects())
    handle = os.open(output.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent_fd)
    total, deadline = 0, time.monotonic() + 600
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "marty-candidate-public-bootstrap",
                                                      "Accept-Encoding": "identity"})
        with opener.open(request, timeout=30) as response:
            require(response.status == 200 and allowed(response.url))
            lengths = response.headers.get_all("Content-Length", ())
            declared_size = None
            if lengths:
                require(len(lengths) == 1 and re.fullmatch(r"[0-9]{1,10}", lengths[0]),
                        "public release content length differs")
                declared_size = int(lengths[0])
                require(0 < declared_size <= limit, "public release content length exceeds bound")
                require(expected_size is None or expected_size == declared_size,
                        "public release length differs from verified inventory")
            with os.fdopen(handle, "wb", closefd=False) as stream:
                while True:
                    require(time.monotonic() < deadline, "public release download timed out")
                    chunk = read(response, min(65536, limit + 1 - total))
                    if not chunk:
                        break
                    total += len(chunk)
                    require(total <= limit, "public release asset exceeds bound")
                    stream.write(chunk)
                stream.flush()
        require(total > 0)
        os.fsync(handle)
        os.fsync(parent_fd)
    finally:
        os.close(handle)
    same_directory(parent_fd, output.parent)
    length = expected_size if expected_size is not None else declared_size
    if length is not None and total != length:
        raise IncompletePublicDownload("public release download ended before its declared length")


def verified_certificate(output, workflow, source, run, attempt, repository):
    require(repository in DOWNLOAD_REPOSITORIES, "candidate signer repository differs")
    require(len(output) <= 4 * 1024 * 1024)
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result)
            result[key] = value
        return result
    data = json.loads(output, object_pairs_hook=pairs)
    require(type(data) is list and len(data) == 1 and type(data[0]) is dict)
    require(type(data[0].get("attestation")) is dict)
    certificate = data[0]["verificationResult"]["signature"]["certificate"]
    expected = {
        "issuer": ISSUER,
        "runInvocationURI": f"https://github.com/{repository}/actions/runs/{run}/attempts/{attempt}",
        "runnerEnvironment": "github-hosted",
        "sourceRepositoryURI": f"https://github.com/{repository}",
        "sourceRepositoryDigest": source,
        "sourceRepositoryRef": REF,
        "sourceRepositoryIdentifier": REPOSITORY_ID,
        "buildSignerURI": f"https://github.com/{repository}/{workflow}@{REF}",
    }
    require(type(certificate) is dict and all(certificate.get(k) == v for k, v in expected.items()))
    for key, value in {"githubWorkflowRepository": repository, "githubWorkflowSHA": source,
                       "githubWorkflowRef": REF}.items():
        require(key not in certificate or certificate[key] == value)


def verify(path, tools, workflow, source, run, attempt, home, repository):
    require(repository in DOWNLOAD_REPOSITORIES, "candidate signer repository differs")
    maximum = 536870912 if path.name == "marty-deploy-linux-amd64" else 65536
    subjects = [path, path.with_name(path.name + ".sigstore.json"),
                path.with_name(path.name + ".provenance.jsonl")]
    before = [private_digest(subject, maximum if index == 0 else 1048576)
              for index, subject in enumerate(subjects)]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "XDG_CACHE_HOME": str(home),
           "GH_CONFIG_DIR": str(home), "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1"}
    tools_fd = private_directory(tools)
    def run_checked(name, args):
        fd = open_pinned_tool(tools, tools_fd, name)
        try:
            output = bounded_command(args, executable_fd=fd, env=env, cwd=home)
            require(private_digest(tools / name, PINS[name][1], 0o700) == PINS[name])
            same_directory(tools_fd, tools)
            return output
        finally:
            os.close(fd)
    cosign, gh = tools / "cosign", tools / "gh"
    try:
        run_checked("cosign", [str(cosign), "verify-blob", str(path), "--bundle", str(path) + ".sigstore.json",
                 "--certificate-identity", f"https://github.com/{repository}/{workflow}@{REF}",
                 "--certificate-oidc-issuer", ISSUER])
        output = run_checked("gh", [str(gh), "attestation", "verify", str(path), "--bundle",
                          str(path) + ".provenance.jsonl", "--repo", repository,
                          "--signer-workflow", f"{repository}/{workflow}", "--source-ref", REF,
                          "--source-digest", source, "--deny-self-hosted-runners",
                          "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json"])
        verified_certificate(output, workflow, source, run, attempt, repository)
    finally:
        os.close(tools_fd)
    require([private_digest(subject, maximum if index == 0 else 1048576)
             for index, subject in enumerate(subjects)] == before,
            "verified candidate bytes changed")
    return before[0][0]



# Standalone guest execution retains an embedded parser with no repository imports.
# BEGIN GENERATED HOSTING PARSER
# Source: installer_candidate_hosting.py; regenerate with generate_bootstrap_hosting.py.
HOSTING_MAX = 8192


HOSTING_ROOTS_MAX = 65536


HOSTING_FIELDS = {"input_sha256", "input_size_bytes", "public_origin", "public_entry_origin",
          "certificate_source", "acme_environment", "acme_terms_url", "staging_trust"}


HOSTING_DIRECTORIES = {
    "staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "production": "https://acme-v02.api.letsencrypt.org/directory",
}


def _hosting_exact(value, required, optional=frozenset()):
    require(type(value) is dict and required <= set(value) <= required | optional)
    return value


def _hosting_decode(raw: bytes) -> dict:
    require(type(raw) is bytes and 0 < len(raw) <= HOSTING_MAX)
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate candidate hosting field")
            result[key] = value
        return result
    def invalid_number(_):
        raise ValueError("invalid candidate hosting number")
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_number)
    require(type(value) is dict)
    return value


def _hosting_origin(value: str, *, address: bool) -> str:
    require(type(value) is str and value.isascii() and len(value) <= 320
            and value.startswith("https://") and not re.search(r"[\s/?#@%\\'\"]", value[8:]))
    authority = value[8:]
    if authority.startswith("["):
        match = re.fullmatch(r"\[([^]]+)\](?::([0-9]+))?", authority)
        require(match is not None)
        host, port = match.groups()
        ip = ipaddress.IPv6Address(host)
        require(str(ip) == host and ip.ipv4_mapped is None)
    else:
        match = re.fullmatch(r"([^:]+)(?::([0-9]+))?", authority)
        require(match is not None)
        host, port = match.groups()
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            ip = None
    if port is not None:
        number = int(port)
        require(0 < number <= 65535 and number != 443 and str(number) == port)
    if address:
        require(ip is not None and not ip.is_loopback and not ip.is_unspecified
                and not ip.is_multicast and str(ip) != "255.255.255.255")
    else:
        require(ip is None and host == host.lower() and len(host) <= 253 and "." in host
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                        for label in host.split(".")))
        last = host.rsplit(".", 1)[-1]
        require(not last.isdecimal() and re.fullmatch(r"0x[0-9a-f]+", last) is None)
        # Reject malformed A-labels rather than treating their ASCII shape as
        # proof that downstream URL clients will preserve the same authority.
        for label in host.split("."):
            if label.startswith("xn--"):
                require(label.encode("ascii").decode("idna").encode("idna").decode("ascii") == label)
    return value


def _hosting_terms(value: str) -> str:
    require(type(value) is str and value.isascii() and 0 < len(value) <= 2048
            and not re.search(r"[\s\\]", value))
    parsed = urlsplit(value)
    require(parsed.scheme == "https" and parsed.netloc == "letsencrypt.org"
            and not parsed.query and not parsed.fragment
            and parsed.path.startswith("/documents/") and parsed.path.endswith(".pdf")
            and urlunsplit(parsed) == value
            and not any(part.lower() in (".", "..", "%2e", "%2e%2e", ".%2e", "%2e.")
                        for part in parsed.path.split("/")))
    return value


def _hosting_validate(binding: dict) -> None:
    _hosting_exact(binding, HOSTING_FIELDS)
    require(type(binding["input_sha256"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", binding["input_sha256"]) is not None
            and type(binding["input_size_bytes"]) is int
            and 0 < binding["input_size_bytes"] <= HOSTING_MAX)
    _hosting_origin(binding["public_origin"], address=False)
    if binding["public_entry_origin"] is not None:
        _hosting_origin(binding["public_entry_origin"], address=True)
    require(binding["certificate_source"] in ("managed-ca", "acme"))
    if binding["certificate_source"] == "acme":
        require(type(binding["acme_environment"]) is str and binding["acme_environment"] in HOSTING_DIRECTORIES)
        _hosting_terms(binding["acme_terms_url"])
    else:
        require(binding["acme_environment"] is None and binding["acme_terms_url"] is None)
    staging = binding["certificate_source"] == "acme" and binding["acme_environment"] == "staging"
    require(staging == (binding["staging_trust"] is not None))
    if staging:
        trust = _hosting_exact(binding["staging_trust"], {"sha256", "size_bytes"})
        require(type(trust["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", trust["sha256"]) is not None
                and type(trust["size_bytes"]) is int and 0 < trust["size_bytes"] <= HOSTING_ROOTS_MAX)


def _hosting_from_bytes(raw: bytes, *, staging_roots: bytes | None = None) -> dict:
    value = _hosting_exact(_hosting_decode(raw), {"schema", "mode", "public_origin", "listener", "tls"},
                  {"public_entry_origin", "connector", "web"})
    require(value["schema"] == "elevenid.installation-hosting/v1" and value["mode"] == "direct"
            and value.get("connector") is None)
    if value.get("web") is not None:
        web = _hosting_exact(value["web"], {"enabled_sections"})
        sections = web["enabled_sections"]
        require(type(sections) is list and len(sections) <= 2
                and all(type(section) is str and section in ("public", "console") for section in sections)
                and len(set(sections)) == len(sections))
    canonical = _hosting_origin(value["public_origin"], address=False)
    alias = value.get("public_entry_origin")
    if alias is not None:
        _hosting_origin(alias, address=True)
    listener = _hosting_exact(value["listener"], {"bind_address", "port"})
    require(type(listener["bind_address"]) is str and type(listener["port"]) is int
            and 1024 <= listener["port"] <= 65535)
    address = ipaddress.ip_address(listener["bind_address"])
    require(not address.is_loopback and not address.is_multicast
            and str(address) != "255.255.255.255"
            and not (isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None))
    tls = _hosting_exact(value["tls"], {"termination", "certificate_source"}, {"acme", "http01_host_port"})
    require(tls["termination"] == "marty-keyless" and tls["certificate_source"] in ("managed-ca", "acme"))
    environment = agreed_terms = None
    if tls["certificate_source"] == "acme":
        acme = _hosting_exact(tls.get("acme"), {"environment", "directory_url", "profile", "terms_url", "terms_agreed"}, {"contact"})
        environment = acme["environment"]
        require(type(environment) is str and environment in HOSTING_DIRECTORIES
                and acme["directory_url"] == HOSTING_DIRECTORIES[environment]
                and acme["profile"] == "shortlived" and acme["terms_agreed"] is True)
        agreed_terms = _hosting_terms(acme["terms_url"])
        contact = acme.get("contact")
        if contact is not None:
            require(type(contact) is str and contact.isascii() and len(contact) <= 261
                    and contact.startswith("mailto:") and "@" in contact[7:])
            local, domain = contact[7:].rsplit("@", 1)
            require(0 < len(local) <= 64 and not local.startswith(".") and not local.endswith(".")
                    and ".." not in local and re.fullmatch(r"[A-Za-z0-9._+-]+", local) is not None)
            _hosting_origin("https://" + domain, address=False)
            require(":" not in domain)
        port = tls.get("http01_host_port")
        require(type(port) is int and 1024 <= port <= 65535 and port != listener["port"])
    else:
        require(tls.get("acme") is None and tls.get("http01_host_port") is None)
    binding = dict(input_sha256=hashlib.sha256(raw).hexdigest(), input_size_bytes=len(raw),
                   public_origin=canonical, public_entry_origin=alias,
                   certificate_source=tls["certificate_source"], acme_environment=environment,
                   acme_terms_url=agreed_terms, staging_trust=None)
    if staging_roots is not None:
        require(type(staging_roots) is bytes and 0 < len(staging_roots) <= HOSTING_ROOTS_MAX)
        binding["staging_trust"] = dict(sha256=hashlib.sha256(staging_roots).hexdigest(), size_bytes=len(staging_roots))
    _hosting_validate(binding)
    return binding


def _hosting_require_bytes(binding: dict, raw: bytes, *, staging_roots: bytes | None = None) -> None:
    _hosting_validate(binding)
    require(_hosting_from_bytes(raw, staging_roots=staging_roots) == binding, "authenticated candidate hosting bytes changed")
# END GENERATED HOSTING PARSER


def candidate_hosting(auth, receipt, directory):
    old = auth.get("schema") == "elevenid.installer-candidate-authorization/v1"
    require(receipt.get("schema") == "elevenid.installer-controller-consumption/" + ("v1" if old else "v2"))
    if old:
        require("hosting" not in auth and "hosting" not in receipt)
        expected = set()
    else:
        require(auth.get("schema") == "elevenid.installer-candidate-authorization/v2")
        _hosting_validate(auth.get("hosting"))
        require(receipt.get("hosting") == auth["hosting"])
        expected = {"hosting-input.json"}
        if auth["hosting"]["staging_trust"] is not None:
            expected.add("acme-staging-roots.pem")
    for name in {"hosting-input.json", "acme-staging-roots.pem"} - expected:
        require(not os.path.lexists(directory / name), "unbound hosting or staging trust input")
    if not expected:
        return None
    raw = private_file(directory / "hosting-input.json", HOSTING_MAX)
    roots = private_file(directory / "acme-staging-roots.pem", HOSTING_ROOTS_MAX) if "acme-staging-roots.pem" in expected else None
    binding = _hosting_from_bytes(raw, staging_roots=roots)
    require(binding == auth["hosting"], "authenticated hosting input changed")
    return binding


def bootstrap(args):
    require(os.name == "posix" and os.uname().sysname == "Linux" and os.uname().machine == "x86_64"
            and os.geteuid() != 0)
    base = args.base
    base_fd = private_directory(base)
    try:
        require(args.grants == base / "grants" and args.tools == base / "tools"
                and args.inputs == base / "inputs" and args.install_dir.parent == base.parent)
        for directory in (args.grants, args.tools, args.inputs):
            os.close(private_directory(directory))
        tools_fd = private_directory(args.tools)
        try:
            for name in PINS:
                fd = open_pinned_tool(args.tools, tools_fd, name)
                os.close(fd)
        finally:
            os.close(tools_fd)
        auth_path = args.grants / "candidate-authorization.json"
        receipt_path = args.grants / "controller-consumption.json"
        auth_raw, receipt_raw = private_file(auth_path, 65536), private_file(receipt_path, 65536)
        auth, receipt = record(auth_raw), record(receipt_raw)
        repository = auth.get("repository")
        require(repository in DOWNLOAD_REPOSITORIES and receipt.get("repository") == repository,
                "candidate grant signer repository differs")
        with tempfile.TemporaryDirectory(prefix="verify-", dir=base) as temporary:
            home = Path(temporary)
            verify(auth_path, args.tools, ACCEPTANCE, args.harness_source_sha,
                   args.run_id, args.run_attempt, home, repository)
            verify(receipt_path, args.tools, ACCEPTANCE, args.harness_source_sha,
                   args.run_id, args.run_attempt, home, repository)
            require(private_file(auth_path, 65536) == auth_raw and private_file(receipt_path, 65536) == receipt_raw)
            context = dict(source_sha=args.source_sha, release_tag=args.release_tag,
                           operator_sha256=args.operator_sha256, phase="published", nonce=args.nonce,
                           harness_source_sha=args.harness_source_sha, run_id=args.run_id,
                           run_attempt=args.run_attempt)
            hosting = candidate_hosting(auth, receipt, args.grants)
            if hosting is not None:
                context["hosting"] = hosting
            for key, value in context.items():
                require(auth.get(key) == value and receipt.get(key) == value)
            require(auth.get("scope") == "acceptance-only"
                    and auth.get("source_ref") == REF and auth.get("workflow") == ACCEPTANCE
                    and auth.get("platform") == "linux/amd64")
            require(receipt.get("scope") == "controller-dispatch-consumed"
                    and receipt.get("source_ref") == REF
                    and receipt.get("workflow") == ACCEPTANCE)
            require(receipt.get("authorization_sha256") == digest(auth_raw)
                    and receipt.get("context_sha256") == digest(json.dumps(context, sort_keys=True,
                        separators=(",", ":")).encode("ascii")))
            for key, value in {"engine_id": args.engine_id, "guest_id": args.guest_id,
                               "disk_id": args.disk_id, "installation_id": args.installation_id}.items():
                require(receipt.get(key) == value)
            now = int(time.time())
            for key in ("issued_at", "expires_at", "build_run_id", "build_run_attempt"):
                positive(auth.get(key))
            require(auth["issued_at"] <= now < auth["expires_at"]
                    and 0 < auth["expires_at"] - auth["issued_at"] <= 3600
                    and receipt.get("consumed_at", 0) >= auth["issued_at"]
                    and receipt["consumed_at"] <= now < auth["expires_at"])
            require(auth["build_run_id"] == args.build_run_id
                    and auth["build_run_attempt"] == args.build_run_attempt)
            for key in ("inventory_sha256", "operator_sha256"):
                sha(auth.get(key))
            require(receipt.get("inventory_sha256") == auth["inventory_sha256"])
            build_workflow = (".github/workflows/nightly-release.yml" if "-nightly." in args.release_tag
                              else ".github/workflows/cd.yml")
            same_directory(base_fd, base)
            os.mkdir("bootstrap", mode=0o700, dir_fd=base_fd)
            os.fsync(base_fd)
            same_directory(base_fd, base)
            output = base / "bootstrap"
            output_fd = private_directory(output)
            try:
                exclusive(output_fd, output, "intent.json", json.dumps({
                    "schema": "elevenid.installer-public-bootstrap-intent/v1",
                    "context_sha256": receipt["context_sha256"],
                    "authorization_sha256": digest(auth_raw), "receipt_sha256": digest(receipt_raw),
                    "started_at": now, "installation_ready": False}, sort_keys=True).encode() + b"\n")
                download_repository = current_release_repository()

                def fetch_triplet(name):
                    for suffix in SUFFIXES:
                        asset = name + suffix
                        limit = (536870912 if name == "marty-deploy-linux-amd64" and not suffix
                                 else 65536 if not suffix else 1048576)
                        download(f"https://github.com/{download_repository}/releases/download/{args.release_tag}/{asset}",
                                 output / asset, output_fd, limit)
                fetch_triplet(ASSETS[0])
                inventory_path = output / ASSETS[0]
                inventory_raw = private_file(inventory_path, 65536)
                require(digest(inventory_raw) == auth["inventory_sha256"])
                inventory = record(inventory_raw)
                require(inventory.get("schema") == "elevenid.installer-inventory/v1"
                        and inventory.get("repository") == repository and inventory.get("platform") == "linux/amd64")
                for key in ("source_sha", "release_tag", "build_run_id", "build_run_attempt"):
                    require(inventory.get(key) == auth[key] == receipt.get(key))
                require(receipt.get("inventory_sha256") == digest(inventory_raw))
                verify(inventory_path, args.tools, build_workflow, args.source_sha,
                       args.build_run_id, args.build_run_attempt, home, repository)
                entries = inventory.get("artifacts")
                require(type(entries) is list and len(entries) == 4)
                operator = [item for item in entries if type(item) is dict and item.get("name") == ASSETS[1]]
                require(len(operator) == 1 and operator[0].get("sha256") == auth["operator_sha256"]
                        and type(operator[0].get("size")) is int and 0 < operator[0]["size"] <= 536870912)
                fetch_triplet(ASSETS[1])
                operator_path = output / ASSETS[1]
                operator_digest, operator_size = private_digest(operator_path, 536870912)
                require(operator_size == operator[0]["size"]
                        and operator_digest == args.operator_sha256)
                verify(operator_path, args.tools, build_workflow, args.source_sha,
                       args.build_run_id, args.build_run_attempt, home, repository)
                require(private_file(auth_path, 65536) == auth_raw
                        and private_file(receipt_path, 65536) == receipt_raw
                        and private_file(inventory_path, 65536) == inventory_raw
                        and private_digest(operator_path, 536870912)[0] == args.operator_sha256
                        and int(time.time()) < auth["expires_at"])
                require(candidate_hosting(auth, receipt, args.grants) == hosting)
                exclusive(output_fd, output, "verified.json", json.dumps({
                    "schema": "elevenid.installer-public-bootstrap-verified/v1",
                    "context_sha256": receipt["context_sha256"],
                    "inventory_sha256": digest(inventory_raw),
                    "operator_sha256": args.operator_sha256,
                    "authorization_sha256": digest(auth_raw), "receipt_sha256": digest(receipt_raw),
                    "verified_at": int(time.time()), "installation_ready": False},
                    sort_keys=True).encode() + b"\n")
                same_directory(output_fd, output)
                os.chmod(operator_path, 0o700, follow_symlinks=False)
                same_directory(base_fd, base)
                return operator_path
            finally:
                os.close(output_fd)
    finally:
        os.close(base_fd)


def authenticated_operator_fd(args, base_fd, operator):
    """Rebind grants, lease, inventory and an open operator inode before exec."""
    same_directory(base_fd, args.base)
    output = args.base / "bootstrap"
    output_fd = private_directory(output)
    try:
        require(operator == output / "marty-deploy-linux-amd64")
        verified = record(private_file(output / "verified.json", 65536))
        exact(verified, {"schema", "context_sha256", "inventory_sha256", "operator_sha256",
                         "authorization_sha256", "receipt_sha256", "verified_at", "installation_ready"})
        require(verified["schema"] == "elevenid.installer-public-bootstrap-verified/v1"
                and verified["installation_ready"] is False
                and verified["operator_sha256"] == args.operator_sha256)
        auth_raw = private_file(args.grants / "candidate-authorization.json", 65536)
        receipt_raw = private_file(args.grants / "controller-consumption.json", 65536)
        inventory_raw = private_file(output / "installer-inventory.json", 65536)
        auth, receipt = record(auth_raw), record(receipt_raw)
        inventory = record(inventory_raw)
        repository = auth.get("repository")
        require(repository in DOWNLOAD_REPOSITORIES
                and receipt.get("repository") == repository and inventory.get("repository") == repository,
                "retained candidate signer repository differs")
        candidate_hosting(auth, receipt, args.grants)
        require(digest(auth_raw) == verified["authorization_sha256"]
                and digest(receipt_raw) == verified["receipt_sha256"]
                and digest(inventory_raw) == verified["inventory_sha256"]
                and receipt.get("context_sha256") == verified["context_sha256"]
                and receipt.get("authorization_sha256") == digest(auth_raw)
                and receipt.get("inventory_sha256") == digest(inventory_raw)
                and receipt.get("engine_id") == args.engine_id
                and receipt.get("installation_id") == args.installation_id
                and auth.get("phase") == "published"
                and auth.get("nonce") == args.nonce
                and auth.get("operator_sha256") == args.operator_sha256
                and auth.get("source_sha") == args.source_sha
                and auth.get("release_tag") == args.release_tag
                and auth.get("harness_source_sha") == args.harness_source_sha
                and auth.get("run_id") == args.run_id
                and auth.get("run_attempt") == args.run_attempt
                and auth.get("issued_at", 0) <= int(time.time()) < auth.get("expires_at", 0))
        fd = os.open(operator.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=output_fd)
        try:
            info = os.fstat(fd)
            named = operator.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o700
                    and (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino))
            expected_size = next((item.get("size") for item in inventory.get("artifacts", [])
                                  if type(item) is dict and item.get("name") == operator.name), None)
            require(type(expected_size) is int and expected_size == info.st_size
                    and 0 < expected_size <= 536870912)
            hashed, total = hashlib.sha256(), 0
            with os.fdopen(fd, "rb", closefd=False) as stream:
                for chunk in iter(lambda: stream.read(65536), b""):
                    total += len(chunk)
                    require(total <= expected_size)
                    hashed.update(chunk)
            require(total == expected_size and hashed.hexdigest() == args.operator_sha256)
            # Keep the hashed inode and its complete custody binding through exec;
            # reopening the pathname would allow a different executable to run.
            fields = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
                      "st_size", "st_mtime_ns", "st_ctime_ns")
            binding = tuple(getattr(info, key) for key in fields)
            require(all(tuple(getattr(current, key) for key in fields) == binding
                        for current in (os.fstat(fd), operator.lstat())))
            require(auth["issued_at"] <= int(time.time()) < auth["expires_at"])
            same_directory(output_fd, output)
            same_directory(base_fd, args.base)
            return fd
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(output_fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("base", "grants", "tools", "inputs", "install-dir"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("source-sha", "release-tag", "operator-sha256", "nonce", "harness-source-sha",
                "engine-id", "guest-id", "disk-id", "installation-id"):
        parser.add_argument("--" + key, required=True)
    for key in ("run-id", "run-attempt", "build-run-id", "build-run-attempt"):
        parser.add_argument("--" + key, type=int, required=True)
    parser.add_argument("--observe-acquisition", action="store_true")
    parser.add_argument("--observation-id")
    parser.add_argument("--challenge")
    args = parser.parse_args(argv)
    try:
        for key in ("source_sha", "harness_source_sha"):
            sha(getattr(args, key), 40)
        for key in ("operator_sha256", "nonce", "disk_id"):
            sha(getattr(args, key))
        for key in ("run_id", "run_attempt", "build_run_id", "build_run_attempt"):
            positive(getattr(args, key))
        require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-nightly\.20[0-9]{6}\.[1-9][0-9]*)?",
                             args.release_tag) is not None)
        if args.observe_acquisition:
            require(os.geteuid() != 0 and type(args.observation_id) is str
                    and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                                     args.observation_id) is not None)
            sha(args.challenge)
            require(args.base == args.base.parent / (".marty-installer-dispatch-" + args.installation_id)
                    and args.install_dir == args.base.parent / ("marty-install-" + args.installation_id)
                    and args.grants == args.base / "grants" and args.tools == args.base / "tools"
                    and args.inputs == args.base / "inputs")
        else:
            require(args.observation_id is None and args.challenge is None)
        base_fd = private_directory(args.base)
        try:
            env = {"HOME": str(args.base.parent), "PATH": "/usr/bin:/bin"}
            if args.observe_acquisition:
                # This branch only rebinds existing evidence. It never downloads,
                # fetches, installs, chmods, retries or renews the original grant.
                operator = args.base / "bootstrap/marty-deploy-linux-amd64"
                operator_fd = authenticated_operator_fd(args, base_fd, operator)
                try:
                    os.execve(operator_fd, [str(operator), "published-acquisition-observe",
                        "--install-dir", str(args.install_dir), "--observation-id", args.observation_id,
                        "--challenge", args.challenge], env)
                    return
                finally:
                    os.close(operator_fd)
            operator = bootstrap(args)
            operator_fd = authenticated_operator_fd(args, base_fd, operator)
            try:
                native = ["--authorization", str(args.grants / "candidate-authorization.json"),
                          "--controller-consumption", str(args.grants / "controller-consumption.json"),
                          "--inputs-dir", str(args.inputs), "--verification-tools", str(args.tools),
                          "--gh-bin", str(args.tools / "gh"), "--docker-bin", "/usr/bin/docker",
                          "--install-dir", str(args.install_dir), "--docker-engine-id", args.engine_id,
                          "--harness-source-sha", args.harness_source_sha, "--phase", "published",
                          "--run-id", str(args.run_id), "--run-attempt", str(args.run_attempt),
                          "--nonce", args.nonce]
                bounded_command([str(operator), "fetch-published-candidate", *native],
                                executable_fd=operator_fd, env=env, cwd=args.base.parent,
                                timeout=1800)
            finally:
                os.close(operator_fd)
            operator_fd = authenticated_operator_fd(args, base_fd, operator)
            same_directory(base_fd, args.base)
            try:
                os.execve(operator_fd, [str(operator), "install-candidate", *native], env)
            finally:
                os.close(operator_fd)
        finally:
            os.close(base_fd)
    except (ValueError, OSError, KeyError, TypeError, AttributeError, IndexError,
            subprocess.SubprocessError):
        parser.exit(1, "Public candidate bootstrap refused or incomplete; retain guest and evidence. Do not retry.\n")


if __name__ == "__main__":
    main()
