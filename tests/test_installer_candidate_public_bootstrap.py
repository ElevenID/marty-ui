"""Guest bootstrap seams use synthetic bytes and proofs, never release claims."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
import urllib.parse
import urllib.request

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import installer_candidate_public_bootstrap as b
import installer_release as release

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Linux guest custody contract")


@pytest.fixture
def candidate(tmp_path, monkeypatch, request):
    tmp_path.chmod(0o700)
    repository = "ElevenID/application" if getattr(request, "param", None) == "application" else release.REPOSITORY
    base = tmp_path / "dispatch"
    base.mkdir(mode=0o700)
    for name in ("grants", "tools", "inputs"):
        (base / name).mkdir(mode=0o700)
    assets = tmp_path / "assets"
    assets.mkdir(mode=0o700)
    for name in release.ARTIFACTS:
        (assets / name).write_bytes(b"synthetic " + name.encode())
    if getattr(request, "param", None) == "native-executable":
        # A standalone ELF preserves its behavior when executed by descriptor
        # under another name, including on distributions with multicall tools.
        subprocess.run(
            ["cc", "-x", "c", "-o", str(assets / "marty-deploy-linux-amd64"), "-"],
            input=r"""
#include <limits.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    char path[PATH_MAX];
    ssize_t size = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (size < 0 || size == sizeof(path) - 1) {
        return 1;
    }
    path[size] = 0;
    return puts(path) < 0;
}
""",
            text=True,
            check=True,
        )
    (assets / "prepared-selfhost-images.json").write_bytes(release.encode(dict(
        schema="marty.selfhost-image-lock/v1", release="marty-ui@1.2.3",
        services={"gateway": "ghcr.io/elevenid/services@sha256:" + "a" * 64},
        openbao_didcomm_image="ghcr.io/elevenid/plugin@sha256:" + "b" * 64)))
    inventory = release.encode(release.inventory(assets, expected_services={"gateway"},
        source_sha="a" * 40, release_tag="v1.2.3", build_run_id=42, build_run_attempt=2,
        producer_repository=repository))
    run = dict(repository=dict(full_name=repository, id=int(b.REPOSITORY_ID)), path=release.acceptance.WORKFLOW,
               head_sha="c" * 40, head_branch="main", event="workflow_dispatch",
               status="in_progress", conclusion=None, id=99, run_attempt=3)
    now = int(time.time())
    monkeypatch.setattr(b, "time", SimpleNamespace(
        time=lambda: now, monotonic=time.monotonic, sleep=time.sleep))
    authorization = release.candidate_authorization(inventory, source_sha="a" * 40,
        release_tag="v1.2.3", build_run_id=42, build_run_attempt=2,
        acceptance_run=run, phase="published", now=now, producer_repository=repository)
    auth = release.encode(authorization)
    context = {key: authorization[key] for key in release.CONTEXT_FIELDS}
    target = dict(guest_id="11111111-1111-4111-8111-111111111111", disk_id="d" * 64,
                  engine_id="engine-12345", installation_id="22222222-2222-4222-8222-222222222222")
    receipt = release.encode(release.controller_consumption(auth, inventory, expected=context,
        **target, consumed_at=now, now=now))
    for name, raw in (("candidate-authorization.json", auth),
                      ("controller-consumption.json", receipt)):
        path = base / "grants" / name
        path.write_bytes(raw)
        path.chmod(0o600)
        for suffix in b.SUFFIXES[1:]:
            proof = path.with_name(name + suffix)
            proof.write_bytes(b"synthetic proof")
            proof.chmod(0o600)
    tools = {}
    for name in b.PINS:
        raw = ("synthetic-" + name).encode()
        path = base / "tools" / name
        path.write_bytes(raw)
        path.chmod(0o700)
        tools[name] = (b.digest(raw), len(raw))
    monkeypatch.setattr(b, "PINS", tools)
    release_assets = {"installer-inventory.json": inventory,
                      "marty-deploy-linux-amd64": (assets / "marty-deploy-linux-amd64").read_bytes()}
    for name in b.ASSETS:
        for suffix in b.SUFFIXES[1:]:
            release_assets[name + suffix] = b"synthetic proof"
    calls = []
    monkeypatch.setattr(b, "current_release_repository", lambda: "ElevenID/application")

    def download(url, output, fd, maximum):
        assert url.startswith("https://github.com/ElevenID/application/releases/download/")
        calls.append(("download", output.name))
        name = urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1]
        b.exclusive(fd, output.parent, output.name, release_assets[name])
    def verify(path, tools, workflow, source, run, attempt, home, signer):
        assert signer == repository
        calls.append(("verify", path.name))
        return b.private_digest(path, 536870912 if path.name == "marty-deploy-linux-amd64" else 65536)[0]
    monkeypatch.setattr(b, "download", download)
    monkeypatch.setattr(b, "verify", verify)
    options = argparse.Namespace(base=base, grants=base / "grants", tools=base / "tools",
        inputs=base / "inputs", install_dir=tmp_path / "installation",
        source_sha="a" * 40, release_tag="v1.2.3",
        operator_sha256=authorization["operator_sha256"], nonce=authorization["nonce"],
        harness_source_sha="c" * 40, run_id=99, run_attempt=3,
        build_run_id=42, build_run_attempt=2, **target)
    return options, calls, release_assets


@pytest.mark.parametrize("candidate", ["legacy", "application"], indirect=True)
def test_public_operator_is_authenticated_before_it_can_be_invoked(candidate):
    options, calls, _ = candidate
    operator = b.bootstrap(options)
    assert operator == options.base / "bootstrap/marty-deploy-linux-amd64"
    assert operator.stat().st_mode & 0o777 == 0o700
    assert calls.index(("verify", "installer-inventory.json")) < calls.index(
        ("download", "marty-deploy-linux-amd64"))
    assert calls.index(("verify", "marty-deploy-linux-amd64")) > calls.index(
        ("download", "marty-deploy-linux-amd64.provenance.jsonl"))
    assert (operator.parent / "intent.json").exists()
    assert (operator.parent / "verified.json").exists()
    assert list(options.inputs.iterdir()) == []
    fd = b.private_directory(options.base)
    try:
        operator_fd = b.authenticated_operator_fd(options, fd, operator)
        os.close(operator_fd)
    finally:
        os.close(fd)
    with pytest.raises(FileExistsError):
        b.bootstrap(options)


@pytest.mark.parametrize("field", ["phase", "operator_sha256", "inventory_sha256", "engine_id", "release_tag",
                                  "repository"])
def test_wrong_signed_context_never_fetches_or_executes(candidate, field):
    options, calls, _ = candidate
    if field in ("phase", "inventory_sha256"):
        path = options.grants / "candidate-authorization.json"
        changed = release.decode(path.read_bytes())
        changed[field] = "staged" if field == "phase" else "f" * 64
        path.write_bytes(release.encode(changed))
    elif field == "repository":
        path = options.grants / "controller-consumption.json"
        changed = release.decode(path.read_bytes())
        changed["repository"] = "ElevenID/application"
        path.write_bytes(release.encode(changed))
    elif field == "release_tag":
        options.release_tag = "v1.2.4"
    elif field == "engine_id":
        options.engine_id = "wrong-engine"
    else:
        options.operator_sha256 = "f" * 64
    with pytest.raises(ValueError):
        b.bootstrap(options)
    assert not any(kind == "download" for kind, _ in calls)
    assert not (options.base / "bootstrap").exists()


def test_altered_public_operator_preserves_intent_without_success(candidate):
    options, calls, assets = candidate
    assets["marty-deploy-linux-amd64"] = b"substituted operator"
    with pytest.raises(ValueError):
        b.bootstrap(options)
    assert (options.base / "bootstrap/intent.json").exists()
    assert not (options.base / "bootstrap/verified.json").exists()
    assert (options.base / "bootstrap/marty-deploy-linux-amd64").exists()
    assert ("verify", "marty-deploy-linux-amd64") not in calls


def test_interrupted_download_retains_partial_and_refuses_replay(candidate, monkeypatch):
    options, calls, _ = candidate
    original = b.download
    def interrupted(url, output, fd, maximum):
        if output.name == "marty-deploy-linux-amd64":
            b.exclusive(fd, output.parent, output.name, b"partial public bytes")
            raise ValueError("interrupted")
        original(url, output, fd, maximum)
    monkeypatch.setattr(b, "download", interrupted)
    with pytest.raises(ValueError):
        b.bootstrap(options)
    assert (options.base / "bootstrap/intent.json").exists()
    assert (options.base / "bootstrap/marty-deploy-linux-amd64").read_bytes() == b"partial public bytes"
    assert not (options.base / "bootstrap/verified.json").exists()
    with pytest.raises(FileExistsError):
        b.bootstrap(options)


@pytest.mark.parametrize("declared_size", [None, 4, 8])
def test_release_download_eof_matches_declared_size(tmp_path, monkeypatch, declared_size):
    from email.message import Message
    from io import BytesIO

    url = "https://github.com/ElevenID/marty-ui/releases/download/v1.2.3/test-asset"

    class Response(BytesIO):
        status = 200

    class Opener:
        def open(self, request, *, timeout):
            assert request.full_url == url and timeout == 30
            assert request.get_header("Accept-encoding") == "identity"
            assert not request.get_header("Authorization")
            response = Response(b"part")
            response.url = url
            response.headers = Message()
            if declared_size is not None:
                response.headers["Content-Length"] = str(declared_size)
            return response

    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: Opener())
    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    output = tmp_path / "test-asset"
    try:
        if declared_size == 8:
            with pytest.raises(ValueError, match="before its declared length"):
                b.download(url, output, parent, 64)
            with pytest.raises(FileExistsError):
                b.download(url, output, parent, 64)
        else:
            b.download(url, output, parent, 64)
        assert output.read_bytes() == b"part"
    finally:
        os.close(parent)


def test_verifier_failure_prevents_public_download(candidate, monkeypatch):
    options, calls, _ = candidate
    monkeypatch.setattr(b, "verify", lambda *args: (_ for _ in ()).throw(ValueError("bad proof")))
    with pytest.raises(ValueError):
        b.bootstrap(options)
    assert not any(kind == "download" for kind, _ in calls)
    assert not (options.base / "bootstrap").exists()


def test_operator_mutation_after_bootstrap_refuses_execution(candidate):
    options, _, _ = candidate
    operator = b.bootstrap(options)
    operator.chmod(0o600)
    operator.write_bytes(b"substituted after verification")
    operator.chmod(0o700)
    fd = b.private_directory(options.base)
    try:
        with pytest.raises(ValueError):
            b.authenticated_operator_fd(options, fd, operator)
    finally:
        os.close(fd)


def test_bounded_verifier_capture_and_process_group_cleanup(tmp_path):
    shell = os.open("/bin/sh", os.O_RDONLY)
    try:
        with pytest.raises(ValueError):
            b.bounded_command(["/bin/sh", "-c", "head -c 100000 /dev/zero"],
                executable_fd=shell, env={"PATH": "/usr/bin:/bin"}, cwd=tmp_path, limit=1024)
        marker = tmp_path / "orphan-marker"
        with pytest.raises(ValueError):
            b.bounded_command(["/bin/sh", "-c", f"(sleep 0.5; touch {marker}) & sleep 10"],
                executable_fd=shell, env={"PATH": "/usr/bin:/bin"}, cwd=tmp_path, timeout=0.15)
        time.sleep(0.7)
        assert not marker.exists()
    finally:
        os.close(shell)


def test_native_fetch_must_finish_before_candidate_install(candidate, monkeypatch):
    options, _, _ = candidate
    arguments = []
    for key, value in vars(options).items():
        arguments.extend(["--" + key.replace("_", "-"), str(value)])
    calls = []
    monkeypatch.setattr(b, "bootstrap", lambda _: options.base / "bootstrap/marty-deploy-linux-amd64")
    monkeypatch.setattr(b, "authenticated_operator_fd", lambda *args: os.open("/bin/true", os.O_RDONLY))
    def fetch(argv, **kwargs):
        calls.append(argv[1])
        raise ValueError("native fetch refused")
    monkeypatch.setattr(b, "bounded_command", fetch)
    monkeypatch.setattr(b.os, "execve", lambda *args: calls.append("install-candidate"))
    with pytest.raises(SystemExit):
        b.main(arguments)
    assert calls == ["fetch-published-candidate"]
    def success(argv, **kwargs):
        calls.append(argv[1])
        return b""
    monkeypatch.setattr(b, "bounded_command", success)
    b.main(arguments)
    assert calls[-2:] == ["fetch-published-candidate", "install-candidate"]


def observation_arguments(options):
    base = options.base.parent / (".marty-installer-dispatch-" + options.installation_id)
    options.base.rename(base)
    options.base = base
    for name in ("grants", "tools", "inputs"):
        setattr(options, name, base / name)
    options.install_dir = base.parent / ("marty-install-" + options.installation_id)
    arguments = []
    for key, value in vars(options).items():
        arguments.extend(["--" + key.replace("_", "-"), str(value)])
    return arguments + ["--observe-acquisition", "--observation-id",
                        "44444444-4444-4444-8444-444444444444", "--challenge", "4" * 64]


@pytest.mark.parametrize("failure", [None, "challenge", "orphan", "installation", "grants", "expired", "operator", "fifo", "symlink", "hardlink"])
def test_readonly_observer_rebinds_existing_operator_without_bootstrap_or_install(candidate, monkeypatch, failure):
    options, _, _ = candidate
    arguments = observation_arguments(options)
    operator = b.bootstrap(options)
    if failure == "challenge":
        arguments[arguments.index("--challenge") + 1] = "bad"
    elif failure == "orphan":
        arguments.remove("--observe-acquisition")
    elif failure == "installation":
        arguments[arguments.index("--install-dir") + 1] = str(options.base.parent / "other")
    elif failure == "grants":
        arguments[arguments.index("--grants") + 1] = str(options.base.parent / "other")
    elif failure == "expired":
        auth = release.decode((options.grants / "candidate-authorization.json").read_bytes())
        monkeypatch.setattr(b.time, "time", lambda: auth["expires_at"])
    elif failure == "operator":
        operator.write_bytes(b"changed after original verification")
    elif failure == "fifo":
        operator.unlink()
        os.mkfifo(operator, 0o700)
    elif failure == "symlink":
        operator.unlink()
        operator.symlink_to("/usr/bin/true")
    elif failure == "hardlink":
        os.link(operator, operator.with_name("unexpected-alias"))
    def forbidden(*args, **kwargs):
        pytest.fail("read-only observation invoked bootstrap, fetch or install")
    monkeypatch.setattr(b, "bootstrap", forbidden)
    monkeypatch.setattr(b, "bounded_command", forbidden)
    executions = []
    def execute(fd, argv, env):
        assert type(fd) is int
        os.lseek(fd, 0, os.SEEK_SET)
        assert b.digest(os.read(fd, 536870912)) == options.operator_sha256
        assert argv == [str(operator), "published-acquisition-observe", "--install-dir", str(options.install_dir),
                        "--observation-id", "44444444-4444-4444-8444-444444444444", "--challenge", "4" * 64]
        assert env == {"HOME": str(options.base.parent), "PATH": "/usr/bin:/bin"}
        executions.append(argv)
    monkeypatch.setattr(b.os, "execve", execute)
    if failure:
        with pytest.raises(SystemExit) as refused:
            b.main(arguments)
        assert refused.value.code == 1 and executions == []
    else:
        b.main(arguments)
        assert len(executions) == 1


@pytest.mark.parametrize("candidate", ["native-executable"], indirect=True)
@pytest.mark.parametrize("replace_path", [False, True])
def test_authenticated_descriptor_executes_hashed_bytes_and_keeps_native_executable_identity(candidate, replace_path):
    options, _, _ = candidate
    operator = b.bootstrap(options)
    base_fd = b.private_directory(options.base)
    operator_fd = b.authenticated_operator_fd(options, base_fd, operator)
    read_fd, write_fd = os.pipe()
    try:
        expected = operator
        if replace_path:
            expected = operator.with_name("held-original")
            operator.rename(expected)
            operator.write_bytes(Path("/usr/bin/false").read_bytes())
            operator.chmod(0o700)
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_fd)
                os.dup2(write_fd, 1)
                os.close(write_fd)
                # No pathname reopen: the held native ELF executes even when
                # the original name now contains the false ELF. Without a swap,
                # /proc/self/exe is exactly the native owner's required path.
                os.execve(operator_fd, [str(operator)], {"PATH": "/usr/bin:/bin"})
            except BaseException:
                os._exit(125)
        os.close(write_fd)
        write_fd = None
        observed = os.read(read_fd, 65536)
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0
        assert observed == str(expected).encode() + b"\n"
    finally:
        for fd in (read_fd, write_fd, operator_fd, base_fd):
            if fd is not None:
                os.close(fd)


@pytest.mark.parametrize("mutation", ["in-place", "replacement", "mode-cycle", "expired"])
def test_executable_custody_is_rechecked_after_hashing(candidate, monkeypatch, mutation):
    options, _, _ = candidate
    operator = b.bootstrap(options)
    original = b.hashlib.sha256
    class ControlledHash:
        def __init__(self):
            self.inner = original()
        def update(self, raw):
            self.inner.update(raw)
        def hexdigest(self):
            result = self.inner.hexdigest()
            if mutation == "in-place":
                raw = operator.read_bytes()
                operator.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            elif mutation == "replacement":
                raw = operator.read_bytes()
                operator.unlink()
                operator.write_bytes(raw)
                operator.chmod(0o700)
            elif mutation == "mode-cycle":
                # Give the filesystem a distinct ctime tick before restoring permissions.
                time.sleep(0.02)
                operator.chmod(0o600)
                operator.chmod(0o700)
            else:
                auth = release.decode((options.grants / "candidate-authorization.json").read_bytes())
                monkeypatch.setattr(b.time, "time", lambda: auth["expires_at"])
            return result
    monkeypatch.setattr(b.hashlib, "sha256", lambda *args: original(*args) if args else ControlledHash())
    fd = b.private_directory(options.base)
    try:
        with pytest.raises(ValueError):
            b.authenticated_operator_fd(options, fd, operator)
    finally:
        os.close(fd)


@pytest.mark.parametrize("url", [
    "http://github.com/ElevenID/marty-ui/releases/download/v1.2.3/file",
    "https://github.com.evil.example/ElevenID/marty-ui/releases/download/v1.2.3/file",
    "https://user:password@github.com/ElevenID/marty-ui/releases/download/v1.2.3/file",
    "https://github.com:8443/ElevenID/marty-ui/releases/download/v1.2.3/file",
    "https://github.com/login",
    "https://objects.githubusercontent.com/asset#fragment",
])
def test_redirect_allowlist_refuses_untrusted_destinations(url):
    assert not b.allowed(url)


def test_replaced_private_parent_refuses_result(tmp_path):
    tmp_path.chmod(0o700)
    base = tmp_path / "base"
    base.mkdir(mode=0o700)
    fd = b.private_directory(base)
    try:
        b.exclusive(fd, base, "intent.json", b"intent")
        moved = tmp_path / "moved"
        base.rename(moved)
        base.mkdir(mode=0o700)
        with pytest.raises(ValueError):
            b.exclusive(fd, base, "verified.json", b"success")
        assert not (base / "verified.json").exists()
        assert not (moved / "verified.json").exists()
        assert (moved / "intent.json").read_bytes() == b"intent"
    finally:
        os.close(fd)


@pytest.mark.parametrize("repository_id, node_id, name, accepted", [
    (1140864197, "R_kgDORAA0xQ", "ElevenID/marty-ui", True),
    (1140864197, "R_kgDORAA0xQ", "ElevenID/application", True),
    (123, "R_kgDORAA0xQ", "ElevenID/application", False),
    (1140864197, "R_other", "ElevenID/application", False),
    (1140864197, "R_kgDORAA0xQ", "Other/application", False),
])
def test_public_download_route_is_anonymous_and_id_bound(monkeypatch, repository_id, node_id, name, accepted):
    from io import BytesIO
    url = "https://api.github.com/repositories/1140864197"

    class Response(BytesIO):
        status = 200

    class Opener:
        def open(self, request, *, timeout):
            assert request.full_url == url and timeout == 30
            assert not request.get_header("Authorization")
            response = Response(json.dumps({
                "id": repository_id, "node_id": node_id, "full_name": name,
            }).encode())
            response.url = url
            return response

    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: Opener())
    if accepted:
        assert b.current_release_repository() == name
        assert b.allowed(f"https://github.com/{name}/releases/download/v1.2.3/asset")
    else:
        with pytest.raises(ValueError, match="public repository identity differs"):
            b.current_release_repository()


@pytest.mark.parametrize("repository", b.DOWNLOAD_REPOSITORIES)
def test_certificate_binds_exact_signer_and_retained_id(repository):
    workflow, source, run, attempt = b.ACCEPTANCE, "a" * 40, 42, 2
    certificate = {
        "issuer": b.ISSUER,
        "runInvocationURI": f"https://github.com/{repository}/actions/runs/{run}/attempts/{attempt}",
        "runnerEnvironment": "github-hosted",
        "sourceRepositoryURI": f"https://github.com/{repository}",
        "sourceRepositoryDigest": source,
        "sourceRepositoryRef": b.REF,
        "sourceRepositoryIdentifier": b.REPOSITORY_ID,
        "buildSignerURI": f"https://github.com/{repository}/{workflow}@{b.REF}",
    }

    def output():
        return json.dumps([{"attestation": {}, "verificationResult": {"signature": {"certificate": certificate}}}])

    b.verified_certificate(output(), workflow, source, run, attempt, repository)
    other = next(name for name in b.DOWNLOAD_REPOSITORIES if name != repository)
    with pytest.raises(ValueError):
        b.verified_certificate(output(), workflow, source, run, attempt, other)
    certificate["sourceRepositoryIdentifier"] = "42"
    with pytest.raises(ValueError):
        b.verified_certificate(output(), workflow, source, run, attempt, repository)
