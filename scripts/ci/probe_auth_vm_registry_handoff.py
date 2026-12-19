"""Verify a registry-backed Linux image crosses a pinned VM SSH boundary unchanged."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
import tempfile
import time

from installer_candidate_controller import ControllerLease
from installer_candidate_dispatch import executable, ssh_options
from installer_candidate_vm_create import _bytes, _read_record
from installer_candidate_vm_live_observe import observe
import installer_release as release
from observe_auth_preview_rootless_images import REGISTRY, REGISTRY_CONFIG

REDIS = ("docker.io/library/redis@sha256:"
         "7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe")
REF = "localhost:5000/marty-auth-preview/runtime-probe"
ARCHIVE_LIMIT = 128 * 1024**2


def image_identity(docker: list[str], ref: str) -> dict:
    data = json.loads(subprocess.check_output([*docker, "image", "inspect", "--format", "{{json .}}", ref],
                                              timeout=15))
    release.require(data["Os"] == "linux" and data["Architecture"] == "amd64"
                    and ref in data["RepoDigests"], "Image is not the exact locked Linux/amd64 registry reference")
    return {"id": data["Id"], "os": data["Os"], "architecture": data["Architecture"],
            "layers": data["RootFS"]["Layers"]}


def guest_main(contract: dict) -> None:
    """Run within the provisioned non-root guest, using private scratch and its rootless daemon."""
    import hashlib
    import json
    import os
    from pathlib import Path
    import stat
    import subprocess
    import sys
    import tarfile
    import tempfile
    import time

    uid = os.geteuid()
    if uid != 1001 or os.getuid() != uid:
        raise ValueError("Dedicated non-root guest required")
    socket = Path(f"/run/user/{uid}/docker.sock")
    if not stat.S_ISSOCK(socket.lstat().st_mode) or socket.lstat().st_uid != uid:
        raise ValueError("Rootless Docker socket differs")
    with tempfile.TemporaryDirectory(prefix="managed-auth-registry-", dir=Path.home()) as temporary:
        scratch = Path(temporary)
        archive = scratch / "registry.tar"
        with archive.open("xb") as out:
            left = contract["bytes"]
            while left:
                block = sys.stdin.buffer.read(min(left, 1_048_576))
                if not block:
                    raise ValueError("Registry archive is truncated")
                out.write(block)
                left -= len(block)
            if sys.stdin.buffer.read(1):
                raise ValueError("Registry archive exceeds the recorded size")
        with archive.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != contract["sha256"]:
                raise ValueError("Registry transfer differs from the held host archive")
        data = scratch / "data"
        data.mkdir(mode=0o700)
        with tarfile.open(archive, mode="r:") as tar:
            members = tar.getmembers()
            if not members or any(
                not (m.isfile() or m.isdir()) or Path(m.name).parts[0] != "docker"
                or ".." in Path(m.name).parts or m.name.startswith("/") for m in members
            ):
                raise ValueError("Registry archive has unexpected members")
            tar.extractall(data, members=members, filter="data")
        archive.unlink()
        config = scratch / "registry.yml"
        config.write_text(contract["registry_config"], encoding="utf-8")
        cli = scratch / "docker"
        cli.mkdir(mode=0o700)
        docker = ["/usr/bin/docker", "--host", f"unix://{socket}", "--config", str(cli)]
        info = json.loads(subprocess.check_output([*docker, "info", "--format", "{{json .}}"], timeout=15))
        if info["ID"] != contract["engine_id"] or "name=rootless" not in info["SecurityOptions"]:
            raise ValueError("Guest Docker engine differs from its initial rootless readiness")
        registry = contract["registry"]
        ref = contract["ref"]

        def run(*args: str, timeout: int = 35):
            return subprocess.run([*docker, *args], check=True, timeout=timeout, stdout=subprocess.DEVNULL)

        run("pull", "--platform", "linux/amd64", registry, timeout=120)
        name = "marty-" + contract["vm_id"] + "-registry"
        run("run", "--detach", "--pull", "never", "--name", name, "--network", "host",
            "--mount", f"type=bind,source={data},target=/var/lib/registry,readonly",
            "--mount", f"type=bind,source={config},target=/etc/distribution/config.yml,readonly", registry)
        try:
            for attempt in range(5):
                result = subprocess.run([*docker, "pull", "--platform", "linux/amd64", ref],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60)
                if result.returncode == 0:
                    break
                if attempt == 4:
                    subprocess.run([*docker, "logs", "--tail", "12", name], timeout=15,
                                   stdout=sys.stderr, stderr=sys.stderr)
                    raise ValueError(result.stderr.decode("utf-8", "replace")[-1000:])
                time.sleep(1)
            model = json.loads(subprocess.check_output([
                *docker, "image", "inspect", "--format", "{{json .}}", ref,
            ], timeout=15))
            identity = {"id": model["Id"], "os": model["Os"], "architecture": model["Architecture"],
                        "layers": model["RootFS"]["Layers"]}
            if ref not in model["RepoDigests"] or identity != contract["identity"]:
                raise ValueError("Guest image manifest or filesystem layers differ from the exact host image")
        finally:
            run("stop", name)
            run("rm", name)
        run("image", "rm", ref)
        run("image", "rm", registry)
        if subprocess.check_output([*docker, "ps", "-aq"], timeout=10).strip():
            raise ValueError("Guest registry container was not retired")
    print(json.dumps({"identity": identity, "ref": ref, "guest_registry_retired": True}))


def transfer_sample(root: Path, registry: Path, runtime: Path, seed: dict, readiness: dict) -> dict:
    """Seed a rootful registry and move precisely its owned filesystem to the guest."""
    import inspect
    import os
    import uuid

    vm_id = readiness["vm_id"]
    data = root / "sample-registry"
    data.mkdir(mode=0o700)
    archive = root / "sample-registry.tar"
    config = root / "sample-docker-config"
    config.mkdir(mode=0o700)
    host = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "--config", str(config)]
    name = "marty-" + vm_id + "-registry"
    seed_ref = REF + ":seed"
    ref = ""

    def run(*args: str, timeout: int = 45):
        return subprocess.run([*host, *args], check=True, timeout=timeout, stdout=subprocess.DEVNULL)

    run("pull", "--platform", "linux/amd64", REGISTRY, timeout=150)
    run("pull", "--platform", "linux/amd64", REDIS, timeout=150)
    try:
        run("run", "--detach", "--pull", "never", "--network", "host", "--name", name,
            "--mount", f"type=bind,source={data},target=/var/lib/registry",
            "--env", "REGISTRY_HTTP_ADDR=127.0.0.1:5000", REGISTRY)
        try:
            for attempt in range(8):
                result = subprocess.run(["/usr/bin/curl", "--fail", "--silent", "--noproxy", "*",
                                         "--max-time", "2", "http://127.0.0.1:5000/v2/"],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if result.returncode == 0:
                    break
                release.require(attempt != 7, "Host sample registry failed to start")
                time.sleep(1)
            run("tag", REDIS, seed_ref)
            text = subprocess.check_output([*host, "push", "--platform", "linux/amd64", seed_ref], timeout=120).decode()
            hashes = re.findall(r"digest: (sha256:[a-f0-9]{64}) size:", text)
            release.require(len(hashes) == 1, "Expected one immutable host image manifest")
            ref = REF + "@" + hashes[0]
            run("pull", "--platform", "linux/amd64", ref)
            expected = image_identity(host, ref)
        finally:
            run("stop", name)
            run("rm", name)
        with tarfile.open(archive, mode="x:") as tar:
            tar.add(data / "docker", arcname="docker")
        size = archive.stat().st_size
        release.require(0 < size <= ARCHIVE_LIMIT, "Hosted sample registry archive exceeds its test budget")
        with archive.open("rb") as stream:
            sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
        contract = {"bytes": size, "sha256": sha256, "ref": ref, "identity": expected, "vm_id": vm_id,
                    "engine_id": readiness["guest"]["docker_engine_id"],
                    "registry": REGISTRY,
                        "registry_config": REGISTRY_CONFIG.replace("[::1]:5000", "127.0.0.1:5000")}
        control = Path(seed["control_dir"])
        key, hosts = control / "controller_ed25519", control / "known_hosts"
        ssh = Path("/usr/bin/ssh")
        executable(ssh)
        options = ssh_options(key, hosts, seed["ssh_port"]) + ["-o", "HostKeyAlgorithms=ssh-ed25519"]
        code = inspect.getsource(guest_main) + "\nguest_main(" + repr(contract) + ")"
        guest = "exec env -i HOME=/home/installer PATH=/usr/bin:/bin /usr/bin/python3 -I -c " + shlex.quote(code)

        def pin() -> None:
            release.require(release.digest(_bytes(key, 8192)) == seed["controller_private_sha256"]
                            and release.digest(_bytes(hosts, 4096)) == seed["known_hosts_sha256"],
                            "Guest SSH trust changed while staging the image")

        with ControllerLease(registry) as lease:
            before = observe(registry, runtime, vm_id=vm_id, process_check_id=str(uuid.uuid4()), lease=lease)
            pin()
            with archive.open("rb") as stream:
                result = subprocess.run([str(ssh), *options, "-T", "installer@127.0.0.1", guest],
                                        stdin=stream, capture_output=True, timeout=320,
                                        env={"HOME": "/", "LANG": "C", "PATH": "/usr/bin:/bin"})
            pin()
            after = observe(registry, runtime, vm_id=vm_id, process_check_id=str(uuid.uuid4()), lease=lease)
            release.require(all(before[key] == after[key] for key in (
                "process_pid", "process_start_ticks", "disk_device", "disk_inode", "record_sha256")),
                "Qualification VM changed while transferring the sample registry")
        if result.returncode:
            raise ValueError("Guest registry handoff failed: " + os.fsdecode(result.stderr[-1800:]))
        observed = json.loads(result.stdout)
        release.require(observed == {"identity": expected, "ref": ref, "guest_registry_retired": True},
                        "Guest registry observation does not match the owned host registry and retirement")
        return {"image": observed, "archive_bytes": size, "archive_sha256": sha256}
    finally:
        if ref:
            run("image", "rm", ref)
        if subprocess.run([*host, "image", "inspect", seed_ref],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15).returncode == 0:
            run("image", "rm", seed_ref)
