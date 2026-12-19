"""Verify a registry-backed Linux image crosses a pinned VM SSH boundary unchanged."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
import time

from installer_candidate_controller import ControllerLease
from installer_candidate_dispatch import executable, ssh_options
from installer_candidate_vm_create import _bytes
from installer_candidate_vm_live_observe import observe
import installer_release as release
from check_managed_auth_staged_runtime import LOCK
from verify_completed_auth_preview import require, verify_preparation_binding
from check_selfhost_locked_image_platform import accepted_repo_digests

REGISTRY = ("docker.io/library/registry@sha256:"
            "d0fc43ca211844e3b8a41aed0c6c5c98306d4766d550d105e75b76b4a3a7c684")
REGISTRY_CONFIG = """version: 0.1
storage:
  filesystem:
    rootdirectory: /var/lib/registry
  maintenance:
    readonly:
      enabled: true
    uploadpurging:
      enabled: false
http:
  addr: "[::1]:5000"
"""


def package_inputs(work: Path, source: str, run_id: str) -> tuple[dict, str]:
    prepared = work / "prepared"
    binding = prepared / "auth-preview-preparation.json"
    raw = binding.read_bytes()
    value = json.loads(raw)
    verify_preparation_binding(value, source, run_id)
    for name, expected in sorted(value["files"].items()):
        with (prepared / name).open("rb") as file:
            require(hashlib.file_digest(file, "sha256").hexdigest() == expected,
                    f"Prepared {name} differs from the already verified preview")
    return {"size": (prepared / LOCK).stat().st_size, "sha256": value["files"][LOCK]}, hashlib.sha256(raw).hexdigest()


REDIS = ("docker.io/library/redis@sha256:"
         "7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe")
REF = "localhost:5000/marty-auth-preview/runtime-probe"
RESERVE = 20 * 1024**3


def image_identity(docker: list[str], ref: str) -> dict:
    data = json.loads(subprocess.check_output([*docker, "image", "inspect", "--format", "{{json .}}", ref],
                                              timeout=15))
    release.require(data["Os"] == "linux" and data["Architecture"] == "amd64"
                    and bool(accepted_repo_digests(ref).intersection(data["RepoDigests"])),
                    "Image is not the exact locked Linux/amd64 registry reference")
    return {"id": data["Id"], "os": data["Os"], "architecture": data["Architecture"],
            "layers": data["RootFS"]["Layers"], "size": data["Size"]}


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
        expected = contract["images"]
        if not expected:
            raise ValueError("No approved image references supplied")
        keep_images = contract.get("keep_images", False)
        if keep_images and any(subprocess.check_output([*docker, *operation], timeout=10).strip()
                               for operation in (("ps", "-aq"), ("image", "ls", "-aq"))):
            raise ValueError("Live image import requires an empty owned rootless engine")
        docker_data = Path(info["DockerRootDir"])
        available = os.statvfs(docker_data)
        staging_bytes = 3 * contract["bytes"] if keep_images else sum(x["size"] for x in expected.values())
        if available.f_bavail * available.f_frsize < contract["reserve"] + staging_bytes:
            raise ValueError("Guest has insufficient space to stage the complete image closure")

        def run(*args: str, timeout: int = 35):
            return subprocess.run([*docker, *args], check=True, timeout=timeout, stdout=subprocess.DEVNULL)

        run("pull", "--platform", "linux/amd64", registry, timeout=180)
        name = "marty-" + contract["vm_id"] + "-registry"
        run("run", "--detach", "--pull", "never", "--name", name, "--network", "host",
            "--mount", f"type=bind,source={data},target=/var/lib/registry,readonly",
            "--mount", f"type=bind,source={config},target=/etc/distribution/config.yml,readonly", registry)
        retained = {}
        attempted = []
        try:
            for ref, identity in sorted(expected.items()):
                attempted.append(ref)
                for attempt in range(5):
                    result = subprocess.run([*docker, "pull", "--platform", "linux/amd64", ref],
                                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=180)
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
                actual = {"id": model["Id"], "os": model["Os"], "architecture": model["Architecture"],
                          "layers": model["RootFS"]["Layers"], "size": model["Size"]}
                accepted = {ref}
                if ref.startswith("docker.io/library/"):
                    accepted.add(ref.removeprefix("docker.io/library/"))
                local = ref.startswith("localhost:5000/marty-auth-preview/")
                label = model.get("Config", {}).get("Labels") or {}
                same = (actual["id"] == identity and actual["os"] == "linux" and actual["architecture"] == "amd64"
                        if keep_images else actual == identity)
                if (not accepted.intersection(model["RepoDigests"]) or not same
                        or (local and contract["source"] and label.get("org.opencontainers.image.revision")
                            != contract["source"])):
                    raise ValueError(f"Guest image identity, platform, layers, or source differs: {ref}")
                if keep_images:
                    capacity = os.statvfs(docker_data)
                    if capacity.f_bavail * capacity.f_frsize < contract["reserve"]:
                        raise ValueError("Guest storage reserve was consumed during live image import")
                retained[ref] = actual
        except (OSError, ValueError, subprocess.SubprocessError):
            if keep_images:
                # Only refs explicitly attempted on the initially empty owned engine are eligible.
                for ref in attempted:
                    subprocess.run([*docker, "image", "rm", ref], timeout=35, check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            raise
        finally:
            run("stop", name)
            run("rm", name)
        if subprocess.check_output([*docker, "ps", "-aq"], timeout=10).strip():
            raise ValueError("Guest registry container was not retired")

        final = json.loads(subprocess.check_output([*docker, "info", "--format", "{{json .}}"], timeout=15))
        socket_info = socket.lstat()
        fs_info = docker_data.lstat()
        available = os.statvfs(docker_data)
        free = available.f_bavail * available.f_frsize
        if (final["ID"] != info["ID"] or final["DockerRootDir"] != str(docker_data)
                or "name=rootless" not in final["SecurityOptions"]
                or final["CgroupDriver"] != "systemd" or final["CgroupVersion"] != "2"
                or final["MemoryLimit"] is not True or free < contract["reserve"]):
            raise ValueError("Guest daemon or measured capacity changed after image staging")
        engine = {
            "engine_id": final["ID"], "docker_memory_bytes": final["MemTotal"],
            "runtime": {"profile": "rootless", "uid": uid, "docker_host": f"unix://{socket}",
                        "socket_device": socket_info.st_dev, "socket_inode": socket_info.st_ino},
            "rootless_resource_controls": {"cgroup_driver": "systemd", "cgroup_version": "2", "memory_limit": True},
            "docker_data_filesystem": {"device": fs_info.st_dev, "free_bytes": free},
        }
        if not keep_images:
            for ref in sorted(retained):
                run("image", "rm", ref)
        run("image", "rm", registry)
    print(json.dumps({"images": retained, "engine": engine, "guest_registry_retired": True}))


def transfer_sample(root: Path, registry: Path, runtime: Path, seed: dict, readiness: dict) -> dict:
    """Seed a rootful registry and move precisely its owned filesystem to the guest."""
    vm_id = readiness["vm_id"]
    data = root / "sample-registry"
    data.mkdir(mode=0o700)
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
        result = transfer_registry(root, data, registry, runtime, seed, readiness,
                                   expected={ref: expected}, source=None)
        return {"archive_bytes": result["archive_bytes"], "archive_sha256": result["archive_sha256"],
                "image": {"guest_registry_retired": True, "ref": ref, "identity": result["images"][ref]}}
    finally:
        if ref:
            run("image", "rm", ref)
        if subprocess.run([*host, "image", "inspect", seed_ref],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15).returncode == 0:
            run("image", "rm", seed_ref)


def transfer_registry(root: Path, data: Path, registry: Path, runtime: Path, seed: dict,
                      readiness: dict, *, expected: dict, source: str | None, keep_images: bool = False) -> dict:
    """Transfer only the owned registry data and the exact approved digest closure."""
    import shutil

    archive = root / "registry-handoff.tar"
    local_data = data / "docker"
    planned = sum(path.stat().st_size + 1024 for path in local_data.rglob("*") if path.is_file())
    guest_free = readiness["guest"]["docker_data_filesystem"]["free_bytes"]
    require_host = shutil.disk_usage(root).free
    release.require(planned > 0 and require_host >= RESERVE + planned
                    and guest_free >= RESERVE + 2 * planned,
                    "Insufficient measured capacity for the owned registry archive")
    with tarfile.open(archive, mode="x:") as tar:
        tar.add(local_data, arcname="docker")
    try:
        archive_identity = None
        if keep_images:
            with archive.open("rb") as stream:
                archive_identity = (hashlib.file_digest(stream, "sha256").hexdigest(), archive.stat().st_size)
            expected = {reference: item["id"] for reference, item in expected.items()}
        return transfer_registry_archive(archive, registry, runtime, seed, readiness, expected=expected, source=source,
                                         keep_images=keep_images, archive_identity=archive_identity)
    finally:
        archive.unlink()


def transfer_registry_archive(archive: Path, registry: Path, runtime: Path, seed: dict,
                              readiness: dict, *, expected: dict, source: str | None,
                              keep_images: bool = False, archive_identity: tuple[str, int] | None = None) -> dict:
    """Bind one exact archive to a held VM and preserve images only for a reviewed live restore."""
    import inspect
    import os
    import shutil
    import uuid

    vm_id = readiness["vm_id"]
    size = archive.stat().st_size
    guest_free = readiness["guest"]["docker_data_filesystem"]["free_bytes"]
    release.require(size > 0 and shutil.disk_usage(archive.parent).free >= RESERVE
                    and guest_free >= RESERVE + 2 * size,
                    "Insufficient measured host or guest capacity after registry staging")
    with archive.open("rb") as stream:
        sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    if keep_images:
        release.require(archive_identity == (sha256, size) and source is not None and expected
                        and all(isinstance(identity, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", identity)
                                for identity in expected.values()),
                        "Live restore does not match the verified protected registry archive and image identities")
    contract = {"bytes": size, "sha256": sha256, "images": expected, "vm_id": vm_id,
                "keep_images": keep_images,
                "engine_id": readiness["guest"]["docker_engine_id"], "source": source, "reserve": RESERVE,
                "registry": REGISTRY, "registry_config": REGISTRY_CONFIG.replace("[::1]:5000", "127.0.0.1:5000")}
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
                        "Guest SSH trust changed while staging images")

    with ControllerLease(registry) as lease:
        before = observe(registry, runtime, vm_id=vm_id, process_check_id=str(uuid.uuid4()), lease=lease)
        pin()
        with archive.open("rb") as stream:
            result = subprocess.run([str(ssh), *options, "-T", "installer@127.0.0.1", guest],
                                    stdin=stream, capture_output=True, timeout=900,
                                    env={"HOME": "/", "LANG": "C", "PATH": "/usr/bin:/bin"})
        pin()
        after = observe(registry, runtime, vm_id=vm_id, process_check_id=str(uuid.uuid4()), lease=lease)
        release.require(all(before[key] == after[key] for key in (
            "process_pid", "process_start_ticks", "disk_device", "disk_inode", "record_sha256")),
            "Qualification VM changed while transferring the complete registry")
    if result.returncode:
        raise ValueError("Guest registry handoff failed: " + os.fsdecode(result.stderr[-2200:]))
    observed = json.loads(result.stdout)
    readback = {ref: item["id"] for ref, item in observed["images"].items()} if keep_images else observed["images"]
    release.require(readback == expected and observed["guest_registry_retired"] is True,
                    "Guest registry observation does not match the owned host image closure and retirement")
    rootless = observed["engine"]
    initial = readiness["guest"]
    release.require(rootless["engine_id"] == initial["docker_engine_id"]
                    and rootless["runtime"] == initial["runtime"]
                    and rootless["rootless_resource_controls"] == initial["rootless_resource_controls"]
                    and rootless["docker_memory_bytes"] == initial["docker_memory_bytes"]
                    and rootless["docker_data_filesystem"]["device"] == initial["docker_data_filesystem"]["device"],
                    "Inspected guest did not retain the exact initial rootless engine and filesystem")
    rootless["guest_memory_bytes"] = initial["guest_memory_bytes"]
    return {**observed, "archive_bytes": size, "archive_sha256": sha256}
