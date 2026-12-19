"""Owner staging must observe the prepared image closure on its rootless engine."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import uuid

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "ci"))
import check_managed_auth_staged_runtime as stage


ENGINE = str(uuid.uuid4())
SOCKET = "unix:///run/user/1001/docker.sock"
POSTGRES = "docker.io/library/postgres@sha256:" + "a" * 64
PLUGIN = "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm@sha256:" + "b" * 64
IDS = {POSTGRES: "sha256:" + "e" * 64, PLUGIN: "sha256:" + "f" * 64}


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    raw = json.dumps({
        "schema": "marty.selfhost-image-lock/v1",
        "services": {"postgres": POSTGRES, "db-migrate": POSTGRES},
        "openbao_didcomm_image": PLUGIN,
    }).encode()
    lock = tmp_path / stage.LOCK
    lock.write_bytes(raw)
    recorded = {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}
    before = {
        "engine_id": ENGINE,
        "runtime": {"profile": "rootless", "docker_host": SOCKET, "socket_inode": 10},
        "rootless_resource_controls": {"cgroup_version": "2", "cgroup_driver": "systemd", "memory_limit": True},
        "docker_data_filesystem": {"device": 2, "free_bytes": 24 * 1024**3},
        "guest_memory_bytes": 8 * 1024**3,
        "docker_memory_bytes": 8 * 1024**3,
        "resources": {"images": list(IDS.values())},
    }
    after = copy.deepcopy(before)
    samples = iter((before, after))

    def observe(docker, config, *, ambient):
        assert docker == Path("/usr/bin/docker")
        assert not ambient and config.is_dir() and not list(config.iterdir())
        return next(samples)

    inspected = {
        ref: {"os": "linux", "arch": "amd64", "id": image_id,
              "digests": [ref.removeprefix("docker.io/library/")]}
        for ref, image_id in IDS.items()
    }

    def command(argv, *, env):
        home = env["HOME"]
        assert argv[:-1] == ["/usr/bin/docker", "--host", SOCKET, "--config", home,
                             "image", "inspect", "--format", stage.IMAGE_FORMAT]
        assert set(env) == {"HOME", "LANG", "LC_ALL", "PATH"}
        ref = argv[-1]
        if ref not in inspected:
            raise subprocess.CalledProcessError(1, argv)
        return json.dumps(inspected[ref]).encode()

    monkeypatch.setattr(stage, "observe", observe)
    monkeypatch.setattr(stage, "command", command)
    return recorded, before, after, inspected


def test_observes_locked_local_linux_images(tmp_path, runtime):
    recorded, _, _, _ = runtime
    observed = stage.observe_staged_runtime(tmp_path, recorded, ENGINE)
    assert observed["images"] == IDS
    assert observed["engine_id"] == ENGINE
    assert observed["image_lock_sha256"] == recorded["sha256"]


@pytest.mark.parametrize("change", ["lock", "wrong-engine", "socket", "device", "space", "memory", "inventory",
                                     "missing", "architecture", "digest"])
def test_refuses_unavailable_or_changed_runtime(tmp_path, runtime, change):
    recorded, before, after, inspected = runtime
    if change == "lock":
        (tmp_path / stage.LOCK).write_bytes(b"{}")
    if change == "wrong-engine":
        before["engine_id"] = str(uuid.uuid4())
    if change == "socket":
        after["runtime"]["socket_inode"] += 1
    if change == "device":
        after["docker_data_filesystem"]["device"] += 1
    if change == "space":
        after["docker_data_filesystem"]["free_bytes"] = 19 * 1024**3
    if change == "memory":
        before["docker_memory_bytes"] = 6 * 1024**3
    if change == "inventory":
        after["resources"]["images"].remove(IDS[PLUGIN])
    if change == "missing":
        inspected.pop(PLUGIN)
    if change == "architecture":
        inspected[PLUGIN]["arch"] = "arm64"
    if change == "digest":
        inspected[PLUGIN]["digests"] = [POSTGRES]
    with pytest.raises((ValueError, subprocess.CalledProcessError)):
        stage.observe_staged_runtime(tmp_path, recorded, ENGINE)
