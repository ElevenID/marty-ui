"""Boot and retire the actual pinned rootless qualification guest on a hosted runner."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import pwd
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from installer_candidate_controller import ControllerLease
from installer_candidate_vm_create import _read_record, create_overlay
from installer_candidate_vm_launch import _start_ticks, launch
from installer_candidate_vm_live_observe import ROOTLESS_GUEST_SCHEMA, observe
from installer_candidate_vm_policy import RESOLUTE_IMAGE, ROOTLESS_STARTUP_PROFILE
from installer_candidate_vm_runtime import transfer
from installer_candidate_vm_seed import prepare
import installer_release as release


RELEASE = "https://cloud-images.ubuntu.com/releases/resolute/release-20261212"
GIB = 1024**3


def free_space(path: Path) -> int:
    free = shutil.disk_usage(path).free
    release.require(free >= 20 * GIB, "Hosted VM disk does not have the required free-space reserve")
    return free


def source_image(source: Path) -> None:
    for file, limit in (("SHA256SUMS", 1_048_576), ("SHA256SUMS.gpg", 65_536), (RESOLUTE_IMAGE, 2 * GIB)):
        target = source / file
        subprocess.run([
            "/usr/bin/curl", "--fail", "--silent", "--show-error", "--location", "--retry", "2",
            "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "15",
            "--max-time", "150", "--max-filesize", str(limit), "--output", str(target), f"{RELEASE}/{file}",
        ], check=True, timeout=480)
        target.chmod(0o444)


def available_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def retire(registry: Path, vm_id: str) -> None:
    """Signal the owned launch instance by pidfd after checking the recorded creation identity."""
    with ControllerLease(registry) as lease:
        name = vm_id + ".launch-pid.json"
        if not (registry / name).exists():
            release.require(not (registry / (vm_id + ".launch-intent.json")).exists(),
                            "Uncertain partial VM launch; retain its owned scratch for the runner teardown")
            return
        _, record = _read_record(lease.parent, name)
        release.require(record["vm_id"] == vm_id and type(record["pid"]) is int and record["pid"] > 1,
                        "Invalid hosted VM retirement identity")
        try:
            handle = os.pidfd_open(record["pid"])
        except ProcessLookupError:
            return
        try:
            poll = select.poll()
            poll.register(handle, select.POLLIN)
            if poll.poll(0):
                return
            release.require(record["start_ticks"] == _start_ticks(record["pid"]),
                            "The VM PID has been reused")
            signal.pidfd_send_signal(handle, signal.SIGTERM)
            release.require(bool(poll.poll(10_000)), "The owned hosted QEMU process did not exit")
        finally:
            os.close(handle)


def run() -> dict:
    root = Path(tempfile.mkdtemp(prefix="managed-auth-hosted-vm-", dir="/var/tmp"))
    root.chmod(0o711)
    source, registry, overlays, runtime = (root / part for part in ("source", "control", "overlays", "runtime"))
    for path, mode in ((source, 0o755), (registry, 0o700), (overlays, 0o700), (runtime, 0o711)):
        path.mkdir(mode=mode)
        path.chmod(mode)
    identifier = uuid.uuid4()
    vm_id = str(identifier)
    account = "mvq_" + base64.b32encode(identifier.bytes).decode("ascii").rstrip("=").lower()
    account_created = False
    try:
        free_space(root)
        source_image(source)
        available = free_space(root)
        creation = create_overlay(source, registry, overlays, vm_id=vm_id, virtual_gib=64,
                                  image_name=RESOLUTE_IMAGE)
        subprocess.run(["/usr/sbin/useradd", "--system", "--user-group", "--no-create-home",
                        "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", account], check=True)
        account_created = True
        identity = pwd.getpwnam(account)
        transfer(source, registry, overlays, runtime, vm_id=vm_id, uid=identity.pw_uid, gid=identity.pw_gid)
        prepare(source, registry, overlays, runtime, vm_id=vm_id, ssh_port=available_port(),
                resource_profile=ROOTLESS_STARTUP_PROFILE)
        launched = launch(source, registry, overlays, runtime, vm_id=vm_id,
                          resource_profile=ROOTLESS_STARTUP_PROFILE)
        deadline = time.monotonic() + 300
        while True:
            try:
                readiness = observe(registry, runtime, vm_id=vm_id, guest_readiness=True)
                break
            except (OSError, ValueError) as error:
                if time.monotonic() >= deadline or _start_ticks(launched["pid"]) != launched["start_ticks"]:
                    raise ValueError(f"Hosted guest did not reach the pinned rootless readiness gate: {error}") from error
                time.sleep(5)
        release.require(readiness["schema"] == ROOTLESS_GUEST_SCHEMA
                        and readiness["guest"]["docker_initially_empty"] is True,
                        "QEMU guest lacks the expected rootless baseline")
        evidence = {
            "vm_id": vm_id, "image": creation["image"], "host_available_bytes": available,
            "guest": readiness["guest"], "process_start_ticks": readiness["process_start_ticks"],
            "rootless_guest_ready": True,
        }
    finally:
        retire(registry, vm_id)
        if account_created:
            subprocess.run(["/usr/sbin/userdel", account], check=True, timeout=20)
        shutil.rmtree(root)
    evidence["qemu_process_and_scratch_retired"] = True
    return evidence


if __name__ == "__main__":
    release.require(os.geteuid() == 0 and os.environ.get("GITHUB_ACTIONS") == "true"
                    and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
                    and os.environ.get("GITHUB_REPOSITORY") == "ElevenID/marty-ui"
                    and os.environ.get("GITHUB_EVENT_NAME") == "pull_request",
                    "Only an owned hosted PR job may run this diagnostic")
    print(json.dumps(run(), sort_keys=True))
