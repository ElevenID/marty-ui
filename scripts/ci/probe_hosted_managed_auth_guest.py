"""Boot and retire the actual pinned rootless qualification guest on a hosted runner."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import pwd
import select
import shlex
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
from installer_candidate_vm_create import _bytes, _read_record, create_overlay
from installer_candidate_dispatch import executable, ssh_options
from installer_host_probe import command
from installer_candidate_vm_launch import _start_ticks, launch, observe_existing
from installer_candidate_vm_live_observe import ROOTLESS_GUEST_SCHEMA, observe
from installer_candidate_vm_policy import RESOLUTE_IMAGE, ROOTLESS_STARTUP_PROFILE
from installer_candidate_vm_runtime import transfer
from installer_candidate_vm_seed import prepare
import installer_release as release
from probe_auth_vm_registry_handoff import transfer_sample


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


def cloud_init_diagnostic(registry: Path, seed: dict) -> str | None:
    """Report only fixed, bounded bootstrap data over the pinned guest identity."""
    directory = Path(seed["control_dir"])
    release.require(directory.parent == registry and directory.name.endswith(".control"),
                    "Guest diagnostic control directory differs")
    key, hosts = directory / "controller_ed25519", directory / "known_hosts"

    def pinned() -> None:
        for path, bound, maximum in (
            (key, seed["controller_private_sha256"], 8192),
            (hosts, seed["known_hosts_sha256"], 4096),
        ):
            release.require(release.digest(_bytes(path, maximum)) == bound,
                            "Guest diagnostic identity material changed")

    pinned()
    ssh = Path("/usr/bin/ssh")
    executable(ssh)
    options = ssh_options(key, hosts, seed["ssh_port"])
    options.extend(["-o", "HostKeyAlgorithms=ssh-ed25519"])
    names = sorted(seed["packages"])
    release.require(all(name.isascii() and name.replace("-", "").replace(".", "").isalnum()
                        for name in names), "Guest diagnostic package name invalid")
    summary = ("import json, subprocess; "
               "result = subprocess.run(['/usr/bin/cloud-init','status','--format','json'], "
               "capture_output=True, timeout=5); data = json.loads(result.stdout); "
               "print(json.dumps({k:data.get(k) for k in ('status','extended_status','errors','recoverable_errors')}))")
    pinned_packages = [f"{name}={seed['packages'][name]}" for name in names]
    remote = ("/usr/bin/python3 -I -c " + shlex.quote(summary)
              + "; /usr/bin/apt-cache policy " + " ".join(shlex.quote(name) for name in names)
              + "; printf '\nSimulated exact apt transaction (read-only):\n'; "
                "/usr/bin/apt-get -s --assume-yes --quiet install "
              + " ".join(shlex.quote(package) for package in pinned_packages) + " 2>&1 || true")
    with tempfile.TemporaryDirectory(prefix="managed-auth-guest-diagnostic-") as home:
        raw = command([str(ssh), *options, "-T", "installer@127.0.0.1", remote],
                      timeout=20, limit=16_384,
                      env={"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
    pinned()
    status, _, packages = raw.decode("utf-8").partition("\n")
    value = json.loads(status)
    print("Guest cloud-init diagnostic: " + json.dumps(value, sort_keys=True), flush=True)
    print("Guest apt package policy:\n" + packages, flush=True)
    return value.get("status")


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
        seed = prepare(source, registry, overlays, runtime, vm_id=vm_id, ssh_port=available_port(),
                       resource_profile=ROOTLESS_STARTUP_PROFILE)
        try:
            launched = launch(source, registry, overlays, runtime, vm_id=vm_id,
                              resource_profile=ROOTLESS_STARTUP_PROFILE)
        except ValueError as error:
            if str(error) != "VM launch process identity differs":
                raise
            # Reobserve the same created process through its root-owned PID record.
            time.sleep(1)
            launched = observe_existing(registry, runtime, vm_id=vm_id)
            release.require(launched.get("resource_profile") == ROOTLESS_STARTUP_PROFILE,
                            "Reobserved VM launch resource profile differs")
            print("Reverified the existing VM launch under its recorded process identity", flush=True)
        deadline = time.monotonic() + 300
        diagnostic_after = time.monotonic() + 30
        while True:
            try:
                readiness = observe(registry, runtime, vm_id=vm_id, guest_readiness=True)
                break
            except (OSError, ValueError) as error:
                now = time.monotonic()
                live = _start_ticks(launched["pid"]) == launched["start_ticks"]
                state = None
                if live and now >= diagnostic_after:
                    try:
                        state = cloud_init_diagnostic(registry, seed)
                    except (OSError, ValueError) as diagnostic_error:
                        print(f"Guest diagnostic unavailable: {diagnostic_error}", flush=True)
                    diagnostic_after = now + 60
                if now >= deadline or not live or state == "error":
                    raise ValueError(f"Hosted guest did not reach the pinned rootless readiness gate: {error}") from error
                time.sleep(5)
        release.require(readiness["schema"] == ROOTLESS_GUEST_SCHEMA
                        and readiness["guest"]["docker_initially_empty"] is True,
                        "QEMU guest lacks the expected rootless baseline")
        registry_transfer = transfer_sample(root, registry, runtime, seed, readiness)
        evidence = {
            "vm_id": vm_id, "image": creation["image"], "host_available_bytes": available,
            "registry_transfer": registry_transfer,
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
