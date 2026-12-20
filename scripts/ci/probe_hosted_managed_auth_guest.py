"""Boot and retire the actual pinned rootless qualification guest on a hosted runner."""

from __future__ import annotations

import argparse
import base64
import inspect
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
from check_managed_auth_staged_runtime import locked_images
from probe_auth_vm_registry_handoff import image_identity, package_inputs, transfer_registry, transfer_sample
from probe_hosted_managed_auth_supabase import fixture as supabase_fixture, guest_observe as supabase_observe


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
    print("Guest cloud-init diagnostic: " + json.dumps(value, sort_keys=True), file=sys.stderr, flush=True)
    print("Guest apt package policy:\n" + packages, file=sys.stderr, flush=True)
    return value.get("status")


def verify_supabase_route(root: Path, registry: Path, runtime: Path, seed: dict, restored: dict) -> dict:
    control = Path(seed["control_dir"])
    key, known_hosts = control / "controller_ed25519", control / "known_hosts"
    ssh = Path("/usr/bin/ssh")
    executable(ssh)
    options = ssh_options(key, known_hosts, seed["ssh_port"]) + ["-o", "HostKeyAlgorithms=ssh-ed25519"]
    vm_id = seed["vm_id"]

    def pins() -> None:
        release.require(release.digest(_bytes(key, 8192)) == seed["controller_private_sha256"]
                        and release.digest(_bytes(known_hosts, 4096)) == seed["known_hosts_sha256"],
                        "Guest SSH identity changed while observing the Supabase issuer")

    with supabase_fixture(root, vm_id) as (contract, provider):
        # Send the public trust root and scoped publishable key over the pinned SSH channel.
        code = inspect.getsource(supabase_observe) + "\nimport json, sys\nguest_observe(json.load(sys.stdin))"
        request = "exec env -i HOME=/home/installer PATH=/usr/bin:/bin /usr/bin/python3 -I -B -c " + shlex.quote(code)
        with ControllerLease(registry) as lease:
            before = observe(registry, runtime, vm_id=vm_id, process_check_id=str(uuid.uuid4()), lease=lease)
            pins()
            result = subprocess.run([str(ssh), *options, "-T", "installer@127.0.0.1", request],
                                    input=json.dumps(contract).encode(), capture_output=True, timeout=75,
                                    env={"HOME": "/", "PATH": "/usr/bin:/bin", "LANG": "C"})
            pins()
            after = observe(registry, runtime, vm_id=vm_id, process_check_id=str(uuid.uuid4()), lease=lease)
        release.require(all(before[field] == after[field] for field in (
            "process_pid", "process_start_ticks", "disk_device", "disk_inode", "record_sha256",
        )), "Owned VM changed while observing the Supabase issuer")
        release.require(result.returncode == 0, "Owned guest could not verify the disposable Supabase HTTPS issuer")
        route = json.loads(result.stdout)
        release.require(route["issuer"] == contract["issuer"]
                        and route["ca_sha256"] == release.digest(contract["ca"].encode())
                        and route["missing_ca_refused"] is True and route["publishable_key_required"] is True,
                        "Disposable guest provider trust observation differs")
    return {
        "schema": "elevenid.managed-auth-hosted-supabase-route/v1", "vm_id": vm_id,
        "rootless_engine_id": restored["engine"]["engine_id"],
        "observed_images": {ref: image["id"] for ref, image in restored["images"].items()},
        "provider": provider, "guest_route": route, "signed_bootstrap_qualified": False,
        "installed_journey_qualified": False,
    }


def run(prepared_work: Path | None = None, supabase_evidence: Path | None = None) -> dict:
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
    supabase = None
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
            print("Reverified the existing VM launch under its recorded process identity", file=sys.stderr, flush=True)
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
                        print(f"Guest diagnostic unavailable: {diagnostic_error}", file=sys.stderr, flush=True)
                    diagnostic_after = now + 60
                if now >= deadline or not live or state == "error":
                    raise ValueError(f"Hosted guest did not reach the pinned rootless readiness gate: {error}") from error
                time.sleep(5)
        release.require(readiness["schema"] == ROOTLESS_GUEST_SCHEMA
                        and readiness["guest"]["docker_initially_empty"] is True,
                        "QEMU guest lacks the expected rootless baseline")
        vm = {
            "vm_id": vm_id, "image": creation["image"], "host_available_bytes": available,
            "guest": readiness["guest"], "process_start_ticks": readiness["process_start_ticks"],
            "rootless_guest_ready": True,
        }
        if prepared_work is None:
            evidence = {**vm, "registry_transfer": transfer_sample(root, registry, runtime, seed, readiness)}
        else:
            source_sha = os.environ["AUTH_PREVIEW_SHA"]
            run_id = os.environ["GITHUB_RUN_ID"]
            lock, preparation = package_inputs(prepared_work, source_sha, run_id)
            references = locked_images(prepared_work / "prepared", lock)
            data = prepared_work / "registry-data"
            release.require((prepared_work / "retired-rootful-registry-id").is_file()
                            and not (prepared_work / "registry-id").exists()
                            and data.resolve(strict=True) == data
                            and data.is_dir() and data.stat().st_mode & 0o777 == 0o700,
                            "Verified prepared image storage is unavailable after rootful registry retirement")
            config = root / "host-image-check"
            config.mkdir(mode=0o700)
            host = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", "--config", str(config)]
            expected = {ref: image_identity(host, ref) for ref in sorted(references)}
            result = transfer_registry(root, data, registry, runtime, seed, readiness,
                                       expected=expected, source=source_sha, keep_images=supabase_evidence is not None)
            if supabase_evidence is not None:
                supabase = verify_supabase_route(root, registry, runtime, seed, result)
                supabase.update(source_sha=source_sha, run_id=int(run_id), image_lock_sha256=lock["sha256"])
            runtime_observation = {**result["engine"],
                                   "platform": "linux/amd64", "image_lock_sha256": lock["sha256"],
                                   "images": {ref: item["id"] for ref, item in result["images"].items()}}
            evidence = {"schema": "elevenid.auth-preview-rootless-images/v2", "source_sha": source_sha,
                        "run_id": int(run_id), "preparation_sha256": preparation,
                        "registry_retired": result["guest_registry_retired"],
                        "rootless_observation": runtime_observation,
                        "vm_boot": vm, "registry_archive_sha256": result["archive_sha256"],
                        "registry_archive_bytes": result["archive_bytes"]}
    finally:
        retire(registry, vm_id)
        if account_created:
            subprocess.run(["/usr/sbin/userdel", account], check=True, timeout=20)
        shutil.rmtree(root)
    evidence["qemu_process_and_scratch_retired"] = True
    if supabase is not None:
        supabase["qemu_process_and_scratch_retired"] = True
        with supabase_evidence.open("x", encoding="utf-8") as output:
            json.dump(supabase, output, sort_keys=True)
            output.write("\n")
            os.fchmod(output.fileno(), 0o644)  # The completed public observation is read by the runner uploader.
    return evidence


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared-work", type=Path)
    parser.add_argument("--supabase-evidence", type=Path)
    options = parser.parse_args()
    env = os.environ
    release.require(os.geteuid() == 0 and env.get("GITHUB_ACTIONS") == "true"
                    and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
                    and env.get("GITHUB_REPOSITORY") == "ElevenID/marty-ui",
                    "Only an owned hosted repository job may run the disposable VM")
    if options.prepared_work is None:
        release.require(env.get("GITHUB_EVENT_NAME") == "pull_request",
                        "The public sample requires a same-repository PR job")
    else:
        release.require(env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
                        and env.get("GITHUB_REF") == "refs/heads/main"
                        and env.get("GITHUB_REF_PROTECTED") == "true"
                        and env.get("GITHUB_RUN_ATTEMPT") == "1"
                        and env.get("AUTH_PREVIEW_PR") == "2253"
                        and options.prepared_work.is_absolute()
                        and options.prepared_work.resolve(strict=True) == options.prepared_work,
                        "Full guest staging requires the exact protected Auth preview")
    if options.supabase_evidence is not None:
        release.require(options.prepared_work is not None
                        and options.supabase_evidence == options.prepared_work / "auth-preview-supabase-route.json"
                        and not options.supabase_evidence.exists()
                        and not options.supabase_evidence.is_symlink(),
                        "Disposable Supabase evidence must use the exact fresh preview path")
    print(json.dumps(run(options.prepared_work, options.supabase_evidence), sort_keys=True))


if __name__ == "__main__":
    main()
