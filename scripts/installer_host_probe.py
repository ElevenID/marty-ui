#!/usr/bin/env python3
"""Read-only Linux rootless Docker observations, NOT clean-host or acceptance evidence.

The sole local write is an ephemeral private empty Docker client config directory.
No credentials are read and no resources are created, pulled, stopped or removed.
The controller must independently establish VM origin, backing disk capacity,
source absence and credential absence; these limited observations cannot do so.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

LIMIT = 256 * 1024
MAX_RESOURCES = 512
MAX_LOCKED_IMAGES = 64
LOCKED_IMAGE = r"[a-z0-9][a-z0-9./:_-]{0,254}@sha256:[a-f0-9]{64}"
IMAGE_FORMAT = '{"id":{{json .Id}},"os":{{json .Os}},"architecture":{{json .Architecture}}}'
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DEVTOOLS = ("git", "rustc", "cargo", "node", "npm", "gcc", "g++", "make")
INFO_FORMAT = '{' + ','.join('"' + key + '":{{json .' + key + '}}' for key in (
    "ID", "OSType", "Architecture", "SecurityOptions", "MemTotal", "DockerRootDir", "ServerVersion",
    "CgroupVersion", "CgroupDriver", "MemoryLimit")) + '}'
NETWORK_FORMAT = '{"Id":{{json .Id}},"Name":{{json .Name}},"Driver":{{json .Driver}},"AttachedCount":{{len .Containers}}}'
WORKLOAD_FIELDS = ('"id":{{json .Id}},"image":{{json .Image}},"pid":{{json .State.Pid}},'
                   '"started_at":{{json .State.StartedAt}},"restart_count":{{json .RestartCount}},'
                   '"status":{{json .State.Status}}')
WORKLOAD_FORMAT = '{' + WORKLOAD_FIELDS + '}'
STOPPED_WORKLOAD_FORMAT = '{' + WORKLOAD_FIELDS + ',"finished_at":{{json .State.FinishedAt}}}'
CONTAINER_ID = r"[0-9a-f]{64}"
DOCKER_TIMESTAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z"
BOOT_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
STOP_INTENT_REASONS = {"paused": "pause", "security_sealed": "security_seal"}
BOOT_SERVICE_PROPERTIES = ("LoadState", "UnitFileState", "ActiveState", "SubState", "Result",
                           "NeedDaemonReload", "DropInPaths", "FragmentPath", "InvocationID",
                           "ExecMainCode", "ExecMainStatus", "ExecMainStartTimestampMonotonic",
                           "ExecMainExitTimestampMonotonic")


def require(condition):
    if not condition:
        raise ValueError("host observation unavailable or invalid")


def command(argv, *, env, timeout=15, limit=LIMIT, pass_fds=()):
    """Bound both streams together; kill/reap the owned process group on failure."""
    process = None
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=env, cwd=env["HOME"], start_new_session=True,
                                   pass_fds=pass_fds)
        streams = {process.stdout: bytearray(), process.stderr: bytearray()}
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            for stream in streams:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                require(remaining > 0)
                for key, _ in selector.select(min(remaining, 0.1)):
                    chunk = os.read(key.fileobj.fileno(), 8192)
                    if not chunk:
                        selector.unregister(key.fileobj)
                    else:
                        streams[key.fileobj].extend(chunk)
                        require(sum(map(len, streams.values())) <= limit)
            # Observe exit without reaping: reserve the leader PID while killing
            # any same-group descendants, even if they closed inherited pipes.
            while os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                require(time.monotonic() < deadline)
                time.sleep(0.01)
            os.killpg(process.pid, signal.SIGKILL)
            require(process.wait() == 0)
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
        raise ValueError("host command observation failed") from None
    finally:
        if process is not None:
            process.stdout.close()
            process.stderr.close()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def decode(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= LIMIT)
    return json.loads(raw, object_pairs_hook=unique)


def identifiers(raw, expression, *, deduplicate=False):
    require(isinstance(raw, bytes) and len(raw) <= LIMIT)
    values = raw.decode("ascii").splitlines()
    require(len(values) <= MAX_RESOURCES and (deduplicate or len(set(values)) == len(values)))
    require(all(re.fullmatch(expression, value) for value in values))
    return sorted(set(values))


def locked_image_requests(references):
    """Validate a bounded list before using references in Docker or SSH arguments."""
    require(len(references) <= MAX_LOCKED_IMAGES
            and all(isinstance(ref, str) and re.fullmatch(LOCKED_IMAGE, ref) for ref in references)
            and len(references) == len(set(references)))
    return sorted(references)


def observe_locked_images(run, references, listed_images):
    result = {}
    for reference in locked_image_requests(references):
        image = decode(run("image", "inspect", "--format", IMAGE_FORMAT, reference))
        require(isinstance(image, dict) and set(image) == {"id", "os", "architecture"}
                and image["os"] == "linux" and image["architecture"] == "amd64"
                and isinstance(image["id"], str) and image["id"] in listed_images)
        result[reference] = image["id"]
    return result


def validate_workloads(records, containers, *, stopped=False):
    require(type(records) is dict and len(records) <= MAX_RESOURCES and records.keys() <= set(containers))
    fields = {"image", "pid", "started_at", "restart_count", "status"}
    if stopped:
        fields.add("finished_at")
    for record in records.values():
        require(type(record) is dict and set(record) == fields
                and isinstance(record["image"], str) and re.fullmatch(r"sha256:[0-9a-f]{64}", record["image"])
                and type(record["pid"]) is int
                and isinstance(record["started_at"], str) and re.fullmatch(DOCKER_TIMESTAMP, record["started_at"])
                and type(record["restart_count"]) is int and record["restart_count"] >= 0)
        if stopped:
            require(record["pid"] == 0 and record["status"] in ("created", "exited")
                    and isinstance(record["finished_at"], str) and re.fullmatch(DOCKER_TIMESTAMP, record["finished_at"]))
        else:
            require(record["pid"] > 0 and record["status"] == "running")
    return records


def inspect_workloads(run, requested, template):
    result = {}
    if requested:
        for row in run("container", "inspect", "--format", template, *requested).splitlines():
            record = decode(row)
            require(type(record) is dict and isinstance(record.get("id"), str) and record["id"] not in result)
            result[record.pop("id")] = record
    require(sorted(result) == requested)
    return result


def observe_running_workloads(run, containers):
    def running_ids():
        return identifiers(run("ps", "-q", "--no-trunc", "--filter", "status=running"), CONTAINER_ID)

    before = running_ids()
    result = inspect_workloads(run, before, WORKLOAD_FORMAT)
    require(before == running_ids())
    return validate_workloads(result, containers)


def observe_stopped_workloads(run, requested, containers, filesystem):
    require(0 < len(requested) <= MAX_RESOURCES and len(requested) == len(set(requested))
            and all(re.fullmatch(CONTAINER_ID, item) for item in requested) and set(requested) <= set(containers))
    requested = sorted(requested)
    boot_id = filesystem.boot_id()
    first = inspect_workloads(run, requested, STOPPED_WORKLOAD_FORMAT)
    require(first == inspect_workloads(run, requested, STOPPED_WORKLOAD_FORMAT) and filesystem.boot_id() == boot_id)
    return {"boot_id": boot_id, "containers": validate_workloads(first, containers, stopped=True)}


def validate_native_stop_intent(evidence, uid):
    require(type(evidence) is dict and set(evidence) == {"state", "native_check_sha256"})
    state = evidence["state"]
    require(type(state) is dict and set(state) == {"installation_id", "uid", "desired_state", "intent_reason",
            "intent_sequence", "configuration_sha256", "intent_sha256"}
            and isinstance(state["installation_id"], str) and re.fullmatch(BOOT_ID, state["installation_id"])
            and type(state["uid"]) is int and state["uid"] == uid > 0
            and isinstance(state["desired_state"], str) and state["desired_state"] in STOP_INTENT_REASONS
            and state["intent_reason"] == STOP_INTENT_REASONS[state["desired_state"]]
            and type(state["intent_sequence"]) is int and state["intent_sequence"] >= 2)
    for digest in (state["configuration_sha256"], state["intent_sha256"], evidence["native_check_sha256"]):
        require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest))
    return state


def native_stop_intent(raw, installation_id, uid):
    """Read the fixed native check contract. The controller retains the original stdout."""
    report = decode(raw)
    require(type(report) is dict and report.get("schema") == "elevenid.installer-lifecycle/v2"
            and report.get("operation") == "check" and report.get("configured") is True
            and report.get("installation_id") == installation_id and report.get("installation_ready") is False
            and report.get("boot_recovery_qualification") == "not_assessed")
    owner, prerequisites, digests = (report.get(key) for key in
                                    ("operator_owner", "user_systemd_prerequisites", "durable_intent"))
    require(type(owner) is dict and owner.get("schema") == "elevenid.installer-operator-status/v1"
            and owner.get("phase") in ("original", "selected") and "pending_sequence" in owner
            and owner["pending_sequence"] is None
            and type(prerequisites) is dict and prerequisites.get("schema") == "elevenid.installer-user-systemd-prerequisites/v1"
            and type(digests) is dict and set(digests) == {"configuration_sha256", "intent_sha256"})
    state = {key: report.get(key) for key in ("installation_id", "desired_state", "intent_reason", "intent_sequence")}
    state.update(digests, uid=prerequisites.get("uid"))
    evidence = {"state": state, "native_check_sha256": hashlib.sha256(raw).hexdigest()}
    validate_native_stop_intent(evidence, uid)
    result = report.get("result")
    require(type(result) is dict and set(result) == {"outcome", "docker_invoked", "intent_preserved"}
            and result["outcome"] == state["desired_state"] and result["docker_invoked"] is False
            and result["intent_preserved"] is True)
    return evidence


def validate_native_stop_bracket(checks, installation_id, uid):
    require(type(checks) is dict and set(checks) == {"before_docker", "after_docker"}
            and all(isinstance(value, str) for value in checks.values()))
    first = native_stop_intent(checks["before_docker"].encode(), installation_id, uid)
    last = native_stop_intent(checks["after_docker"].encode(), installation_id, uid)
    require(first["state"] == last["state"])
    return last


def boot_service_identity(check_raw, installation_id):
    check = decode(check_raw)
    unit = "lifecycle-marty-" + installation_id + ".service"
    units = check.get("unit_sha256")
    require(type(units) is dict and isinstance(units.get(unit), str) and re.fullmatch(r"[0-9a-f]{64}", units[unit]))
    return unit, units[unit]


def validate_boot_service(evidence, snapshot):
    require(type(evidence) is dict and set(evidence) == {"boot_id", "unit", "unit_sha256", "invocation_id",
                                                         "started_monotonic_usec", "finished_monotonic_usec"})
    state = snapshot["native_stop_intent"]["state"]
    unit, checksum = boot_service_identity(snapshot["native_stop_checks"]["after_docker"].encode(),
                                          state["installation_id"])
    require(evidence["boot_id"] == snapshot["stopped_workloads"]["boot_id"]
            and evidence["unit"] == unit and evidence["unit_sha256"] == checksum
            and isinstance(evidence["invocation_id"], str) and re.fullmatch(r"[0-9a-f]{32}", evidence["invocation_id"])
            and evidence["invocation_id"] != "0" * 32
            and type(evidence["started_monotonic_usec"]) is int and type(evidence["finished_monotonic_usec"]) is int
            and 0 < evidence["started_monotonic_usec"] <= evidence["finished_monotonic_usec"])
    return evidence


def observe_boot_service(installation, snapshot, filesystem, execute):
    state = snapshot["native_stop_intent"]["state"]
    unit, checksum = boot_service_identity(snapshot["native_stop_checks"]["after_docker"].encode(),
                                          state["installation_id"])
    systemctl = Path("/usr/bin/systemctl")
    filesystem.executable(systemctl)
    directory = Path(f"/run/user/{state['uid']}")
    bus = filesystem.user_bus()
    env = {"PATH": SAFE_PATH, "HOME": str(installation.parent), "LANG": "C", "LC_ALL": "C",
           "XDG_RUNTIME_DIR": str(directory), "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus}"}
    argv = [str(systemctl), "--user", "--no-pager", "show", *("--property=" + key for key in BOOT_SERVICE_PROPERTIES),
            "--", unit]
    first = execute(argv, env=env, timeout=15, limit=16384)
    values = {}
    for line in first.decode().splitlines():
        key, separator, value = line.partition("=")
        require(separator and key in BOOT_SERVICE_PROPERTIES and key not in values)
        values[key] = value
    require(set(values) == set(BOOT_SERVICE_PROPERTIES))
    expected = {"LoadState": "loaded", "UnitFileState": "enabled", "ActiveState": "active", "SubState": "exited",
                "Result": "success", "NeedDaemonReload": "no", "DropInPaths": "", "ExecMainCode": "1", "ExecMainStatus": "0"}
    require(all(values[key] == value for key, value in expected.items()))
    fragment = installation / "evidence" / unit
    require(Path(values["FragmentPath"]).resolve(strict=True) == fragment)
    read_prior_observation(fragment, checksum)
    require(execute(argv, env=env, timeout=15, limit=16384) == first)
    result = dict(boot_id=filesystem.boot_id(), unit=unit, unit_sha256=checksum, invocation_id=values["InvocationID"],
                  started_monotonic_usec=int(values["ExecMainStartTimestampMonotonic"]),
                  finished_monotonic_usec=int(values["ExecMainExitTimestampMonotonic"]))
    require(result["finished_monotonic_usec"] <= time.monotonic_ns() // 1000)
    return validate_boot_service(result, snapshot)


def observe_stopped_lifecycle(installation, installation_id, operator_sha256, docker, observe_host,
                              *, filesystem=None, execute=command, observe_boot=False):
    """Bracket Docker observations with read-only calls to the pinned installed operator."""
    import pwd

    fs = filesystem or Filesystem()
    started_at = int(time.time())
    runtime = fs.socket()
    uid = runtime["uid"]
    home = Path(pwd.getpwuid(uid).pw_dir)
    require(isinstance(installation_id, str) and re.fullmatch(BOOT_ID, installation_id)
            and isinstance(operator_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", operator_sha256)
            and installation == home / ("marty-install-" + installation_id)
            and installation.resolve() == installation)
    operator = installation / "marty-deploy"
    fs.ancestors(operator, owned=True)
    setpriv = Path("/usr/bin/setpriv")
    fs.executable(setpriv)
    env = {"PATH": SAFE_PATH, "HOME": str(home), "LANG": "C", "LC_ALL": "C"}
    descriptor = os.open(operator, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        initial = os.fstat(descriptor)
        require(stat.S_ISREG(initial.st_mode) and initial.st_uid == uid and initial.st_nlink == 1
                and initial.st_mode & stat.S_IXUSR and not initial.st_mode & 0o7022
                and 0 < initial.st_size <= 64 * 1024**2)

        def check_operator():
            current = os.fstat(descriptor)
            require(os.path.samestat(initial, operator.lstat())
                    and (current.st_size, current.st_mtime_ns, current.st_ctime_ns)
                    == (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns))
            stream.seek(0)
            require(hashlib.file_digest(stream, "sha256").hexdigest() == operator_sha256)

        argv = [str(setpriv), "--no-new-privs", "--", f"/proc/self/fd/{descriptor}", "lifecycle", "check",
                "--install-dir", str(installation), "--docker-bin", str(docker)]
        boot_id = fs.boot_id()
        check_operator()
        before = execute(argv, env=env, timeout=30, limit=65536, pass_fds=(descriptor,)).decode()
        native_stop_intent(before.encode(), installation_id, uid)
        snapshot = observe_host()
        check_operator()
        after = execute(argv, env=env, timeout=30, limit=65536, pass_fds=(descriptor,)).decode()
        check_operator()
        require(snapshot["runtime"] == runtime and fs.socket() == runtime
                and snapshot["stopped_workloads"]["boot_id"] == fs.boot_id() == boot_id)
    checks = {"before_docker": before, "after_docker": after}
    snapshot["native_stop_intent"] = validate_native_stop_bracket(checks, installation_id, uid)
    snapshot["native_stop_checks"] = checks
    if observe_boot:
        snapshot["boot_service"] = observe_boot_service(installation, snapshot, fs, execute)
    snapshot["native_stop_window"] = {"operator_sha256": operator_sha256, "started_at": started_at,
                                      "completed_at": int(time.time())}
    return snapshot


def compare_stopped_reboot(before_raw, after, requested):
    """Compare full snapshots without claiming native lifecycle intent or acceptance."""
    before = decode(before_raw)
    require(type(before) is dict and 0 < len(requested) <= MAX_RESOURCES
            and len(requested) == len(set(requested)) and all(re.fullmatch(CONTAINER_ID, item) for item in requested))
    for field in ("schema", "engine_id"):
        require(before.get(field) == after[field])
    require(after["schema"] == "elevenid.installer-host-observation/v2" and before.get("acceptance") is False
            and after["acceptance"] is False)
    before_runtime = before.get("runtime")
    after_runtime = after["runtime"]
    uid = after_runtime["uid"]
    require(type(uid) is int and uid > 0 and after_runtime["profile"] == "rootless"
            and after_runtime["docker_host"] == f"unix:///run/user/{uid}/docker.sock"
            and type(before_runtime) is dict and type(before_runtime.get("uid")) is int
            and all(before_runtime.get(key) == after_runtime[key]
                for key in ("profile", "uid", "docker_host")))
    observed = []
    for snapshot in (before, after):
        stopped = snapshot.get("stopped_workloads")
        require(type(stopped) is dict and set(stopped) == {"boot_id", "containers"}
                and isinstance(stopped["boot_id"], str) and re.fullmatch(BOOT_ID, stopped["boot_id"]))
        resources = snapshot.get("resources")
        require(type(resources) is dict and type(resources.get("containers")) is list
                and all(isinstance(item, str) for item in resources["containers"]))
        result = validate_workloads(stopped["containers"], resources["containers"], stopped=True)
        require(result.keys() == set(requested))
        observed.append(stopped)
    first, last = observed
    require(first["boot_id"] != last["boot_id"] and first["containers"] == last["containers"])
    if "native_stop_intent" in before or "native_stop_intent" in after:
        require(validate_native_stop_intent(before.get("native_stop_intent"), uid)
                == validate_native_stop_intent(after.get("native_stop_intent"), uid))
    if "native_stop_checks" in before or "native_stop_checks" in after:
        for snapshot in (before, after):
            intent = snapshot.get("native_stop_intent")
            state = validate_native_stop_intent(intent, uid)
            require(validate_native_stop_bracket(snapshot.get("native_stop_checks"), state["installation_id"], uid)
                    == intent)


def read_prior_observation(path, expected_sha256):
    require(re.fullmatch(r"[0-9a-f]{64}", expected_sha256))
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and before.st_nlink == 1
                and not before.st_mode & 0o077 and 0 < before.st_size <= LIMIT)
        raw = stream.read(LIMIT + 1)
        require(len(raw) == before.st_size and hashlib.sha256(raw).hexdigest() == expected_sha256)
    return raw


class Filesystem:
    """Observation seams; production uses the local guest kernel only."""
    def __init__(self):
        self.uid = os.geteuid()
        self.socket_path = Path(f"/run/user/{self.uid}/docker.sock")

    def ancestors(self, path, *, owned=False):
        for parent in path.parents:
            info = parent.lstat()
            require(stat.S_ISDIR(info.st_mode)
                    and info.st_uid in ({0, self.uid} if owned else {0})
                    and not info.st_mode & 0o022)

    def config(self, path):
        info = path.lstat()
        require(path.is_absolute() and path.resolve() == path and stat.S_ISDIR(info.st_mode)
                and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
                and not any(path.iterdir()))

    def socket(self):
        require(self.uid != 0 and os.getuid() == self.uid)
        path = self.socket_path
        require(path.resolve() == path)
        self.ancestors(path, owned=True)
        runtime = path.parent.lstat()
        require(runtime.st_uid == self.uid and stat.S_IMODE(runtime.st_mode) == 0o700)
        info = path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == self.uid
                and not info.st_mode & 0o007)
        return {"profile": "rootless", "uid": self.uid,
                "docker_host": "unix://" + str(path),
                "socket_device": info.st_dev, "socket_inode": info.st_ino}

    def executable(self, path):
        require(path.is_absolute())
        self.ancestors(path)
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o111
                and not info.st_mode & 0o022 and info.st_uid == 0)
        require(path.resolve() == path)

    def memory(self):
        # Linux labels these KiB counters "kB". Do not use advertised VM GB.
        with Path("/proc/meminfo").open("rb") as stream:
            raw = stream.read(65537)
        require(len(raw) <= 65536)
        matches = re.findall(rb"^MemTotal:\s+([0-9]+) kB$", raw, re.MULTILINE)
        require(len(matches) == 1)
        return int(matches[0]) * 1024

    def boot_id(self):
        with Path("/proc/sys/kernel/random/boot_id").open("r", encoding="ascii") as stream:
            value = stream.read(64).strip()
        require(re.fullmatch(BOOT_ID, value))
        return value

    def user_bus(self):
        bus = self.socket_path.parent / "bus"
        info = bus.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == self.uid and bus.resolve() == bus)
        return bus

    def disk(self, root):
        path = Path(root)
        require(path.is_absolute() and path.resolve() == path)
        self.ancestors(path, owned=True)
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == self.uid
                and not info.st_mode & 0o022)
        fs = os.statvfs(path)
        return {"device": info.st_dev, "free_bytes": fs.f_bavail * fs.f_frsize}

    def credential_files(self):
        import pwd
        home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        locations = {"docker_config": home / ".docker/config.json",
                     "containers_auth": home / ".config/containers/auth.json",
                     "runtime_containers_auth": Path(f"/run/user/{os.geteuid()}/containers/auth.json")}
        result = {}
        for name, path in locations.items():
            try:
                path.lstat()  # Presence only: never follow a link or read contents.
                result[name] = True
            except FileNotFoundError:
                result[name] = False
        return result

    def devtools(self):
        return {name: shutil.which(name, path=SAFE_PATH) is not None for name in DEVTOOLS}


def observe(docker, config, *, runner=command, filesystem=None, ambient=None, observe_workloads=False,
            stopped_containers=(), locked_images=()):
    fs = filesystem or Filesystem()
    ambient = os.environ if ambient is None else ambient
    runtime = fs.socket()
    require(isinstance(runtime, dict) and runtime.get("profile") == "rootless"
            and type(runtime.get("uid")) is int and 0 < runtime["uid"] <= 4_294_967_294
            and runtime.get("docker_host") == f'unix:///run/user/{runtime["uid"]}/docker.sock'
            and all(type(runtime.get(key)) is int and runtime[key] >= 0
                    for key in ("socket_device", "socket_inode")))
    fs.executable(docker)
    fs.config(config)
    # Only this empty private temporary directory is visible as HOME/config.
    env = {"PATH": SAFE_PATH, "HOME": str(config), "LANG": "C", "LC_ALL": "C"}
    prefix = [str(docker), "--host", runtime["docker_host"], "--config", str(config)]
    def run(*args):
        return runner(prefix + list(args), env=env)
    info = decode(run("info", "--format", INFO_FORMAT))
    require(isinstance(info, dict) and info.get("OSType") == "linux"
            and info.get("Architecture") in ("x86_64", "amd64"))
    security = info.get("SecurityOptions")
    require(isinstance(security, list) and all(isinstance(v, str) for v in security)
            and security.count("name=rootless") == 1
            and not any(v.startswith("name=rootless,") or v == "name=userns"
                        or v.startswith("name=userns,") for v in security)
            and info.get("CgroupVersion") == "2" and info.get("CgroupDriver") == "systemd"
            and info.get("MemoryLimit") is True)
    engine = info.get("ID")
    require(isinstance(engine, str) and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", engine))
    memory = info.get("MemTotal")
    require(type(memory) is int and memory > 0)
    root = info.get("DockerRootDir")
    require(isinstance(root, str) and len(root) <= 4096)
    disk = fs.disk(root)
    guest_memory = fs.memory()
    require(type(guest_memory) is int and guest_memory > 0)
    version = info.get("ServerVersion")
    compose = run("compose", "version", "--short").decode("ascii").strip()
    for value in (version, compose):
        require(isinstance(value, str) and len(value) <= 128
                and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.~-]+)?", value))
    containers = identifiers(run("ps", "-aq", "--no-trunc"), CONTAINER_ID)
    images = identifiers(run("image", "ls", "-q", "--no-trunc"), r"sha256:[0-9a-f]{64}", deduplicate=True)
    resolved_images = observe_locked_images(run, locked_images, images) if locked_images else None
    volumes = identifiers(run("volume", "ls", "-q"), r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
    network_ids = identifiers(run("network", "ls", "-q", "--no-trunc"), r"[0-9a-f]{64}")
    networks = []
    if network_ids:
        raw = run("network", "inspect", "--format", NETWORK_FORMAT, *network_ids)
        require(len(raw) <= LIMIT)
        records = [decode(line) for line in raw.splitlines()]
        require(len(records) == len(network_ids))
        for record in records:
            require(isinstance(record, dict) and record.get("Id") in network_ids)
            name, driver = record.get("Name"), record.get("Driver")
            require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,255}", name)
                    and isinstance(driver, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", driver))
            attached = record.get("AttachedCount")
            require(type(attached) is int and 0 <= attached <= MAX_RESOURCES)
            networks.append({"id": record["Id"], "name": name, "driver": driver,
                             "attached_count": attached})
        require(sorted(v["id"] for v in networks) == network_ids)
    workloads = observe_running_workloads(run, containers) if observe_workloads else None
    stopped = observe_stopped_workloads(run, stopped_containers, containers, fs) if stopped_containers else None
    final = decode(run("info", "--format", INFO_FORMAT))
    require(final == info and fs.socket() == runtime)  # Refuse daemon/socket drift; not atomic.
    credential_names = sorted(name for name in ambient if re.fullmatch(
        r"(?:GH_TOKEN|GITHUB_TOKEN|DOCKER_AUTH_CONFIG|DOCKER_CONFIG|REGISTRY_.*|AWS_.*|AZURE_.*|GOOGLE_APPLICATION_CREDENTIALS)", name))
    require(len(credential_names) <= 128 and all(len(v) <= 128 for v in credential_names))
    defaults = {"bridge": "bridge", "host": "host", "none": "null"}
    clean_networks = (len(networks) == 3 and {v["name"] for v in networks} == set(defaults)
                      and all(v["driver"] == defaults[v["name"]] and v["attached_count"] == 0 for v in networks))
    result = {"schema": "elevenid.installer-host-observation/v2", "acceptance": False,
              "runtime": runtime,
              "rootless_resource_controls": {"cgroup_version": "2", "cgroup_driver": "systemd", "memory_limit": True},
              "engine_id": engine, "docker_version": version, "compose_version": compose,
              "docker_memory_bytes": memory, "guest_memory_bytes": guest_memory,
              "docker_data_filesystem": disk,
              "resources": {"containers": containers, "images": images, "volumes": volumes,
                            "networks": sorted(networks, key=lambda v: v["id"])},
              "resource_counts": {"containers": len(containers), "images": len(images),
                                  "volumes": len(volumes), "networks": len(networks)},
              "predicates": {"capacity": min(memory, guest_memory) >= 32 * 1024**3
                             and disk["free_bytes"] >= 20 * 1024**3,
                             "initial_docker_clean": not (containers or images or volumes) and clean_networks},
              "credential_file_presence": fs.credential_files(), "credential_environment_names": credential_names,
              "development_tool_presence": fs.devtools(),
              "limitations": ["not an atomic resource snapshot", "source absence not established",
                              "credential absence not established", "VM origin and backing capacity not established",
                              "controller must establish pre-pull timing", "Python is probe runtime, not a development-tool claim"]}
    if workloads is not None:
        result["running_workloads"] = workloads
    if stopped is not None:
        result["stopped_workloads"] = stopped
    if resolved_images is not None:
        result["locked_images"] = resolved_images
    require(len(json.dumps(result).encode()) <= LIMIT)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker-bin", type=Path, default=Path("/usr/bin/docker"))
    parser.add_argument("--observe-running-workloads", action="store_true")
    parser.add_argument("--observe-locked-image", action="append", default=[], metavar="IMAGE_DIGEST_REFERENCE")
    parser.add_argument("--expect-stopped-container", action="append", default=[], metavar="FULL_CONTAINER_ID")
    parser.add_argument("--stopped-before-reboot", type=Path, metavar="PRIVATE_HOST_OBSERVATION")
    parser.add_argument("--stopped-before-sha256")
    parser.add_argument("--native-stop-check", type=Path, metavar="PRIVATE_NATIVE_STDOUT")
    parser.add_argument("--native-stop-check-sha256")
    parser.add_argument("--native-stop-installation-id")
    parser.add_argument("--native-stop-install-dir", type=Path)
    parser.add_argument("--native-stop-operator-sha256")
    parser.add_argument("--observe-boot-service", action="store_true")
    args = parser.parse_args()
    try:
        require(sys.platform == "linux")
        locked_images = locked_image_requests(args.observe_locked_image)
        require((args.stopped_before_reboot is None) == (args.stopped_before_sha256 is None))
        prior = None
        if args.stopped_before_reboot is not None:
            require(args.expect_stopped_container)
            prior = read_prior_observation(args.stopped_before_reboot, args.stopped_before_sha256)
        manual_native = (args.native_stop_check, args.native_stop_check_sha256)
        installed_native = (args.native_stop_install_dir, args.native_stop_operator_sha256)
        require(not (any(manual_native) and any(installed_native)))
        require(bool(args.native_stop_installation_id) == (any(manual_native) or any(installed_native)))
        require(not args.observe_boot_service or all(installed_native))
        if any(manual_native) or any(installed_native):
            require(args.native_stop_installation_id and args.expect_stopped_container)
        lifecycle_raw = None
        if any(manual_native):
            require(all(manual_native))
            lifecycle_raw = read_prior_observation(args.native_stop_check, args.native_stop_check_sha256)
        with tempfile.TemporaryDirectory(prefix="installer-host-probe-") as directory:
            def observe_host():
                return observe(args.docker_bin, Path(directory), observe_workloads=args.observe_running_workloads,
                               stopped_containers=args.expect_stopped_container, locked_images=locked_images)

            if any(installed_native):
                require(all(installed_native))
                result = observe_stopped_lifecycle(args.native_stop_install_dir, args.native_stop_installation_id,
                    args.native_stop_operator_sha256, args.docker_bin, observe_host, observe_boot=args.observe_boot_service)
            else:
                result = observe_host()
        if lifecycle_raw is not None:
            result["native_stop_intent"] = native_stop_intent(
                lifecycle_raw, args.native_stop_installation_id, result["runtime"]["uid"])
        if prior is not None:
            compare_stopped_reboot(prior, result, args.expect_stopped_container)
            result = {"schema": "elevenid.installer-stopped-reboot-observation/v1",
                      "before_sha256": args.stopped_before_sha256, "after": result, "acceptance": False}
        output = json.dumps(result, sort_keys=True)
        require(len(output.encode()) <= LIMIT)
        print(output)
    except Exception:
        print("host observation failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
