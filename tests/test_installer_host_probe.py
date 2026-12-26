"""Synthetic observer tests; these do not qualify an actual acceptance host."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import installer_host_probe as probe


class Files:
    def socket(self):
        return {"profile": "rootless", "uid": 1000,
                "docker_host": "unix:///run/user/1000/docker.sock",
                "socket_device": 1, "socket_inode": 7}

    def executable(self, path):
        assert path == Path("/usr/bin/docker")

    def config(self, path):
        assert path == Path("/private/empty")

    def memory(self):
        return 32 * 1024**3

    def disk(self, path):
        assert path == "/home/installer/.local/share/docker"
        return {"device": 99, "free_bytes": 20 * 1024**3}

    def credential_files(self):
        return {"docker_config": True, "containers_auth": False, "runtime_containers_auth": False}

    def devtools(self):
        return dict.fromkeys(probe.DEVTOOLS, False)


class Docker:
    def __init__(self):
        self.info = dict(ID="engine-1", OSType="linux", Architecture="x86_64",
                         SecurityOptions=["name=seccomp,profile=builtin", "name=rootless"],
                         CgroupVersion="2", CgroupDriver="systemd", MemoryLimit=True,
                         MemTotal=32 * 1024**3, DockerRootDir="/home/installer/.local/share/docker", ServerVersion="29.1.3")
        self.networks = [dict(Id=str(i) * 64, Name=name, Driver=driver, Containers={})
                         for i, (name, driver) in enumerate((('bridge', 'bridge'), ('host', 'host'), ('none', 'null')), 1)]
        self.resources = {"ps": b"", "image": b"", "volume": b""}
        self.calls = []
        self.drift = False

    def __call__(self, argv, *, env):
        assert argv[:5] == [str(Path("/usr/bin/docker")), "--host", "unix:///run/user/1000/docker.sock", "--config", str(Path("/private/empty"))]
        assert env == {"PATH": probe.SAFE_PATH, "HOME": str(Path("/private/empty")), "LANG": "C", "LC_ALL": "C"}
        args = argv[5:]
        self.calls.append(args)
        if args[0] == "info":
            assert args == ["info", "--format", probe.INFO_FORMAT]
            info = copy.deepcopy(self.info)
            if self.drift and len(self.calls) > 1:
                info["ID"] = "replacement-engine"
            return json.dumps(info).encode()
        if args[0] == "compose":
            assert args == ["compose", "version", "--short"]
            return b"2.40.3+ds1-0ubuntu1~24.04.1\n"
        if args[0] in self.resources:
            return self.resources[args[0]]
        if args == ["network", "ls", "-q", "--no-trunc"]:
            return ("\n".join(v['Id'] for v in self.networks) + "\n").encode()
        assert args[:4] == ["network", "inspect", "--format", probe.NETWORK_FORMAT]
        return ("\n".join(json.dumps({"Id": v["Id"], "Name": v["Name"], "Driver": v["Driver"],
                                    "AttachedCount": len(v["Containers"])}) for v in self.networks) + "\n").encode()


def observe(docker=None, files=None):
    return probe.observe(Path("/usr/bin/docker"), Path("/private/empty"), runner=docker or Docker(),
                         filesystem=files or Files(), ambient={"GH_TOKEN": "NEVER-OUTPUT", "DOCKER_HOST": "tcp://remote",
                                                              "HTTPS_PROXY": "credential", "AWS_SECRET_ACCESS_KEY": "secret"})


def test_readonly_observations_separate_predicates_and_limitations():
    docker = Docker()
    result = observe(docker)
    assert result["schema"] == "elevenid.installer-host-observation/v2"
    assert result["runtime"] == Files().socket()
    assert result["predicates"] == {"capacity": True, "initial_docker_clean": True}
    assert result["acceptance"] is False
    assert result["credential_file_presence"]["docker_config"] is True
    assert result["credential_environment_names"] == ["AWS_SECRET_ACCESS_KEY", "GH_TOKEN"]
    assert "source absence not established" in result["limitations"]
    assert "NEVER-OUTPUT" not in json.dumps(result)
    assert "python3" not in result["development_tool_presence"]
    assert all(args[0] in {"info", "compose", "ps", "image", "volume", "network"} for args in docker.calls)


@pytest.mark.parametrize("architecture,listed", [("amd64", True), ("arm64", True), ("amd64", False)])
def test_locked_image_observation_resolves_the_exact_reference(architecture, listed):
    reference = "localhost:5000/service@sha256:" + "a" * 64
    image_id = "sha256:" + "b" * 64
    docker = Docker()
    docker.resources["image"] = (image_id + "\n").encode() if listed else b""

    def run(argv, *, env):
        if argv[5:7] == ["image", "inspect"]:
            assert argv[7:] == ["--format", probe.IMAGE_FORMAT, reference]
            return json.dumps({"id": image_id, "os": "linux", "architecture": architecture}).encode()
        return docker(argv, env=env)

    def report():
        return probe.observe(Path("/usr/bin/docker"), Path("/private/empty"), runner=run,
                             filesystem=Files(), locked_images=[reference])

    if architecture == "amd64" and listed:
        assert report()["locked_images"] == {reference: image_id}
    else:
        with pytest.raises(ValueError):
            report()


def test_dirty_resources_and_capacity_do_not_become_acceptance():
    docker = Docker()
    docker.info["MemTotal"] -= 1
    docker.resources["ps"] = ("a" * 64 + "\n").encode()
    docker.resources["image"] = (("sha256:" + "b" * 64 + "\n") * 2).encode()
    result = observe(docker)
    assert result["predicates"] == {"capacity": False, "initial_docker_clean": False}
    assert result["resource_counts"]["images"] == 1  # Multiple image tags can repeat an ID.
    assert result["resource_counts"]["containers"] == 1


@pytest.mark.parametrize("disappears", [False, True])
def test_running_workloads_require_stable_inspected_container_roster(disappears):
    container = "a" * 64
    record = dict(id=container, image="sha256:" + "b" * 64, pid=432,
                  started_at="2026-12-04T03:10:22.33445566Z", restart_count=0, status="running")
    listings = iter([container.encode(), b"" if disappears else container.encode()])

    def run(*args):
        if args == ("ps", "-q", "--no-trunc", "--filter", "status=running"):
            return next(listings)
        assert args == ("container", "inspect", "--format", probe.WORKLOAD_FORMAT, container)
        return json.dumps(record).encode()

    if disappears:
        with pytest.raises(ValueError):
            probe.observe_running_workloads(run, [container])
    else:
        assert probe.observe_running_workloads(run, [container]) == {
            container: {k: v for k, v in record.items() if k != "id"}}


@pytest.mark.parametrize("change", [None, "restart", "restarting", "nonzero-pid", "boot", "foreign"])
def test_stopped_workloads_require_exact_stable_guest_and_containers(change):
    container = "a" * 64
    boot = "36ae9cf5-04a0-49fb-8cc7-9aee34ef10ae"
    record = dict(id=container, image="sha256:" + "b" * 64, pid=0, restart_count=1,
                  started_at="2026-12-04T03:10:22Z", finished_at="2026-12-04T03:10:23Z", status="exited")
    next_record = dict(record)
    if change == "restart":
        next_record["restart_count"] = 2
    if change == "restarting":
        record["status"] = next_record["status"] = "restarting"
    if change == "nonzero-pid":
        record["pid"] = next_record["pid"] = 231
    observed = iter([record, next_record])

    class Guest:
        boots = iter([boot, "18f84a24-fa21-4241-8daf-4c0dbeb8ca75" if change == "boot" else boot])

        def boot_id(self):
            return next(self.boots)

    def run(*args):
        assert args == ("container", "inspect", "--format", probe.STOPPED_WORKLOAD_FORMAT, container)
        return json.dumps(next(observed)).encode()

    if change:
        with pytest.raises(ValueError):
            probe.observe_stopped_workloads(run, [container], [] if change == "foreign" else [container], Guest())
    else:
        assert probe.observe_stopped_workloads(run, [container], [container], Guest()) == {
            "boot_id": boot, "containers": {container: {k: v for k, v in record.items() if k != "id"}}}


def lifecycle_check(installation, desired="paused"):
    return dict(schema="elevenid.installer-lifecycle/v2", operation="check", configured=True,
                installation_id=installation, installation_ready=False, boot_recovery_qualification="not_assessed",
                desired_state=desired, intent_reason=probe.STOP_INTENT_REASONS[desired], intent_sequence=3,
                durable_intent=dict(configuration_sha256="d" * 64, intent_sha256="e" * 64),
                unit_sha256={"lifecycle-marty-" + installation + ".service": "f" * 64},
                operator_owner=dict(schema="elevenid.installer-operator-status/v1", phase="original", pending_sequence=None),
                user_systemd_prerequisites=dict(schema="elevenid.installer-user-systemd-prerequisites/v1", uid=1000),
                result=dict(outcome=desired, docker_invoked=False, intent_preserved=True))


@pytest.mark.skipif(sys.platform != "linux", reason="Linux unit file custody")
@pytest.mark.parametrize("change", [None, "unit-bytes", "drop-in", "not-enabled", "not-run", "failed", "changes"])
def test_boot_service_requires_the_loaded_native_unit_to_finish_successfully(tmp_path, change):
    installation = "0ac22245-457d-49f5-b381-71b675d5a6bb"
    boot_id = "36ae9cf5-04a0-49fb-8cc7-9aee34ef10ae"
    unit = "lifecycle-marty-" + installation + ".service"
    evidence = tmp_path/"evidence"
    evidence.mkdir()
    fragment = evidence/unit
    fragment.write_bytes(b"native unit bytes")
    fragment.chmod(0o600)
    digest = hashlib.sha256(fragment.read_bytes()).hexdigest()
    report = lifecycle_check(installation, "security_sealed")
    report["unit_sha256"][unit] = "1"*64 if change == "unit-bytes" else digest
    raw = json.dumps(report).encode()
    snapshot = dict(native_stop_intent=probe.native_stop_intent(raw, installation, 1000),
                    native_stop_checks=dict(after_docker=raw.decode()), stopped_workloads=dict(boot_id=boot_id))
    properties = dict(LoadState="loaded", UnitFileState="enabled", ActiveState="active", SubState="exited",
                      Result="success", NeedDaemonReload="no", DropInPaths="", FragmentPath=str(fragment),
                      InvocationID="a"*32, ExecMainCode="1", ExecMainStatus="0",
                      ExecMainStartTimestampMonotonic="1", ExecMainExitTimestampMonotonic="2")
    if change == "drop-in":
        properties["DropInPaths"] = "/override.conf"
    elif change == "not-enabled":
        properties["UnitFileState"] = "disabled"
    elif change == "not-run":
        properties["ExecMainStartTimestampMonotonic"] = "0"
    elif change == "failed":
        properties["ExecMainStatus"] = "1"
    calls = []

    class Guest:
        def executable(self, path):
            assert path == Path("/usr/bin/systemctl")

        def boot_id(self):
            return boot_id

        def user_bus(self):
            return Path("/run/user/1000/bus")

    def execute(argv, *, env, timeout, limit):
        assert argv[:4] == ["/usr/bin/systemctl", "--user", "--no-pager", "show"] and argv[-2:] == ["--", unit]
        assert env["DBUS_SESSION_BUS_ADDRESS"] == "unix:path=/run/user/1000/bus" and timeout == 15 and limit == 16384
        calls.append(True)
        if change == "changes" and len(calls) == 2:
            properties["InvocationID"] = "f"*32
        return "\n".join(f"{key}={value}" for key, value in properties.items()).encode()

    if change:
        with pytest.raises(ValueError):
            probe.observe_boot_service(tmp_path, snapshot, Guest(), execute)
    else:
        observed = probe.observe_boot_service(tmp_path, snapshot, Guest(), execute)
        assert len(calls) == 2 and observed["unit_sha256"] == digest and observed["boot_id"] == boot_id


@pytest.mark.parametrize("desired", ["paused", "security_sealed"])
@pytest.mark.parametrize("change", [None, "wrong-installation", "wrong-owner", "deferred", "missing-hashes",
                                    "pending-operator", "automatic-intent", "docker-invoked"])
def test_native_stop_authority_requires_the_configured_read_only_check(desired, change):
    installation = "36ae9cf5-04a0-49fb-8cc7-9aee34ef10ae"
    native = lifecycle_check(installation, desired)
    if change == "wrong-installation":
        native["installation_id"] = "18f84a24-fa21-4241-8daf-4c0dbeb8ca75"
    elif change == "wrong-owner":
        native["user_systemd_prerequisites"]["uid"] = 1001
    elif change == "deferred":
        native["result"]["outcome"] = "deferred"
    elif change == "missing-hashes":
        del native["durable_intent"]
    elif change == "pending-operator":
        native["operator_owner"]["pending_sequence"] = 1
    elif change == "automatic-intent":
        native["intent_reason"] = "installed"
    elif change == "docker-invoked":
        native["result"]["docker_invoked"] = True
    raw = json.dumps(native).encode()
    if change:
        with pytest.raises(ValueError):
            probe.native_stop_intent(raw, installation, 1000)
    else:
        result = probe.native_stop_intent(raw, installation, 1000)
        assert result["state"]["desired_state"] == desired
        assert result["state"]["intent_sha256"] == "e" * 64
        assert result["native_check_sha256"] == hashlib.sha256(raw).hexdigest()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux pinned installed operator")
@pytest.mark.parametrize("change", [None, "digest", "intent", "boot", "socket"])
def test_pinned_installed_operator_brackets_real_collector_entry(tmp_path, monkeypatch, change):
    import pwd

    uid = os.geteuid() or 1000
    monkeypatch.setattr(pwd, "getpwuid", lambda owner: SimpleNamespace(pw_dir=str(tmp_path)))
    installation_id = "0ac22245-457d-49f5-b381-71b675d5a6bb"
    installation = tmp_path / ("marty-install-" + installation_id)
    installation.mkdir(mode=0o700)
    operator = installation / "marty-deploy"
    operator.write_bytes(b"exact disposable operator input")
    operator.chmod(0o700)
    if os.geteuid() == 0:
        os.chown(operator, uid, -1)
    digest = hashlib.sha256(operator.read_bytes()).hexdigest()
    boot_id = "36ae9cf5-04a0-49fb-8cc7-9aee34ef10ae"
    calls = []

    class Guest(Files):
        def socket(self):
            value = super().socket()
            value.update(uid=uid, docker_host=f"unix:///run/user/{uid}/docker.sock")
            if change == "socket" and len(calls) == 3:
                value["socket_inode"] += 1
            return value

        def boot_id(self):
            if change == "boot" and len(calls) == 3:
                return "18f84a24-fa21-4241-8daf-4c0dbeb8ca75"
            return boot_id

        def ancestors(self, path, *, owned=False):
            assert owned and path == operator

        def executable(self, path):
            assert path == Path("/usr/bin/setpriv")

    filesystem = Guest()

    def execute(argv, *, env, timeout, limit, pass_fds):
        descriptor, = pass_fds
        assert argv == ["/usr/bin/setpriv", "--no-new-privs", "--", f"/proc/self/fd/{descriptor}", "lifecycle",
                        "check", "--install-dir", str(installation), "--docker-bin", "/usr/bin/docker"]
        assert os.path.samestat(os.fstat(descriptor), operator.stat())
        assert env["HOME"] == str(tmp_path) and timeout == 30 and limit == 65536
        native = lifecycle_check(installation_id)
        native["user_systemd_prerequisites"]["uid"] = uid
        if change == "intent" and calls:
            native["durable_intent"]["intent_sha256"] = "f" * 64
        calls.append("native")
        return json.dumps(native).encode()

    def observe_host():
        calls.append("docker")
        return {"runtime": filesystem.socket(), "stopped_workloads": {"boot_id": boot_id}}

    options = (installation, installation_id, "1" * 64 if change == "digest" else digest,
               Path("/usr/bin/docker"), observe_host)
    if change:
        with pytest.raises(ValueError):
            probe.observe_stopped_lifecycle(*options, filesystem=filesystem, execute=execute)
        assert calls == ([] if change == "digest" else ["native", "docker", "native"])
    else:
        evidence = probe.observe_stopped_lifecycle(*options, filesystem=filesystem, execute=execute)
        assert calls == ["native", "docker", "native"]
        assert set(evidence["native_stop_checks"]) == {"before_docker", "after_docker"}
        assert evidence["native_stop_intent"]["state"]["installation_id"] == installation_id


@pytest.mark.parametrize("change", [None, "same-boot", "engine", "owner", "partial", "outside-roster", "restart",
                                    "started-and-exited", "intent-missing", "intent-replaced", "changed-configuration"])
def test_reboot_comparison_requires_same_engine_owner_and_stopped_execution_history(change):
    owned = ["a" * 64, "b" * 64]
    docker = Docker()
    docker.resources["ps"] = ("\n".join(owned) + "\n").encode()
    first = observe(docker)
    first["stopped_workloads"] = dict(boot_id="36ae9cf5-04a0-49fb-8cc7-9aee34ef10ae", containers={
        container: dict(image="sha256:" + "c" * 64, pid=0, status="exited", restart_count=0,
                        started_at="2026-12-04T03:10:22Z", finished_at="2026-12-04T03:10:23Z")
        for container in owned})
    installation = "0ac22245-457d-49f5-b381-71b675d5a6bb"
    native = lifecycle_check(installation)
    first["native_stop_intent"] = probe.native_stop_intent(json.dumps(native).encode(), installation, 1000)
    after = copy.deepcopy(first)
    after["native_stop_intent"] = probe.native_stop_intent(json.dumps(native, sort_keys=True).encode(), installation, 1000)
    after["runtime"]["socket_inode"] += 1
    if change != "same-boot":
        after["stopped_workloads"]["boot_id"] = "18f84a24-fa21-4241-8daf-4c0dbeb8ca75"
    if change == "engine":
        after["engine_id"] = "other-engine"
    elif change == "owner":
        after["runtime"].update(uid=1001, docker_host="unix:///run/user/1001/docker.sock")
    elif change == "partial":
        del after["stopped_workloads"]["containers"][owned[0]]
    elif change == "outside-roster":
        first["resources"]["containers"].remove(owned[0])
    elif change == "restart":
        after["stopped_workloads"]["containers"][owned[0]]["restart_count"] = 1
    elif change == "started-and-exited":
        after["stopped_workloads"]["containers"][owned[0]].update(
            started_at="2026-12-04T03:11:22Z", finished_at="2026-12-04T03:11:23Z")
    elif change == "intent-missing":
        del after["native_stop_intent"]
    elif change == "intent-replaced":
        after["native_stop_intent"]["state"]["intent_sha256"] = "f" * 64
    elif change == "changed-configuration":
        after["native_stop_intent"]["state"]["configuration_sha256"] = "a" * 64
    prior = json.dumps(first).encode()
    if change:
        with pytest.raises(ValueError):
            probe.compare_stopped_reboot(prior, after, owned)
    else:
        probe.compare_stopped_reboot(prior, after, owned)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux prior observation custody")
def test_reboot_prior_record_must_match_digest_and_private_file(tmp_path):
    prior = tmp_path / "prior.json"
    prior.write_bytes(b"authenticated prior observation")
    prior.chmod(0o600)
    digest = hashlib.sha256(prior.read_bytes()).hexdigest()
    assert probe.read_prior_observation(prior, digest) == prior.read_bytes()
    with pytest.raises(ValueError):
        probe.read_prior_observation(prior, "1" * 64)
    prior.chmod(0o644)
    with pytest.raises(ValueError):
        probe.read_prior_observation(prior, digest)


@pytest.mark.parametrize("key,value", [("SecurityOptions", []), ("SecurityOptions", ["name=userns"]),
                                       ("SecurityOptions", ["name=rootless", "name=rootless"]),
                                       ("SecurityOptions", ["name=rootless", "name=userns"]),
                                       ("SecurityOptions", ["name=rootless,unreviewed=true"]),
                                       ("CgroupVersion", "1"), ("CgroupDriver", "cgroupfs"),
                                       ("MemoryLimit", False),
                                       ("OSType", "windows"), ("Architecture", "arm64"), ("MemTotal", True),
                                       ("ID", "secret\nunsafe"), ("ServerVersion", "bad")])
def test_daemon_policy_refusal(key, value):
    docker = Docker()
    docker.info[key] = value
    with pytest.raises(ValueError):
        observe(docker)


def test_identity_drift_and_filesystem_failure_refuse():
    docker = Docker()
    docker.drift = True
    with pytest.raises(ValueError):
        observe(docker)
    class Unavailable(Files):
        def disk(self, path):
            raise PermissionError("cannot inspect Docker filesystem")
    with pytest.raises(PermissionError):
        observe(files=Unavailable())


def test_replaced_rootless_socket_is_refused_after_observation():
    class Replaced(Files):
        count = 0

        def socket(self):
            result = super().socket()
            self.count += 1
            result["socket_inode"] += self.count
            return result

    with pytest.raises(ValueError):
        observe(files=Replaced())


def test_resource_duplicates_extra_network_and_unbounded_output():
    docker = Docker()
    docker.resources["ps"] = (("a" * 64 + "\n") * 2).encode()
    with pytest.raises(ValueError):
        observe(docker)
    docker = Docker()
    docker.networks.append(dict(Id="4" * 64, Name="neighbor", Driver="bridge", Containers={}))
    assert observe(docker)["predicates"]["initial_docker_clean"] is False
    with pytest.raises(ValueError):
        probe.decode(b" " * (probe.LIMIT + 1))
    with pytest.raises(ValueError):
        probe.decode(b'{"ID":1,"ID":2}')
